package vmm

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Usage history (Proxmox's graphs): every metricStep, each running VM's CPU,
// memory, network and disk rates, and the host's CPU, memory and load,
// averaged into three ranges: an hour of 10 s points, a day of 5 min
// points, a week of 30 min points. Kept in QFA_ROOT/metrics.json.

// MetricPoint is one point of a series: averages over its step.
type MetricPoint struct {
	T   int64   `json:"t"`   // start of the step, Unix seconds
	CPU float64 `json:"cpu"` // VM: % of one CPU (200 = two busy); host: % of all CPUs
	Mem float64 `json:"mem"` // bytes in use
	// Rates in bytes per second (VMs).
	NetRx  float64 `json:"net_rx,omitempty"`
	NetTx  float64 `json:"net_tx,omitempty"`
	DiskRd float64 `json:"disk_rd,omitempty"`
	DiskWr float64 `json:"disk_wr,omitempty"`
	Load   float64 `json:"load,omitempty"` // host: 1-minute load average
}

const (
	metricStep  = 10 * time.Second
	metricsFile = "metrics.json"
)

// MetricRanges are the ranges kept: step (s) and points.
var MetricRanges = map[string]struct{ Step, Keep int }{
	"hour": {10, 360},
	"day":  {300, 288},
	"week": {1800, 336},
}

type series struct {
	Points []MetricPoint `json:"points"`
	// acc: the samples of the step being filled.
	Acc []MetricPoint `json:"acc,omitempty"`
}

type metricSet map[string]*series // by range

type counters struct {
	t                            time.Time
	container                    string
	netRx, netTx, diskRd, diskWr uint64
	cpuTotal, cpuIdle            uint64 // host: /proc/stat
}

type metricBook struct {
	mu     sync.Mutex
	Host   metricSet            `json:"host"`
	VMs    map[string]metricSet `json:"vms"`
	prev   map[string]counters
	loaded bool
	saved  time.Time
}

func (s metricSet) add(p MetricPoint) {
	for name, r := range MetricRanges {
		se := s[name]
		if se == nil {
			se = &series{}
			s[name] = se
		}
		bucket := p.T / int64(r.Step) * int64(r.Step)
		if len(se.Acc) > 0 && se.Acc[0].T/int64(r.Step)*int64(r.Step) != bucket {
			se.Points = append(se.Points, average(se.Acc, int64(r.Step)))
			if len(se.Points) > r.Keep {
				se.Points = se.Points[len(se.Points)-r.Keep:]
			}
			se.Acc = nil
		}
		se.Acc = append(se.Acc, p)
	}
}

func average(ps []MetricPoint, step int64) MetricPoint {
	a := MetricPoint{T: ps[0].T / step * step}
	for _, p := range ps {
		a.CPU += p.CPU
		a.Mem += p.Mem
		a.NetRx += p.NetRx
		a.NetTx += p.NetTx
		a.DiskRd += p.DiskRd
		a.DiskWr += p.DiskWr
		a.Load += p.Load
	}
	n := float64(len(ps))
	a.CPU, a.Mem, a.NetRx, a.NetTx = a.CPU/n, a.Mem/n, a.NetRx/n, a.NetTx/n
	a.DiskRd, a.DiskWr, a.Load = a.DiskRd/n, a.DiskWr/n, a.Load/n
	return a
}

func (m *Manager) loadMetrics() {
	b := &m.metrics
	if b.loaded {
		return
	}
	b.loaded, b.Host, b.VMs, b.prev = true, metricSet{}, map[string]metricSet{}, map[string]counters{}
	if data, err := os.ReadFile(filepath.Join(m.cfg.Root, metricsFile)); err == nil {
		var disk struct {
			Host metricSet            `json:"host"`
			VMs  map[string]metricSet `json:"vms"`
		}
		if json.Unmarshal(data, &disk) == nil {
			if disk.Host != nil {
				b.Host = disk.Host
			}
			if disk.VMs != nil {
				b.VMs = disk.VMs
			}
		}
	}
}

// saveMetrics writes the history (the VMs that still exist).
func (m *Manager) saveMetrics() {
	known := map[string]bool{}
	for _, vm := range m.List() {
		known[vm.ID] = true
	}
	b := &m.metrics
	b.mu.Lock()
	for id := range b.VMs {
		if !known[id] {
			delete(b.VMs, id)
		}
	}
	data, err := json.Marshal(struct {
		Host metricSet            `json:"host"`
		VMs  map[string]metricSet `json:"vms"`
	}{b.Host, b.VMs})
	b.saved = time.Now()
	b.mu.Unlock()
	if err != nil {
		return
	}
	tmp := filepath.Join(m.cfg.Root, "."+metricsFile+".tmp")
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, filepath.Join(m.cfg.Root, metricsFile))
	}
}

// Collect samples usage every metricStep until ctx ends, saving the
// history every 5 minutes and when it stops.
func (m *Manager) Collect(ctx context.Context) {
	m.metrics.mu.Lock()
	m.loadMetrics()
	m.metrics.mu.Unlock()
	tick := time.NewTicker(metricStep)
	defer tick.Stop()
	defer m.saveMetrics()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		m.sample(ctx)
		if time.Since(m.metrics.saved) > 5*time.Minute {
			m.saveMetrics()
		}
	}
}

func (m *Manager) sample(ctx context.Context) {
	now := time.Now()
	t := now.Unix() / int64(metricStep.Seconds()) * int64(metricStep.Seconds())
	host := MetricPoint{T: t}
	total, idle := procStat()
	host.Mem = hostMemUsed()
	host.Load = loadAvg()
	type vmSample struct {
		id string
		p  MetricPoint
		c  counters
	}
	var wg sync.WaitGroup
	results := make(chan vmSample, 64)
	for _, vm := range m.List() {
		if !vm.running() {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			st, err := m.cfg.Docker.Stats(sctx, vm.ContainerID)
			if err != nil || st == nil {
				return
			}
			s := vmSample{id: vm.ID, p: MetricPoint{T: t, CPU: st.CPUPercent, Mem: float64(st.MemBytes)},
				c: counters{t: now, container: vm.ContainerID, netRx: st.NetRx, netTx: st.NetTx}}
			if q, err := vm.QMP(); err == nil {
				var bs []struct {
					Stats struct {
						Rd uint64 `json:"rd_bytes"`
						Wr uint64 `json:"wr_bytes"`
					} `json:"stats"`
				}
				if q.Execute(sctx, "query-blockstats", nil, &bs) == nil {
					for _, x := range bs {
						s.c.diskRd += x.Stats.Rd
						s.c.diskWr += x.Stats.Wr
					}
				}
			}
			results <- s
		}()
	}
	go func() { wg.Wait(); close(results) }()
	var got []vmSample
	for s := range results {
		got = append(got, s)
	}
	b := &m.metrics
	b.mu.Lock()
	defer b.mu.Unlock()
	m.loadMetrics()
	if p, ok := b.prev["host"]; ok && total > p.cpuTotal {
		host.CPU = 100 * (1 - float64(idle-p.cpuIdle)/float64(total-p.cpuTotal))
	}
	b.prev["host"] = counters{t: now, cpuTotal: total, cpuIdle: idle}
	b.Host.add(host)
	rate := func(cur, prev uint64, dt float64) float64 {
		if cur < prev || dt <= 0 {
			return 0
		}
		return float64(cur-prev) / dt
	}
	for _, s := range got {
		if p, ok := b.prev[s.id]; ok && p.container == s.c.container {
			dt := s.c.t.Sub(p.t).Seconds()
			s.p.NetRx, s.p.NetTx = rate(s.c.netRx, p.netRx, dt), rate(s.c.netTx, p.netTx, dt)
			s.p.DiskRd, s.p.DiskWr = rate(s.c.diskRd, p.diskRd, dt), rate(s.c.diskWr, p.diskWr, dt)
		}
		b.prev[s.id] = s.c
		set := b.VMs[s.id]
		if set == nil {
			set = metricSet{}
			b.VMs[s.id] = set
		}
		set.add(s.p)
	}
}

// MetricSeries returns a VM's history (vm "" or "host": the host's) over a
// range (hour, day, week), with the step being filled as the last point.
func (m *Manager) MetricSeries(vm, rng string) ([]MetricPoint, int, error) {
	r, ok := MetricRanges[rng]
	if !ok {
		return nil, 0, fmt.Errorf("range must be hour, day or week")
	}
	if vm != "" && vm != "host" {
		if _, err := m.Get(vm); err != nil {
			return nil, 0, err
		}
	}
	b := &m.metrics
	b.mu.Lock()
	defer b.mu.Unlock()
	m.loadMetrics()
	set := b.Host
	if vm != "" && vm != "host" {
		set = b.VMs[vm]
	}
	out := []MetricPoint{}
	if se := set[rng]; se != nil {
		out = append(out, se.Points...)
		if len(se.Acc) > 0 {
			out = append(out, average(se.Acc, int64(r.Step)))
		}
	}
	return out, r.Step, nil
}

// procStat: the host's CPU time, total and idle (jiffies, all CPUs).
func procStat() (total, idle uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0
	}
	fs := strings.Fields(sc.Text())
	if len(fs) < 5 || fs[0] != "cpu" {
		return 0, 0
	}
	for i, x := range fs[1:] {
		n, _ := strconv.ParseUint(x, 10, 64)
		total += n
		if i == 3 || i == 4 { // idle, iowait
			idle += n
		}
	}
	return total, idle
}

func hostMemUsed() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	var total, avail uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), ":")
		n, _ := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		switch k {
		case "MemTotal":
			total = n << 10
		case "MemAvailable":
			avail = n << 10
		}
	}
	return float64(total - avail)
}

func loadAvg() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}
