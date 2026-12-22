package hostinfo

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
)

// CPUs counts the host's CPUs from /proc/cpuinfo (runtime.NumCPU reports
// the process's affinity instead).
func CPUs() int {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "processor") {
			n++
		}
	}
	return n
}

// Processor reads /proc/cpuinfo (a container shares the host's).
func Processor() CPU {
	var c CPU
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return c
	}
	first, _, _ := strings.Cut(string(b), "\n\n")
	for _, l := range strings.Split(first, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "vendor_id":
			c.Vendor = v
		case "model name":
			c.Brand = v
		case "model":
			c.Model, _ = strconv.Atoi(v)
		case "cache size":
			c.L3KB, _ = strconv.Atoi(strings.TrimSuffix(v, " KB"))
		}
	}
	return c
}

// Mem reads /proc/meminfo.
func Mem() Memory {
	var m Memory
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), ":")
		n := parseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB")) << 10
		switch k {
		case "MemTotal":
			m.Total = n
		case "MemAvailable":
			m.Available = n
		}
	}
	return m
}

// Load1 is the 1-minute load average.
func Load1() float64 {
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

var last struct {
	sync.Mutex
	total, idle uint64
}

// CPUPercent is how busy the host's CPUs were (% of all of them) since the
// previous call; 0 on the first.
func CPUPercent() float64 {
	total, idle := ticks()
	last.Lock()
	defer last.Unlock()
	pt, pi := last.total, last.idle
	last.total, last.idle = total, idle
	if pt == 0 || total <= pt {
		return 0
	}
	return 100 * (1 - float64(idle-pi)/float64(total-pt))
}

// ticks: the host's CPU time, total and idle (jiffies, all CPUs).
func ticks() (total, idle uint64) {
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
		n := parseUint(x)
		total += n
		if i == 3 || i == 4 { // idle, iowait
			idle += n
		}
	}
	return total, idle
}
