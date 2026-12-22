package vmm

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"qfa/internal/events"
)

// Limits bound what agents can take from the host. Zero means unlimited.
type Limits struct {
	// MaxVMs counts every VM qfa manages, running or stopped.
	MaxVMs int
	// MaxRAMMiB and MaxCPUs count the running VMs (and those starting).
	MaxRAMMiB int64
	MaxCPUs   int
	// MinFreeGiB is the free space qfa keeps on QFA_ROOT's filesystem:
	// creating VMs, snapshots, forks and dumps fail rather than eat into it.
	MinFreeGiB int64
	// DefaultTTL is the lifetime of new VMs that do not ask for one (0:
	// none). An expired VM is stopped, then destroyed TTLGrace later,
	// unless pinned.
	DefaultTTL time.Duration
	TTLGrace   time.Duration
}

// ErrQuota is wrapped by errors from a full quota.
var ErrQuota = errors.New("quota exceeded")

// Usage is what the VMs take against the limits.
type Usage struct {
	VMs        int     `json:"vms"`
	MaxVMs     int     `json:"max_vms,omitempty"`
	Running    int     `json:"running_vms"`
	RAMMiB     int64   `json:"running_ram_mib"`
	MaxRAMMiB  int64   `json:"max_ram_mib,omitempty"`
	CPUs       int     `json:"running_cpus"`
	MaxCPUs    int     `json:"max_cpus,omitempty"`
	DiskFree   uint64  `json:"disk_free_bytes"`
	DiskTotal  uint64  `json:"disk_total_bytes"`
	MinFreeGiB int64   `json:"min_free_gib,omitempty"`
	DefaultTTL string  `json:"default_ttl,omitempty"`
	TTLGrace   string  `json:"ttl_grace,omitempty"`
	Expiring   []Lease `json:"expiring,omitempty"`
	// Host: what VMs run on here and what that allows.
	Host HostRuntime `json:"host_runtime"`
}

// Lease is a VM's expiry.
type Lease struct {
	ID        string    `json:"id"`
	Name      string    `json:"name,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type reservation struct {
	ramMiB int64
	cpus   int
	newVM  bool
}

// ParseDuration reads Go durations plus days ("7d", "1d12h").
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var d time.Duration
	if i := strings.Index(s, "d"); i > 0 {
		n, err := strconv.ParseFloat(s[:i], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q (e.g. 30m, 4h, 7d)", s)
		}
		d, s = time.Duration(n*24*float64(time.Hour)), s[i+1:]
		if s == "" {
			return d, nil
		}
	}
	r, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (e.g. 30m, 4h, 7d)", s)
	}
	return d + r, nil
}

// ParseRAM converts QEMU's -m sizes ("4G", "512M", "4096" = MiB) to MiB.
func ParseRAM(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.TrimSuffix(strings.TrimSuffix(s, "IB"), "B")
	mul := int64(1)
	switch {
	case strings.HasSuffix(s, "T"):
		mul, s = 1<<20, s[:len(s)-1]
	case strings.HasSuffix(s, "G"):
		mul, s = 1<<10, s[:len(s)-1]
	case strings.HasSuffix(s, "M"):
		s = s[:len(s)-1]
	case strings.HasSuffix(s, "K"):
		n, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid RAM size %q", s)
		}
		return max(n>>10, 1), nil
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid RAM size %q (e.g. 4G, 512M)", s)
	}
	return int64(n * float64(mul)), nil
}

// running reports whether the VM's QEMU is up (as far as qfa can tell: its
// QMP connection is alive).
func (vm *VM) running() bool {
	_, err := vm.QMP()
	return err == nil
}

// usage sums the VMs and reservations (m.mu held for reservations; the VMs'
// run state is read without it).
func (m *Manager) usage(vms []*VM) Usage {
	u := Usage{VMs: len(vms), MaxVMs: m.cfg.Limits.MaxVMs, MaxRAMMiB: m.cfg.Limits.MaxRAMMiB, MaxCPUs: m.cfg.Limits.MaxCPUs,
		MinFreeGiB: m.cfg.Limits.MinFreeGiB}
	for _, vm := range vms {
		if vm.running() {
			r, _ := ParseRAM(vm.RAM)
			u.Running++
			u.RAMMiB += r
			u.CPUs += vm.CPUs
		}
	}
	return u
}

// Usage reports the VMs' use of the limits and the disk.
func (m *Manager) Usage() Usage {
	vms := m.List()
	u := m.usage(vms)
	m.mu.Lock()
	for _, r := range m.reserved {
		u.RAMMiB += r.ramMiB
		u.CPUs += r.cpus
		if r.newVM {
			u.VMs++
		}
	}
	m.mu.Unlock()
	u.DiskFree, u.DiskTotal = diskSpace(m.cfg.Root)
	u.Host = m.Host()
	if m.cfg.Limits.DefaultTTL > 0 {
		u.DefaultTTL = m.cfg.Limits.DefaultTTL.String()
	}
	if m.cfg.Limits.TTLGrace > 0 {
		u.TTLGrace = m.cfg.Limits.TTLGrace.String()
	}
	for _, vm := range vms {
		if l := vm.lease(); l.ExpiresAt != nil && !l.Pinned {
			u.Expiring = append(u.Expiring, Lease{ID: vm.ID, Name: vm.Name, ExpiresAt: *l.ExpiresAt})
		}
	}
	sort.Slice(u.Expiring, func(i, j int) bool { return u.Expiring[i].ExpiresAt.Before(u.Expiring[j].ExpiresAt) })
	return u
}

// admit reserves a VM's RAM and CPUs (and a VM slot if newVM) against the
// limits; release gives them back once the VM runs (it then counts by
// itself) or failed to.
func (m *Manager) admit(id, ram string, cpus int, newVM bool) (release func(), err error) {
	ramMiB, err := ParseRAM(ram)
	if err != nil {
		return nil, err
	}
	lim := m.cfg.Limits
	vms := m.List()
	u := m.usage(vms)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.reserved {
		u.RAMMiB += r.ramMiB
		u.CPUs += r.cpus
		if r.newVM {
			u.VMs++
		}
	}
	var why string
	switch {
	case newVM && lim.MaxVMs > 0 && u.VMs+1 > lim.MaxVMs:
		why = fmt.Sprintf("qfa already manages %d VMs (QFA_MAX_VMS=%d)", u.VMs, lim.MaxVMs)
	case lim.MaxRAMMiB > 0 && u.RAMMiB+ramMiB > lim.MaxRAMMiB:
		why = fmt.Sprintf("running VMs use %d MiB of RAM; %d MiB more exceeds QFA_MAX_RAM_MIB=%d", u.RAMMiB, ramMiB, lim.MaxRAMMiB)
	case lim.MaxCPUs > 0 && u.CPUs+cpus > lim.MaxCPUs:
		why = fmt.Sprintf("running VMs use %d vCPUs; %d more exceeds QFA_MAX_CPUS=%d", u.CPUs, cpus, lim.MaxCPUs)
	}
	if why != "" {
		return nil, fmt.Errorf("%w: %s. Free some: vm_stop or vm_destroy one of %s (or ask for less ram/cpus)", ErrQuota, why, vmSummary(vms))
	}
	key := id + "/" + newID()
	m.reserved[key] = reservation{ramMiB: ramMiB, cpus: cpus, newVM: newVM}
	return func() {
		m.mu.Lock()
		delete(m.reserved, key)
		m.mu.Unlock()
	}, nil
}

// precheck fails if n more VMs of this size would not fit (nothing is
// reserved: each is admitted again when created).
func (m *Manager) precheck(ram string, cpus, n int) error {
	var rel []func()
	defer func() {
		for _, r := range rel {
			r()
		}
	}()
	for i := 0; i < n; i++ {
		r, err := m.admit("precheck", ram, cpus, true)
		if err != nil {
			if n > 1 {
				return fmt.Errorf("%d clones of %s RAM / %d vCPUs do not fit (only %d do): %w", n, ram, cpus, i, err)
			}
			return err
		}
		rel = append(rel, r)
	}
	return nil
}

// vmSummary lists VMs for quota errors, running ones first.
func vmSummary(vms []*VM) string {
	type row struct {
		s       string
		running bool
	}
	var rows []row
	for _, vm := range vms {
		st := "stopped"
		if vm.running() {
			st = "running"
		}
		n := vm.ID
		if vm.Name != "" {
			n += " " + vm.Name
		}
		age := time.Since(vm.CreatedAt).Round(time.Minute)
		rows = append(rows, row{fmt.Sprintf("%s (%s, %s, %d vCPU, age %s)", n, st, vm.RAM, vm.CPUs, age), st == "running"})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].running && !rows[j].running })
	if len(rows) == 0 {
		return "(none)"
	}
	var out []string
	for i, r := range rows {
		if i == 8 {
			out = append(out, fmt.Sprintf("... %d more (vm_list)", len(rows)-8))
			break
		}
		out = append(out, r.s)
	}
	return strings.Join(out, "; ")
}

func diskSpace(path string) (free, total uint64) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize)
}

// checkDisk fails when writing need bytes under QFA_ROOT would leave less
// than MinFreeGiB free.
func (m *Manager) checkDisk(need int64, what string) error {
	floor := m.cfg.Limits.MinFreeGiB << 30
	if floor <= 0 {
		return nil
	}
	free, _ := diskSpace(m.cfg.Root)
	if free == 0 {
		return nil // cannot tell
	}
	if int64(free)-need < floor {
		return fmt.Errorf("%w: not enough disk for %s: %.1f GiB free, it needs ~%.1f GiB and qfa keeps %d GiB free (QFA_MIN_FREE_GIB). "+
			"Free space with gc (old builds, bisections) or by destroying VMs and snapshots",
			ErrQuota, what, float64(free)/(1<<30), float64(need)/(1<<30), m.cfg.Limits.MinFreeGiB)
	}
	return nil
}

// ramBytes is the VM's RAM in bytes (what a snapshot, fork state or dump
// of it takes at most), 0 if unknown.
func (vm *VM) ramBytes() int64 {
	n, err := ParseRAM(vm.RAM)
	if err != nil {
		return 0
	}
	return n << 20
}

// ---------------------------------------------------------------- TTL

// leaseInfo is the expiry part of Meta, read under vm.mu.
type leaseInfo struct {
	ExpiresAt *time.Time
	Pinned    bool
}

func (vm *VM) lease() leaseInfo {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return leaseInfo{ExpiresAt: vm.ExpiresAt, Pinned: vm.Pinned}
}

// SetLease changes a VM's lifetime: ttl (from now; 0 or less: no expiry)
// and pinned (a pinned VM never expires), each when non-nil.
func (m *Manager) SetLease(id string, ttl *time.Duration, pinned *bool) (Meta, error) {
	vm, err := m.Get(id)
	if err != nil {
		return Meta{}, err
	}
	vm.mu.Lock()
	if ttl != nil {
		if *ttl > 0 {
			t := time.Now().UTC().Add(*ttl).Truncate(time.Second)
			vm.ExpiresAt = &t
		} else {
			vm.ExpiresAt = nil
		}
		vm.expiredStop = false
	}
	if pinned != nil {
		vm.Pinned = *pinned
	}
	meta := vm.Meta
	vm.mu.Unlock()
	if err := vm.saveMeta(); err != nil {
		return meta, err
	}
	detail := "no expiry"
	if meta.ExpiresAt != nil {
		detail = "expires at " + meta.ExpiresAt.Format(time.RFC3339)
	}
	if meta.Pinned {
		detail += " (pinned: never expires)"
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "lease", Source: "qfa", Detail: detail})
	return meta, nil
}

// Janitor runs until ctx ends: every interval it stops expired VMs and
// destroys those expired more than TTLGrace ago (pinned VMs are skipped).
func (m *Manager) Janitor(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.reap(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) reap(ctx context.Context, now time.Time) {
	for _, vm := range m.List() {
		l := vm.lease()
		if l.Pinned || l.ExpiresAt == nil || now.Before(*l.ExpiresAt) {
			continue
		}
		log := m.cfg.Log.With("vm", vm.ID, "name", vm.Name, "expired", l.ExpiresAt.Format(time.RFC3339))
		if now.After(l.ExpiresAt.Add(m.cfg.Limits.TTLGrace)) && !vm.protected() {
			if err := m.Destroy(ctx, vm.ID); err != nil {
				log.Warn("destroy expired VM", "err", err)
				continue
			}
			log.Info("destroyed expired VM")
			continue
		}
		vm.mu.Lock()
		done := vm.expiredStop
		vm.mu.Unlock()
		if done {
			continue
		}
		if vm.running() {
			if err := m.Stop(ctx, vm.ID, false); err != nil {
				log.Warn("stop expired VM", "err", err)
				continue
			}
		}
		vm.mu.Lock()
		vm.expiredStop = true
		vm.mu.Unlock()
		when := "now"
		if m.cfg.Limits.TTLGrace > 0 {
			when = "at " + l.ExpiresAt.Add(m.cfg.Limits.TTLGrace).Format(time.RFC3339)
		}
		vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "expired", Source: "qfa",
			Detail: "the VM's TTL ran out: stopped; it will be destroyed " + when + " (vm_ttl extends or pins it)"})
		log.Info("stopped expired VM")
	}
}

// Creating reports whether a VM with this id is being created (its
// directory exists before the VM is listed).
func (m *Manager) Creating(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.creating[id]
}
