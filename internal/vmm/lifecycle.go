package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"qfa/internal/dockerapi"
	"qfa/internal/events"
	"qfa/internal/qga"
	"qfa/internal/serial"
)

// ErrBusy is returned when another start, stop or destroy of the same VM is
// in progress.
var ErrBusy = errors.New("another start, stop or destroy of this VM is in progress")

// StopTimeout is how long a graceful Stop waits for the guest to power off
// before the container is killed.
const StopTimeout = 30 * time.Second

// Start boots a stopped VM again: the same container on the same disk
// overlay and firmware variables. It is a cold boot: a fork's loaded memory
// state is gone. Record/replay VMs cannot be restarted, since their log
// starts at a fixed snapshot.
func (m *Manager) Start(ctx context.Context, id string) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	if vm.RR != "" {
		return fmt.Errorf("a %s VM cannot be restarted: its execution log starts at a fixed snapshot; create a new one", vm.RR)
	}
	if !vm.lifecycle.TryLock() {
		return ErrBusy
	}
	defer vm.lifecycle.Unlock()
	st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
	if err != nil {
		return fmt.Errorf("VM container: %w", err)
	}
	if st.Running {
		return fmt.Errorf("VM is already running")
	}
	if l := vm.lease(); !l.Pinned && l.ExpiresAt != nil && time.Now().After(*l.ExpiresAt) {
		return fmt.Errorf("the VM expired at %s and is due for deletion; give it more time with vm_ttl first", l.ExpiresAt.Format(time.RFC3339))
	}
	release, err := m.admit(vm.ID, vm.RAM, vm.CPUs, false)
	if err != nil {
		return err
	}
	defer release()
	vm.closeConns()
	vm.mu.Lock()
	vm.links = nil // a new QEMU: every cable plugged in
	vm.mu.Unlock()
	if err := m.cfg.Runtime.Start(ctx, vm.ContainerID); err != nil {
		return err
	}
	if err := m.attach(ctx, vm, 5*time.Minute); err != nil {
		logs, _ := m.cfg.Runtime.Logs(context.WithoutCancel(ctx), vm.ContainerID, 30)
		return fmt.Errorf("%w\ncontainer log tail:\n%s", err, serial.Clean(logs))
	}
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "started", Source: "qfa", Detail: "cold boot from the VM's disk"})
	return nil
}

// Stop powers a VM off and keeps it, disk included, for Start. Graceful
// asks the guest to shut down and kills it after StopTimeout; force kills
// the container at once (a hung guest, or an agent stuck on it).
func (m *Manager) Stop(ctx context.Context, id string, force bool) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	if !vm.lifecycle.TryLock() {
		return ErrBusy
	}
	defer vm.lifecycle.Unlock()
	how := "graceful"
	if force {
		how = "forced"
		err = m.cfg.Runtime.Kill(ctx, vm.ContainerID)
	} else {
		err = m.cfg.Runtime.Stop(ctx, vm.ContainerID, StopTimeout)
	}
	if err != nil {
		return err
	}
	vm.closeConns()
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "stopped", Source: "qfa", Detail: how + " stop"})
	return nil
}

// Reset is the reset button: QEMU resets the machine at once, without the
// guest's knowledge (unwritten data is lost; the disk is kept). A paused VM
// (a panic kept for inspection, a debugger stop) runs again afterwards.
func (m *Manager) Reset(ctx context.Context, id string) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	if vm.RR == "replay" {
		return errors.New("a replay VM cannot be reset: it only repeats its recording")
	}
	q, err := vm.QMP()
	if err != nil {
		return err
	}
	if err := q.Execute(ctx, "system_reset", nil, nil); err != nil {
		return err
	}
	var st struct {
		Running bool `json:"running"`
	}
	if err := q.Execute(ctx, "query-status", nil, &st); err != nil {
		return err
	}
	if !st.Running {
		return q.Execute(ctx, "cont", nil, nil)
	}
	return nil
}

// RebootResult says how a guest reboot went.
type RebootResult struct {
	Event events.Event `json:"event"` // the QEMU reset (or shutdown) event
}

// Reboot asks the guest to reboot itself through its guest agent (an
// orderly reboot: services stop, disks are flushed) and waits up to timeout
// for QEMU to see the machine reset. Without a guest agent it fails: Reset
// is the hard alternative.
func (m *Manager) Reboot(ctx context.Context, id string, timeout time.Duration) (*RebootResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.RR == "replay" {
		return nil, errors.New("a replay VM cannot be rebooted: it only repeats its recording")
	}
	if _, err := vm.QMP(); err != nil {
		return nil, err
	}
	agent := vm.QGA()
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = agent.Ping(pctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("guest agent not answering (%w): the guest cannot be asked to reboot; vm_reset resets the machine instead", err)
	}
	after := vm.Events.Last()
	// guest-shutdown sends no reply on success: the agent goes away with
	// the guest. Only an error reply from the agent means it refused.
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = agent.Call(sctx, "guest-shutdown", map[string]any{"mode": "reboot"}, nil)
	cancel()
	var qerr *qga.Error
	if errors.As(err, &qerr) {
		return nil, fmt.Errorf("guest refused to reboot: %w", err)
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	evs := vm.Events.Wait(wctx, after, []string{"reset", "shutdown"})
	if len(evs) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("the guest accepted the reboot but QEMU saw no reset within %s: it may still be shutting down (see serial_read), or hung (vm_reset)", timeout)
	}
	return &RebootResult{Event: evs[0]}, nil
}

// Leftover is something under qfa's control that no VM owns any more: a VM
// container without metadata, or a VM directory (disk) without a container.
type Leftover struct {
	Kind      string     `json:"kind"` // "container" or "disk"
	ID        string     `json:"id"`
	Container string     `json:"container,omitempty"`  // name, for containers
	State     string     `json:"state,omitempty"`      // container state
	Name      string     `json:"name,omitempty"`       // from vm.json, when there is one
	Image     string     `json:"image,omitempty"`      // from vm.json
	CreatedAt *time.Time `json:"created_at,omitempty"` // from vm.json
	Bytes     int64      `json:"bytes,omitempty"`      // disk space used, for disks
	Note      string     `json:"note,omitempty"`
}

// Leftovers lists what could be pruned. VMs being created are not included.
func (m *Manager) Leftovers(ctx context.Context) ([]Leftover, error) {
	list, err := m.cfg.Runtime.ListByLabel(ctx, labelVM)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(m.cfg.Root, "vms"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	m.mu.Lock()
	known := map[string]bool{}
	for id := range m.vms {
		known[id] = true
	}
	for id := range m.creating {
		known[id] = true
	}
	m.mu.Unlock()
	out := leftovers(list, dirs, known)
	for i := range out {
		l := &out[i]
		if l.Kind != "disk" {
			continue
		}
		dir := filepath.Join(m.cfg.Root, "vms", l.ID)
		l.Bytes = diskUsage(dir)
		var meta Meta
		if b, err := os.ReadFile(filepath.Join(dir, "vm.json")); err == nil && json.Unmarshal(b, &meta) == nil {
			l.Name, l.Image = meta.Name, meta.Image
			if !meta.CreatedAt.IsZero() {
				t := meta.CreatedAt
				l.CreatedAt = &t
			}
		} else {
			l.Note = "no vm.json"
		}
	}
	return out, nil
}

// leftovers is the pure part of Leftovers: containers carrying the VM label
// whose VM is unknown, and VM-like directories with neither a known VM nor
// a container.
func leftovers(containers []dockerapi.Summary, dirs []string, known map[string]bool) []Leftover {
	var out []Leftover
	withContainer := map[string]bool{}
	for _, c := range containers {
		id := c.Labels[labelVM]
		withContainer[id] = true
		if known[id] {
			continue
		}
		name := ""
		if len(c.Names) > 0 {
			name = c.Names[0]
			if name != "" && name[0] == '/' {
				name = name[1:]
			}
		}
		out = append(out, Leftover{Kind: "container", ID: id, Container: name, State: c.State,
			Note: "no VM metadata: qfa does not manage it"})
	}
	for _, d := range dirs {
		if !idRe.MatchString(d) || known[d] || withContainer[d] {
			continue
		}
		out = append(out, Leftover{Kind: "disk", ID: d})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RemoveLeftover removes one leftover, after checking it still is one.
func (m *Manager) RemoveLeftover(ctx context.Context, kind, id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid VM id %q", id)
	}
	list, err := m.Leftovers(ctx)
	if err != nil {
		return err
	}
	for _, l := range list {
		if l.Kind != kind || l.ID != id {
			continue
		}
		switch kind {
		case "container":
			return m.cfg.Runtime.Remove(ctx, firstNonEmpty(l.Container, "qfa-vm-"+id))
		case "disk":
			return os.RemoveAll(filepath.Join(m.cfg.Root, "vms", id))
		}
	}
	return fmt.Errorf("no %s leftover %q (it may have been removed, or belong to a VM)", kind, id)
}

// diskUsage is the space a directory's files take on disk (sparse qcow2
// overlays count what they use, not their virtual size).
func diskUsage(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				n += st.Blocks * 512
			} else {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}
