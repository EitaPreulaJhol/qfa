package vmm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"qfa/internal/gdbmi"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

// Snapshot is an internal (qcow2) snapshot including RAM and device state.
type Snapshot struct {
	Name        string    `json:"name"`
	ID          string    `json:"id"`
	VMStateSize int64     `json:"vm_state_bytes"`
	Created     time.Time `json:"created"`
	VMClock     string    `json:"guest_clock"`
}

var snapNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type blockInfo struct {
	Device   string `json:"device"`
	QDev     string `json:"qdev"`
	Inserted *struct {
		NodeName string `json:"node-name"`
		File     string `json:"file"`
		RO       bool   `json:"ro"`
		Image    struct {
			Snapshots []struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				VMStateSize int64  `json:"vm-state-size"`
				DateSec     int64  `json:"date-sec"`
				DateNsec    int64  `json:"date-nsec"`
				VMClockSec  int64  `json:"vm-clock-sec"`
			} `json:"snapshots"`
		} `json:"image"`
	} `json:"inserted"`
}

// snapshotNodes returns the writable qcow2 nodes. Raw writable devices
// (notably the UEFI vars pflash) cannot hold internal snapshots and are
// deliberately left out: their contents are not rolled back.
func (vm *VM) snapshotNodes(ctx context.Context) ([]string, []blockInfo, error) {
	q, err := vm.QMP()
	if err != nil {
		return nil, nil, err
	}
	var blk []blockInfo
	if err := q.Execute(ctx, "query-block", nil, &blk); err != nil {
		return nil, nil, err
	}
	var nodes []string
	for _, b := range blk {
		if b.Inserted != nil && !b.Inserted.RO && strings.HasSuffix(b.Inserted.File, ".qcow2") {
			nodes = append(nodes, b.Inserted.NodeName)
		}
	}
	if len(nodes) == 0 {
		return nil, nil, fmt.Errorf("no writable qcow2 disk to hold snapshots")
	}
	return nodes, blk, nil
}

// Snapshots lists the snapshots of the VM.
func (m *Manager) Snapshots(ctx context.Context, id string) ([]Snapshot, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	nodes, blk, err := vm.snapshotNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := []Snapshot{}
	for _, b := range blk {
		if b.Inserted == nil || b.Inserted.NodeName != nodes[0] {
			continue
		}
		for _, s := range b.Inserted.Image.Snapshots {
			c := time.Duration(s.VMClockSec) * time.Second
			out = append(out, Snapshot{Name: s.Name, ID: s.ID, VMStateSize: s.VMStateSize,
				Created: time.Unix(s.DateSec, s.DateNsec).UTC(), VMClock: c.String()})
		}
	}
	return out, nil
}

func (m *Manager) hasSnapshot(ctx context.Context, id, name string) (bool, error) {
	list, err := m.Snapshots(ctx, id)
	if err != nil {
		return false, err
	}
	for _, s := range list {
		if s.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// SaveSnapshot saves RAM, device and disk state under name. With
// overwrite, an existing snapshot of the same name is replaced.
func (m *Manager) SaveSnapshot(ctx context.Context, id, name string, overwrite bool) (time.Duration, error) {
	if !snapNameRe.MatchString(name) {
		return 0, fmt.Errorf("invalid snapshot name %q", name)
	}
	if vm, err := m.Get(id); err == nil {
		if err := rrRefuse(vm, "snapshot_create"); err != nil {
			return 0, err
		}
	}
	vm, err := m.Get(id)
	if err != nil {
		return 0, err
	}
	if err := m.checkDisk(vm.ramBytes(), "the snapshot's memory state"); err != nil {
		return 0, err
	}
	exists, err := m.hasSnapshot(ctx, id, name)
	if err != nil {
		return 0, err
	}
	if exists {
		if !overwrite {
			return 0, fmt.Errorf("snapshot %q already exists (pass overwrite=true to replace it)", name)
		}
		if err := m.DeleteSnapshot(ctx, id, name); err != nil {
			return 0, err
		}
	}
	if err := m.dropUserDebug(ctx, vm); err != nil {
		return 0, err
	}
	nodes, _, err := vm.snapshotNodes(ctx)
	if err != nil {
		return 0, err
	}
	meta := SnapMeta{SK: vm.currentSK(), DebugStop: vm.debugStop(ctx)}
	q, _ := vm.QMP()
	start := time.Now()
	if err := q.RunJob(ctx, "snapshot-save", map[string]any{"tag": name, "vmstate": nodes[0], "devices": nodes}); err != nil {
		return 0, err
	}
	d := time.Since(start)
	vm.setSnapMeta(name, meta)
	vm.Events.Publish(events.Event{Class: events.ClassSnapshot, Type: "snapshot_saved", Source: "qfa",
		Detail: fmt.Sprintf("%s (%s)", name, d.Round(time.Millisecond))})
	return d, nil
}

// LoadSnapshot restores a snapshot in place, without restarting QEMU.
func (m *Manager) LoadSnapshot(ctx context.Context, id, name string) (time.Duration, error) {
	vm, err := m.Get(id)
	if err != nil {
		return 0, err
	}
	if err := rrRefuse(vm, "snapshot_restore"); err != nil {
		return 0, err
	}
	exists, err := m.hasSnapshot(ctx, id, name)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("no snapshot named %q", name)
	}
	if err := m.dropUserDebug(ctx, vm); err != nil {
		return 0, err
	}
	nodes, _, err := vm.snapshotNodes(ctx)
	if err != nil {
		return 0, err
	}
	meta := vm.readSnapMeta()[name]
	q, _ := vm.QMP()
	start := time.Now()
	if meta.DebugStop != "" {
		// Taken at a debugger stop: stay paused there for dbg_attach.
		_ = q.Execute(ctx, "stop", nil, nil)
	}
	if err := q.RunJob(ctx, "snapshot-load", map[string]any{"tag": name, "vmstate": nodes[0], "devices": nodes}); err != nil {
		return 0, err
	}
	// A snapshot taken while paused (e.g. after a panic) loads paused;
	// otherwise make sure the guest runs again.
	var st struct {
		Status string `json:"status"`
	}
	if meta.DebugStop == "" && q.Execute(ctx, "query-status", nil, &st) == nil && st.Status != "running" && st.Status != "paused" {
		_ = q.Execute(ctx, "cont", nil, nil)
	}
	d := time.Since(start)
	vm.restoreSnapSK(meta)
	vm.Events.Publish(events.Event{Class: events.ClassSnapshot, Type: "snapshot_restored", Source: "qfa",
		Detail: fmt.Sprintf("%s (%s)", name, d.Round(time.Millisecond))})
	return d, nil
}

// DeleteSnapshot removes a snapshot.
func (m *Manager) DeleteSnapshot(ctx context.Context, id, name string) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	nodes, _, err := vm.snapshotNodes(ctx)
	if err != nil {
		return err
	}
	q, _ := vm.QMP()
	if err := q.RunJob(ctx, "snapshot-delete", map[string]any{"tag": name, "devices": nodes}); err != nil {
		return err
	}
	vm.setSnapMeta(name, SnapMeta{})
	return nil
}

// Screenshot returns a PNG of the VM display.
func (m *Manager) Screenshot(ctx context.Context, id string) ([]byte, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("screen-%d.png", time.Now().UnixNano())
	if err := q.Execute(ctx, "screendump", map[string]any{"filename": vm.inRun(name), "format": "png"}, nil); err != nil {
		return nil, err
	}
	p := filepath.Join(vm.RunDir(), name)
	defer os.Remove(p)
	return os.ReadFile(p)
}

// SnapshotDebugStop returns where gdb held the guest when snapshot name was
// taken ("" if it was not stopped by gdb).
func (vm *VM) SnapshotDebugStop(name string) string { return vm.readSnapMeta()[name].DebugStop }

// debugStop describes the instruction gdb holds the guest stopped at, or ""
// when no debugger is attached or the guest runs.
func (vm *VM) debugStop(ctx context.Context) string {
	dbg, err := vm.debugger()
	if err != nil || dbg.s.Running() {
		return ""
	}
	rip, err := evalRIP(ctx, dbg)
	if err != nil || rip == "" {
		return "stopped"
	}
	return "rip " + rip
}

func evalRIP(ctx context.Context, dbg *Debugger) (string, error) {
	rec, _, err := dbg.s.Exec(ctx, "-data-evaluate-expression "+gdbmi.Quote("(unsigned long long)$pc"))
	if err != nil {
		return "", err
	}
	v, _ := rec.Data["value"].(string)
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("0x%x", n), nil
}
