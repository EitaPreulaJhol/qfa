package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"qfa/internal/events"
)

// ForkOptions configures Fork.
type ForkOptions struct {
	Count int      // number of clones (1-8)
	Names []string // optional, one per clone
	// Start resumes the clones; otherwise they stay paused at the fork
	// point (e.g. to attach a debugger first).
	Start bool
}

// ForkResult reports a fork.
type ForkResult struct {
	Clones      []string `json:"clones"`
	StateBytes  int64    `json:"state_bytes"`  // RAM/device state written
	DiskBytes   int64    `json:"disk_bytes"`   // frozen top disk layer
	FreezeSecs  float64  `json:"freeze_secs"`  // the source was paused this long
	CreateSecs  float64  `json:"create_secs"`  // creating and loading the clones
	SourceState string   `json:"source_state"` // running or paused, as before
}

const forkPrefix = "forkbase-"

// Fork clones a VM's current state into count new VMs, which share its
// disk contents (copy-on-write) and continue from the same instant: same
// RAM, devices and CPU state. The source is paused only while its state is
// captured: its top disk layer is frozen into a shared read-only backing
// file (blockdev-backup sync=top, so only what the VM itself wrote is
// copied) and its RAM and device state is written once with a migration to
// a file (mapped-ram: zero pages are skipped). Each clone gets an overlay
// on that layer and loads the state with -incoming. Clones start without
// snapshots; their source may later be destroyed.
func (m *Manager) Fork(ctx context.Context, id string, o ForkOptions) (*ForkResult, error) {
	src, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if o.Count < 1 || o.Count > 8 {
		return nil, errors.New("count must be 1 to 8")
	}
	if len(o.Names) > 0 && len(o.Names) != o.Count {
		return nil, errors.New("names must have one entry per clone")
	}
	if err := rrRefuse(src, "vm_fork"); err != nil {
		return nil, err
	}
	if src.HvSyndbg {
		return nil, errors.New("VMs with hv_syndbg cannot be migrated, so they cannot be forked")
	}
	if err := m.dropUserDebug(ctx, src); err != nil { // the clones would lack its port
		return nil, err
	}
	if devs, err := m.Devices(ctx, src.ID); err == nil && len(devs) > 0 {
		// The clones start from the command line, which lacks them, and
		// QEMU refuses device state for devices it does not have.
		return nil, fmt.Errorf("VM has %d hot-added device(s) (device_list); device_del them first", len(devs))
	}
	// All the clones must fit before the source is paused and saved.
	if err := m.precheck(src.RAM, src.CPUs, o.Count); err != nil {
		return nil, err
	}
	if err := m.checkDisk(src.ramBytes(), "the fork's memory state"); err != nil {
		return nil, err
	}
	if src.kdSession() != nil {
		return nil, errors.New("kd is attached; kd_detach first")
	}
	for _, v := range m.List() {
		if k := v.kdSession(); k != nil && k.DebuggerVM == src.ID {
			return nil, fmt.Errorf("VM %s is the debugger of VM %s; kd_detach first", src.ID, v.ID)
		}
	}
	// A dump disk left hot-plugged by a session lost in a qfa-server
	// restart: the clones would not have that device.
	detachDumpDisk(ctx, src)
	q, err := src.QMP()
	if err != nil {
		return nil, err
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := q.Execute(ctx, "query-status", nil, &st); err != nil {
		return nil, err
	}
	res := &ForkResult{SourceState: "paused"}
	if st.Status == "running" {
		res.SourceState = "running"
	}
	nodes, _, err := src.snapshotNodes(ctx)
	if err != nil {
		return nil, err
	}
	if len(nodes) != 1 {
		return nil, fmt.Errorf("forking needs exactly one qcow2 disk, the VM has %d", len(nodes))
	}
	srcDisk := filepath.Join(src.dir, "disk", "data.qcow2")
	backing, err := qcow2Backing(ctx, srcDisk)
	if err != nil {
		return nil, err
	}

	forkID := newID()
	fdir := filepath.Join(m.cfg.Root, "forks", forkID)
	if err := os.MkdirAll(fdir, 0o755); err != nil {
		return nil, err
	}
	// The clones hold hard links to what they need; the fork dir goes away.
	defer os.RemoveAll(fdir)
	topName := forkPrefix + forkID + ".qcow2"
	stateName := "fork-" + forkID + ".mig"
	tmpTop := filepath.Join(src.dir, "disk", topName) // /storage in the source's container
	tmpState := filepath.Join(src.RunDir(), stateName)
	defer os.Remove(tmpTop)
	defer os.Remove(tmpState)

	// Whatever stops the fork from here on, the source must run again: what
	// QEMU has begun is ended first, not left to itself.
	freeze := time.Now()
	resumed := false
	resume := func() {
		if !resumed && res.SourceState == "running" {
			_ = q.Execute(context.WithoutCancel(ctx), "cont", nil, nil)
		}
		resumed = true
	}
	defer resume()
	if err := q.Execute(ctx, "stop", nil, nil); err != nil {
		return nil, err
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-u", "-f", "qcow2", "-F", "qcow2",
		"-b", backing, tmpTop, fmt.Sprintf("%dG", src.DiskGiB)).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("qemu-img create: %v: %s", err, out)
	}
	_ = os.Chmod(tmpTop, 0o666)
	if err := q.Execute(ctx, "blockdev-add", map[string]any{
		"driver": "qcow2", "node-name": "qfafork",
		"file": map[string]any{"driver": "file", "filename": src.inDisk(topName)},
	}, nil); err != nil {
		return nil, fmt.Errorf("open fork layer: %w", err)
	}
	// Only what the VM wrote: short enough to let it end.
	err = q.RunJob(context.WithoutCancel(ctx), "blockdev-backup", map[string]any{"device": nodes[0], "target": "qfafork", "sync": "top"})
	_ = q.Execute(context.WithoutCancel(ctx), "blockdev-del", map[string]any{"node-name": "qfafork"}, nil)
	if err != nil {
		return nil, fmt.Errorf("freeze disk: %w", err)
	}
	tDisk := time.Since(freeze)
	if err := migrateToFile(ctx, q, src.inRun(stateName)); err != nil {
		return nil, fmt.Errorf("save state: %w", err)
	}
	resume()
	res.FreezeSecs = time.Since(freeze).Seconds()
	m.cfg.Log.Info("fork state captured", "vm", src.ID, "fork", forkID, "disk_s", tDisk.Seconds(), "total_s", res.FreezeSecs)
	vmEv := fmt.Sprintf("fork %s: %d clone(s)", forkID, o.Count)
	src.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "forked", Source: "qfa", Detail: vmEv})

	top := filepath.Join(fdir, topName)
	state := filepath.Join(fdir, "state.mig")
	if err := os.Rename(tmpTop, top); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpState, state); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(top); err == nil {
		res.DiskBytes = fi.Size()
	}
	if fi, err := os.Stat(state); err == nil {
		res.StateBytes = fi.Size()
	}
	// Earlier fork layers the source's disk sits on (forks of forks).
	chain, _ := filepath.Glob(filepath.Join(src.dir, "disk", forkPrefix+"*.qcow2"))
	chain = append(chain, top)

	created := time.Now()
	for i := 0; i < o.Count; i++ {
		name := fmt.Sprintf("%s-fork%d", strings.TrimSpace(src.Name), i+1)
		if src.Name == "" {
			name = fmt.Sprintf("%s-fork%d", src.ID, i+1)
		}
		if len(o.Names) > 0 {
			name = o.Names[i]
		}
		vm, err := m.Create(ctx, CreateOptions{
			Image: src.Image, Name: name, RAM: src.RAM, CPUs: src.CPUs, Network: src.Network,
			DiskGiB: src.DiskGiB, Kernel: src.Kernel, NoHyperV: src.NoHyperV, VBS: src.VBS, Stealth: src.Stealth, CPU: src.CPU, Profile: src.Profile, QemuBuild: src.QemuBuild, Accel: src.askedAccel(), HotplugPorts: portsOf(src.Meta),
			// The cloud-init seed is a device: without it the clone's PCI
			// layout differs and the saved state does not load.
			CloudInit: src.CloudInit, Firewall: src.Firewall,
			kernelCmdline: src.KernelAppend,
			fork:          &forkSpec{of: src.ID, layers: chain, top: m.layerPath(topName), state: state, macOf: src.macID()},
		})
		if err != nil {
			return res, fmt.Errorf("clone %d: %w (created so far: %v)", i+1, err, res.Clones)
		}
		res.Clones = append(res.Clones, vm.ID)
	}
	if o.Start {
		for _, cid := range res.Clones {
			if vm, err := m.Get(cid); err == nil {
				if cq, err := vm.QMP(); err == nil {
					_ = cq.Execute(ctx, "cont", nil, nil)
				}
			}
		}
	}
	res.CreateSecs = time.Since(created).Seconds()
	return res, nil
}

// forkSpec makes Create build a clone: an overlay on the frozen layer, and
// QEMU waiting for the saved state.
type forkSpec struct {
	of     string
	layers []string // host paths of fork layers to hard-link into /storage
	top    string   // backing file of the clone's overlay, as the container sees it
	state  string   // host path of the migration file
	macOf  string   // id the source's MACs derive from
}

const forkStateFile = "incoming.mig"

// qcow2Backing returns the backing file name recorded in a qcow2 image.
func qcow2Backing(ctx context.Context, path string) (string, error) {
	out, err := exec.CommandContext(ctx, "qemu-img", "info", "-U", "--output=json", path).Output()
	if err != nil {
		return "", fmt.Errorf("qemu-img info: %w", err)
	}
	var info struct {
		Backing string `json:"backing-filename"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return "", err
	}
	if info.Backing == "" {
		return "", errors.New("the VM's disk has no backing image")
	}
	return info.Backing, nil
}

func migrationCaps(on bool) map[string]any {
	return map[string]any{"capabilities": []map[string]any{{"capability": "mapped-ram", "state": on}}}
}

// migrateToFile saves the (stopped) VM's state to uri's file and waits for
// the migration to complete. mapped-ram writes each RAM page at a fixed
// offset and leaves zero pages out, which keeps the file sparse. If ctx ends
// it cancels the migration: one that goes on would stop the VM when it is
// complete, long after the caller has resumed it.
func migrateToFile(ctx context.Context, q qmpExecutor, file string) error {
	if err := q.Execute(ctx, "migrate-set-capabilities", migrationCaps(true), nil); err != nil {
		return err
	}
	// Snapshots (savevm) refuse mapped-ram: switch it off again.
	defer q.Execute(context.WithoutCancel(ctx), "migrate-set-capabilities", migrationCaps(false), nil)
	if err := ctx.Err(); err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := q.Execute(dctx, "migrate", map[string]any{"uri": "file:" + file}, nil); err != nil {
		return err
	}
	err := waitMigration(ctx, q)
	if ctx.Err() != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		_ = q.Execute(cctx, "migrate_cancel", nil, nil)
		_ = waitMigration(cctx, q)
		return ctx.Err()
	}
	return err
}

type qmpExecutor interface {
	Execute(ctx context.Context, cmd string, args any, out any) error
}

func waitMigration(ctx context.Context, q qmpExecutor) error {
	for {
		var mi struct {
			Status string `json:"status"`
			Error  string `json:"error-desc"`
		}
		if err := q.Execute(ctx, "query-migrate", nil, &mi); err != nil {
			return err
		}
		switch mi.Status {
		case "completed":
			return nil
		case "failed", "cancelled":
			return fmt.Errorf("migration %s: %s", mi.Status, mi.Error)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// loadForkState makes a clone, started with -incoming defer, load the
// saved state. It stays paused afterwards.
func loadForkState(ctx context.Context, vm *VM) error {
	q, err := vm.QMP()
	if err != nil {
		return err
	}
	if err := q.Execute(ctx, "migrate-set-capabilities", migrationCaps(true), nil); err != nil {
		return err
	}
	if err := q.Execute(ctx, "migrate-incoming", map[string]any{"uri": "file:" + vm.inRun(forkStateFile)}, nil); err != nil {
		return err
	}
	err = waitMigration(ctx, q)
	_ = q.Execute(context.WithoutCancel(ctx), "migrate-set-capabilities", migrationCaps(false), nil)
	_ = os.Remove(filepath.Join(vm.RunDir(), forkStateFile))
	return err
}
