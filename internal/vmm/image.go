package vmm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"qfa/internal/events"
)

// ensureBaseLink makes /base point at Root/images inside the server, so
// qemu-img can resolve the backing files of overlays (which reference
// /base/<image>.qcow2, the path seen by VM containers).
func ensureBaseLink(root string) error {
	want := filepath.Join(root, "images")
	if cur, err := os.Readlink("/base"); err == nil {
		if cur == want {
			return nil
		}
		return fmt.Errorf("/base points to %s, want %s", cur, want)
	}
	if _, err := os.Lstat("/base"); err == nil {
		return fmt.Errorf("/base exists and is not a symlink")
	}
	return os.Symlink(want, "/base")
}

// CommitOptions describes a new base image made from a VM's disk.
type CommitOptions struct {
	Name        string
	Description string
	Timeout     time.Duration // for the guest to power off
	// Stealth and Agent set the image's fields of the same names (an image
	// the guest was stripped of virtio drivers in, its agent on COM1).
	Stealth bool
	Agent   string
}

// CommitImage powers the VM off (ACPI), then flattens its disk (base image
// plus overlay) into a new standalone base image. The VM stays stopped.
func (m *Manager) CommitImage(ctx context.Context, id string, o CommitOptions) (*Image, error) {
	if !imageNameRe.MatchString(o.Name) {
		return nil, fmt.Errorf("invalid image name %q", o.Name)
	}
	dst := filepath.Join(m.cfg.Root, "images", o.Name+".qcow2")
	if _, err := os.Stat(dst); err == nil {
		return nil, fmt.Errorf("image %q already exists", o.Name)
	}
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	var parent *Image
	if vm.ISO != "" {
		parent = isoParent(vm)
	} else if parent, err = m.vmImage(ctx, vm.Meta); err != nil {
		return nil, fmt.Errorf("parent image: %w", err)
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Minute
	}
	if o.Agent != "" && o.Agent != "isa-serial" && o.Agent != "virtio-serial" {
		return nil, fmt.Errorf(`agent must be "virtio-serial" or "isa-serial"`)
	}
	if o.Agent == "virtio-serial" {
		o.Agent = ""
	}

	if err := m.powerOff(ctx, vm, o.Timeout); err != nil {
		return nil, err
	}

	tmp := filepath.Join(m.cfg.Root, "images", "."+o.Name+".qcow2.tmp")
	src := filepath.Join(vm.dir, "disk", "data.qcow2")
	out, err := exec.CommandContext(ctx, "qemu-img", "convert", "-p", "-f", "qcow2", "-O", "qcow2", src, tmp).CombinedOutput()
	if err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("qemu-img convert: %v: %s", err, lastLines(string(out), 5))
	}
	_ = os.Chmod(tmp, 0o644)

	meta := *parent
	meta.Name, meta.File, meta.VirtualSize = o.Name, "", 0
	meta.Description = o.Description
	meta.Parent = parent.Name
	if vm.ISO != "" {
		meta.Parent = "iso:" + vm.ISO
	}
	meta.Stealth = meta.Stealth || o.Stealth
	meta.Owner = firstNonEmpty(ownerOf(ctx), vm.Owner)
	if o.Agent != "" {
		meta.Agent = o.Agent
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(m.cfg.Root, "images", o.Name+".json"), b, 0o644); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return nil, err
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "image_committed", Source: "qfa", Detail: o.Name})
	return m.image(ctx, o.Name)
}

// powerOff asks the guest to shut down and waits for the VM container to
// exit (qemus exits when QEMU does).
func (m *Manager) powerOff(ctx context.Context, vm *VM, timeout time.Duration) error {
	vm.killDebugger() // a guest halted in gdb cannot handle the power button
	st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
	if err != nil {
		return err
	}
	if !st.Running {
		return nil
	}
	if q, err := vm.QMP(); err == nil {
		// A guest paused by a panic cannot process the power button.
		var s struct {
			Status string `json:"status"`
		}
		if q.Execute(ctx, "query-status", nil, &s) == nil && s.Status != "running" {
			return fmt.Errorf("VM is %q, not running: restore a snapshot or reset it before committing", s.Status)
		}
		if err := q.Execute(ctx, "system_powerdown", nil, nil); err != nil {
			return fmt.Errorf("system_powerdown: %w", err)
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
		if err != nil {
			return err
		}
		if !st.Running {
			vm.closeConns()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("guest did not power off within %s (does it handle ACPI power button?)", timeout)
}

func lastLines(s string, n int) string {
	lines := splitLines(s)
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
