package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"qfa/internal/events"
)

// A VM's options (Proxmox's Options tab) and full clones.

// VMOptions change a VM's options; nil fields stay.
type VMOptions struct {
	Name  *string   `json:"name,omitempty"`
	Notes *string   `json:"notes,omitempty"`
	Tags  *[]string `json:"tags,omitempty"`
	// Autostart: qfa starts the VM when qfa starts (a host reboot).
	Autostart *bool `json:"autostart,omitempty"`
	// Protected: the VM cannot be destroyed (vm_destroy, expiry) until
	// this is off.
	Protected *bool `json:"protected,omitempty"`
}

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

const (
	maxTags     = 12
	maxNotes    = 8 << 10
	maxNameRune = 64
)

// SetOptions changes a VM's options (running or not).
func (m *Manager) SetOptions(id string, o VMOptions) (*VM, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	var tags []string
	if o.Tags != nil {
		for _, t := range *o.Tags {
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" || slices.Contains(tags, t) {
				continue
			}
			if !tagRe.MatchString(t) {
				return nil, fmt.Errorf("tag %q: lowercase letters, digits, '.', '_' and '-', up to 32", t)
			}
			tags = append(tags, t)
		}
		if len(tags) > maxTags {
			return nil, fmt.Errorf("at most %d tags", maxTags)
		}
		slices.Sort(tags)
	}
	if o.Name != nil && len([]rune(strings.TrimSpace(*o.Name))) > maxNameRune {
		return nil, fmt.Errorf("names are up to %d characters", maxNameRune)
	}
	if o.Notes != nil && len(*o.Notes) > maxNotes {
		return nil, fmt.Errorf("notes are up to %d bytes", maxNotes)
	}
	var ch []string
	vm.mu.Lock()
	if o.Name != nil && strings.TrimSpace(*o.Name) != vm.Name {
		vm.Name = strings.TrimSpace(*o.Name)
		ch = append(ch, "name "+firstNonEmpty(vm.Name, "(none)"))
	}
	if o.Notes != nil && *o.Notes != vm.Notes {
		vm.Notes = *o.Notes
		ch = append(ch, "notes")
	}
	if o.Tags != nil && !slices.Equal(tags, vm.Tags) {
		vm.Tags = tags
		ch = append(ch, "tags "+firstNonEmpty(strings.Join(tags, ","), "(none)"))
	}
	if o.Autostart != nil && *o.Autostart != vm.Autostart {
		vm.Autostart = *o.Autostart
		ch = append(ch, fmt.Sprintf("autostart %v", vm.Autostart))
	}
	if o.Protected != nil && *o.Protected != vm.Protected {
		vm.Protected = *o.Protected
		ch = append(ch, fmt.Sprintf("protected %v", vm.Protected))
	}
	vm.mu.Unlock()
	if len(ch) == 0 {
		return vm, nil
	}
	if err := vm.saveMeta(); err != nil {
		return nil, err
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "options", Source: "qfa", Detail: strings.Join(ch, ", ")})
	return vm, nil
}

// ErrProtected: the VM is protected (SetOptions) against destruction.
var ErrProtected = errors.New("the VM is protected: turn protection off first (vm_options protected=false)")

func (vm *VM) protected() bool {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.Protected
}

// autostart starts the stopped VMs marked Autostart (when qfa starts).
func (m *Manager) autostart(ctx context.Context, stopped []*VM) {
	for _, vm := range stopped {
		vm.mu.Lock()
		on := vm.Autostart
		vm.mu.Unlock()
		if !on {
			continue
		}
		go func() {
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
			defer cancel()
			if err := m.Start(sctx, vm.ID); err != nil {
				m.cfg.Log.Warn("autostart", "vm", vm.ID, "err", err)
				vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "autostart_failed", Source: "qfa", Detail: err.Error()})
				return
			}
			vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "autostarted", Source: "qfa"})
		}()
	}
}

// CloneOptions describe a full clone of a VM.
type CloneOptions struct {
	Name   string
	TTL    time.Duration
	Pinned bool
}

// cloneSpec: Create copies the disks of the VM in dir instead of making
// an overlay.
type cloneSpec struct{ of, dir string }

// Clone makes a new VM from a stopped VM's disks and settings: a full,
// independent copy (Proxmox's full clone), with an identity of its own
// (MACs, a stealth VM's serial numbers) and no snapshots (they hold the
// source's device state). Its disks share the source's base image.
func (m *Manager) Clone(ctx context.Context, id string, c CloneOptions) (*VM, error) {
	src, unlock, err := m.stoppedVM(ctx, id, "a clone's copy")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if src.ISO != "" {
		return nil, errors.New("an ISO install VM cannot be cloned: deploy it to an image first (deploy_finish)")
	}
	src.mu.Lock()
	meta := src.Meta
	src.mu.Unlock()
	o := optionsFromMeta(meta)
	o.Ports = nil // the source keeps its host ports
	o.Name, o.TTL, o.Pinned, o.macOf = c.Name, c.TTL, c.Pinned, ""
	if o.Name == "" {
		o.Name = firstNonEmpty(meta.Name, meta.ID) + "-clone"
	}
	o.clone = &cloneSpec{of: meta.ID, dir: filepath.Join(src.dir, "disk")}
	vm, err := m.Create(ctx, o)
	if err != nil {
		return nil, err
	}
	vm.mu.Lock()
	vm.Notes, vm.Tags = meta.Notes, append([]string(nil), meta.Tags...)
	vm.mu.Unlock()
	_ = vm.saveMeta()
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "cloned", Source: "qfa", Detail: "clone of " + meta.ID})
	return vm, nil
}

// cloneDisks copies a VM's disk directory into dst: qcow2 files through
// qemu-img convert (no snapshots; an overlay keeps its base image), the
// firmware's files as they are, not the MAC files (the clone's are its own).
// cloneNeed estimates what cloneDisks writes: a standalone disk (a backup's,
// compressed) takes what qemu-img measure says once converted; an overlay
// about its own size; a fork's disk its flattened chain.
func cloneNeed(ctx context.Context, dir string) int64 {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var need int64
	for _, e := range ents {
		name := e.Name()
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, forkPrefix) {
			continue
		}
		size := fi.Size()
		path := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".qcow2") {
			b, _ := qcow2Backing(ctx, path)
			if !strings.HasPrefix(b, "/base/") {
				src := []string{"-f", "qcow2", path}
				if strings.HasPrefix(b, "/storage/") {
					if opts, err := chainOpts(ctx, path, dir); err == nil {
						src = []string{"--image-opts", opts}
					}
				}
				var m struct {
					Required int64 `json:"required"`
				}
				out, err := exec.CommandContext(ctx, "qemu-img", append([]string{"measure", "--output=json", "-O", "qcow2"}, src...)...).Output()
				if err == nil && json.Unmarshal(out, &m) == nil && m.Required > size {
					size = m.Required
				}
			}
		}
		need += size
	}
	return need
}

// chainOpts opens a qcow2 disk whose backing chain names files as its
// container sees them (/storage/x: x in dir), for qemu-img --image-opts.
// The chain's end (a /base/ image) opens as recorded.
func chainOpts(ctx context.Context, path, dir string) (string, error) {
	esc := func(s string) string { return strings.ReplaceAll(s, ",", ",,") }
	var parts []string
	prefix := ""
	for i := 0; ; i++ {
		if i > 32 {
			return "", errors.New("backing chain too long")
		}
		parts = append(parts, prefix+"driver=qcow2", prefix+"file.driver=file", prefix+"file.filename="+esc(path))
		b, err := qcow2Backing(ctx, path)
		if err != nil || !strings.HasPrefix(b, "/storage/") {
			break
		}
		path = filepath.Join(dir, filepath.Base(b))
		prefix += "backing."
	}
	return strings.Join(parts, ","), nil
}

func cloneDisks(ctx context.Context, src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasSuffix(name, ".mac") || strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		// A fork's layers are flattened into the disk above them.
		if strings.HasPrefix(name, forkPrefix) && strings.HasSuffix(name, ".qcow2") {
			continue
		}
		from, to := filepath.Join(src, name), filepath.Join(dst, name)
		if !strings.HasSuffix(name, ".qcow2") {
			if err := copyFile(to, from); err != nil {
				return fmt.Errorf("copy %s: %w", name, err)
			}
			continue
		}
		args := []string{"convert", "-O", "qcow2"}
		// An overlay of a base image stays one; a fork's layers (paths in
		// its container, /storage/…) are flattened, read from beside it.
		b, _ := qcow2Backing(ctx, from)
		switch {
		case strings.HasPrefix(b, "/base/"):
			args = append(args, "-f", "qcow2", "-B", b, "-F", "qcow2", from)
		case strings.HasPrefix(b, "/storage/"):
			opts, err := chainOpts(ctx, from, src)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			args = append(args, "--image-opts", opts)
		default:
			args = append(args, "-f", "qcow2", from)
		}
		args = append(args, to)
		if out, err := exec.CommandContext(ctx, "qemu-img", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("qemu-img convert %s: %v: %s", name, err, out)
		}
		_ = os.Chmod(to, 0o666)
	}
	return nil
}
