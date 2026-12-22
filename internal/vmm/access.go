package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"

	"qfa/internal/events"
)

// Who may use a VM (access control on): its owner and the users it is
// shared with; the auth package decides what each may do (VMRole).

// Access returns the VM's owner and shares.
func (vm *VM) Access() (owner string, shares map[string]string) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.Owner, maps.Clone(vm.Shares)
}

// SetAccess changes a VM's owner (nil: unchanged) and shares: each user's
// role (operator or viewer), "" removing the user's share.
func (m *Manager) SetAccess(id string, owner *string, shares map[string]string) (*VM, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	for u, r := range shares {
		if r != "" && r != "operator" && r != "viewer" {
			return nil, fmt.Errorf("share for %s: operator, viewer or \"\" (remove)", u)
		}
	}
	vm.mu.Lock()
	if owner != nil {
		vm.Owner = *owner
	}
	for u, r := range shares {
		if r == "" {
			delete(vm.Shares, u)
			continue
		}
		if vm.Shares == nil {
			vm.Shares = map[string]string{}
		}
		vm.Shares[u] = r
	}
	if len(vm.Shares) == 0 {
		vm.Shares = nil
	}
	detail := fmt.Sprintf("access: owner %q, shared with %d user(s)", vm.Owner, len(vm.Shares))
	vm.mu.Unlock()
	if err := vm.saveMeta(); err != nil {
		return nil, err
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "access", Source: "qfa", Detail: detail})
	return vm, nil
}

// BackupAccess returns the owner and shares a backup's VM had (for the
// backups of destroyed VMs).
func (m *Manager) BackupAccess(id string) (owner string, shares map[string]string, err error) {
	dir, err := m.backupDir(id)
	if err != nil {
		return "", nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "backup.json"))
	if err != nil {
		return "", nil, errors.New("no backup " + id)
	}
	var info BackupInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return "", nil, err
	}
	return info.Meta.Owner, info.Meta.Shares, nil
}

// FormerAccess is the owner and shares a destroyed VM had, from its
// newest backup or collected file (ok false: it left neither).
func (m *Manager) FormerAccess(vm string) (owner string, shares map[string]string, ok bool) {
	list, err := m.Backups(vm)
	if err == nil && len(list) > 0 {
		return list[0].Meta.Owner, list[0].Meta.Shares, true
	}
	if files, err := m.Artifacts(vm); err == nil && len(files) > 0 {
		return files[0].Owner, files[0].Shares, true
	}
	return "", nil, false
}

// isoOwners is who uploaded or fetched each ISO (isos/.owners.json).
func (m *Manager) isoOwners() map[string]string {
	out := map[string]string{}
	if b, err := os.ReadFile(filepath.Join(m.cfg.Root, isoDir, ".owners.json")); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

var isoOwnersMu sync.Mutex

// setISOOwner records an ISO's owner ("": forgets it).
func (m *Manager) setISOOwner(name, owner string) {
	isoOwnersMu.Lock()
	defer isoOwnersMu.Unlock()
	o := m.isoOwners()
	if owner == "" {
		if _, ok := o[name]; !ok {
			return
		}
		delete(o, name)
	} else {
		o[name] = owner
	}
	path := filepath.Join(m.cfg.Root, isoDir, ".owners.json")
	if len(o) == 0 {
		_ = os.Remove(path)
		return
	}
	b, _ := json.MarshalIndent(o, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		m.cfg.Log.Warn("iso owners", "err", err)
	}
}

// ImageOwner is an image's owner ("" none).
func (m *Manager) ImageOwner(ctx context.Context, name string) (string, error) {
	img, err := m.image(ctx, name)
	if err != nil {
		return "", err
	}
	return img.Owner, nil
}
