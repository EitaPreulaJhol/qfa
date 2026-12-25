package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Images and storage: what an image is used by,
// deleting, renaming, copying and describing images, and what each kind
// of content takes on disk.

// ImageInfo is an image with what it takes on disk and the VMs on it.
type ImageInfo struct {
	Image
	FileBytes int64     `json:"file_bytes"`
	Modified  time.Time `json:"modified"`
	// UsedBy: the VMs whose disk is an overlay of the image (they need it).
	UsedBy []string `json:"used_by"`
}

// ImageInfos lists the images with their sizes and users.
func (m *Manager) ImageInfos(ctx context.Context) ([]ImageInfo, error) {
	imgs, err := m.Images(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ImageInfo, 0, len(imgs))
	for _, img := range imgs {
		ii := ImageInfo{Image: img, UsedBy: m.imageUsers(img.Name)}
		if fi, err := os.Stat(m.imagePath(img.Name, ".qcow2")); err == nil {
			ii.Modified = fi.ModTime().UTC()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				ii.FileBytes = st.Blocks * 512
			} else {
				ii.FileBytes = fi.Size()
			}
		}
		out = append(out, ii)
	}
	return out, nil
}

func (m *Manager) imagePath(name, ext string) string {
	return filepath.Join(m.cfg.Root, "images", name+ext)
}

// imageUsers are the VMs (ids) made from an image: their disks are its
// overlays.
func (m *Manager) imageUsers(name string) []string {
	users := []string{}
	for _, vm := range m.List() {
		if vm.Image == name && vm.ISO == "" {
			users = append(users, vm.ID)
		}
	}
	return users
}

func (m *Manager) imageFree(name string) error {
	if !imageNameRe.MatchString(name) {
		return fmt.Errorf("invalid image name %q", name)
	}
	if _, err := os.Stat(m.imagePath(name, ".qcow2")); err != nil {
		return fmt.Errorf("image %q not found", name)
	}
	if u := m.imageUsers(name); len(u) > 0 {
		return fmt.Errorf("image %q is the base of VM(s) %s: destroy them first (their disks are overlays of it)", name, strings.Join(u, ", "))
	}
	return nil
}

// DeleteImage deletes an image no VM uses.
func (m *Manager) DeleteImage(name string) error {
	m.imgMu.Lock()
	defer m.imgMu.Unlock()
	if err := m.imageFree(name); err != nil {
		return err
	}
	if err := os.Remove(m.imagePath(name, ".qcow2")); err != nil {
		return err
	}
	_ = os.Remove(m.imagePath(name, ".json"))
	return nil
}

// RenameImage renames an image no VM uses.
func (m *Manager) RenameImage(name, to string) error {
	m.imgMu.Lock()
	defer m.imgMu.Unlock()
	if err := m.imageFree(name); err != nil {
		return err
	}
	if !imageNameRe.MatchString(to) {
		return fmt.Errorf("invalid image name %q", to)
	}
	if _, err := os.Stat(m.imagePath(to, ".qcow2")); err == nil {
		return fmt.Errorf("image %q already exists", to)
	}
	if err := os.Rename(m.imagePath(name, ".qcow2"), m.imagePath(to, ".qcow2")); err != nil {
		return err
	}
	if err := os.Rename(m.imagePath(name, ".json"), m.imagePath(to, ".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// CopyImage copies an image under a new name (a template to change
// without touching the original's VMs).
func (m *Manager) CopyImage(ctx context.Context, name, to string) error {
	if _, err := m.image(ctx, name); err != nil {
		return err
	}
	if !imageNameRe.MatchString(to) {
		return fmt.Errorf("invalid image name %q", to)
	}
	m.imgMu.Lock()
	if _, err := os.Stat(m.imagePath(to, ".qcow2")); err == nil {
		m.imgMu.Unlock()
		return fmt.Errorf("image %q already exists", to)
	}
	tmp := filepath.Join(m.cfg.Root, "images", "."+to+".qcow2.tmp")
	// Claimed: a second copy to the same name fails above.
	if err := os.WriteFile(tmp, nil, 0o644); err != nil {
		m.imgMu.Unlock()
		return err
	}
	m.imgMu.Unlock()
	src := m.imagePath(name, ".qcow2")
	if fi, err := os.Stat(src); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if err := m.checkDisk(st.Blocks*512, "a copy of image "+name); err != nil {
				_ = os.Remove(tmp)
				return err
			}
		}
	}
	if err := cpSparse(ctx, src, tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if b, err := os.ReadFile(m.imagePath(name, ".json")); err == nil {
		var meta map[string]any
		if json.Unmarshal(b, &meta) == nil {
			meta["name"], meta["file"] = to, to+".qcow2"
			delete(meta, "owner")
			if o := ownerOf(ctx); o != "" {
				meta["owner"] = o
			}
			if b, err = json.MarshalIndent(meta, "", "  "); err == nil {
				_ = os.WriteFile(m.imagePath(to, ".json"), append(b, '\n'), 0o644)
			}
		}
	}
	return os.Rename(tmp, m.imagePath(to, ".qcow2"))
}

// ImageUpdate changes an image's description (nil: keeps it).
type ImageUpdate struct {
	Description *string `json:"description,omitempty"`
	CloudInit   *bool   `json:"cloud_init,omitempty"`
}

// UpdateImage changes an image's metadata.
func (m *Manager) UpdateImage(ctx context.Context, name string, u ImageUpdate) (*Image, error) {
	m.imgMu.Lock()
	defer m.imgMu.Unlock()
	if _, err := m.image(ctx, name); err != nil {
		return nil, err
	}
	meta := map[string]any{}
	if b, err := os.ReadFile(m.imagePath(name, ".json")); err == nil {
		if err := json.Unmarshal(b, &meta); err != nil {
			return nil, fmt.Errorf("image %q metadata: %w", name, err)
		}
	}
	if u.Description != nil {
		if len(*u.Description) > 4096 {
			return nil, errors.New("descriptions are up to 4096 bytes")
		}
		meta["description"] = *u.Description
	}
	if u.CloudInit != nil {
		if *u.CloudInit {
			meta["cloud_init"] = true
		} else {
			delete(meta, "cloud_init")
		}
	}
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(m.imagePath(name, ".json"), append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return m.image(ctx, name)
}

// StorageUse is what one kind of content takes under QFA_ROOT.
type StorageUse struct {
	Kind  string `json:"kind"`
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
	Items int    `json:"items"`
	Note  string `json:"note,omitempty"`
}

// Storage is QFA_ROOT's disk: totals and what each kind of content takes.
type Storage struct {
	Root     string       `json:"root"`
	Total    uint64       `json:"total_bytes"`
	Free     uint64       `json:"free_bytes"`
	Reserve  int64        `json:"reserve_bytes"`
	Kinds    []StorageUse `json:"kinds"`
	VMs      []StorageUse `json:"vms"`
	Measured time.Time    `json:"measured"`
}

var storageKinds = []struct{ kind, dir, note string }{
	{"Images", "images", "base images (vm_list_images)"},
	{"ISOs", isoDir, "installation ISOs (iso_list)"},
	{"VM disks", "vms", "VMs' overlays, extra disks, snapshots and firmware"},
	{"Backups", backupsDir, "VM backups (backup_list), compressed"},
	{"Collected files", collectedDir, "files taken out of VMs (artifact_list); they outlive the VM"},
	{"Builds", "build", "kernel, module and driver build trees (gc frees old ones)"},
	{"Artifacts", "artifacts", "build outputs: kernels, modules, QEMU builds"},
	{"Download cache", "cache", "installers fetched for ISO deploys"},
	{"Symbols", "symcache", "Windows symbol cache"},
	{"Kernel symbols", "debuginfo", "of Linux distributions' kernels"},
	{"Workspaces", "ws", "source trees"},
	{"Forks and bisections", "forks", "fork state, bisection runs"},
}

// Storage measures QFA_ROOT (walks its trees: cached for 30 s).
func (m *Manager) Storage() *Storage {
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.store != nil && time.Since(m.store.Measured) < 30*time.Second {
		return m.store
	}
	root := m.cfg.Root
	s := &Storage{Root: root, Measured: time.Now().UTC(), Reserve: m.cfg.Limits.MinFreeGiB << 30, Kinds: []StorageUse{}, VMs: []StorageUse{}}
	s.Free, s.Total = diskSpace(root)
	var wg sync.WaitGroup
	s.Kinds = make([]StorageUse, len(storageKinds))
	for i, k := range storageKinds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dir := filepath.Join(root, k.dir)
			n := 0
			if ents, err := os.ReadDir(dir); err == nil {
				for _, e := range ents {
					if !strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), ".json") {
						n++
					}
				}
			}
			s.Kinds[i] = StorageUse{Kind: k.kind, Path: dir, Bytes: diskUsage(dir), Items: n, Note: k.note}
		}()
	}
	wg.Wait()
	for _, vm := range m.List() {
		s.VMs = append(s.VMs, StorageUse{Kind: firstNonEmpty(vm.Name, vm.ID), Path: vm.ID, Bytes: diskUsage(vm.dir)})
	}
	sort.Slice(s.VMs, func(i, j int) bool { return s.VMs[i].Bytes > s.VMs[j].Bytes })
	m.store = s
	return s
}
