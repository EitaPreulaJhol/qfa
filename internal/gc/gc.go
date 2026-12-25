// Package gc frees disk space under QFA_ROOT: old builds (kernel, module,
// driver and QEMU artifacts), the object directories no remaining build
// uses, and finished bisections. It keeps what is in use (builds that VMs
// boot or run on, running builds and bisections) and the latest successful
// build of each source tree and configuration, which the next build
// reuses. VM directories without a VM are only reported: deleting a VM is
// vm_destroy's job.
package gc

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"qfa/internal/bisect"
	"qfa/internal/build"
	"qfa/internal/vmm"
)

// Options selects what a collection removes.
type Options struct {
	// OlderThan: only what finished (or was last touched) longer ago.
	OlderThan time.Duration
	// DryRun reports what would be removed without removing it.
	DryRun bool
}

// Item is something removed (or that would be).
type Item struct {
	Kind   string `json:"kind"` // kernel | module | windriver | qemu | objdir | bisect | kernel_symbols | orphan_vm_dir
	ID     string `json:"id"`
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	Reason string `json:"reason"`
}

// Report is a collection's outcome.
type Report struct {
	DryRun    bool      `json:"dry_run"`
	OlderThan string    `json:"older_than"`
	Time      time.Time `json:"time"`
	Removed   []Item    `json:"removed"`
	Bytes     int64     `json:"bytes"`
	// Kept counts what stayed, by reason.
	Kept map[string]int `json:"kept"`
	// Orphans are VM directories without a VM: reported, never removed.
	Orphans  []Item   `json:"orphan_vm_dirs,omitempty"`
	Errors   []string `json:"errors,omitempty"`
	DiskFree uint64   `json:"disk_free_bytes"`
}

// Collector runs collections, one at a time.
type Collector struct {
	Root string
	Bld  *build.Builder
	Bis  *bisect.Bisector
	Mgr  *vmm.Manager
	Log  *slog.Logger

	mu   sync.Mutex
	last *Report
}

var hexID = regexp.MustCompile(`^[0-9a-f]{8}$`)

// Last returns the last collection that removed something (nil if none).
func (c *Collector) Last() *Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// Run collects once.
func (c *Collector) Run(ctx context.Context, o Options) (*Report, error) {
	if o.OlderThan < 0 {
		return nil, fmt.Errorf("older_than must not be negative")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC()
	cutoff := now.Add(-o.OlderThan)
	rep := &Report{DryRun: o.DryRun, OlderThan: o.OlderThan.String(), Time: now, Removed: []Item{}, Kept: map[string]int{}}
	keep := func(why string) { rep.Kept[why]++ }

	// What VMs use.
	inUse := map[string]string{}
	vmDirs := map[string]bool{}
	for _, vm := range c.Mgr.List() {
		vmDirs[vm.ID] = true
		if vm.Kernel != "" {
			inUse[vm.Kernel] = "VM " + vm.ID
		}
		if vm.QemuBuild != "" {
			inUse[vm.QemuBuild] = "VM " + vm.ID
		}
	}
	bisDir := filepath.Join(c.Root, "bisect") + string(filepath.Separator)
	runningBisect := map[string]bool{}
	for _, b := range c.Bis.List() {
		if b.State == "running" {
			runningBisect[c.Bis.Dir(b.ID)+string(filepath.Separator)] = true
		}
	}
	underRunningBisect := func(src string) bool {
		for d := range runningBisect {
			if strings.HasPrefix(src+string(filepath.Separator), d) {
				return true
			}
		}
		return false
	}

	// The latest successful build per source tree and configuration (not
	// bisections' throwaway trees).
	builds := c.Bld.List() // newest first
	latest := map[string]string{}
	for _, b := range builds {
		if b.State != "succeeded" || strings.HasPrefix(b.Src, bisDir) {
			continue
		}
		k := b.Kind + "\x00" + buildKey(b)
		if _, ok := latest[k]; !ok {
			latest[k] = b.ID
		}
	}
	// A module that stays keeps the kernel it was built against.
	for _, b := range builds {
		if b.Kind != "module" || b.Kernel == "" || inUse[b.Kernel] != "" {
			continue
		}
		finished := b.StartedAt
		if b.FinishedAt != nil {
			finished = *b.FinishedAt
		}
		if finished.After(cutoff) || latest[b.Kind+"\x00"+buildKey(b)] == b.ID {
			inUse[b.Kernel] = "module build " + b.ID
		}
	}
	objKept := map[string]bool{}
	for _, b := range builds {
		finished := b.StartedAt
		if b.FinishedAt != nil {
			finished = *b.FinishedAt
		}
		why := ""
		switch {
		case b.State == "running" || b.State == "queued":
			why = "build in progress"
		case inUse[b.ID] != "":
			why = "used by a VM or a kept module"
		case underRunningBisect(b.Src):
			why = "running bisection"
		case latest[b.Kind+"\x00"+buildKey(b)] == b.ID:
			why = "latest build of its tree"
		case finished.After(cutoff):
			why = "recent"
		}
		if why != "" {
			keep(why)
			if b.ObjDir != "" {
				objKept[filepath.Clean(b.ObjDir)] = true
			}
			continue
		}
		it := Item{Kind: b.Kind, ID: b.ID, Path: b.ArtifactDir, Bytes: du(b.ArtifactDir),
			Reason: fmt.Sprintf("%s build finished %s ago (%s)", b.State, now.Sub(finished).Round(time.Hour), short(b.Src))}
		c.remove(rep, it, o.DryRun, func() error { return c.Bld.Remove(b.ID) })
	}

	// Object directories (incremental build trees) no kept build uses.
	dirs, _ := os.ReadDir(filepath.Join(c.Root, "build"))
	for _, d := range dirs {
		if !d.IsDir() || !hexID.MatchString(d.Name()) {
			continue
		}
		p := filepath.Join(c.Root, "build", d.Name())
		switch {
		case objKept[p]:
			keep("object dir of a kept build")
			continue
		case c.Bld.ObjBusy(p):
			keep("build in progress")
			continue
		}
		if fi, err := d.Info(); err == nil && fi.ModTime().After(cutoff) {
			keep("recent")
			continue
		}
		it := Item{Kind: "objdir", ID: d.Name(), Path: p, Bytes: du(p), Reason: "object directory of removed or unknown builds"}
		c.remove(rep, it, o.DryRun, func() error { return os.RemoveAll(p) })
	}

	// Finished bisections.
	for _, b := range c.Bis.List() {
		if b.State == "running" {
			keep("running bisection")
			continue
		}
		end := b.StartedAt
		if b.FinishedAt != nil {
			end = *b.FinishedAt
		}
		if end.After(cutoff) {
			keep("recent")
			continue
		}
		p := c.Bis.Dir(b.ID)
		it := Item{Kind: "bisect", ID: b.ID, Path: p, Bytes: du(p), Reason: fmt.Sprintf("bisection %s, finished %s ago", b.State, now.Sub(end).Round(time.Hour))}
		c.remove(rep, it, o.DryRun, func() error { return c.Bis.Remove(b.ID) })
	}

	// Symbols of distributions' kernels, which can be fetched again.
	for _, k := range c.Mgr.KernelSymbolsList() {
		if k.Used.After(cutoff) {
			keep("recent")
			continue
		}
		p := filepath.Dir(k.Path)
		it := Item{Kind: "kernel_symbols", ID: k.ID, Path: p, Bytes: du(p), Reason: fmt.Sprintf("symbols of %s, last used %s ago", k.Release, now.Sub(k.Used).Round(time.Hour))}
		c.remove(rep, it, o.DryRun, func() error { return c.Mgr.RemoveKernelSymbols(k.ID) })
	}

	// VM directories without a VM (a failed removal, a container deleted
	// by hand): reported only.
	vdirs, _ := os.ReadDir(filepath.Join(c.Root, "vms"))
	for _, d := range vdirs {
		if d.IsDir() && hexID.MatchString(d.Name()) && !vmDirs[d.Name()] && !c.Mgr.Creating(d.Name()) {
			p := filepath.Join(c.Root, "vms", d.Name())
			rep.Orphans = append(rep.Orphans, Item{Kind: "orphan_vm_dir", ID: d.Name(), Path: p, Bytes: du(p),
				Reason: "no VM with this id; not removed (check it and delete it by hand)"})
		}
	}

	sort.SliceStable(rep.Removed, func(i, j int) bool { return rep.Removed[i].Bytes > rep.Removed[j].Bytes })
	rep.DiskFree = diskFree(c.Root)
	if c.Log != nil && !o.DryRun && len(rep.Removed) > 0 {
		c.Log.Info("gc", "removed", len(rep.Removed), "freed_mib", rep.Bytes>>20, "errors", len(rep.Errors))
	}
	if !o.DryRun && len(rep.Removed) > 0 {
		c.last = rep
	}
	return rep, nil
}

func (c *Collector) remove(rep *Report, it Item, dry bool, f func() error) {
	if !dry {
		if err := f(); err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s %s: %v", it.Kind, it.ID, err))
			return
		}
	}
	rep.Removed = append(rep.Removed, it)
	rep.Bytes += it.Bytes
}

// buildKey identifies a build's source tree and configuration: builds with
// the same key replace each other.
func buildKey(b build.Status) string {
	switch b.Kind {
	case "kernel", "qemu":
		if b.ObjDir != "" {
			return b.ObjDir
		}
	case "module":
		return b.Src
	}
	return b.Src + "\x00" + b.Name
}

func short(s string) string {
	if len(s) > 60 {
		return "..." + s[len(s)-57:]
	}
	return s
}

// du sums the sizes of the files under p (hard links counted once).
func du(p string) int64 {
	var n int64
	seen := map[uint64]bool{}
	_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if st.Nlink > 1 {
				if seen[st.Ino] {
					return nil
				}
				seen[st.Ino] = true
			}
			n += st.Blocks * 512
			return nil
		}
		n += fi.Size()
		return nil
	})
	return n
}

func diskFree(p string) uint64 {
	var st syscall.Statfs_t
	if syscall.Statfs(p, &st) != nil {
		return 0
	}
	return st.Bavail * uint64(st.Bsize)
}

// Loop collects every interval with o, and sooner (at most every 30
// minutes) when free space drops below lowFree bytes, until ctx ends.
func (c *Collector) Loop(ctx context.Context, interval time.Duration, lowFree uint64, o Options) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	var last time.Time
	for {
		now := time.Now()
		due := now.Sub(last) >= interval
		low := lowFree > 0 && diskFree(c.Root) < lowFree && now.Sub(last) >= 30*time.Minute
		if due || low {
			last = now
			if _, err := c.Run(ctx, o); err != nil && c.Log != nil {
				c.Log.Warn("gc", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
