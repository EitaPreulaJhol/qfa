package vmm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"qfa/internal/modcmp"
	"qfa/internal/procstack"
	"qfa/internal/symcache"
)

// module_dump: a loaded module out of memory, as a file, and what in it is
// not as in the file on disk. Kernel memory is read from outside the guest,
// by its page tables; a process's by the helper, in the guest.

const maxKernelModule = 256 << 20

// ModuleDumpOptions says what to look at: a kernel module or, with PID or
// Name, a program or library of a process.
type ModuleDumpOptions struct {
	Module string // a name, a path or an address; a process: empty for all
	PID    int
	Name   string
	File   string // the guest file to compare a Linux kernel module with
	NoDump bool
	Note   string
}

// ModulePatch is a difference between memory and the file.
type ModulePatch struct {
	Addr    string `json:"addr"`
	Section string `json:"section,omitempty"`
	Symbol  string `json:"symbol,omitempty"`
	Len     int    `json:"len"`
	File    string `json:"file"` // hex, the first 32 bytes
	Memory  string `json:"memory"`
	Meaning string `json:"meaning,omitempty"`
}

// ModuleCheck is one module compared with its file.
type ModuleCheck struct {
	Name     string        `json:"name"`
	Path     string        `json:"path,omitempty"`
	Base     string        `json:"base"`
	Size     uint64        `json:"size"`
	Error    string        `json:"error,omitempty"` // why it was not compared
	Patches  []ModulePatch `json:"patches,omitempty"`
	Total    int           `json:"total_patches"`
	Differs  int           `json:"differing_bytes"`
	Compared int           `json:"compared_bytes"`
	Unread   int           `json:"unread_bytes,omitempty"` // paged out, or thrown away
	Notes    []string      `json:"notes,omitempty"`
}

// CodeRegion is executable memory of a process outside of its modules.
type CodeRegion struct {
	Addr  string `json:"addr"`
	Size  uint64 `json:"size"`
	Prot  string `json:"prot"`
	Kind  string `json:"kind"`
	Image bool   `json:"image,omitempty"` // starts like a program or library
	Start string `json:"start"`
}

// ModuleDumpResult is what ModuleDump found.
type ModuleDumpResult struct {
	Where     string        `json:"where"`
	Modules   []ModuleCheck `json:"modules"`         // all of a process: only those that differ or have no file
	Clean     []string      `json:"clean,omitempty"` // the modules as on disk
	StrayCode []CodeRegion  `json:"code_outside_modules,omitempty"`
	Artifacts []Artifact    `json:"artifacts,omitempty"`
	Notes     []string      `json:"notes,omitempty"`
}

// ModuleDump checks and dumps a module, as a task with a ModuleDumpResult.
func (m *Manager) ModuleDump(ctx context.Context, id string, o ModuleDumpOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	proc := o.PID != 0 || o.Name != ""
	switch {
	case o.PID < 0 || o.PID != 0 && o.Name != "":
		return nil, errors.New("give pid or name")
	case !proc && o.Module == "":
		return nil, errors.New("give module, pid or name")
	case o.File != "" && (proc || vm.OS == "windows"):
		return nil, errors.New("file is for Linux kernel modules")
	case strings.ContainsAny(o.Module+o.File, "\r\n\x00\"") || strings.HasPrefix(o.Module, "-") || strings.HasPrefix(o.File, "-"):
		return nil, errors.New("that is no module's name")
	}
	title := "Check " + o.Module
	if o.Module == "" {
		title = "Check a process's modules"
	}
	return m.StartTask(ctx, "module_dump", id, title, func(ctx context.Context, t *TaskRun) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		switch {
		case proc:
			return m.dumpProcessModule(ctx, vm, o, t)
		case vm.OS == "windows":
			return m.dumpWindowsDriver(ctx, vm, o, t)
		}
		return m.dumpKO(ctx, vm, o, t)
	}), nil
}

func moduleCheck(x modcmp.Module) ModuleCheck {
	c := ModuleCheck{Name: x.Name, Path: x.Path, Base: fmt.Sprintf("0x%x", x.Base), Size: x.Size, Error: x.Error}
	if r := x.Report; r != nil {
		c.Total, c.Differs, c.Compared, c.Unread, c.Notes = r.Total, r.Bytes, r.Compared, r.Unread, r.Notes
		for _, p := range r.Patches {
			c.Patches = append(c.Patches, ModulePatch{Addr: fmt.Sprintf("0x%x", p.Addr), Section: p.Section, Symbol: p.Symbol,
				Len: p.Len, File: p.File, Memory: p.Memory, Meaning: p.Meaning})
		}
		if r.Total > len(r.Patches) {
			c.Notes = append(c.Notes, fmt.Sprintf("the first %d of %d patches", len(r.Patches), r.Total))
		}
	}
	return c
}

// guestTemp is a new guest file name for the helper, and what removes it.
func guestTemp(ctx context.Context, vm *VM, helper, what string) (string, func()) {
	path := linHelperDir + "/" + what
	if vm.OS == "windows" {
		path = helper[:strings.LastIndexByte(helper, '\\')+1] + what
	}
	return path, func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if vm.OS == "windows" {
			_, _ = vm.QGA().Exec(cctx, `C:\Windows\System32\cmd.exe`, []string{"/c", "del", "/f", "/q", path}, nil, 4096)
		} else {
			_, _ = vm.QGA().Exec(cctx, "/bin/rm", []string{"-f", path}, nil, 4096)
		}
	}
}

func (m *Manager) dumpProcessModule(ctx context.Context, vm *VM, o ModuleDumpOptions, t *TaskRun) (*ModuleDumpResult, error) {
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	out, remove := guestTemp(ctx, vm, helper, "module-"+t.ID)
	defer remove()
	what := o.Module
	if what == "" {
		what = "-"
	}
	args := []string{"module", fmt.Sprint(o.PID), out, what}
	if o.Name != "" {
		args = append(args, o.Name)
	}
	pid, err := vm.QGA().Start(ctx, helper, args, nil)
	if err != nil {
		return nil, err
	}
	r, err := m.followExec(ctx, vm, pid, 12<<20, t)
	if err != nil {
		return nil, err
	}
	if !r.Exited {
		m.killExec(context.WithoutCancel(ctx), vm, pid)
		return nil, cmpErr(ctx.Err(), errors.New("the comparison timed out"))
	}
	if r.ExitCode == nil || *r.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(r.Stderr + r.Stdout))
	}
	var p struct {
		modcmp.Process
		Images []procstack.Module `json:"images"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &p); err != nil {
		return nil, fmt.Errorf("the helper's answer: %w", err)
	}
	if vm.OS == "windows" {
		p.Notes = append(p.Notes, m.nameWindowsPatches(ctx, vm, p.Modules, p.Images)...)
	}
	res := &ModuleDumpResult{Where: fmt.Sprintf("process %s (PID %d)", p.Name, p.PID), Modules: []ModuleCheck{}, Notes: p.Notes}
	for _, x := range p.Modules {
		if o.Module == "" && x.Error == "" && x.Total == 0 {
			res.Clean = append(res.Clean, x.Name)
			continue
		}
		res.Modules = append(res.Modules, moduleCheck(x))
	}
	for _, g := range p.Regions {
		res.StrayCode = append(res.StrayCode, CodeRegion{Addr: fmt.Sprintf("0x%x", g.Addr), Size: g.Size, Prot: g.Prot, Kind: g.Kind, Image: g.Image, Start: g.Start})
	}
	if o.Module != "" && !o.NoDump {
		a := Artifact{Kind: "module", Name: artifactName(p.Dumped), Source: p.Dumped + " in " + res.Where, Note: o.Note}
		got, err := m.pullFile(ctx, vm, out, a, PullOptions{MaxBytes: pullDefaultMax}, t.SetProgress)
		if err != nil {
			return nil, err
		}
		res.Artifacts = append(res.Artifacts, *got)
	}
	return res, nil
}

func cmpErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// nameWindowsPatches names the patches and where they jump to, from the
// PDBs of the images.
func (m *Manager) nameWindowsPatches(ctx context.Context, vm *VM, mods []modcmp.Module, images []procstack.Module) []string {
	var th procstack.Thread
	each := func(fn func(p *modcmp.Patch)) {
		for i := range mods {
			if mods[i].Report != nil {
				for j := range mods[i].Patches {
					fn(&mods[i].Patches[j])
				}
			}
		}
	}
	each(func(p *modcmp.Patch) {
		th.User = append(th.User, procstack.Frame{PC: p.Addr, Exact: true}, procstack.Frame{PC: p.Target, Exact: true})
	})
	if len(th.User) == 0 {
		return nil
	}
	s := &procstack.Sample{Modules: images, Threads: []procstack.Thread{th}}
	m.nameWindowsFrames(ctx, vm, s)
	i := 0
	each(func(p *modcmp.Patch) {
		at, to := th.User[i], th.User[i+1]
		if i += 2; at.Func != "" {
			p.Symbol = at.Func + at.Offset
		}
		if p.Target != 0 {
			p.Meaning += " = " + frameText(to)
		}
	})
	return s.Notes
}

// kernelCR3 finds page tables that map va. A vCPU in user mode may have
// tables without the kernel (KPTI), so it takes some tries.
func (m *Manager) kernelCR3(ctx context.Context, vm *VM, va uint64) (uint64, error) {
	for range 50 {
		all, err := m.allCR3(ctx, vm)
		if err != nil {
			return 0, err
		}
		pt, err := m.pageTables(ctx, vm)
		if err != nil {
			return 0, err
		}
		for _, cr3 := range all {
			for _, c := range []uint64{cr3, cr3 &^ 0x1000} { // Linux: the kernel's half of the pair
				if c == cr3 || vm.OS != "windows" {
					if w, err := pt.walk(c, va); err == nil && w.PA != "" {
						return c, nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return 0, fmt.Errorf("0x%x is in no vCPU's address space (paged out, or a session's, as win32k's)", va)
}

// readKernel reads n bytes at va; the bytes of pages that are not there are 0
// and absent for the function returned.
func (m *Manager) readKernel(ctx context.Context, vm *VM, cr3, va uint64, n int, progress func(float64)) ([]byte, func(i int) bool, error) {
	ram, err := vm.ramRanges(ctx)
	if err != nil {
		return nil, nil, err
	}
	depth, err := m.pagingDepth(ctx, vm)
	if err != nil {
		return nil, nil, err
	}
	mapped, err := mappedRanges(cr3, depth, va, va+uint64(n)-1, func(pa uint64) ([]byte, error) {
		if len(inRAM([]memRange{{0, pa, 4096}}, ram)) == 0 {
			return nil, nil
		}
		return m.readPhys(ctx, vm, pa, 4096)
	})
	if err != nil {
		return nil, nil, err
	}
	out := make([]byte, n)
	there := make([]bool, n)
	for i, r := range inRAM(mapped, ram) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		b, err := m.readPhys(ctx, vm, r.pa, int(r.size))
		if err != nil {
			return nil, nil, err
		}
		at := r.va - va
		copy(out[at:], b)
		for j := range b {
			there[at+uint64(j)] = true
		}
		if progress != nil {
			progress(float64(i) / float64(len(mapped)))
		}
	}
	return out, func(i int) bool { return there[i] }, nil
}

// saveBytes keeps b as an artifact.
func (m *Manager) saveBytes(vm *VM, a Artifact, b []byte) (*Artifact, error) {
	return m.collect(vm, a, func(file string, a *Artifact) error {
		if err := m.checkDisk(int64(len(b)), "the module"); err != nil {
			return err
		}
		h := sha256.Sum256(b)
		a.SHA256 = hex.EncodeToString(h[:])
		return os.WriteFile(file, b, 0o644)
	})
}

func (m *Manager) dumpWindowsDriver(ctx context.Context, vm *VM, o ModuleDumpOptions, t *TaskRun) (*ModuleDumpResult, error) {
	g := vm.QGA()
	helper, err := pushWinHelper(ctx, g)
	if err != nil {
		return nil, err
	}
	r, err := g.Exec(ctx, helper, []string{"modules"}, nil, 1<<20)
	if err := guestOK(r, err); err != nil {
		return nil, err
	}
	name := o.Module
	if a, ok := strings.CutPrefix(name, "0x"); ok {
		v, err := strconv.ParseUint(strings.ReplaceAll(a, "`", ""), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address", o.Module)
		}
		if name = moduleOf(r.Stdout, v); name == "" {
			return nil, fmt.Errorf("no kernel module has %s", o.Module)
		}
	}
	if name = strings.ToLower(name[strings.LastIndexAny(name, `/\`)+1:]); name == "nt" {
		name = "ntoskrnl.exe"
	}
	base, file := findModule(r.Stdout, name)
	if file == "" && !strings.Contains(name, ".") {
		name += ".sys"
		base, file = findModule(r.Stdout, name)
	}
	if file == "" {
		return nil, fmt.Errorf("no kernel module %s is loaded (sym_lookup and crash_collect list them; a process's modules: give pid or name)", name)
	}
	if base == 0 {
		return nil, errors.New("the guest hides kernel addresses")
	}
	cr3, err := m.kernelCR3(ctx, vm, base)
	if err != nil {
		return nil, err
	}
	head, _, err := m.readKernel(ctx, vm, cr3, base, 4096, nil)
	if err != nil {
		return nil, err
	}
	x := modcmp.Module{Name: name, Path: file, Base: base}
	res := &ModuleDumpResult{Where: "kernel"}
	disk, eof, ferr := g.ReadFile(ctx, file, 0, maxKernelModule)
	if ferr == nil && !eof {
		ferr = errors.New("the file is too large")
	}
	size := uint32(0)
	if h, err := modcmp.ParsePE(head); err == nil {
		size = h.Size
	} else if h, err := modcmp.ParsePE(disk); err == nil {
		size = h.Size
	} else {
		return nil, fmt.Errorf("neither memory at 0x%x nor %s has a PE header", base, file)
	}
	x.Size = uint64(size)
	image, there, err := m.readKernel(ctx, vm, cr3, base, int(min(size, maxKernelModule)), t.SetProgress)
	if err != nil {
		return nil, err
	}
	if ferr == nil {
		x.Report, ferr = modcmp.ComparePE(image, disk, base, there)
	}
	mods := []modcmp.Module{x}
	if ferr != nil {
		mods[0].Error = ferr.Error()
	} else if x.Total > 0 {
		img := procstack.Module{Base: base, Size: x.Size, Path: file}
		if k, err := symcache.KeysFrom(bytes.NewReader(disk), name); err == nil {
			img.PDB = k.PDB
		}
		res.Notes = append(res.Notes, m.nameWindowsPatches(ctx, vm, mods, []procstack.Module{img})...)
		m.nameKernelTargets(ctx, vm, mods[0].Report)
	}
	res.Modules = []ModuleCheck{moduleCheck(mods[0])}
	if o.NoDump {
		return res, nil
	}
	b, err := modcmp.DumpPE(image, base)
	if err != nil {
		b = image
		res.Notes = append(res.Notes, "the dump is the memory as it is: "+err.Error())
	}
	a, err := m.saveBytes(vm, Artifact{Kind: "module", Name: artifactName(name), Source: name + " in the kernel's memory", Note: o.Note}, b)
	if err != nil {
		return nil, err
	}
	res.Artifacts = []Artifact{*a}
	return res, nil
}

// nameKernelTargets names where patches jump to, by the guest's symbols.
func (m *Manager) nameKernelTargets(ctx context.Context, vm *VM, r *modcmp.Report) {
	addrs := map[string]string{}
	for _, p := range r.Patches {
		if p.Target != 0 {
			addrs[fmt.Sprintf("0x%x", p.Target)] = ""
		}
	}
	if len(addrs) == 0 {
		return
	}
	g := &guestNames{m: m, vm: vm}
	_ = g.resolve(ctx, addrs) // names are a help, not the result
	for i := range r.Patches {
		p := &r.Patches[i]
		if n := addrs[fmt.Sprintf("0x%x", p.Target)]; p.Target != 0 && n != "" {
			p.Meaning, _, _ = strings.Cut(p.Meaning, " = ")
			p.Meaning += " = " + n
		}
	}
}

func (m *Manager) dumpKO(ctx context.Context, vm *VM, o ModuleDumpOptions, t *TaskRun) (*ModuleDumpResult, error) {
	g := vm.QGA()
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	names := &guestNames{m: m, vm: vm}
	name := o.Module
	if a, ok := strings.CutPrefix(name, "0x"); ok {
		v, err := strconv.ParseUint(a, 16, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address", o.Module)
		}
		if err := names.load(ctx); err != nil {
			return nil, err
		}
		_, mod, ok := strings.Cut(kallsymAt(names.syms, v), "[")
		if !ok {
			return nil, fmt.Errorf("%s is in no kernel module", o.Module)
		}
		name = strings.TrimSuffix(mod, "]")
	}
	tmp, remove := guestTemp(ctx, vm, helper, "module-"+t.ID)
	defer remove()
	file := o.File
	if file == "" {
		file = "-"
	}
	r, err := g.Exec(ctx, helper, []string{"kmodule", name, file, tmp}, nil, 4<<20)
	if err := guestOK(r, err); err != nil {
		return nil, err
	}
	var k modcmp.KernelModule
	if err := json.Unmarshal([]byte(r.Stdout), &k); err != nil {
		return nil, fmt.Errorf("the helper's answer: %w", err)
	}
	res := &ModuleDumpResult{Where: "kernel"}
	x := modcmp.Module{Name: k.Name, Path: k.Path, Base: k.Base, Size: k.Size, Error: k.Note}
	var disk []byte
	if k.FileSize > 0 {
		if disk, _, err = g.ReadFile(ctx, tmp, 0, maxKernelModule); err != nil {
			return nil, err
		}
	} else if vm.Kernel != "" { // built by qfa and loaded from anywhere
		s := &symbolizer{m: m, kernel: vm.Kernel}
		s.findKOs()
		if ko := s.kos[k.Name]; ko != "" {
			if disk, err = os.ReadFile(ko); err != nil {
				return nil, err
			}
			x.Path, x.Error = "module build "+filepath.Base(filepath.Dir(ko)), ""
		}
	}
	if len(disk) == 0 && x.Error == "" {
		x.Error = "its file is not in /lib/modules: give it with file"
	}
	cr3, err := m.kernelCR3(ctx, vm, k.Base)
	if err != nil {
		return nil, err
	}
	ko := &modcmp.KO{File: disk, Sections: k.Sections}
	var readErr error
	ko.Read = func(addr uint64, n int) ([]byte, func(i int) bool) {
		b, there, err := m.readKernel(ctx, vm, cr3, addr, n, nil)
		if err != nil {
			readErr = err
			return make([]byte, n), func(int) bool { return false }
		}
		return b, there
	}
	if len(disk) > 0 {
		if id := ko.BuildID(); id != "" && k.BuildID != "" && id != k.BuildID {
			x.Error, disk = "the file on disk is another build than the one in memory", nil
		}
	}
	if len(disk) > 0 {
		if err := names.load(ctx); err != nil {
			res.Notes = append(res.Notes, "calls of kernel functions are not compared: "+err.Error())
		}
		byName := map[string]uint64{}
		for _, s := range names.syms {
			n, _, _ := strings.Cut(s.name, " ")
			if a, dup := byName[n]; dup && a != s.addr {
				byName[n] = 0 // static functions that share a name
			} else if !dup {
				byName[n] = s.addr
			}
		}
		ko.Symbol = func(n string) uint64 { return byName[n] }
		if x.Report, err = ko.Compare(); err != nil {
			x.Error = err.Error()
		} else {
			m.nameKernelTargets(ctx, vm, x.Report)
		}
	}
	if readErr != nil {
		return nil, readErr
	}
	res.Modules = []ModuleCheck{moduleCheck(x)}
	if o.NoDump {
		return res, nil
	}
	a := Artifact{Kind: "module", Name: artifactName(k.Name + ".ko"), Source: k.Name + " in the kernel's memory", Note: o.Note}
	var b []byte
	if len(disk) > 0 {
		b, err = ko.Dump()
	}
	if len(disk) == 0 || err != nil {
		a.Name = artifactName(k.Name + ".bin")
		var there func(int) bool
		if b, there, err = m.readKernel(ctx, vm, cr3, k.Base, int(min(k.Size, maxKernelModule)), nil); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc([]int{0, len(b) - 1}, there) {
			res.Notes = append(res.Notes, "parts of the module's memory are not mapped at its base: they are zeros")
		}
		res.Notes = append(res.Notes, fmt.Sprintf("the dump is the memory from %#x on, for want of a file to put it into", k.Base))
	}
	if readErr != nil {
		return nil, readErr
	}
	got, err := m.saveBytes(vm, a, b)
	if err != nil {
		return nil, err
	}
	res.Artifacts = []Artifact{*got}
	return res, nil
}
