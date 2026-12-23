package vmm

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"qfa/internal/pdb"
	"qfa/internal/procstack"
)

// proc_stacks: the stacks of every thread of a guest process, in user space
// and in the kernel. qfa's helper takes them in the guest; symbols of
// Windows modules and source lines of qfa kernels are added here. A second
// sample tells which threads ran meanwhile.

// ProcStacksOptions names the process.
type ProcStacksOptions struct {
	PID          int
	Name         string
	Interval     time.Duration // to the second sample; 0: only one
	Frames       int
	ModuleBuilds []string
}

// StackGroup is the threads that have the same stack.
type StackGroup struct {
	Threads  []int    `json:"threads"`
	Names    []string `json:"names,omitempty"`
	State    string   `json:"state"`
	Wait     string   `json:"wait,omitempty"`      // what they wait in or for
	WaitsFor int      `json:"waits_for,omitempty"` // the thread that has the lock, or that is joined
	Ran      *bool    `json:"ran,omitempty"`       // between the samples
	Kernel   []string `json:"kernel,omitempty"`    // innermost first
	User     []string `json:"user,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// ProcStacks is a process's threads, as of the last sample.
type ProcStacks struct {
	PID       int          `json:"pid"`
	Name      string       `json:"name"`
	Threads   int          `json:"threads"`
	Deadlocks [][]int      `json:"deadlocks,omitempty"` // threads that wait for each other in a circle
	Stacks    []StackGroup `json:"stacks"`
	Notes     []string     `json:"notes,omitempty"`
}

// ProcStacks takes the stacks of a guest process's threads.
func (m *Manager) ProcStacks(ctx context.Context, id string, o ProcStacksOptions) (*ProcStacks, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if (o.PID > 0) == (o.Name != "") || o.PID < 0 {
		return nil, errors.New("give pid or name")
	}
	if o.Frames <= 0 {
		o.Frames = 64
	}
	o.Frames = min(o.Frames, 512)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	s, err := takeStacks(ctx, vm, helper, o.PID, o.Name, o.Frames)
	if err != nil {
		return nil, err
	}
	var before *procstack.Sample
	if o.Interval > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(o.Interval):
		}
		before = s
		if s, err = takeStacks(ctx, vm, helper, before.PID, "", o.Frames); err != nil {
			return nil, fmt.Errorf("second sample: %w", err)
		}
	}
	if vm.OS == "windows" {
		if err := m.windowsKernelStacks(ctx, vm, helper, s, o.Frames); err != nil {
			s.Notes = append(s.Notes, "no kernel stacks: "+err.Error())
		}
		m.nameWindowsFrames(ctx, vm, s)
	} else {
		m.demangle(ctx, s)
		m.kernelLines(ctx, vm, s, o.ModuleBuilds)
	}
	return groupStacks(s, before), nil
}

func takeStacks(ctx context.Context, vm *VM, helper string, pid int, name string, frames int) (*procstack.Sample, error) {
	args := []string{"stacks", fmt.Sprint(pid), fmt.Sprint(frames)}
	if name != "" { // the Windows agent loses empty arguments
		args = append(args, name)
	}
	r, err := vm.QGA().Exec(ctx, helper, args, nil, 12<<20)
	if err := guestOK(r, err); err != nil {
		return nil, err
	}
	var s procstack.Sample
	if err := json.Unmarshal([]byte(r.Stdout), &s); err != nil {
		return nil, fmt.Errorf("the helper's answer: %w (%d bytes; fewer frames make it shorter)", err, len(r.Stdout))
	}
	return &s, nil
}

// groupStacks puts threads with the same stack together, the largest groups
// last: what differs is what one looks for.
func groupStacks(s, before *procstack.Sample) *ProcStacks {
	res := &ProcStacks{PID: s.PID, Name: s.Name, Threads: len(s.Threads), Stacks: []StackGroup{}, Notes: s.Notes}
	runs := map[int]uint64{}
	if before != nil {
		for _, t := range before.Threads {
			runs[t.TID] = t.After
		}
	}
	waits := map[int]int{}
	index := map[string]int{}
	for _, t := range s.Threads {
		g := StackGroup{State: t.State, Wait: t.Wait, WaitsFor: t.Owner, Note: t.Note}
		if t.Owner != 0 {
			waits[t.TID] = t.Owner
		}
		if before != nil {
			was, known := runs[t.TID]
			ran := !known || was != t.Runs || t.State == "running"
			g.Ran = &ran
		}
		for _, f := range t.Kernel {
			g.Kernel = append(g.Kernel, frameText(f))
		}
		for _, f := range t.User {
			g.User = append(g.User, frameText(f))
		}
		key, _ := json.Marshal(g)
		i, ok := index[string(key)]
		if !ok {
			i = len(res.Stacks)
			index[string(key)] = i
			res.Stacks = append(res.Stacks, g)
		}
		have := &res.Stacks[i]
		have.Threads = append(have.Threads, t.TID)
		if t.Name != "" && !slices.Contains(have.Names, t.Name) {
			have.Names = append(have.Names, t.Name)
		}
	}
	slices.SortStableFunc(res.Stacks, func(a, b StackGroup) int { return cmp.Compare(len(a.Threads), len(b.Threads)) })
	res.Deadlocks = waitCycles(waits)
	return res
}

// waitCycles finds the circles in who waits for whom.
func waitCycles(waits map[int]int) (out [][]int) {
	done := map[int]bool{}
	tids := make([]int, 0, len(waits))
	for t := range waits {
		tids = append(tids, t)
	}
	slices.Sort(tids)
	for _, t := range tids {
		var path []int
		for at := t; at != 0 && !done[at]; at = waits[at] {
			done[at] = true
			path = append(path, at)
			if i := slices.Index(path, waits[at]); i >= 0 {
				out = append(out, path[i:])
			}
		}
	}
	return out
}

func frameText(f procstack.Frame) string {
	s := f.Func + f.Offset
	switch {
	case f.Func == "" && f.Module == "":
		s = fmt.Sprintf("0x%x", f.PC)
	case f.Func == "" && f.Offset == "":
		s = fmt.Sprintf("0x%x (%s)", f.PC, f.Module)
	case f.Func == "":
		s = f.Module + f.Offset
	case f.Module != "":
		s += " (" + f.Module + ")"
	}
	if f.Line != "" {
		s += " at " + f.Line
	}
	if f.Guess {
		s += " [guessed caller]"
	}
	return s
}

// kernelLines adds source lines to the kernel frames of a qfa kernel.
func (m *Manager) kernelLines(ctx context.Context, vm *VM, s *procstack.Sample, builds []string) {
	if vm.Kernel == "" {
		return
	}
	index := map[procstack.Frame]int{}
	var frames []CrashFrame
	for _, t := range s.Threads {
		for _, f := range t.Kernel {
			if _, ok := index[f]; !ok {
				index[f] = len(frames)
				frames = append(frames, CrashFrame{Function: f.Func, Offset: f.Offset, Module: f.Module})
			}
		}
	}
	sy := &symbolizer{m: m, kernel: vm.Kernel, modBuilds: builds}
	sy.resolve(ctx, frames, make([]bool, len(frames)))
	s.Notes = append(s.Notes, sy.notes...)
	for _, t := range s.Threads {
		for i := range t.Kernel {
			t.Kernel[i].Line = frames[index[t.Kernel[i]]].Location
		}
	}
}

// demangle turns C++ and Rust names into readable ones, with c++filt.
func (m *Manager) demangle(ctx context.Context, s *procstack.Sample) {
	var names []string
	at := map[string]int{}
	each := func(fn func(f *procstack.Frame)) {
		for _, t := range s.Threads {
			for i := range t.User {
				if f := &t.User[i]; strings.HasPrefix(f.Func, "_Z") || strings.HasPrefix(f.Func, "_R") {
					fn(f)
				}
			}
		}
	}
	each(func(f *procstack.Frame) {
		if _, ok := at[f.Func]; !ok {
			at[f.Func] = len(names)
			names = append(names, f.Func)
		}
	})
	if len(names) == 0 {
		return
	}
	cmd := exec.CommandContext(ctx, "c++filt")
	// macOS's /usr/bin/c++filt opens a window without the developer tools.
	if _, err := exec.LookPath("c++filt"); err != nil || runtime.GOOS == "darwin" {
		cmd = exec.CommandContext(ctx, "docker", "run", "--rm", "-i", "--network=none", m.cfg.BuildImage, "c++filt")
	}
	cmd.Stdin = strings.NewReader(strings.Join(names, "\n") + "\n")
	out, err := cmd.Output()
	l := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if err != nil || len(l) != len(names) {
		s.Notes = append(s.Notes, "C++ names are as in the symbol table: c++filt did not run here")
		return
	}
	each(func(f *procstack.Frame) { f.Func = l[at[f.Func]] })
}

// nameWindowsFrames finds the modules of the frames and names them from the
// PDBs, which come through the symbol cache.
func (m *Manager) nameWindowsFrames(ctx context.Context, vm *VM, s *procstack.Sample) {
	var frames []*procstack.Frame
	for _, t := range s.Threads {
		for i := range t.User {
			frames = append(frames, &t.User[i])
		}
	}
	m.nameModuleFrames(ctx, vm, s.Modules, frames, &s.Notes)
}

func (m *Manager) nameModuleFrames(ctx context.Context, vm *VM, mods []procstack.Module, all []*procstack.Frame, notes *[]string) {
	of := map[int][]*procstack.Frame{}
	for _, f := range all {
		n := slices.IndexFunc(mods, func(x procstack.Module) bool { return f.PC >= x.Base && f.PC < x.Base+x.Size })
		if n < 0 {
			f.Module = "[no module]"
			continue
		}
		x := mods[n]
		f.Module = filepath.Base(strings.ReplaceAll(x.Path, `\`, "/"))
		f.Offset = fmt.Sprintf("+0x%x", f.PC-x.Base)
		of[n] = append(of[n], f)
	}
	if m.cfg.SymCache == nil {
		*notes = append(*notes, "this server has no symbol cache: no names")
		return
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 4)
	for n, frames := range of {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if err := m.nameFrames(ctx, vm, mods[n], frames); err != nil {
				mu.Lock()
				*notes = append(*notes, fmt.Sprintf("no names in %s: %v", frames[0].Module, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.Sort(*notes)
}

// guestPDB opens the PDB next to an image, if it is the image's.
func guestPDB(ctx context.Context, vm *VM, x procstack.Module) *pdb.File {
	if x.Local == "" || x.LocalSize > 256<<20 {
		return nil
	}
	f, err := pdb.Open(&guestFile{ctx: ctx, vm: vm, path: x.Local}, x.LocalSize)
	if err != nil {
		return nil
	}
	if l := strings.Split(x.PDB, "/"); f.GUID() == "" || len(l) != 3 || !strings.HasPrefix(strings.ToUpper(l[1]), f.GUID()) {
		return nil
	}
	return f
}

var decoratedRe = regexp.MustCompile(`^\?((?:[A-Za-z_]\w*@)+)@`)

// undecorate turns Visual C++'s ?Name@Class@Space@@... into
// Space::Class::Name; templates and operators stay as they are.
func undecorate(s string) string {
	mm := decoratedRe.FindStringSubmatch(s)
	if mm == nil {
		return s
	}
	l := strings.Split(strings.TrimSuffix(mm[1], "@"), "@")
	slices.Reverse(l)
	return strings.Join(l, "::")
}

func (m *Manager) nameFrames(ctx context.Context, vm *VM, x procstack.Module, frames []*procstack.Frame) error {
	if x.PDB == "" {
		return errors.New("it names no PDB")
	}
	f, done, err := m.openPDB(ctx, x.PDB)
	if err != nil {
		// A program built in the guest, or copied there with its PDB. It is
		// not put in the cache, which other VMs' users trust.
		if f = guestPDB(ctx, vm, x); f == nil {
			return err
		}
		done = func() {}
	}
	defer done()
	for _, fr := range frames {
		rva := uint32(fr.PC - x.Base)
		at := rva
		if !fr.Exact {
			at-- // the call, not where it returns to
		}
		y, ok := f.At(at)
		if !ok {
			continue
		}
		fr.Func, fr.Offset = undecorate(y.Name), fmt.Sprintf("+0x%x", rva-y.RVA)
		if file, line := f.Line(at); line > 0 {
			fr.Line = fmt.Sprintf("%s:%d", file, line)
		}
	}
	return nil
}
