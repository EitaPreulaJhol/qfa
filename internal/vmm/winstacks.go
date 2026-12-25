package vmm

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"qfa/internal/modcmp"
	"qfa/internal/pdb"
	"qfa/internal/procstack"
	"qfa/internal/symcache"
)

// The kernel stacks of a Windows process's threads, read from outside the
// guest while it runs: the thread objects by the layouts in nt's PDB, the
// stacks by the drivers' function tables. A thread that is not running has
// its registers on its stack, where the scheduler left them.

const (
	maxKernelStack = 128 << 10 // the largest is 72 KiB
	threadRunning  = 2

	// KSWITCH_FRAME, on top of the stack of a thread that does not run. It is
	// not in nt's public PDB.
	switchBP    = 0x30
	switchIP    = 0x38
	switchFrame = 0x40
)

var errRunning = errors.New("it is running")

// kernelMemory reads a guest's kernel memory by the page tables at cr3.
// Tables and what cached reads are kept, so it is for one look only.
type kernelMemory struct {
	m      *Manager
	ctx    context.Context
	vm     *VM
	ram    []memRange
	cr3    uint64
	tables map[uint64][]byte // by physical address
	pages  map[uint64][]byte // by virtual address
}

func (k *kernelMemory) phys(pa uint64, n int) ([]byte, error) {
	if err := k.ctx.Err(); err != nil {
		return nil, err
	}
	if in := inRAM([]memRange{{0, pa, uint64(n)}}, k.ram); len(in) != 1 || in[0].size != uint64(n) {
		return nil, procstack.ErrMemory
	}
	return k.m.readPhys(k.ctx, k.vm, pa, n)
}

// translate finds where the page of va is.
func (k *kernelMemory) translate(va uint64) (uint64, error) {
	w, err := walk(k.cr3, va, 4, func(pa uint64) (uint64, error) {
		t, ok := k.tables[pa&^0xfff]
		if !ok {
			var err error
			if t, err = k.phys(pa&^0xfff, 4096); err != nil {
				return 0, err
			}
			k.tables[pa&^0xfff] = t
		}
		return binary.LittleEndian.Uint64(t[pa&0xfff:]), nil
	})
	if err != nil {
		return 0, err
	}
	if w.PA == "" {
		if pa, ok := transition(w); ok {
			return pa | va&0xfff, nil
		}
		return 0, procstack.ErrMemory
	}
	return strconv.ParseUint(strings.TrimPrefix(w.PA, "0x"), 16, 64)
}

// transition finds a page that Windows took out of the page tables but still
// has in memory, as the stacks of threads that wait for long: bit 11 of its
// PTE is set, and bit 10 (a prototype) is not. Where Windows inverts address
// bits against L1TF, the address is outside of RAM, and phys refuses it.
func transition(w *PageWalk) (uint64, bool) {
	if len(w.Steps) != 4 {
		return 0, false
	}
	e, err := strconv.ParseUint(strings.TrimPrefix(w.Steps[3].Entry, "0x"), 16, 64)
	return e & pteAddrMask, err == nil && e&(1<<11|1<<10|ptePresent) == 1<<11
}

// fresh reads memory as it is now, in as few pieces as it lies in.
func (k *kernelMemory) fresh(va uint64, b []byte) error {
	for len(b) > 0 {
		pa, err := k.translate(va)
		if err != nil {
			return err
		}
		n := min(uint64(len(b)), 4096-va&0xfff)
		for n < uint64(len(b)) {
			next, err := k.translate(va + n)
			if err != nil || next != pa+n {
				break
			}
			n = min(uint64(len(b)), n+4096)
		}
		p, err := k.phys(pa, int(n))
		if err != nil {
			return err
		}
		copy(b, p)
		va, b = va+n, b[n:]
	}
	return nil
}

// cached reads memory that does not change.
func (k *kernelMemory) cached(va uint64, b []byte) error {
	for len(b) > 0 {
		at := va &^ 0xfff
		p, ok := k.pages[at]
		if !ok {
			p = make([]byte, 4096)
			if err := k.fresh(at, p); err != nil {
				return err
			}
			k.pages[at] = p
		}
		n := copy(b, p[va-at:])
		va, b = va+uint64(n), b[n:]
	}
	return nil
}

func (k *kernelMemory) u64(va uint64) (uint64, error) {
	var b [8]byte
	err := k.fresh(va, b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

// kernelModule is a module of the helper's list.
type kernelModule struct {
	procstack.Module
	table procstack.Table
	debug [2]uint32 // the debug directory
	known bool      // table, debug and Size are
}

func kernelModules(list string) (out []*kernelModule) {
	for l := range strings.Lines(list) {
		b, p, ok := strings.Cut(strings.TrimSpace(l), "\t")
		if base, err := strconv.ParseUint(b, 16, 64); ok && err == nil && base != 0 {
			out = append(out, &kernelModule{Module: procstack.Module{Base: base, Path: p}})
		}
	}
	slices.SortFunc(out, func(a, b *kernelModule) int { return cmp.Compare(a.Base, b.Base) })
	return out
}

// moduleAt finds the module that has pc.
func (k *kernelMemory) moduleAt(mods []*kernelModule, pc uint64) *kernelModule {
	i, exact := slices.BinarySearchFunc(mods, pc, func(m *kernelModule, pc uint64) int { return cmp.Compare(m.Base, pc) })
	if !exact {
		i--
	}
	if i < 0 {
		return nil
	}
	x := mods[i]
	if !x.known {
		x.known = true
		h := make([]byte, 4096)
		if k.cached(x.Base, h) == nil {
			if p, err := modcmp.ParsePE(h); err == nil {
				rva, n := p.Dir(3)
				x.debug[0], x.debug[1] = p.Dir(6)
				x.Size, x.table = uint64(p.Size), procstack.Table{Base: x.Base, RVA: rva, Length: n}
			}
		}
	}
	if pc >= x.Base+x.Size {
		return nil
	}
	return x
}

// pdbOf is the key of a module's PDB, from the module's memory.
func (k *kernelMemory) pdbOf(x *kernelModule) (string, error) {
	return symcache.MappedPDB(x.debug[0], x.debug[1], func(rva uint32, b []byte) error { return k.cached(x.Base+uint64(rva), b) })
}

// windowsKernelStacks adds the kernel stacks to a sample's threads.
func (m *Manager) windowsKernelStacks(ctx context.Context, vm *VM, helper string, s *procstack.Sample, limit int) error {
	if m.cfg.SymCache == nil {
		return errors.New("this server has no symbol cache")
	}
	r, err := vm.QGA().Exec(ctx, helper, []string{"modules"}, nil, 1<<20)
	if err := guestOK(r, err); err != nil {
		return err
	}
	mods := kernelModules(r.Stdout)
	base, _ := findModule(r.Stdout, "ntoskrnl.exe")
	if base == 0 {
		return errors.New("the guest hides kernel addresses")
	}
	k := &kernelMemory{m: m, ctx: ctx, vm: vm, tables: map[uint64][]byte{}, pages: map[uint64][]byte{}}
	if k.ram, err = vm.ramRanges(ctx); err != nil {
		return err
	}
	if k.cr3, err = m.kernelCR3(ctx, vm, base); err != nil {
		return err
	}
	nt := k.moduleAt(mods, base)
	if nt == nil {
		return errors.New("nt's header is not in memory")
	}
	key, err := k.pdbOf(nt)
	if err != nil {
		return err
	}
	f, done, err := m.openPDB(ctx, key)
	if err != nil {
		return err
	}
	defer done()
	w, err := newWinKernel(f)
	if err != nil {
		return err
	}
	threads, cr3, err := w.threads(k, base+uint64(w.processes), uint64(s.PID))
	if err != nil {
		return err
	}
	w.nt = func(pc uint64) bool { x := k.moduleAt(mods, pc); return x != nil && x.Base == base }
	k.cr3 = cr3 // it has its session's drivers, too: win32k
	clear(k.tables)
	clear(k.pages)
	seh := &procstack.SEH{Table: func(pc uint64) (procstack.Table, bool) {
		x := k.moduleAt(mods, pc)
		if x == nil {
			return procstack.Table{}, false
		}
		return x.table, true
	}}
	var frames []*procstack.Frame
	for i := range s.Threads {
		t := &s.Threads[i]
		note := "it ended meanwhile"
		if at, ok := threads[uint64(t.TID)]; ok {
			var passes uint32
			t.Kernel, passes, err = w.stack(k, seh, at, limit)
			switch note = ""; {
			case err != nil && (!errors.Is(err, errRunning) || t.State != "running"):
				note = err.Error()
			case err == nil && len(t.User) > 0 && uint64(passes) != t.After:
				note = "taken a moment after the user stack, the thread ran in between"
			}
		}
		if note != "" {
			t.Note = strings.TrimPrefix(t.Note+"; kernel stack: "+note, "; ")
		}
		for j := range t.Kernel {
			frames = append(frames, &t.Kernel[j])
		}
	}
	var used []procstack.Module
	for _, x := range mods {
		if !slices.ContainsFunc(frames, func(f *procstack.Frame) bool { return f.PC >= x.Base && f.PC < x.Base+x.Size }) {
			continue
		}
		x.PDB, _ = k.pdbOf(x) // "": its frames say so
		used = append(used, x.Module)
	}
	m.nameModuleFrames(ctx, vm, used, frames, &s.Notes)
	return ctx.Err()
}

// winKernel is where things are in one build of nt.
type winKernel struct {
	processes                                      uint32 // PsActiveProcessHead's RVA
	pid, links, threadList, cr3                    uint64 // in _EPROCESS
	tid, threadLinks, state, sp, stackBase, passes uint64 // in _ETHREAD
	nt                                             func(pc uint64) bool
}

func newWinKernel(f *pdb.File) (*winKernel, error) {
	w := &winKernel{}
	head, _ := f.Find("PsActiveProcessHead", 1)
	if len(head) == 0 {
		return nil, errors.New("nt's PDB has no PsActiveProcessHead")
	}
	w.processes = head[0].RVA
	types, err := f.Structs("_EPROCESS", "_KPROCESS", "_ETHREAD", "_KTHREAD", "_CLIENT_ID")
	if err != nil {
		return nil, err
	}
	get := func(name, field string) uint64 {
		v, ok := types[name].Fields[field]
		if !ok && err == nil {
			err = fmt.Errorf("nt's %s has no %s", name, field)
		}
		return uint64(v)
	}
	w.pid, w.links, w.threadList = get("_EPROCESS", "UniqueProcessId"), get("_EPROCESS", "ActiveProcessLinks"), get("_EPROCESS", "ThreadListHead")
	w.cr3 = get("_EPROCESS", "Pcb") + get("_KPROCESS", "DirectoryTableBase")
	w.tid, w.threadLinks = get("_ETHREAD", "Cid")+get("_CLIENT_ID", "UniqueThread"), get("_ETHREAD", "ThreadListEntry")
	tcb := get("_ETHREAD", "Tcb")
	w.state, w.sp, w.stackBase, w.passes = tcb+get("_KTHREAD", "State"), tcb+get("_KTHREAD", "KernelStack"), tcb+get("_KTHREAD", "StackBase"), tcb+get("_KTHREAD", "ContextSwitches")
	return w, err
}

// list follows a LIST_ENTRY. It can change underneath, so it may miss some.
func list(k *kernelMemory, head uint64, fn func(entry uint64) (bool, error)) error {
	at := head
	for range 100000 {
		next, err := k.u64(at)
		if err != nil {
			return err
		}
		if next == head || next < 1<<63 {
			return nil
		}
		at = next
		if stop, err := fn(at); stop || err != nil {
			return err
		}
	}
	return errors.New("a kernel list does not end")
}

// threads finds a process's thread objects by their IDs, and its page tables.
func (w *winKernel) threads(k *kernelMemory, head, pid uint64) (map[uint64]uint64, uint64, error) {
	process, cr3 := uint64(0), uint64(0)
	err := list(k, head, func(e uint64) (bool, error) {
		id, err := k.u64(e - w.links + w.pid)
		if id == pid {
			process = e - w.links
		}
		return id == pid, err
	})
	if err == nil && process == 0 {
		err = errors.New("the process ended meanwhile")
	}
	if err != nil {
		return nil, 0, err
	}
	if cr3, err = k.u64(process + w.cr3); err != nil {
		return nil, 0, err
	}
	out := map[uint64]uint64{}
	err = list(k, process+w.threadList, func(e uint64) (bool, error) {
		id, err := k.u64(e - w.threadLinks + w.tid)
		out[id] = e - w.threadLinks
		return false, err
	})
	return out, cr3, err
}

type threadState struct {
	state     byte
	passes    uint32
	sp, stack uint64
}

func (w *winKernel) thread(k *kernelMemory, at uint64) (t threadState, err error) {
	b := make([]byte, max(w.state, w.sp, w.stackBase, w.passes)+8)
	err = k.fresh(at, b)
	le := binary.LittleEndian
	return threadState{b[w.state], le.Uint32(b[w.passes:]), le.Uint64(b[w.sp:]), le.Uint64(b[w.stackBase:])}, err
}

// stack walks the kernel stack of the thread at. The guest runs meanwhile:
// it copies the stack, and tries again if the thread ran.
func (w *winKernel) stack(k *kernelMemory, seh *procstack.SEH, at uint64, limit int) ([]procstack.Frame, uint32, error) {
	running := false
	for try := range 5 {
		if try > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		t, err := w.thread(k, at)
		if err != nil {
			return nil, 0, err
		}
		if running = t.state == threadRunning; running {
			continue
		}
		if t.sp < 1<<63 || t.stack <= t.sp || t.stack-t.sp > maxKernelStack || t.stack-t.sp < switchFrame {
			return nil, 0, errors.New("none")
		}
		b := make([]byte, t.stack-t.sp)
		if err := k.fresh(t.sp, b); err != nil {
			clear(k.tables)
			return nil, 0, err
		}
		if now, err := w.thread(k, at); err != nil || now != t {
			continue
		}
		seh.Read = func(addr uint64, p []byte) error {
			if addr >= t.sp && addr < t.stack && uint64(len(p)) <= t.stack-addr {
				copy(p, b[addr-t.sp:])
				return nil
			}
			return k.cached(addr, p)
		}
		le := binary.LittleEndian
		r := procstack.SEHRegs{RIP: le.Uint64(b[switchIP:])}
		r.GP[4], r.GP[5] = t.sp+switchFrame, le.Uint64(b[switchBP:])
		if !w.nt(r.RIP) {
			return nil, 0, errors.New("the scheduler's frame is not where it was expected")
		}
		f, err := seh.Walk(r, false, limit)
		return f, t.passes, err
	}
	if running {
		return nil, 0, errRunning
	}
	return nil, 0, errors.New("it runs all the time")
}
