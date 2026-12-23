package main

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"qfa/internal/procstack"
)

// "qfa-linhelper stacks PID LIMIT [NAME]" prints the stacks of a process's
// threads (proc_stacks). What the kernel shows in /proc is read first: a
// stopped thread's kernel stack is that of its stop. Then every thread is
// stopped while its user stack is walked; the names are looked up after.

const (
	maxStackThreads = 4096
	// settleTime is what threads get to go back to waiting.
	settleTime = 50 * time.Millisecond
)

func stacksMain(pidArg, limitArg, name string) error {
	pid, _ := strconv.Atoi(pidArg)
	limit, _ := strconv.Atoi(limitArg)
	if limit <= 0 {
		return errors.New("usage: qfa-linhelper stacks PID LIMIT [NAME]")
	}
	if name != "" {
		p, err := findProcess(name)
		if err != nil {
			return err
		}
		pid = p
	}
	s, err := stacks(pid, limit)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(s)
}

type stackThread struct {
	procstack.Thread
	sys    []uint64 // the system call it is in: number, arguments, SP, PC
	seized bool
	held   *thread
}

func stacks(pid, limit int) (*procstack.Sample, error) {
	runtime.LockOSThread() // a tracer is a thread
	res := &procstack.Sample{PID: pid, Name: comm(pid)}
	tids := tasks(pid)
	if len(tids) == 0 {
		return nil, fmt.Errorf("no process %d", pid)
	}
	if len(tids) > maxStackThreads {
		res.Notes = append(res.Notes, fmt.Sprintf("the first %d of %d threads", maxStackThreads, len(tids)))
		tids = tids[:maxStackThreads]
	}
	p := &proc{pid: pid, arch: procstack.AMD64, pages: map[uint64][]byte{}}
	if exe, err := elf.Open(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		if exe.Machine == elf.EM_386 {
			p.arch = procstack.I386
		}
		exe.Close()
	}
	mb, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	p.maps = parseSmaps(mb) // none: a kernel thread or a zombie
	var ts []*stackThread
	noKernel := false
	for _, tid := range tids {
		t := &stackThread{Thread: procstack.Thread{TID: tid}}
		dir := fmt.Sprintf("/proc/%d/task/%d/", pid, tid)
		st, err := os.ReadFile(dir + "status")
		if err != nil {
			continue // it ended
		}
		t.status(st)
		if b, err := os.ReadFile(dir + "stack"); err == nil {
			t.Kernel = kernelStack(string(b), limit)
		} else if !errors.Is(err, unix.ESRCH) {
			noKernel = true
		}
		if b, err := os.ReadFile(dir + "syscall"); err == nil && len(p.maps) > 0 {
			t.sys = parseSyscall(string(b))
			if p.arch == procstack.I386 && len(t.sys) == 9 {
				n, ok := calls386[t.sys[0]]
				if !ok {
					n = 1<<32 | t.sys[0]
				}
				t.sys[0] = n
			}
			t.Wait = p.waitsIn(t.sys)
		}
		ts = append(ts, t)
	}
	if noKernel {
		res.Notes = append(res.Notes, "no kernel stacks: this kernel does not show them in /proc (CONFIG_STACKTRACE, lockdown)")
	}
	var stopped time.Time
	if len(p.maps) > 0 {
		var err error
		if p.mem, err = os.Open(fmt.Sprintf("/proc/%d/mem", pid)); err != nil {
			return nil, err
		}
		defer p.mem.Close()
		if note := p.walk(ts, limit); note != "" {
			res.Notes = append(res.Notes, note)
		}
		stopped = time.Now()
	}
	sy := &symbols{p: p, mods: map[string]*module{}, lines: map[uint64]string{}}
	for _, t := range ts {
		for i := range t.User {
			sy.resolve(&t.User[i])
		}
	}
	time.Sleep(settleTime - time.Since(stopped))
	for _, t := range ts {
		if st, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/status", pid, t.TID)); err == nil {
			t.After = switches(st)
		}
		res.Threads = append(res.Threads, t.Thread)
	}
	return res, nil
}

func tasks(pid int) (tids []int) {
	ents, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	for _, e := range ents {
		if tid, err := strconv.Atoi(e.Name()); err == nil {
			tids = append(tids, tid)
		}
	}
	slices.Sort(tids)
	return tids
}

func (t *stackThread) status(b []byte) {
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			t.Name = v
		case "State":
			t.State = v
			if _, s, ok := strings.Cut(v, "("); ok {
				t.State = strings.TrimSuffix(s, ")")
			}
		}
	}
	t.Runs = switches(b)
}

// switches counts a thread's context switches in its status.
func switches(b []byte) (n uint64) {
	for l := range strings.Lines(string(b)) {
		if k, v, _ := strings.Cut(l, ":"); strings.HasSuffix(k, "voluntary_ctxt_switches") {
			x, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			n += x
		}
	}
	return n
}

// kernelStack reads /proc/PID/stack: "[<0>] futex_wait+0x12/0x90 [module]".
func kernelStack(s string, limit int) (out []procstack.Frame) {
	for l := range strings.Lines(s) {
		f := strings.Fields(l)
		if len(f) < 2 || len(out) == limit {
			continue
		}
		fr := procstack.Frame{Func: f[1]}
		if fn, off, ok := strings.Cut(f[1], "+"); ok {
			fr.Func, fr.Offset = fn, "+"+off
		}
		if len(f) > 2 {
			fr.Module = strings.Trim(f[2], "[]")
		}
		if strings.HasPrefix(fr.Func, "0xffffffff") {
			continue // the end marker of old kernels
		}
		out = append(out, fr)
	}
	return out
}

func parseSyscall(s string) (v []uint64) {
	f := strings.Fields(s)
	if len(f) != 9 { // "running", or "-1 SP PC" outside of a system call
		if len(f) == 3 && f[0] == "-1" {
			sp, _ := strconv.ParseUint(f[1], 0, 64)
			pc, _ := strconv.ParseUint(f[2], 0, 64)
			return []uint64{^uint64(0), 0, 0, 0, 0, 0, 0, sp, pc}
		}
		return nil
	}
	for _, x := range f {
		n, err := strconv.ParseUint(x, 0, 64)
		if err != nil {
			return nil
		}
		v = append(v, n)
	}
	return v
}

// The system calls threads wait in; fd: the first argument is a file.
var waitCalls = map[uint64]struct {
	name string
	fd   bool
}{
	0: {"read", true}, 1: {"write", true}, 7: {"poll", false}, 16: {"ioctl", true}, 17: {"pread64", true}, 18: {"pwrite64", true},
	19: {"readv", true}, 20: {"writev", true}, 23: {"select", false}, 34: {"pause", false}, 35: {"nanosleep", false},
	40: {"sendfile", true}, 42: {"connect", true}, 43: {"accept", true}, 44: {"sendto", true}, 45: {"recvfrom", true},
	46: {"sendmsg", true}, 47: {"recvmsg", true}, 61: {"wait4", false}, 65: {"semop", false}, 70: {"msgrcv", false},
	72: {"fcntl", true}, 73: {"flock", true}, 74: {"fsync", true}, 75: {"fdatasync", true}, 128: {"rt_sigtimedwait", false},
	130: {"rt_sigsuspend", false}, 202: {"futex", false}, 208: {"io_getevents", false}, 219: {"restart_syscall", false},
	220: {"semtimedop", false}, 230: {"clock_nanosleep", false}, 232: {"epoll_wait", true}, 247: {"waitid", false},
	257: {"openat", false}, 270: {"pselect6", false}, 271: {"ppoll", false}, 281: {"epoll_pwait", true}, 288: {"accept4", true},
	299: {"recvmmsg", true}, 426: {"io_uring_enter", true}, 441: {"epoll_pwait2", true}, 449: {"futex_waitv", false},
}

// calls386 has the x86-64 numbers of i386's system calls in waitCalls.
var calls386 = map[uint64]uint64{
	0: 219, 3: 0, 4: 1, 29: 34, 54: 16, 55: 72, 114: 61, 118: 74, 142: 23, 143: 73, 145: 19, 146: 20, 148: 75, 162: 35, 168: 7,
	177: 128, 179: 130, 180: 17, 181: 18, 187: 40, 221: 72, 239: 40, 240: 202, 247: 208, 256: 232, 267: 230, 284: 247, 295: 257,
	308: 270, 309: 271, 319: 281, 337: 299, 362: 42, 364: 288, 369: 44, 370: 46, 371: 45, 372: 47, 407: 230, 413: 270, 414: 271,
	417: 299, 420: 220, 421: 128, 422: 202, 426: 426, 441: 441, 449: 449,
}

type proc struct {
	pid   int
	arch  *procstack.Arch
	maps  []mapping
	mem   *os.File
	pages map[uint64][]byte // nil: unreadable
	hdrs  map[uint64]uint64 // module start -> its .eh_frame_hdr
}

func (p *proc) waitsIn(sys []uint64) string {
	if len(sys) == 0 || sys[0] == ^uint64(0) {
		return ""
	}
	c, ok := waitCalls[sys[0]]
	switch {
	case sys[0]>>32 != 0:
		return fmt.Sprintf("i386 system call %d", uint32(sys[0]))
	case !ok:
		return fmt.Sprintf("system call %d", sys[0])
	case c.fd:
		fd := int32(sys[1])
		to, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", p.pid, fd))
		if to == "" {
			return fmt.Sprintf("%s(fd %d)", c.name, fd)
		}
		return fmt.Sprintf("%s(fd %d: %s)", c.name, fd, to)
	case c.name == "futex":
		return fmt.Sprintf("futex(0x%x)", sys[1])
	}
	return c.name
}

func (p *proc) find(addr uint64) int {
	i := sort.Search(len(p.maps), func(i int) bool { return p.maps[i].end > addr })
	if i == len(p.maps) || p.maps[i].start > addr {
		return -1
	}
	return i
}

// module is the mapping of the start of the file that addr is mapped from.
func (p *proc) module(addr uint64) *mapping {
	i := p.find(addr)
	if i < 0 || p.maps[i].path == "" {
		return nil
	}
	for j := i; j >= 0 && i-j < 64; j-- {
		if m := &p.maps[j]; m.path == p.maps[i].path && (m.off == 0 || m.path == "[vdso]") {
			return m
		}
	}
	return nil
}

func (p *proc) read(addr uint64, b []byte) error {
	for len(b) > 0 {
		at := addr &^ (page - 1)
		pg, ok := p.pages[at]
		if !ok {
			pg = make([]byte, page)
			if _, err := p.mem.ReadAt(pg, int64(at)); err != nil {
				pg = nil
			}
			p.pages[at] = pg
		}
		if pg == nil {
			return fmt.Errorf("0x%x cannot be read", addr)
		}
		n := copy(b, pg[addr-at:])
		b, addr = b[n:], addr+uint64(n)
	}
	return nil
}

// tables finds a module's .eh_frame_hdr by its program headers.
func (p *proc) tables(addr uint64) (uint64, bool) {
	i := p.find(addr)
	if i < 0 || p.maps[i].perms[2] != 'x' {
		return 0, false
	}
	m := p.module(addr)
	if m == nil {
		return 0, true
	}
	if h, ok := p.hdrs[m.start]; ok {
		return h, true
	}
	hdr := uint64(0)
	var eh [64]byte
	if p.read(m.start, eh[:]) == nil && string(eh[:4]) == "\x7fELF" {
		wide := eh[4] == byte(elf.ELFCLASS64)
		at, size, count := le.Uint64(eh[32:]), 56, le.Uint16(eh[56:])
		if !wide {
			at, size, count = uint64(le.Uint32(eh[28:])), 32, le.Uint16(eh[44:])
		}
		bias, based := uint64(0), false
		for n := range min(int(count), 64) {
			ph := make([]byte, size)
			if p.read(m.start+at+uint64(n*size), ph) != nil {
				break
			}
			var off, va uint64
			if wide {
				off, va = le.Uint64(ph[8:]), le.Uint64(ph[16:])
			} else {
				off, va = uint64(le.Uint32(ph[4:])), uint64(le.Uint32(ph[8:]))
			}
			switch le.Uint32(ph[:]) {
			case uint32(elf.PT_LOAD):
				if !based && off < page {
					bias, based = m.start-(va-off), true
				}
			case uint32(elf.PT_GNU_EH_FRAME):
				hdr = va
			}
		}
		if hdr != 0 {
			hdr += bias
		}
	}
	if p.hdrs == nil {
		p.hdrs = map[uint64]uint64{}
	}
	p.hdrs[m.start] = hdr
	return hdr, true
}

// walk stops the threads, walks their stacks and lets them go on. One that
// does not stop (it waits in the kernel, uninterruptibly) is walked from the
// PC and SP it entered the kernel with.
func (p *proc) walk(ts []*stackThread, limit int) (note string) {
	defer func() {
		for _, t := range ts {
			if t.held != nil {
				_ = ptrace(unix.PTRACE_DETACH, t.TID, 0, uintptr(t.held.sig))
			}
		}
		// One that stops now goes on when this process ends.
	}()
	for _, t := range ts {
		if err := ptrace(unix.PTRACE_SEIZE, t.TID, 0, 0); err != nil {
			if err != unix.ESRCH && note == "" {
				note = fmt.Sprintf("the process cannot be stopped (%v; a debugger is on it?): only threads that wait in the kernel have a user stack here", err)
			}
			continue
		}
		t.seized = ptrace(unix.PTRACE_INTERRUPT, t.TID, 0, 0) == nil
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for _, t := range ts {
		for t.seized {
			var ws unix.WaitStatus
			got, err := unix.Wait4(t.TID, &ws, unix.WALL|unix.WNOHANG, nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil || got != 0 && !ws.Stopped() {
				t.seized = false // it ended
				break
			}
			if got != 0 {
				t.held = &thread{tid: t.TID}
				if int(ws)>>16 != unix.PTRACE_EVENT_STOP {
					t.held.sig = int(ws.StopSignal())
				}
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Microsecond)
		}
	}
	u := &procstack.Unwinder{Arch: p.arch, Read: p.read, Tables: p.tables}
	for _, t := range ts {
		var r procstack.Regs
		switch {
		case t.held != nil:
			if err := t.held.registers(); err != nil {
				t.Note = "no registers: " + err.Error()
				continue
			}
			// struct user_regs_struct, by DWARF number.
			switch len(t.held.regs) / int(p.arch.Word) {
			case 27:
				for n, at := range []int{10, 12, 11, 5, 13, 14, 4, 19, 9, 8, 7, 6, 3, 2, 1, 0, 16} {
					r.Set(n, le.Uint64(t.held.regs[8*at:]))
				}
			case 17:
				for n, at := range []int{6, 1, 2, 0, 15, 5, 3, 4, 12} {
					r.Set(n, uint64(le.Uint32(t.held.regs[4*at:])))
				}
			default:
				t.Note = "no user stack: the thread runs code of another width than its program"
				continue
			}
		case len(t.sys) == 9:
			r.Set(p.arch.SP, t.sys[7])
			r.Set(p.arch.PC, t.sys[8])
			if t.seized {
				t.Note = "does not stop: it waits in the kernel, uninterruptibly"
			}
		default:
			t.Note = "no user stack: the thread could not be stopped"
			continue
		}
		var whole bool
		t.User, whole = u.Walk(r, limit)
		if !whole && len(t.User) == limit {
			t.Note = strings.TrimPrefix(t.Note+fmt.Sprintf("; the innermost %d frames", limit), "; ")
		} else if !whole {
			t.Note = strings.TrimPrefix(t.Note+"; the user stack ends early: no unwind information", "; ")
		}
		if len(t.sys) == 9 && t.sys[0] == unix.SYS_FUTEX {
			t.Owner = p.lockOwner(ts, t)
		}
	}
	return note
}

// lockOwner finds who has the pthread mutex that t waits for: glibc keeps
// the owner's TID 8 bytes after the futex, musl and PI mutexes in the futex.
func (p *proc) lockOwner(ts []*stackThread, t *stackThread) int {
	var b [12]byte
	switch t.sys[2] &^ (128 | 256) { // FUTEX_PRIVATE_FLAG, FUTEX_CLOCK_REALTIME
	case 0, 9, 6, 13: // WAIT, WAIT_BITSET, LOCK_PI, LOCK_PI2
	default:
		return 0
	}
	if p.read(t.sys[1], b[:]) != nil || le.Uint32(b[:]) == 0 {
		return 0
	}
	is := func(tid uint32) bool {
		return slices.ContainsFunc(ts, func(x *stackThread) bool { return uint32(x.TID) == tid && tid != 0 })
	}
	if w := le.Uint32(b[:]) & 0x3fffffff; is(w) {
		return int(w)
	}
	if w := le.Uint32(b[8:]); le.Uint32(b[:]) <= 2 && is(w) {
		return int(w)
	}
	return 0
}

// module is a file with symbols.
type module struct {
	name string
	bias uint64
	syms []elf.Symbol
	dw   *dwarf.Data
	cus  map[dwarf.Offset][]dwarf.LineEntry
}

type symbols struct {
	p     *proc
	mods  map[string]*module
	lines map[uint64]string
}

func (s *symbols) resolve(f *procstack.Frame) {
	pc := f.PC
	if !f.Exact {
		pc--
	}
	i := s.p.find(pc)
	if i < 0 {
		return
	}
	m := s.p.module(pc)
	if m == nil {
		if f.Module = s.p.maps[i].path; f.Module == "" {
			f.Module = "[anonymous]"
		}
		return
	}
	mod := s.load(m)
	f.Module = mod.name
	va := pc - mod.bias
	f.Offset = fmt.Sprintf("+0x%x", f.PC-mod.bias)
	n := sort.Search(len(mod.syms), func(i int) bool { return mod.syms[i].Value > va })
	if n > 0 {
		if y := mod.syms[n-1]; y.Size == 0 || va < y.Value+y.Size {
			f.Func, f.Offset = y.Name, fmt.Sprintf("+0x%x", f.PC-mod.bias-y.Value)
		}
	}
	line, ok := s.lines[pc]
	if !ok {
		line = mod.line(va)
		s.lines[pc] = line
	}
	f.Line = line
}

func (s *symbols) load(m *mapping) *module {
	key := fmt.Sprintf("%x", m.start)
	if mod := s.mods[key]; mod != nil {
		return mod
	}
	path := strings.TrimSuffix(m.path, " (deleted)")
	mod := &module{name: filepath.Base(path), bias: m.start}
	s.mods[key] = mod
	var f *elf.File
	if m.path == "[vdso]" {
		b := make([]byte, m.end-m.start)
		if _, err := s.p.mem.ReadAt(b, int64(m.start)); err == nil {
			f, _ = elf.NewFile(bytes.NewReader(b))
		}
	} else {
		// The very file that is mapped, even if it was deleted or replaced.
		var err error
		if f, err = elf.Open(fmt.Sprintf("/proc/%d/map_files/%x-%x", s.p.pid, m.start, m.end)); err != nil {
			f, _ = elf.Open(fmt.Sprintf("/proc/%d/root%s", s.p.pid, path))
		}
	}
	if f == nil {
		return mod
	}
	defer f.Close()
	for _, ph := range f.Progs {
		if ph.Type == elf.PT_LOAD && ph.Off < page {
			mod.bias = m.start - (ph.Vaddr - ph.Off)
			break
		}
	}
	files := []*elf.File{f}
	if id := buildID(f); id != "" {
		dbg := "/usr/lib/debug/.build-id/" + id[:2] + "/" + id[2:] + ".debug"
		if d, err := elf.Open(fmt.Sprintf("/proc/%d/root%s", s.p.pid, dbg)); err == nil {
			defer d.Close()
			files = append(files, d)
		}
	}
	for _, x := range files {
		for _, get := range []func() ([]elf.Symbol, error){x.Symbols, x.DynamicSymbols} {
			l, _ := get()
			for _, y := range l {
				if t := elf.ST_TYPE(y.Info); (t == elf.STT_FUNC || t == elf.STT_GNU_IFUNC) && y.Section != elf.SHN_UNDEF && y.Value != 0 {
					mod.syms = append(mod.syms, y)
				}
			}
		}
		if sec := x.Section(".debug_line"); sec != nil && sec.Type != elf.SHT_NOBITS && mod.dw == nil && debugSize(x) < 512<<20 {
			mod.dw, _ = x.DWARF()
		}
	}
	// Of the names of one address, the global one without underscores.
	rank := func(y elf.Symbol) (r int) {
		if elf.ST_BIND(y.Info) == elf.STB_LOCAL {
			r += 100
		}
		return r + len(y.Name) - len(strings.TrimLeft(y.Name, "_"))
	}
	slices.SortStableFunc(mod.syms, func(a, b elf.Symbol) int {
		if a.Value != b.Value {
			if a.Value < b.Value {
				return -1
			}
			return 1
		}
		return rank(b) - rank(a) // the last one is found
	})
	return mod
}

func debugSize(f *elf.File) (n uint64) {
	for _, s := range f.Sections {
		if strings.HasPrefix(s.Name, ".debug_") || strings.HasPrefix(s.Name, ".zdebug_") {
			n += s.Size
		}
	}
	return n
}

func buildID(f *elf.File) string {
	s := f.Section(".note.gnu.build-id")
	if s == nil {
		return ""
	}
	b, err := s.Data()
	if err != nil || len(b) < 20 || string(b[12:16]) != "GNU\x00" {
		return ""
	}
	return fmt.Sprintf("%x", b[16:])
}

func (m *module) line(va uint64) (s string) {
	if m.dw == nil {
		return ""
	}
	defer func() { // debug/dwarf on a broken file
		if recover() != nil {
			s = ""
		}
	}()
	cu, err := m.dw.Reader().SeekPC(va)
	if err != nil {
		return ""
	}
	rows, ok := m.cus[cu.Offset]
	if !ok {
		if lr, err := m.dw.LineReader(cu); err == nil && lr != nil {
			var e dwarf.LineEntry
			for lr.Next(&e) != io.EOF && len(rows) < 1<<22 {
				rows = append(rows, e)
			}
		}
		if m.cus == nil {
			m.cus = map[dwarf.Offset][]dwarf.LineEntry{}
		}
		m.cus[cu.Offset] = rows
	}
	for i := 0; i+1 < len(rows); i++ {
		if r := &rows[i]; !r.EndSequence && r.Address <= va && va < rows[i+1].Address && r.File != nil {
			return fmt.Sprintf("%s:%d", r.File.Name, r.Line)
		}
	}
	return ""
}
