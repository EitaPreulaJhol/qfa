package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"qfa/internal/procstack"
	"qfa/internal/symcache"
)

// "qfa-winhelper stacks PID LIMIT [NAME]" prints the stacks of a process's
// threads (proc_stacks): addresses and modules, which qfa-server names from
// the PDBs. Each thread is suspended while its stack is walked.

var (
	advapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procSymInit      = dbghelp.NewProc("SymInitializeW")
	procSymOptions   = dbghelp.NewProc("SymSetOptions")
	procSymCleanup   = dbghelp.NewProc("SymCleanup")
	procStackWalk    = dbghelp.NewProc("StackWalk64")
	procFuncTable    = dbghelp.NewProc("SymFunctionTableAccess64")
	procModuleBase   = dbghelp.NewProc("SymGetModuleBase64")
	procSuspend      = kernel32.NewProc("SuspendThread")
	procGetContext   = kernel32.NewProc("GetThreadContext")
	procGetContext32 = kernel32.NewProc("Wow64GetThreadContext")
	procThreadDesc   = kernel32.NewProc("GetThreadDescription") // Windows 10 1607
	procOpenChains   = advapi32.NewProc("OpenThreadWaitChainSession")
	procGetChain     = advapi32.NewProc("GetThreadWaitChain")
	procCloseChains  = advapi32.NewProc("CloseThreadWaitChainSession")
	errStacksUsage   = errors.New("usage: qfa-winhelper stacks PID LIMIT [NAME]")
	threadStates     = []string{"initialized", "ready", "running", "standby", "terminated", "waiting", "transition", "deferred ready"}
	waitReasons      = []string{"Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution", "Suspended", "UserRequest", "WrExecutive", "WrFreePage", "WrPageIn", "WrPoolAllocation", "WrDelayExecution", "WrSuspended", "WrUserRequest", "WrEventPair", "WrQueue", "WrLpcReceive", "WrLpcReply", "WrVirtualMemory", "WrPageOut", "WrRendezvous", "WrKeyedEvent", "WrTerminated", "WrProcessInSwap", "WrCpuRateControl", "WrCalloutStack", "WrKernel", "WrResource", "WrPushLock", "WrMutex", "WrQuantumEnd", "WrDispatchInt", "WrPreempted", "WrYieldExecution", "WrFastMutex", "WrGuardedMutex", "WrRundown", "WrAlertByThreadId", "WrDeferredPreempt"}
	chainObjectTypes = []string{"", "critical section", "SendMessage", "mutex", "ALPC", "COM", "thread", "process", "thread", "COM activation", "unknown object", "socket", "SMB"}
)

// systemThread is SYSTEM_THREAD_INFORMATION.
type systemThread struct {
	kernelTime, userTime, createTime int64
	waitTime                         uint32
	_                                uint32
	startAddress, pid, tid           uintptr
	priority, basePriority           int32
	switches, state, reason          uint32
	_                                uint32
}

// context is CONTEXT, which must lie on 16 bytes.
type context struct {
	_     [0x30]byte
	flags uint32
	_     [0x98 - 0x34]byte
	rsp   uint64 // 0x98
	rbp   uint64
	_     [0xf8 - 0xa8]byte
	rip   uint64 // 0xf8
	_     [0x4d0 - 0x100]byte
}

// context32 is WOW64_CONTEXT.
type context32 struct {
	flags uint32
	_     [0xb4 - 4]byte
	ebp   uint32 // 0xb4
	eip   uint32
	_     [2]uint32
	esp   uint32 // 0xc4
	_     [716 - 0xc8]byte
}

type address64 struct {
	offset  uint64
	segment uint16
	mode    uint32
}

type stackFrame64 struct {
	pc, ret, frame, stack, bstore address64
	funcTable                     uint64
	params                        [4]uint64
	far, virtual                  int32
	reserved                      [3]uint64
	kdhelp                        [128]byte // KDHELP64, 112 bytes or a little more
}

// chainNode is WAITCHAIN_NODE_INFO.
type chainNode struct {
	typ, status uint32
	data        [272]byte // the object's name, or a thread's IDs
}

func stacksMain(args []string) int {
	err := errStacksUsage
	if len(args) >= 2 {
		pid, _ := strconv.ParseUint(args[0], 10, 32)
		limit, _ := strconv.Atoi(args[1])
		var s *procstack.Sample
		if s, err = stacks(uint32(pid), strings.Join(args[2:], " "), limit); err == nil {
			err = json.NewEncoder(os.Stdout).Encode(s)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func stacks(pid uint32, name string, limit int) (*procstack.Sample, error) {
	debugErr := enableDebug()
	p, err := findProcess(pid, name)
	if err != nil {
		return nil, err
	}
	res := &procstack.Sample{PID: int(p.pid), Name: p.name}
	ts, err := systemThreads(p.pid)
	if err != nil {
		return nil, err
	}
	chains, _, _ := procOpenChains.Call(0, 0)
	if chains != 0 {
		defer procCloseChains.Call(chains)
	}
	wow := false // a 32-bit process
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, p.pid)
	if err != nil {
		res.Notes = append(res.Notes, fmt.Sprintf("no user stacks: the process cannot be opened (%v; protected? SeDebugPrivilege: %v)", err, debugErr))
	} else {
		defer windows.CloseHandle(h)
		res.Modules = processModules(p.pid)
		// Deferred, no prompts, 32-bit modules too, no public PDBs: no symbols are searched here.
		procSymOptions.Call(0x4 | 0x200 | 0x2000 | 0x80000)
		none, _ := windows.UTF16PtrFromString(`C:\qfa\none`)
		if r, _, err := procSymInit.Call(uintptr(h), uintptr(unsafe.Pointer(none)), 1); r == 0 {
			return nil, fmt.Errorf("SymInitialize: %w", err)
		}
		defer procSymCleanup.Call(uintptr(h))
		if windows.IsWow64Process(h, &wow) == nil && wow {
			res.Notes = append(res.Notes, "a 32-bit process: callers of functions without a frame pointer can be missing")
		}
	}
	tids := map[uint32]bool{}
	for _, st := range ts {
		tids[uint32(st.tid)] = true
	}
	for _, st := range ts {
		t := procstack.Thread{TID: int(st.tid), Runs: uint64(st.switches), State: fmt.Sprint("state ", st.state)}
		if int(st.state) < len(threadStates) {
			t.State = threadStates[st.state]
		}
		if st.state == 5 {
			t.Wait = fmt.Sprint("reason ", st.reason)
			if int(st.reason) < len(waitReasons) {
				t.Wait = waitReasons[st.reason]
			}
		}
		if chains != 0 {
			waitChain(chains, &t)
		}
		if h != 0 {
			t.User, t.Note = walkThread(h, wow, tids, res.Modules, &t, limit)
		}
		res.Threads = append(res.Threads, t)
	}
	nameable(res.Modules, func(m *procstack.Module) bool {
		used := func(f procstack.Frame) bool { return f.PC >= m.Base && f.PC < m.Base+m.Size }
		return slices.ContainsFunc(res.Threads, func(t procstack.Thread) bool { return slices.ContainsFunc(t.User, used) })
	})
	time.Sleep(50 * time.Millisecond) // they go back to waiting
	if ts, err = systemThreads(p.pid); err == nil {
		for _, st := range ts {
			for i := range res.Threads {
				if res.Threads[i].TID == int(st.tid) {
					res.Threads[i].After = uint64(st.switches)
				}
			}
		}
	}
	return res, nil
}

// nameable says where the PDBs of the used modules are.
func nameable(mods []procstack.Module, used func(m *procstack.Module) bool) {
	for i := range mods {
		m := &mods[i]
		if used(m) {
			if k, err := symcache.Keys(m.Path); err == nil {
				m.PDB = k.PDB
				local := filepath.Join(filepath.Dir(m.Path), filepath.Base(k.PDB))
				if st, err := os.Stat(local); err == nil && k.PDB != "" && st.Mode().IsRegular() {
					m.Local, m.LocalSize = local, st.Size()
				}
			}
		}
	}
}

func systemThreads(pid uint32) ([]systemThread, error) {
	size := uint32(1 << 20)
	for {
		b := make([]uint64, size/8) // aligned
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&b[0]), size, &need)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH && size < 1<<28 {
			size = max(size*2, need+64<<10)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("NtQuerySystemInformation: %w", err)
		}
		for at := uintptr(0); ; {
			sp := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Add(unsafe.Pointer(&b[0]), at))
			if uint32(sp.UniqueProcessID) == pid {
				first := (*systemThread)(unsafe.Add(unsafe.Pointer(sp), unsafe.Sizeof(*sp)))
				return append([]systemThread(nil), unsafe.Slice(first, sp.NumberOfThreads)...), nil
			}
			if sp.NextEntryOffset == 0 {
				return nil, fmt.Errorf("no process %d", pid)
			}
			at += uintptr(sp.NextEntryOffset)
		}
	}
}

func processModules(pid uint32) (out []procstack.Module) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	for i := 0; err == windows.ERROR_BAD_LENGTH && i < 20; i++ { // it was loading one
		snap, err = windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	}
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	e := windows.ModuleEntry32{Size: uint32(unsafe.Sizeof(windows.ModuleEntry32{}))}
	for err = windows.Module32First(snap, &e); err == nil; err = windows.Module32Next(snap, &e) {
		base := uint64(e.ModBaseAddr)
		if !slices.ContainsFunc(out, func(m procstack.Module) bool { return m.Base == base }) { // a 32-bit program is listed twice
			out = append(out, procstack.Module{Base: base, Size: uint64(e.ModBaseSize), Path: windows.UTF16ToString(e.ExePath[:])})
		}
	}
	return out
}

func walkThread(h windows.Handle, wow bool, tids map[uint32]bool, mods []procstack.Module, t *procstack.Thread, limit int) (out []procstack.Frame, note string) {
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_GET_CONTEXT|windows.THREAD_QUERY_INFORMATION, false, uint32(t.TID))
	if err != nil {
		return nil, "no stack: " + err.Error()
	}
	defer windows.CloseHandle(th)
	if procThreadDesc.Find() == nil {
		var s *uint16
		if r, _, _ := procThreadDesc.Call(uintptr(th), uintptr(unsafe.Pointer(&s))); int32(r) >= 0 && s != nil {
			t.Name = windows.UTF16PtrToString(s)
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(s)))
		}
	}
	if r, _, err := procSuspend.Call(uintptr(th)); uint32(r) == 0xffffffff {
		return nil, "no stack: " + err.Error()
	}
	defer windows.ResumeThread(th)
	const flat = 3 // AddrModeFlat
	at := func(v uint64) address64 { return address64{offset: v, mode: flat} }
	var f stackFrame64
	var ctx unsafe.Pointer
	machine := uintptr(0x8664)
	if wow {
		c := &context32{flags: 0x10007} // WOW64_CONTEXT_FULL
		if r, _, err := procGetContext32.Call(uintptr(th), uintptr(unsafe.Pointer(c))); r == 0 {
			return nil, "no stack: " + err.Error()
		}
		f.pc, f.frame, f.stack = at(uint64(c.eip)), at(uint64(c.ebp)), at(uint64(c.esp))
		ctx, machine = unsafe.Pointer(c), 0x14c
	} else {
		room := make([]byte, unsafe.Sizeof(context{})+16)
		c := (*context)(unsafe.Pointer(&room[(16-uintptr(unsafe.Pointer(&room[0]))%16)%16]))
		c.flags = 0x10000b // CONTEXT_FULL
		if r, _, err := procGetContext.Call(uintptr(th), uintptr(unsafe.Pointer(c))); r == 0 {
			return nil, "no stack: " + err.Error()
		}
		f.pc, f.frame, f.stack = at(c.rip), at(c.rbp), at(c.rsp)
		ctx = unsafe.Pointer(c)
	}
	if wow {
		out = leaveStub(h, &f, ctx, out)
	}
	pc := f.pc.offset
	first := true
	for len(out) < limit {
		r, _, _ := procStackWalk.Call(machine, uintptr(h), uintptr(th), uintptr(unsafe.Pointer(&f)), uintptr(ctx),
			0, procFuncTable.Addr(), procModuleBase.Addr(), 0)
		if r == 0 || f.pc.offset == 0 {
			return out, ""
		}
		if first && f.pc.offset != pc { // it leaves out a function without tables
			out = append(out, procstack.Frame{PC: pc, Exact: len(out) == 0})
		}
		first = false
		if wow && t.Owner == 0 && t.State == "waiting" {
			criticalSection(h, uint64(uint32(f.params[0])), f.pc.offset, tids, mods, t)
		}
		out = append(out, procstack.Frame{PC: f.pc.offset, Exact: len(out) == 0})
	}
	return out, fmt.Sprintf("the innermost %d frames", limit)
}

// leaveStub takes a 32-bit thread that is about to return, as one that waits
// in a system call is, back to its caller: that has no frame of its own, and
// StackWalk64 would miss it.
func leaveStub(h windows.Handle, f *stackFrame64, ctx unsafe.Pointer, out []procstack.Frame) []procstack.Frame {
	var code [3]byte
	var ret [4]byte
	if !readMemory(h, f.pc.offset, code[:]) || code[0] != 0xc2 && code[0] != 0xc3 || !readMemory(h, f.stack.offset, ret[:]) {
		return out
	}
	out = append(out, procstack.Frame{PC: f.pc.offset, Exact: true})
	f.stack.offset += 4
	if code[0] == 0xc2 { // ret N
		f.stack.offset += uint64(binary.LittleEndian.Uint16(code[1:]))
	}
	f.pc.offset = uint64(binary.LittleEndian.Uint32(ret[:]))
	c := (*context32)(ctx)
	c.eip, c.esp = uint32(f.pc.offset), uint32(f.stack.offset)
	return out
}

func readMemory(h windows.Handle, at uint64, b []byte) bool {
	var n uintptr
	return windows.ReadProcessMemory(h, uintptr(at), &b[0], uintptr(len(b)), &n) == nil && n == uintptr(len(b))
}

// criticalSection sees whether a frame of the 32-bit ntdll has a critical
// section as its first argument (RtlEnterCriticalSection), and who is in it:
// Windows tells that only of 64-bit ones.
func criticalSection(h windows.Handle, at, pc uint64, tids map[uint32]bool, mods []procstack.Module, t *procstack.Thread) {
	if !slices.ContainsFunc(mods, func(m procstack.Module) bool {
		return pc >= m.Base && pc < m.Base+m.Size && strings.EqualFold(filepath.Base(m.Path), "ntdll.dll")
	}) {
		return
	}
	var b [24]byte // RTL_CRITICAL_SECTION
	if at < 0x10000 || at%4 != 0 || !readMemory(h, at, b[:]) {
		return
	}
	lock, depth, owner := binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	if lock&1 == 0 && depth > 0 && depth < 1<<16 && tids[owner] {
		t.Owner = int(owner)
		t.Wait += ", critical section"
	}
}

// waitChain asks Windows what a thread waits for and who has it: critical
// sections, mutexes, window messages, ALPC, COM.
func waitChain(session uintptr, t *procstack.Thread) {
	var nodes [16]chainNode
	count, cycle := uint32(len(nodes)), int32(0)
	const outOfProc = 1 | 2 | 4
	r, _, _ := procGetChain.Call(session, 0, outOfProc, uintptr(t.TID), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&nodes[0])), uintptr(unsafe.Pointer(&cycle)))
	if r == 0 || count < 2 {
		return
	}
	ids := func(n *chainNode) (pid, tid uint32) {
		return *(*uint32)(unsafe.Pointer(&n.data[0])), *(*uint32)(unsafe.Pointer(&n.data[4]))
	}
	n := &nodes[1]
	what := fmt.Sprint("object type ", n.typ)
	if int(n.typ) < len(chainObjectTypes) {
		what = chainObjectTypes[n.typ]
	}
	if n.typ != 8 {
		if s := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&n.data[0])), 128)); s != "" {
			what += " " + s
		}
		if count > 2 {
			n = &nodes[2]
		}
	}
	if n.typ == 8 { // a thread
		pid, tid := ids(n)
		if me, _ := ids(&nodes[0]); me != pid {
			if what += fmt.Sprintf(" (process %d", pid); tid != 0 {
				what += fmt.Sprintf(", thread %d", tid)
			}
			what += ")"
		} else {
			t.Owner = int(tid)
		}
	}
	t.Wait = strings.TrimSpace(t.Wait + ", " + what)
}
