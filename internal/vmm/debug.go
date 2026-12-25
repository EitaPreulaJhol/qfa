package vmm

import (
	"bufio"
	"cmp"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/debuginfo"
	"qfa/internal/events"
	"qfa/internal/gdbmi"
)

//go:embed qfa_gdb.py
var qfaGdbPy []byte

// ClassDebug is the event class for debugger stops.
const ClassDebug = "debug"

// Debugger is a gdb attached to a VM's gdbstub, or to a process in it.
type Debugger struct {
	s    *gdbmi.Session
	gone chan struct{}  // of a process: closed once its port is unplugged
	mods []*debugModule // whose PDBs gdb has

	Process     *DebuggedProcess `json:"process,omitempty"`
	KernelBuild string           `json:"kernel_build,omitempty"`
	Symbols     string           `json:"symbols,omitempty"`
	AttachedAt  time.Time        `json:"attached_at"`
}

// Frame is a stack frame.
type Frame struct {
	Level string `json:"level,omitempty"`
	Addr  string `json:"addr"`
	Func  string `json:"func,omitempty"`
	File  string `json:"file,omitempty"`
	Line  string `json:"line,omitempty"`
	From  string `json:"from,omitempty"`
}

// StopInfo describes why the target stopped.
type StopInfo struct {
	Reason   string `json:"reason,omitempty"`
	Bkpt     string `json:"breakpoint,omitempty"`
	Signal   string `json:"signal,omitempty"`
	ThreadID string `json:"cpu_thread,omitempty"`
	ExitCode string `json:"exit_code,omitempty"` // of a process, octal
	Frame    *Frame `json:"frame,omitempty"`
}

func frameFrom(v any) *Frame {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	s := func(k string) string { x, _ := m[k].(string); return x }
	f := &Frame{Level: s("level"), Addr: s("addr"), Func: s("func"), Line: s("line"), From: s("from")}
	f.File = s("fullname")
	if f.File == "" {
		f.File = s("file")
	}
	return f
}

func stopFrom(r *gdbmi.Record) *StopInfo {
	if r == nil {
		return nil
	}
	s := func(k string) string { x, _ := r.Data[k].(string); return x }
	return &StopInfo{Reason: s("reason"), Bkpt: s("bkptno"), Signal: s("signal-name"), ThreadID: s("thread-id"), ExitCode: s("exit-code"), Frame: frameFrom(r.Data["frame"])}
}

func (f *Frame) String() string {
	if f == nil {
		return ""
	}
	out := f.Addr
	if f.Func != "" {
		out = f.Func + " (" + f.Addr + ")"
	}
	if f.File != "" {
		out += " at " + filepath.Base(f.File) + ":" + f.Line
	}
	return out
}

func (vm *VM) debugger() (*Debugger, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.dbg == nil {
		return nil, fmt.Errorf("no debugger attached to VM %s (call dbg_attach)", vm.ID)
	}
	select {
	case <-vm.dbg.s.Done():
		vm.dbg = nil
		return nil, fmt.Errorf("the debugger of VM %s exited; call dbg_attach again", vm.ID)
	default:
	}
	return vm.dbg, nil
}

// Debugging reports whether a debugger is attached.
func (vm *VM) Debugging() bool {
	_, err := vm.debugger()
	return err == nil || vm.cdbSession() != nil
}

// AttachOptions configures dbg_attach.
type AttachOptions struct {
	// KernelBuild provides vmlinux and the gdb scripts. Defaults to the
	// build the VM booted; empty for distro kernels means no symbols.
	KernelBuild string
	// ModuleDirs are searched by lx-symbols for loaded modules' .ko files.
	ModuleDirs []string
	// Symbols are Windows modules whose PDBs to load.
	Symbols []ModuleSymbols

	quiet bool // no event per stop (dbg_trace)
}

// AttachResult is returned by DebugAttach.
type AttachResult struct {
	Debugger
	Modules  []DebugModule `json:"modules,omitempty"`
	Stop     *StopInfo     `json:"stop,omitempty"`
	Messages string        `json:"messages,omitempty"`
}

// DebugAttach starts gdb, loads symbols and the Linux gdb scripts, and
// connects to the VM's gdbstub. The guest stops while attached.
func (m *Manager) DebugAttach(ctx context.Context, id string, o AttachOptions) (*AttachResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if len(o.Symbols) > 0 {
		if err := checkModuleSymbols(vm, o.Symbols); err != nil {
			return nil, err
		}
		if dbg, err := vm.debugger(); err == nil && dbg.Process == nil && o.KernelBuild == "" && len(o.ModuleDirs) == 0 {
			return m.addDebugSymbols(ctx, vm, dbg, o.Symbols)
		}
	}
	if vm.Debugging() {
		return nil, fmt.Errorf("a debugger is already attached to VM %s", id)
	}
	if _, err := vm.QMP(); err != nil {
		return nil, err
	}
	var kdir string
	kernel, err := m.kernelFor(ctx, vm, o.KernelBuild, true)
	if err == nil {
		o.KernelBuild, kdir = kernel.ID, kernel.Dir
	} else if o.KernelBuild != "" || vm.Kernel != "" {
		return nil, err
	}
	noSymbols := err
	self, err := selfPath()
	if err != nil {
		return nil, err
	}
	dir := vm.RunDir()
	if kdir != "" {
		dir = kdir // lx-* scripts also search the working directory
	}
	gdb, err := findGDB()
	if err != nil {
		return nil, err
	}
	// Before gdb halts the guest, whose agent has to answer.
	mods, notes, err := m.debugModules(ctx, vm, o.Symbols)
	if err != nil {
		return nil, err
	}
	dbg, err := m.startGDB(vm, dir, gdb, o.quiet)
	if err != nil {
		return nil, err
	}
	dbg.KernelBuild = o.KernelBuild
	s := dbg.s
	fail := func(err error) (*AttachResult, error) {
		s.Close()
		return nil, err
	}
	var msgs strings.Builder
	if noSymbols != nil && vm.OS != "windows" {
		msgs.WriteString("no symbols: " + noSymbols.Error() + "\n")
	}
	run := func(cmd string, console bool) error {
		var out string
		var err error
		if console {
			out, err = s.Console(ctx, cmd)
		} else {
			_, out, err = s.Exec(ctx, cmd)
		}
		msgs.WriteString(out)
		return err
	}
	if kdir != "" {
		if err := run("add-auto-load-safe-path "+kdir, true); err != nil {
			return fail(err)
		}
		var ge *gdbmi.Error
		load, console := "-file-exec-and-symbols "+gdbmi.Quote(kernel.vmlinux()), false
		if kernel.Distro {
			load, console = fmt.Sprintf("add-symbol-file %s -o 0x%x", kernel.vmlinux(), kernel.Offset), true
			if kernel.perCPU {
				load += " -s " + debuginfo.PerCPUSection + " 0"
			}
		}
		if err := run(load, console); errors.As(err, &ge) {
			// A gdb built without ELF (MacPorts' without +multiarch): still good for registers,
			// memory and addresses.
			msgs.WriteString("warning: no symbols, this gdb cannot read the kernel's vmlinux: " + ge.Msg + "\n")
			kdir = ""
		} else if err != nil {
			return fail(err)
		}
	}
	if kdir != "" {
		dbg.Symbols = filepath.Join(kdir, "vmlinux")
		if _, err := os.Stat(filepath.Join(kdir, "vmlinux-gdb.py")); err == nil {
			if err := run("source "+filepath.Join(kdir, "vmlinux-gdb.py"), true); err != nil {
				msgs.WriteString("warning: Linux gdb scripts failed to load: " + err.Error() + "\n")
			}
		}
	}
	sock := filepath.Join(vm.RunDir(), "gdb.sock")
	if err := run("target remote | "+self+" unixpipe "+sock, true); err != nil {
		return fail(fmt.Errorf("connect to gdbstub: %w", err))
	}
	if kdir != "" && len(o.ModuleDirs) > 0 {
		// Load symbols of loaded modules now and of modules loaded later,
		// with every section mapped (lx-symbols misses .init.text).
		py := filepath.Join(vm.RunDir(), "qfa_gdb.py")
		if err := os.WriteFile(py, qfaGdbPy, 0o644); err != nil {
			return fail(err)
		}
		dirs, _ := json.Marshal(o.ModuleDirs)
		if err := run("source "+py, true); err != nil {
			return fail(err)
		}
		if err := run("python qfa_setup("+string(dirs)+")", true); err != nil {
			msgs.WriteString("warning: module symbols: " + err.Error() + "\n")
		}
	}
	for _, n := range notes {
		msgs.WriteString(n + "\n")
	}
	if err := dbg.load(ctx, mods); err != nil {
		return fail(err)
	}
	vm.mu.Lock()
	vm.dbg = dbg
	vm.mu.Unlock()
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "attached", Source: "gdb", Detail: "guest halted by debugger"})
	res := &AttachResult{Debugger: *dbg, Modules: dbg.modules(), Messages: trimMessages(msgs.String())}
	res.Stop = &StopInfo{Reason: "attached"}
	if fr, err := m.DebugFrames(ctx, id, 1); err == nil && len(fr) > 0 {
		res.Stop.Frame = &fr[0]
	}
	return res, nil
}

func selfPath() (string, error) { return os.Executable() }

// startGDB starts gdb in dir. quiet: its stops are no events.
func (m *Manager) startGDB(vm *VM, dir, gdb string, quiet bool) (*Debugger, error) {
	s, err := gdbmi.Start(dir, gdb)
	if err != nil {
		return nil, fmt.Errorf("start gdb: %w", err)
	}
	if !quiet {
		s.OnStop = func(r gdbmi.Record) {
			st := stopFrom(&r)
			vm.Events.Publish(events.Event{Class: ClassDebug, Type: "stopped", Source: "gdb",
				Detail: strings.TrimSpace(st.Reason + " " + st.Frame.String()),
				Data:   map[string]any{"reason": st.Reason, "breakpoint": st.Bkpt, "func": frameFunc(st.Frame)}})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, c := range []string{"-gdb-set mi-async on", "-gdb-set pagination off", "-gdb-set confirm off",
		"-gdb-set print pretty on", "-gdb-set width 0"} {
		if _, _, err := s.Exec(ctx, c); err != nil {
			s.Close()
			return nil, err
		}
	}
	return &Debugger{s: s, AttachedAt: time.Now().UTC(), gone: make(chan struct{})}, nil
}

func frameFunc(f *Frame) string {
	if f == nil {
		return ""
	}
	return f.Func
}

// trimMessages keeps gdb chatter short.
func trimMessages(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		s = s[:2000] + "…"
	}
	return s
}

// DebugDetach detaches gdb; the guest, or the process, resumes.
func (m *Manager) DebugDetach(ctx context.Context, id string) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	if c := vm.cdbSession(); c != nil {
		c.detach(ctx)
		vm.Events.Publish(events.Event{Class: ClassDebug, Type: "detached", Source: "cdb", Detail: "process " + c.Process.Name + " released"})
		return nil
	}
	vm.mu.Lock()
	dbg := vm.dbg
	vm.dbg = nil
	vm.mu.Unlock()
	if dbg == nil {
		return fmt.Errorf("no debugger attached to VM %s", id)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second) // a dead guest does not answer
	defer cancel()
	if dbg.s.Running() {
		_, _, _ = dbg.s.Exec(ctx, "-exec-interrupt")
		if dbg.Process != nil {
			m.interruptUser(ctx, vm, dbg)
		}
		wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _ = dbg.s.WaitStopped(wctx)
		cancel()
	}
	if dbg.Process != nil {
		// Once detached gdbserver ends, and gdb asks it one more thing (to
		// close a file), three times.
		_, _ = dbg.s.Console(ctx, "set remotetimeout 1")
	}
	_, _ = dbg.s.Console(ctx, "detach")
	dbg.s.Close()
	detail := "guest resumed"
	if dbg.Process != nil {
		detail = "process " + dbg.Process.Name + " released"
		<-dbg.gone
	}
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "detached", Source: "gdb", Detail: detail})
	return nil
}

func (vm *VM) killDebugger() {
	if c := vm.cdbSession(); c != nil {
		c.con.Close()
	}
	vm.mu.Lock()
	dbg := vm.dbg
	vm.dbg = nil
	vm.mu.Unlock()
	if dbg != nil {
		dbg.s.Close()
	}
}

// DebugResult is the outcome of a debugger command.
type DebugResult struct {
	Output  string    `json:"output,omitempty"`
	State   string    `json:"state"` // stopped | running
	Stop    *StopInfo `json:"stop,omitempty"`
	Message string    `json:"message,omitempty"`
}

// DebugCommand runs a gdb CLI command. If it resumes the guest, it waits up
// to wait for the next stop.
func (m *Manager) DebugCommand(ctx context.Context, id, cli string, wait time.Duration, maxOut int) (*DebugResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if c := vm.cdbSession(); c != nil {
		res, err := c.run(ctx, cli, wait)
		if err == nil {
			res.Output = capText(res.Output, maxOut)
		}
		return res, err
	}
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if dbg.Process == nil && noBreakpointsRe.MatchString(cli) {
		if err := vm.breakpoints(); err != nil {
			return nil, err
		}
	}
	if dbg.s.Running() && !isInterrupt(cli) {
		return nil, fmt.Errorf("the target is running; use dbg_interrupt (or dbg_continue with wait_s) first")
	}
	out, err := dbg.s.Console(ctx, cli)
	res := &DebugResult{Output: capText(out, maxOut)}
	if err != nil {
		var ge *gdbmi.Error
		if ok := asGdbErr(err, &ge); ok {
			res.Output = capText(strings.TrimSpace(out+"\n"+ge.Msg), maxOut)
			res.State = state(dbg)
			res.Message = "gdb reported an error"
			return res, nil
		}
		return nil, err
	}
	return m.settle(ctx, dbg, res, wait)
}

// findGDB finds gdb: in $PATH or where macOS package managers put it;
// MacPorts calls it ggdb. $QFA_GDB names another. It only talks to QEMU's gdb stub, so on macOS it
// needs no code signature.
func findGDB() (string, error) {
	if p := os.Getenv("QFA_GDB"); p != "" {
		return exec.LookPath(p)
	}
	for _, dir := range []string{"", "/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"} {
		for _, name := range []string{"gdb", "ggdb"} {
			if p, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
				return p, nil
			}
		}
	}
	return "", errors.New("gdb is not installed on this host (macOS: brew install gdb, or sudo port install gdb +multiarch): the debugger tools need it")
}

// noBreakpointsRe: gdb commands that step or set break- and watchpoints.
var noBreakpointsRe = regexp.MustCompile(`^\s*(s|si|step|stepi|n|ni|next|nexti|fin|finish|u|until|advance|b|br|break|tb|tbreak|hb|hbreak|thbreak|watch|rwatch|awatch)\b`)

// breakpoints refuses stepping and breakpoints on HVF: on x86 QEMU accepts
// a step there and the guest never stops again.
func (vm *VM) breakpoints() error {
	if vm.Accel != "hvf" {
		return nil
	}
	return errors.New("this VM runs on HVF, where QEMU can stop the guest and read registers and memory but not step or break: create the VM with accel=tcg (slower) to debug it")
}

func asGdbErr(err error, target **gdbmi.Error) bool {
	e, ok := err.(*gdbmi.Error)
	if ok {
		*target = e
	}
	return ok
}

func isInterrupt(cli string) bool {
	return strings.TrimSpace(cli) == "interrupt"
}

func state(d *Debugger) string {
	if d.s.Running() {
		return "running"
	}
	return "stopped"
}

// settle waits (up to wait) for a running target to stop and fills in the
// stop information.
func (m *Manager) settle(ctx context.Context, dbg *Debugger, res *DebugResult, wait time.Duration) (*DebugResult, error) {
	if dbg.s.Running() && wait > 0 {
		wctx, cancel := context.WithTimeout(ctx, wait)
		_, _ = dbg.s.WaitStopped(wctx)
		cancel()
	}
	res.State = state(dbg)
	if res.State == "stopped" {
		res.Stop = stopFrom(dbg.s.LastStop())
	} else {
		res.Message = "still running; wait with events_wait(types=[\"debug\"]) or call dbg_interrupt"
	}
	return res, nil
}

// DebugContinue resumes the guest and waits up to wait for a stop.
func (m *Manager) DebugContinue(ctx context.Context, id string, wait time.Duration) (*DebugResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if c := vm.cdbSession(); c != nil {
		return c.proceed(ctx, wait)
	}
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if !dbg.s.Running() {
		if _, _, err := dbg.s.Exec(ctx, "-exec-continue"); err != nil {
			return nil, err
		}
	}
	return m.settle(ctx, dbg, &DebugResult{}, wait)
}

// DebugInterrupt stops a running guest.
func (m *Manager) DebugInterrupt(ctx context.Context, id string) (*DebugResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if c := vm.cdbSession(); c != nil {
		return c.interrupt(ctx), nil
	}
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if dbg.s.Running() {
		if _, _, err := dbg.s.Exec(ctx, "-exec-interrupt"); err != nil {
			return nil, err
		}
		if dbg.Process != nil {
			m.interruptUser(ctx, vm, dbg)
		}
	}
	return m.settle(ctx, dbg, &DebugResult{}, 5*time.Second)
}

// Breakpoint is a gdb breakpoint.
type Breakpoint struct {
	Number  string `json:"number"`
	Type    string `json:"type,omitempty"`
	Addr    string `json:"addr,omitempty"`
	Func    string `json:"func,omitempty"`
	File    string `json:"file,omitempty"`
	Line    string `json:"line,omitempty"`
	Pending string `json:"pending,omitempty"`
	Hits    string `json:"times,omitempty"`
	Cond    string `json:"cond,omitempty"`
}

// DebugBreak inserts a breakpoint. Unknown locations become pending (e.g.
// functions of modules not loaded yet).
func (m *Manager) DebugBreak(ctx context.Context, id, location string, hw, temp bool, cond string) (*Breakpoint, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if c := vm.cdbSession(); c != nil {
		return c.breakpoint(ctx, location, hw, temp, cond)
	}
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if dbg.Process == nil {
		if err := vm.breakpoints(); err != nil {
			return nil, err
		}
	}
	if dbg.s.Running() {
		return nil, fmt.Errorf("the target is running; dbg_interrupt it first")
	}
	name := ""
	if len(dbg.mods) > 0 || moduleSymRe.MatchString(location) && vm.OS == "windows" {
		at, err := findDebugSymbol(dbg.mods, location)
		if err != nil {
			return nil, err
		}
		if at != nil {
			// By address: for a name gdb reads the function's code first,
			// which the page tables of the moment need not have.
			name, location = at.name, fmt.Sprintf("*0x%x", at.addr)
			hw = hw || at.secure
		}
	}
	cmd := "-break-insert -f"
	if hw {
		cmd += " -h"
	}
	if temp {
		cmd += " -t"
	}
	if cond != "" {
		cmd += " -c " + gdbmi.Quote(cond)
	}
	cmd += " " + gdbmi.Quote(location)
	rec, _, err := dbg.s.Exec(ctx, cmd)
	if err != nil {
		return nil, err
	}
	b := bkptFrom(rec.Data["bkpt"])
	b.Func = cmp.Or(b.Func, name)
	return b, nil
}

func bkptFrom(v any) *Breakpoint {
	m, _ := v.(map[string]any)
	s := func(k string) string { x, _ := m[k].(string); return x }
	b := &Breakpoint{Number: s("number"), Type: s("type"), Addr: s("addr"), Func: s("func"),
		Line: s("line"), Pending: s("pending"), Hits: s("times"), Cond: s("cond")}
	b.File = s("fullname")
	if b.File == "" {
		b.File = s("file")
	}
	return b
}

// DebugFrames returns up to limit frames of the current CPU's stack.
func (m *Manager) DebugFrames(ctx context.Context, id string, limit int) ([]Frame, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if c := vm.cdbSession(); c != nil {
		return c.frames(ctx, limit)
	}
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if dbg.s.Running() {
		return nil, fmt.Errorf("the target is running; dbg_interrupt it first")
	}
	rec, _, err := dbg.s.Exec(ctx, fmt.Sprintf("-stack-list-frames 0 %d", limit-1))
	if err != nil {
		return nil, err
	}
	var out []Frame
	list, _ := rec.Data["stack"].([]any)
	for _, f := range list {
		if fr := frameFrom(f); fr != nil {
			out = append(out, *fr)
		}
	}
	return m.unwindException(ctx, dbg, out), nil
}

var infoLineRe = regexp.MustCompile(`Line (\d+) of "([^"]+)"`)
var lineFuncRe = regexp.MustCompile(`at address 0x[0-9a-f]+ <([^>]+)>`)
var infoSymRe = regexp.MustCompile(`^(\S+(?: \+ \d+)?) in section`)

// unwindException replaces the "??" frames gdb produces past a kernel
// exception entry (asm_exc_*, which has no DWARF CFI) with the interrupted
// context, read from the pt_regs the exception handlers receive.
func (m *Manager) unwindException(ctx context.Context, dbg *Debugger, frames []Frame) []Frame {
	cut := -1
	for i, f := range frames {
		if strings.HasPrefix(f.Func, "asm_exc_") || strings.HasPrefix(f.Func, "asm_sysvec_") || strings.HasPrefix(f.Func, "asm_common_interrupt") {
			cut = i
			break
		}
	}
	// The entry stubs have no CFI, so whatever gdb shows past them is
	// garbage: "??", or a data symbol such as fixed_percpu_data (6.12).
	if cut < 0 || cut+1 >= len(frames) || frames[cut+1].File != "" {
		return frames
	}
	defer func() { _, _, _ = dbg.s.Exec(ctx, "-stack-select-frame 0") }()
	var ip string
	for i := cut; i >= 0 && ip == ""; i-- {
		if _, _, err := dbg.s.Exec(ctx, fmt.Sprintf("-stack-select-frame %d", i)); err != nil {
			continue
		}
		rec, _, err := dbg.s.Exec(ctx, "-data-evaluate-expression \"(unsigned long)regs->ip\"")
		if err != nil {
			continue
		}
		if v, _ := rec.Data["value"].(string); v != "" && v != "0" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err == nil {
				ip = fmt.Sprintf("0x%x", n)
			}
		}
	}
	if ip == "" {
		return frames
	}
	f := Frame{Level: "interrupted", Addr: ip}
	if out, err := dbg.s.Console(ctx, "info symbol "+ip); err == nil {
		if mm := infoSymRe.FindStringSubmatch(strings.TrimSpace(out)); mm != nil {
			f.Func = strings.ReplaceAll(mm[1], " + ", "+")
		}
	}
	if out, err := dbg.s.Console(ctx, "info line *"+ip); err == nil {
		if mm := infoLineRe.FindStringSubmatch(out); mm != nil {
			f.Line, f.File = mm[1], mm[2]
		}
		// "info line" names the function as the debug info does
		// (qfa_hello_init), "info symbol" may pick an alias (init_module).
		if mm := lineFuncRe.FindStringSubmatch(out); mm != nil {
			f.Func = mm[1]
		}
	}
	f.From = "pt_regs saved by " + frames[cut].Func + " (frames below the exception entry are not unwound)"
	return append(frames[:cut+1], f)
}

// DebugRegisters returns register values (hex) for the selected CPU.
func (m *Manager) DebugRegisters(ctx context.Context, id string, only []string) (map[string]string, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if c := vm.cdbSession(); c != nil {
		return c.registers(ctx, only)
	}
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if dbg.s.Running() {
		return nil, fmt.Errorf("the target is running; dbg_interrupt it first")
	}
	names, _, err := dbg.s.Exec(ctx, "-data-list-register-names")
	if err != nil {
		return nil, err
	}
	vals, _, err := dbg.s.Exec(ctx, "-data-list-register-values --skip-unavailable x")
	if err != nil {
		return nil, err
	}
	nl, _ := names.Data["register-names"].([]any)
	want := map[string]bool{}
	for _, n := range only {
		want[strings.ToLower(n)] = true
	}
	out := map[string]string{}
	vl, _ := vals.Data["register-values"].([]any)
	for _, v := range vl {
		rv, _ := v.(map[string]any)
		ns, _ := rv["number"].(string)
		n, err := strconv.Atoi(ns)
		if err != nil || n >= len(nl) {
			continue
		}
		name, _ := nl[n].(string)
		if name == "" || (len(want) > 0 && !want[name]) {
			continue
		}
		// Skip the vector register soup unless asked for explicitly.
		if len(want) == 0 && (strings.HasPrefix(name, "xmm") || strings.HasPrefix(name, "ymm") ||
			strings.HasPrefix(name, "zmm") || strings.HasPrefix(name, "st") || strings.HasPrefix(name, "k")) {
			continue
		}
		val, _ := rv["value"].(string)
		out[name] = val
	}
	return out, nil
}

// DebugEval evaluates a C expression in the current frame.
func (m *Manager) DebugEval(ctx context.Context, id, expr string) (string, error) {
	vm, err := m.Get(id)
	if err != nil {
		return "", err
	}
	if c := vm.cdbSession(); c != nil {
		return c.quick(ctx, "?? "+expr)
	}
	dbg, err := vm.debugger()
	if err != nil {
		return "", err
	}
	if dbg.s.Running() {
		return "", fmt.Errorf("the target is running; dbg_interrupt it first")
	}
	rec, _, err := dbg.s.Exec(ctx, "-data-evaluate-expression "+gdbmi.Quote(expr))
	if err != nil {
		return "", err
	}
	v, _ := rec.Data["value"].(string)
	return v, nil
}

func capText(s string, max int) string {
	if max > 0 && len(s) > max {
		return s[:max] + "\n…[truncated]"
	}
	return s
}

// ---------------------------------------------------------------- memory

var hexAddrRe = regexp.MustCompile(`^(0x)?[0-9a-fA-F]+$`)
var symOffRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.$]*)(\+(0x[0-9a-fA-F]+|[0-9]+))?$`)

// ResolveAddress turns "0xffff...", "symbol" or "symbol+off" into an
// address, using the System.map of the VM's kernel build for symbols.
func (m *Manager) ResolveAddress(vm *VM, s string) (uint64, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "`", "") // as kd writes them
	if hexAddrRe.MatchString(s) {
		return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
	}
	mm := symOffRe.FindStringSubmatch(s)
	if mm == nil {
		return 0, fmt.Errorf("address must be hex or symbol[+offset], got %q", s)
	}
	if vm.Kernel == "" {
		return 0, fmt.Errorf("symbols need a kernel build: this VM runs the image's own kernel; use a hex address")
	}
	f, err := os.Open(filepath.Join(m.cfg.Root, "artifacts", "kernels", vm.Kernel, "System.map"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var base uint64
	found := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 3 && fields[2] == mm[1] {
			base, err = strconv.ParseUint(fields[0], 16, 64)
			if err != nil {
				return 0, err
			}
			found = true
			break
		}
	}
	if !found {
		return 0, fmt.Errorf("symbol %q not in System.map of kernel build %s (module symbols need dbg_eval)", mm[1], vm.Kernel)
	}
	if mm[3] != "" {
		off, err := strconv.ParseUint(mm[3], 0, 64)
		if err != nil {
			return 0, err
		}
		base += off
	}
	return base, nil
}

// ReadMemory reads guest memory through QMP (works whether the guest is
// running, paused or panicked). Virtual addresses are translated with
// the page tables of the given CPU.
func (m *Manager) ReadMemory(ctx context.Context, id, addr string, length int, phys bool, cpu int) (uint64, []byte, error) {
	vm, err := m.Get(id)
	if err != nil {
		return 0, nil, err
	}
	if length <= 0 || length > 1<<20 {
		return 0, nil, fmt.Errorf("len must be 1..1048576")
	}
	a, err := m.ResolveAddress(vm, addr)
	if err != nil {
		return 0, nil, err
	}
	q, err := vm.QMP()
	if err != nil {
		return 0, nil, err
	}
	name := fmt.Sprintf("mem-%d.bin", memFile.Add(1))
	args := map[string]any{"val": a, "size": length, "filename": vm.inRun(name)}
	cmd := "pmemsave"
	if !phys {
		cmd = "memsave"
		args["cpu-index"] = cpu
	}
	if err := q.Execute(ctx, cmd, args, nil); err != nil {
		return a, nil, err
	}
	p := filepath.Join(vm.RunDir(), name)
	defer os.Remove(p)
	b, err := os.ReadFile(p)
	return a, b, err
}

// HexDump formats b like xxd, starting at addr.
func HexDump(addr uint64, b []byte) string {
	var sb strings.Builder
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		row := b[off:end]
		fmt.Fprintf(&sb, "%016x: %-47s  ", addr+uint64(off), spaced(hex.EncodeToString(row)))
		for _, c := range row {
			if c >= 0x20 && c < 0x7f {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func spaced(h string) string {
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}

// DebugStopped reports whether gdb is attached and holds the guest stopped.
func (vm *VM) DebugStopped() bool {
	dbg, err := vm.debugger()
	return err == nil && dbg.Process == nil && !dbg.s.Running()
}
