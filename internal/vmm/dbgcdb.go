package vmm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"qfa/internal/events"
	"qfa/internal/serial"
	"qfa/internal/unixsock"
	"qfa/internal/winfiles"
)

// dbg_user on Windows: cdb.exe in the guest, whose console qfa-winhelper
// relays over dbg_user's port, as it does kd's in a debugger VM. A second
// port serves symbols from qfa-server's cache, so the guest needs no
// network. The dbg_* tools are translated to cdb's commands.

const (
	cdbExe      = `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`
	cdbFilePort = "org.qfa.gdbfiles.0"
	cdbFileID   = "qfa_gdbfiles"

	cdbInstall = `$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol='Tls12'
New-Item -ItemType Directory -Force C:\qfa | Out-Null
(New-Object Net.WebClient).DownloadFile('https://go.microsoft.com/fwlink/?linkid=2382519','C:\qfa\winsdksetup.exe')
$p = Start-Process -Wait -PassThru C:\qfa\winsdksetup.exe -ArgumentList '/features','OptionId.WindowsDesktopDebuggers','/quiet','/norestart'
exit $p.ExitCode`
)

var (
	cdbPromptRe = regexp.MustCompile(`(?:^|\n)\d+:\d{3}(?::\w+)?> $`)
	cdbReadyRe  = regexp.MustCompile(`(?:^|\n)\d+:\d{3}(?::\w+)?> $|\[qfa-winhelper\] (?:debugger exited|cannot start)[^\n]*\n`)
	cdbBpHitRe  = regexp.MustCompile(`(?m)^Breakpoint (\d+) hit`)
	cdbExcRe    = regexp.MustCompile(`(?m)^\([0-9a-f]+\.[0-9a-f]+\): (.+?) - code ([0-9a-f]{8})`)
	cdbWhereRe  = regexp.MustCompile("(?m)^(\\S+![^\\s:]+(?:\\+0x[0-9a-f]+)?)(?: \\[(.+) @ (\\d+)\\])?:\\s*\\n([0-9a-f]{8}`[0-9a-f]{8}) ")
	cdbFrameRe  = regexp.MustCompile("^([0-9a-f]+) (?:[0-9a-f]{8}`[0-9a-f]{8}|\\(Inline Function\\)|--------`--------) ([0-9a-f]{8}`[0-9a-f]{8}|--------`--------|\\(Inline Function\\)|\\s*--------`--------)\\s+(.+?)(?: \\[(.+) @ (\\d+)\\])?$")
	cdbRegRe    = regexp.MustCompile(`\b([a-z][a-z0-9]{1,5})=([0-9a-f]{2,32})\b`)
	cdbProcRe   = regexp.MustCompile(`(?m)^\.\s+\d+\s+id: ([0-9a-f]+)\s`)
	cdbBpRe     = regexp.MustCompile("^\\s*(\\d+)\\s+([ed]u?)\\b.*?(?:([0-9a-f]{8}`[0-9a-f]{8})|\\()")
	cdbResumeRe = regexp.MustCompile(`(?i)^\s*(~\S*\s*)?(g[hnu]?|p[acht]?|t[abct]?|pct|tct|wt)(\s|$)`)
)

// cdb is a cdb.exe attached to a process of a Windows guest.
type cdb struct {
	Process    *DebuggedProcess
	AttachedAt time.Time

	con   *serial.Console
	files net.Conn
	gone  chan struct{} // closed once its ports are unplugged

	mu      sync.Mutex // one command at a time
	cursor  int64
	stopped bool // the prompt was shown
	resumed bool // since the last command that lets the process run
}

func (vm *VM) cdbSession() *cdb {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return vm.cdb
}

// wait reads until the prompt or ctx's end.
func (c *cdb) wait(ctx context.Context) string {
	text, next, err := c.con.WaitFor(ctx, c.cursor, cdbReadyRe)
	c.cursor = next
	if err != nil {
		c.cursor = c.con.End()
	}
	if cdbPromptRe.MatchString(text) {
		c.stopped, c.resumed = true, false
	}
	text = strings.ReplaceAll(text, "\r", "")
	return strings.TrimSpace(cdbPromptRe.ReplaceAllString(text, ""))
}

// run runs one command. What resumes the process is waited for up to wait,
// other commands (which may load symbols) longer.
func (c *cdb) run(ctx context.Context, cmd string, wait time.Duration) (*DebugResult, error) {
	if strings.ContainsAny(cmd, "\r\n") {
		return nil, errors.New("one command per call (cdb chains them with ;)")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stopped && !c.resumed { // an earlier command still ran
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		c.wait(wctx)
		cancel()
	}
	if !c.stopped {
		return nil, errors.New("the target is running; use dbg_interrupt (or dbg_continue with wait_s) first")
	}
	c.cursor = c.con.End()
	if err := c.con.Write([]byte(cmd + "\r\n")); err != nil {
		return nil, err
	}
	c.stopped, c.resumed = false, cdbResumeRe.MatchString(cmd)
	if !c.resumed {
		wait = max(wait, 2*time.Minute)
	}
	return c.result(ctx, wait), nil
}

func (c *cdb) result(ctx context.Context, wait time.Duration) *DebugResult {
	resumed := c.resumed
	out := ""
	if wait > 0 && !c.stopped {
		wctx, cancel := context.WithTimeout(ctx, wait)
		out = c.wait(wctx)
		cancel()
	}
	res := &DebugResult{Output: out, State: "running"}
	switch {
	case c.stopped:
		res.State = "stopped"
		if resumed {
			res.Stop = cdbStop(out)
		}
	case resumed:
		res.Message = "still running; wait with events_wait(types=[\"debug\"]) or call dbg_interrupt"
	default:
		res.Message = "no prompt yet: the command still runs"
	}
	return res
}

// cdbStop tells from cdb's output why and where the process stopped.
func cdbStop(out string) *StopInfo {
	st := &StopInfo{Reason: "stopped"}
	if mm := cdbExcRe.FindAllStringSubmatch(out, -1); mm != nil {
		last := mm[len(mm)-1]
		st.Reason, st.Signal = "exception", last[1]+" ("+last[2]+")"
		if last[2] == "80000003" || last[2] == "80000004" {
			st.Reason = "break"
		}
	}
	if mm := cdbBpHitRe.FindAllStringSubmatch(out, -1); mm != nil {
		st.Reason, st.Bkpt = "breakpoint-hit", mm[len(mm)-1][1]
	}
	if mm := cdbWhereRe.FindAllStringSubmatch(out, -1); mm != nil {
		w := mm[len(mm)-1]
		st.Frame = &Frame{Func: w[1], File: w[2], Line: w[3], Addr: cdbAddr(w[4])}
		if strings.HasPrefix(w[1], "ntdll!NtTerminateProcess") && st.Bkpt == "" {
			st.Reason = "exiting" // its last instruction
		}
	}
	return st
}

// cdbAddr turns 00007ff8`12345678 into 0x7ff812345678.
func cdbAddr(s string) string {
	n, err := strconv.ParseUint(strings.ReplaceAll(s, "`", ""), 16, 64)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("0x%x", n)
}

func (c *cdb) interrupt(ctx context.Context) *DebugResult {
	if !c.mu.TryLock() {
		// Someone waits for the process to stop: they get to see it, too.
		_ = c.con.Write([]byte{0x03})
		c.mu.Lock()
	} else if !c.stopped {
		_ = c.con.Write([]byte{0x03})
		c.resumed = true
	}
	defer c.mu.Unlock()
	return c.result(ctx, 15*time.Second)
}

func (c *cdb) proceed(ctx context.Context, wait time.Duration) (*DebugResult, error) {
	c.mu.Lock()
	stopped := c.stopped
	if !stopped {
		defer c.mu.Unlock()
		return c.result(ctx, wait), nil
	}
	c.mu.Unlock()
	return c.run(ctx, "g", wait)
}

// quick runs a command that does not resume the process.
func (c *cdb) quick(ctx context.Context, cmd string) (string, error) {
	r, err := c.run(ctx, cmd, 0)
	if err != nil {
		return "", err
	}
	if r.State != "stopped" {
		return "", errors.New(r.Message)
	}
	return r.Output, nil
}

func (c *cdb) breakpoint(ctx context.Context, location string, hw, temp bool, cond string) (*Breakpoint, error) {
	if strings.ContainsAny(location+cond, "\r\n;\"") {
		return nil, errors.New("location and condition: no quotes, semicolons or line breaks (dbg_command takes any bp command)")
	}
	before, err := c.quick(ctx, "bl")
	if err != nil {
		return nil, err
	}
	cmd := "bu" // stays pending until its module loads
	if hw {
		cmd = "ba"
	}
	if temp {
		cmd += " /1"
	}
	if hw {
		cmd += " e1"
	}
	cmd += " " + strings.TrimPrefix(location, "*")
	if cond != "" {
		cmd += ` ".if (` + cond + `) { } .else { gc }"`
	}
	said, err := c.quick(ctx, cmd)
	if err != nil {
		return nil, err
	}
	after, err := c.quick(ctx, "bl")
	if err != nil {
		return nil, err
	}
	b := cdbNewBreak(before, after)
	if b == nil {
		return nil, fmt.Errorf("cdb: %s", firstNonEmpty(said, "no breakpoint was set"))
	}
	b.Func, b.Cond = strings.TrimPrefix(location, "*"), cond
	return b, nil
}

// cdbNewBreak is the breakpoint that list after has and before does not.
func cdbNewBreak(before, after string) *Breakpoint {
	old := strings.Split(before, "\n")
	for l := range strings.Lines(after) {
		l = strings.TrimRight(l, "\n")
		mm := cdbBpRe.FindStringSubmatch(l)
		if mm == nil || slices.Contains(old, l) {
			continue
		}
		b := &Breakpoint{Number: mm[1], Type: "breakpoint"}
		if mm[3] != "" {
			b.Addr = cdbAddr(mm[3])
		} else {
			b.Addr, b.Pending = "<PENDING>", "until its module loads"
		}
		return b
	}
	return nil
}

func (c *cdb) frames(ctx context.Context, limit int) ([]Frame, error) {
	out, err := c.quick(ctx, fmt.Sprintf("r rip; kn %x", limit))
	if err != nil {
		return nil, err
	}
	return cdbFrames(out), nil
}

// cdbFrames reads kn's list: each line has the address its caller goes on at.
func cdbFrames(out string) []Frame {
	fr := []Frame{}
	at := ""
	if mm := cdbRegRe.FindStringSubmatch(out); mm != nil && mm[1] == "rip" {
		at = cdbAddr(mm[2])
	}
	for l := range strings.Lines(out) {
		mm := cdbFrameRe.FindStringSubmatch(strings.TrimSpace(l))
		if mm == nil {
			continue
		}
		n, _ := strconv.ParseUint(mm[1], 16, 32)
		fr = append(fr, Frame{Level: fmt.Sprint(n), Addr: at, Func: mm[3], File: mm[4], Line: mm[5]})
		if a := cdbAddr(mm[2]); a != "" { // an inlined function has none
			at = a
		}
	}
	return fr
}

func (c *cdb) registers(ctx context.Context, only []string) (map[string]string, error) {
	cmd := "r"
	for i, n := range only {
		if !regexp.MustCompile(`^[a-zA-Z0-9]+$`).MatchString(n) {
			return nil, fmt.Errorf("invalid register %q", n)
		}
		if i > 0 {
			cmd += ","
		} else {
			cmd += " "
		}
		cmd += strings.ToLower(n)
	}
	out, err := c.quick(ctx, cmd)
	if err != nil {
		return nil, err
	}
	regs := map[string]string{}
	for _, mm := range cdbRegRe.FindAllStringSubmatch(out, -1) {
		regs[mm[1]] = "0x" + firstNonEmpty(strings.TrimLeft(mm[2], "0"), "0")
	}
	if len(regs) == 0 {
		return nil, fmt.Errorf("cdb: %s", out)
	}
	return regs, nil
}

func (c *cdb) detach(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c.interrupt(ctx)
	// cdb leaves hardware breakpoints in the threads' debug registers: with
	// no debugger left, the next hit would end the process.
	_, _ = c.quick(ctx, "bc *; ~*e r dr7=0")
	_ = c.con.Write([]byte("qd\r\n")) // its exit closes con
	select {
	case <-c.con.Done():
	case <-time.After(10 * time.Second):
		c.con.Close()
	}
	<-c.gone
}

// parsePS finds processes in "qfa-winhelper ps": a PID and a name per line.
func parsePS(out string, o UserDebugOptions) (t userTarget) {
	for l := range strings.Lines(out) {
		id, name, _ := strings.Cut(strings.TrimSpace(l), " ")
		pid, err := strconv.Atoi(id)
		if err != nil || pid == 0 {
			continue
		}
		if strings.EqualFold(name, "qemu-ga.exe") {
			t.agent = pid
		}
		if pid == o.PID || o.Name != "" && (strings.EqualFold(name, o.Name) || strings.EqualFold(name, o.Name+".exe")) {
			t.found = append(t.found, DebuggedProcess{PID: pid, Name: name})
		}
	}
	return t
}

// debugUserWindows is DebugUser for a Windows guest.
func (m *Manager) debugUserWindows(ctx context.Context, vm *VM, o UserDebugOptions) (*AttachResult, error) {
	g := vm.QGA()
	have := func() (bool, error) {
		r, err := g.Exec(ctx, `C:\Windows\System32\cmd.exe`, []string{"/c", "dir", "/b", cdbExe}, nil, 4096)
		return err == nil && r.ExitCode != nil && *r.ExitCode == 0, err
	}
	ok, err := have()
	if err == nil && !ok && o.Install {
		ictx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		ierr := guestOK(g.Exec(ictx, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, []string{"-NoProfile", "-Command", cdbInstall}, nil, 4096))
		cancel()
		if ierr != nil {
			return nil, fmt.Errorf("install the Debugging Tools for Windows: %w", ierr)
		}
		ok, err = have()
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("the guest has no cdb.exe: install=true installs the Debugging Tools for Windows (needs network, a few minutes)")
	}
	helper, err := pushWinHelper(ctx, g)
	if err != nil {
		return nil, err
	}
	r, err := g.Exec(ctx, helper, []string{"ps"}, nil, 1<<20)
	if err := guestOK(r, err); err != nil {
		return nil, err
	}
	proc, err := parsePS(r.Stdout, o).pick(o)
	if err != nil {
		return nil, err
	}
	if err := vm.claimUserDbg(ctx); err != nil {
		return nil, err
	}
	for _, p := range []userPort{userDbgMain, {cdbFileID, cdbFilePort, "gdbfiles.sock"}} {
		if err := vm.plugUserDbg(ctx, p); err != nil {
			vm.unplugUserDbg(ctx)
			return nil, err
		}
	}
	c := &cdb{Process: proc, AttachedAt: time.Now().UTC(), gone: make(chan struct{})}
	exited := make(chan struct{})
	var once sync.Once
	c.con, err = serial.Dial(ctx, filepath.Join(vm.RunDir(), userDbgMain.sock), 4<<20, func(line string, _ int64) {
		if strings.Contains(line, "[qfa-winhelper] debugger exited") || strings.Contains(line, "[qfa-winhelper] cannot start") {
			once.Do(func() { close(exited) })
		} else if mm := cdbBpHitRe.FindStringSubmatch(line); mm != nil {
			vm.Events.Publish(events.Event{Class: ClassDebug, Type: "stopped", Source: "cdb", Detail: strings.TrimSpace(line), Data: map[string]any{"reason": "breakpoint-hit", "breakpoint": mm[1]}})
		} else if mm := cdbExcRe.FindStringSubmatch(line); mm != nil {
			vm.Events.Publish(events.Event{Class: ClassDebug, Type: "stopped", Source: "cdb", Detail: strings.TrimSpace(line), Data: map[string]any{"reason": "exception", "code": mm[2]}})
		}
	})
	if err != nil {
		vm.unplugUserDbg(ctx)
		return nil, err
	}
	if c.files, err = unixsock.Dial(ctx, filepath.Join(vm.RunDir(), "gdbfiles.sock")); err != nil {
		c.con.Close()
		vm.unplugUserDbg(ctx)
		return nil, err
	}
	go func() { _ = winfiles.Serve(c.files, m.filesHandler(&KD{})) }()
	go func() {
		defer close(c.gone)
		select {
		case <-exited:
			time.Sleep(200 * time.Millisecond) // the rest of its output
			c.con.Close()
		case <-c.con.Done():
		}
		c.files.Close()
		// Without its port the helper has cdb let go of the process.
		vm.unplugUserDbg(context.WithoutCancel(ctx))
		vm.mu.Lock()
		if vm.cdb == c {
			vm.cdb = nil
		}
		vm.mu.Unlock()
	}()
	fail := func(err error) (*AttachResult, error) {
		c.con.Close()
		<-c.gone
		return nil, err
	}
	args := []string{"-port", userDbgMain.name, "-files", cdbFilePort, "-detach", "--", cdbExe, "-lines", "-y", kdSymDefault}
	if proc.Started {
		args = append(args, o.Command...)
	} else {
		args = append(args, "-p", fmt.Sprint(proc.PID))
	}
	if _, err := g.Launch(ctx, helper, args); err != nil {
		return fail(fmt.Errorf("start cdb: %w", err))
	}
	wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	c.mu.Lock()
	out := c.wait(wctx)
	c.mu.Unlock()
	if !c.stopped {
		return fail(fmt.Errorf("cdb did not attach: %s", tailStr(out, 1500)))
	}
	if proc.Started {
		if out, err := c.quick(ctx, "|"); err == nil {
			if mm := cdbProcRe.FindStringSubmatch(out); mm != nil {
				n, _ := strconv.ParseInt(mm[1], 16, 32)
				proc.PID = int(n)
			}
		}
	}
	vm.mu.Lock()
	vm.cdb = c
	vm.mu.Unlock()
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "attached", Source: "cdb", Detail: fmt.Sprintf("process %s (PID %d) stopped by debugger", proc.Name, proc.PID)})
	st := cdbStop(out)
	st.Reason, st.Signal = "attached", ""
	return &AttachResult{Debugger: Debugger{Process: proc, AttachedAt: c.AttachedAt}, Stop: st, Messages: tailStr(out, 2000)}, nil
}
