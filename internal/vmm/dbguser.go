package vmm

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
	"qfa/internal/gdbmi"
)

// dbg_user: gdb on the host debugging one process of a Linux guest, through
// a gdbserver there. They talk over a virtio-serial port plugged in for the
// session, so the guest needs no network and nothing listens on one. The
// dbg_* tools then work on the process as they do on the kernel, except that
// the guest runs on while the process is stopped.

// UserDebugOptions says what to debug: one of PID, Name and Command.
type UserDebugOptions struct {
	PID     int
	Name    string
	Command []string // started stopped at its first instruction
	Install bool     // install gdbserver with the guest's package manager
}

// DebuggedProcess is the process a Debugger is on.
type DebuggedProcess struct {
	PID     int    `json:"pid,omitempty"`
	Name    string `json:"name"`
	Started bool   `json:"started,omitempty"` // by dbg_user
	Output  string `json:"output,omitempty"`  // guest file with what it prints
}

const userDbgDir = "/run/qfa-dbg"

// userPort is a virtio-serial port plugged in for a session: its id in
// QEMU, its name in the guest and its socket on the host.
type userPort struct{ id, name, sock string }

var userDbgMain = userPort{"qfa_gdb", "org.qfa.gdb.0", "gdbuser.sock"}

// userDbgFind prints "server PATH", then "pid PID" for each process that
// matches $1 (pid or name) $2. $PPID is the guest agent.
const userDbgFind = `s=$(command -v gdbserver) && echo "server $s"
[ "$1" = pid ] && [ -d "/proc/$2" ] && set -- pid "$2" && echo "pid $2 $(cat "/proc/$2/comm")"
if [ "$1" = name ]; then for d in /proc/[0-9]*; do
p=${d#/proc/}; [ "$p" = $$ ] && continue
e=$(readlink "$d/exe") || continue; e=${e% (deleted)}; c=$(cat "$d/comm" 2>/dev/null)
if [ "$c" = "$2" ] || [ "${e##*/}" = "$2" ]; then echo "pid $p $c"; fi
done; fi
echo "agent $PPID"`

const userDbgInstall = `export DEBIAN_FRONTEND=noninteractive
if command -v apt-get; then apt-get install -y -q gdbserver || { apt-get update -q && apt-get install -y -q gdbserver; }
elif command -v dnf; then dnf install -y gdb-gdbserver
elif command -v zypper; then zypper -n install gdbserver
elif command -v pacman; then pacman -Sy --noconfirm gdb
elif command -v apk; then apk add gdb
else echo "no package manager that qfa knows" >&2; exit 1; fi`

type userTarget struct {
	server string
	agent  int
	found  []DebuggedProcess
}

func parseUserTarget(out string) (t userTarget) {
	for l := range strings.Lines(out) {
		f := strings.SplitN(strings.TrimSpace(l), " ", 3)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.Atoi(f[1])
		switch f[0] {
		case "server":
			t.server = f[1]
		case "agent":
			t.agent = n
		case "pid":
			p := DebuggedProcess{PID: n}
			if len(f) == 3 {
				p.Name = f[2]
			}
			t.found = append(t.found, p)
		}
	}
	return t
}

// pick is the process that o names.
func (t userTarget) pick(o UserDebugOptions) (*DebuggedProcess, error) {
	if len(o.Command) > 0 {
		return &DebuggedProcess{Name: o.Command[0], Started: true}, nil
	}
	who := o.Name
	if who == "" {
		who = fmt.Sprintf("PID %d", o.PID)
	}
	switch len(t.found) {
	case 0:
		return nil, fmt.Errorf("no process %s in the guest", who)
	case 1:
	default:
		var l []string
		for _, p := range t.found {
			l = append(l, fmt.Sprint(p.PID))
		}
		return nil, fmt.Errorf("%d processes are called %s: give a pid (%s)", len(l), who, strings.Join(l, ", "))
	}
	if t.found[0].PID == t.agent {
		return nil, errors.New("that is the guest agent, which qfa needs running")
	}
	return &t.found[0], nil
}

// DebugUser attaches gdb (Windows: cdb, dbgcdb.go) to a process of the guest,
// or starts one.
func (m *Manager) DebugUser(ctx context.Context, id string, o UserDebugOptions) (*AttachResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, given := range []bool{o.PID != 0, o.Name != "", len(o.Command) > 0} {
		if given {
			n++
		}
	}
	if n != 1 || o.PID < 0 || (len(o.Command) > 0 && o.Command[0] == "") {
		return nil, errors.New("give one of pid, name and command")
	}
	if err := rrRefuse(vm, "dbg_user"); err != nil {
		return nil, err
	}
	if vm.Debugging() {
		return nil, errors.New("a debugger is attached already: dbg_detach first")
	}
	if vm.OS == "windows" {
		return m.debugUserWindows(ctx, vm, o)
	}
	gdb, err := findGDB()
	if err != nil {
		return nil, err
	}
	g := vm.QGA()
	kind, what := "pid", fmt.Sprint(o.PID)
	if o.Name != "" {
		kind, what = "name", o.Name
	} else if o.PID == 0 {
		kind = "command"
	}
	find := func() (userTarget, error) {
		r, err := g.Exec(ctx, "/bin/sh", []string{"-c", userDbgFind, "sh", kind, what}, nil, 64<<10)
		if err := guestOK(r, err); err != nil {
			return userTarget{}, err
		}
		return parseUserTarget(r.Stdout), nil
	}
	t, err := find()
	if err != nil {
		return nil, err
	}
	if t.server == "" && o.Install {
		ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := guestOK(g.Exec(ictx, "/bin/sh", []string{"-c", userDbgInstall}, nil, 4096))
		cancel()
		if err != nil {
			return nil, fmt.Errorf("install gdbserver: %w", err)
		}
		if t, err = find(); err != nil {
			return nil, err
		}
	}
	if t.server == "" {
		return nil, errors.New("the guest has no gdbserver: install=true installs it (needs network and a package manager), or install the package gdbserver (Fedora: gdb-gdbserver) yourself")
	}
	proc, err := t.pick(o)
	if err != nil {
		return nil, err
	}

	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	if err := vm.claimUserDbg(ctx); err != nil {
		return nil, err
	}

	// The host's end first: gdbserver gives up on a port with nobody there.
	if err := vm.plugUserDbg(ctx, userDbgMain); err != nil {
		vm.unplugUserDbg(ctx)
		return nil, err
	}
	dbg, err := m.startGDB(vm, vm.RunDir(), gdb, false)
	if err != nil {
		vm.unplugUserDbg(ctx)
		return nil, err
	}
	dbg.Process = proc
	server := 0
	// However gdb ends, the port goes: snapshots taken with it would not
	// load into a VM without it. With its connection gone gdbserver detaches
	// from the process and exits, or waits for the one it started to end.
	go func() {
		defer close(dbg.gone)
		<-dbg.s.Done()
		vm.unplugUserDbg(context.WithoutCancel(ctx))
	}()
	fail := func(err error) (*AttachResult, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		dbg.s.Close()
		<-dbg.gone
		if server != 0 {
			m.killExec(cctx, vm, server)
		}
		return nil, err
	}

	var msgs strings.Builder
	for _, c := range []string{"set remotetimeout 60", "set debuginfod enabled off", "set sysroot target:"} {
		var ge *gdbmi.Error
		if _, err := dbg.s.Console(ctx, c); err != nil && !errors.As(err, &ge) { // an old gdb has no debuginfod
			return fail(err)
		}
	}
	// A gdb built without Linux's targets (MacPorts' without +multiarch) says
	// so, and would misread the registers. On the others, auto finds out.
	osabi := []string{"set osabi auto"}
	if out, err := dbg.s.Console(ctx, "set osabi GNU/Linux"); err != nil || strings.Contains(out, "not built into") {
		osabi = []string{"set architecture i386:x86-64", "set osabi none"}
		msgs.WriteString("warning: no symbols, this gdb has no support for Linux programs (macOS: port install gdb +multiarch)\n")
	}
	for _, c := range osabi {
		if _, err := dbg.s.Console(ctx, c); err != nil {
			return fail(err)
		}
	}
	self, err := selfPath()
	if err != nil {
		return fail(err)
	}
	type outcome struct {
		out string
		err error
	}
	linked := make(chan outcome, 1)
	lctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	go func() {
		out, err := dbg.s.Console(lctx, "target remote | "+self+" unixpipe "+filepath.Join(vm.RunDir(), userDbgMain.sock))
		linked <- outcome{out, err}
	}()
	if err := waitChardev(lctx, vm, userDbgMain.id); err != nil {
		return fail(fmt.Errorf("gdb did not connect: %w", err))
	}
	log := fmt.Sprintf("%s/%s.log", userDbgDir, newID())
	args := []string{"-c", ownGroup, "sh", helper, "gdbserver", userDbgMain.name, log}
	if proc.Started {
		args = append(args, o.Command...)
		proc.Output = log
	} else {
		args = append(args, "--attach", fmt.Sprint(proc.PID))
	}
	if server, err = g.Start(ctx, "/bin/sh", args, nil); err != nil {
		return fail(err)
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for done := false; !done; {
		select {
		case r := <-linked:
			msgs.WriteString(r.out)
			if r.err != nil {
				return fail(fmt.Errorf("connect to gdbserver: %w%s", r.err, m.userDbgLog(ctx, vm, log)))
			}
			done = true
		case <-tick.C:
			if r, err := g.ExecStatus(ctx, server, 4096); err == nil && r.Exited {
				server = 0
				return fail(fmt.Errorf("gdbserver ended%s", m.userDbgLog(ctx, vm, log)))
			}
		}
	}
	_, _ = dbg.s.Console(ctx, "set remotetimeout 10")
	if proc.Started {
		if out, err := dbg.s.Console(ctx, "info inferiors"); err == nil {
			proc.PID = inferiorPID(out)
		}
	} else {
		_, _ = g.Exec(ctx, "/bin/rm", []string{"-f", log}, nil, 4096)
	}
	vm.mu.Lock()
	vm.dbg = dbg
	vm.mu.Unlock()
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "attached", Source: "gdb", Detail: fmt.Sprintf("process %s (PID %d) stopped by debugger", proc.Name, proc.PID)})
	res := &AttachResult{Debugger: *dbg, Messages: trimMessages(msgs.String()), Stop: &StopInfo{Reason: "attached"}}
	if fr, err := m.DebugFrames(ctx, id, 1); err == nil && len(fr) > 0 {
		res.Stop.Frame = &fr[0]
	}
	return res, nil
}

var inferiorRe = regexp.MustCompile(`(?m)^\*.*\bprocess (\d+)`)

func inferiorPID(out string) int {
	if mm := inferiorRe.FindStringSubmatch(out); mm != nil {
		n, _ := strconv.Atoi(mm[1])
		return n
	}
	return 0
}

// userDbgLog is what gdbserver said, to end an error with.
func (m *Manager) userDbgLog(ctx context.Context, vm *VM, log string) string {
	r, err := vm.QGA().Exec(ctx, "/bin/sh", []string{"-c", `tail -c 1000 "$1"; rm -f "$1"`, "sh", log}, nil, 4096)
	if err != nil || strings.TrimSpace(r.Stdout) == "" {
		return ""
	}
	return ": " + strings.TrimSpace(r.Stdout)
}

// claimUserDbg reserves dbg_user's port, removing one that a qfa-server that
// was stopped meanwhile left behind.
func (vm *VM) claimUserDbg(ctx context.Context) error {
	vm.mu.Lock()
	busy := vm.userDbg
	vm.userDbg = true
	vm.mu.Unlock()
	if busy {
		return errors.New("a dbg_user of this VM is still attaching or detaching: try again")
	}
	var list []struct {
		Label string `json:"label"`
	}
	if q, err := vm.QMP(); err == nil && q.Execute(ctx, "query-chardev", nil, &list) == nil {
		for _, c := range list {
			if c.Label == userDbgMain.id || c.Label == cdbFileID {
				vm.unplugUserDbg(ctx)
				return vm.claimUserDbg(ctx)
			}
		}
	}
	return nil
}

// dropUserDebug detaches gdb from a process: a snapshot and the VM it loads
// into must have the same virtio-serial ports.
func (m *Manager) dropUserDebug(ctx context.Context, vm *VM) error {
	if vm.userDebugging() {
		_ = m.DebugDetach(ctx, vm.ID)
	}
	if err := vm.claimUserDbg(ctx); err != nil {
		return err
	}
	vm.mu.Lock()
	vm.userDbg = false
	vm.mu.Unlock()
	return nil
}

// waitChardev waits until a client is connected to a socket chardev.
func waitChardev(ctx context.Context, vm *VM, id string) error {
	for {
		q, err := vm.QMP()
		if err != nil {
			return err
		}
		var list []struct {
			Label    string `json:"label"`
			Filename string `json:"filename"`
		}
		if err := q.Execute(ctx, "query-chardev", nil, &list); err != nil {
			return err
		}
		for _, c := range list {
			if c.Label == id && !strings.HasPrefix(c.Filename, "disconnected:") {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// unplugUserDbg removes dbg_user's ports.
func (vm *VM) unplugUserDbg(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	defer func() {
		vm.mu.Lock()
		vm.userDbg = false
		vm.mu.Unlock()
	}()
	q, err := vm.QMP()
	if err != nil {
		return // the VM is gone
	}
	for _, id := range []string{userDbgMain.id, cdbFileID} {
		_ = q.Execute(ctx, "device_del", map[string]any{"id": id}, nil)
		// QEMU lets go of the port a moment later.
		for ctx.Err() == nil {
			err := q.Execute(ctx, "chardev-remove", map[string]any{"id": id}, nil)
			if err == nil || strings.Contains(err.Error(), "not found") {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// plugUserDbg plugs a port in.
func (vm *VM) plugUserDbg(ctx context.Context, p userPort) error {
	q, err := vm.QMP()
	if err != nil {
		return err
	}
	if err := q.Execute(ctx, "chardev-add", map[string]any{"id": p.id, "backend": map[string]any{"type": "socket", "data": map[string]any{
		"addr": map[string]any{"type": "unix", "data": map[string]any{"path": vm.inRun(p.sock)}}, "server": true, "wait": false}}}, nil); err != nil {
		return fmt.Errorf("chardev-add: %w", err)
	}
	if err := q.Execute(ctx, "device_add", map[string]any{"driver": "virtserialport", "id": p.id, "chardev": p.id, "name": p.name}, nil); err != nil {
		return fmt.Errorf("this VM cannot get another virtio-serial port, which dbg_user needs (stealth VMs have none): %w", err)
	}
	return nil
}

// interruptUser stops a debugged process that gdbserver's own SIGINT does
// not reach: it sends that to the process group with the process's PID,
// which an attached process may not lead.
func (m *Manager) interruptUser(ctx context.Context, vm *VM, dbg *Debugger) {
	wctx, cancel := context.WithTimeout(ctx, time.Second)
	_, err := dbg.s.WaitStopped(wctx)
	cancel()
	if err != nil && dbg.Process.PID > 0 {
		_, _ = vm.QGA().Exec(ctx, "/bin/sh", []string{"-c", `kill -s INT "$1"`, "sh", fmt.Sprint(dbg.Process.PID)}, nil, 4096)
	}
}

// userDebugging reports whether gdb is on a process, not on the kernel.
func (vm *VM) userDebugging() bool {
	dbg, err := vm.debugger()
	return err == nil && dbg.Process != nil || vm.cdbSession() != nil
}
