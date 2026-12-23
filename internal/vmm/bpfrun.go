package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"qfa/internal/bpf"
	"qfa/internal/qga"
)

// bpf_run: a bpftrace program in a Linux guest, around a command or for some
// seconds. qfa's helper runs it there and reads its output, since maps are
// printed last and what comes before them can be long.

// BPFOptions configures BPFRun.
type BPFOptions struct {
	bpf.Spec
	Install bool // bpftrace, if the guest has none
}

const (
	bpfMissing = "QFA_NO_BPFTRACE"

	// The guest's package manager, whichever it is.
	bpfInstall = `command -v bpftrace >/dev/null && exit 0
export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null; then
  apt-get install -y --no-install-recommends bpftrace || { apt-get update && apt-get install -y --no-install-recommends bpftrace; }
elif command -v dnf >/dev/null; then dnf install -y bpftrace
elif command -v zypper >/dev/null; then zypper --non-interactive install bpftrace
elif command -v apk >/dev/null; then apk add bpftrace
elif command -v pacman >/dev/null; then pacman -Sy --noconfirm bpftrace
else echo "no package manager that is known here"; exit 1
fi >/tmp/qfa-bpf-install.log 2>&1
command -v bpftrace >/dev/null; rc=$?
[ $rc = 0 ] || tail -n 5 /tmp/qfa-bpf-install.log
rm -f /tmp/qfa-bpf-install.log; exit $rc`
)

func (m *Manager) linuxVM(id string) (*VM, error) {
	vm, err := m.Get(id)
	if err == nil && vm.OS != "linux" {
		err = errors.New("bpf_run is for Linux guests; win_trace for Windows")
	}
	return vm, err
}

var errNoBPFTrace = errors.New("the guest has no bpftrace: install=true installs its distribution's (the VM needs a network)")

// BPFProbes lists the guest's probes that match a pattern.
func (m *Manager) BPFProbes(ctx context.Context, id, pattern string, args bool, limit int) ([]string, error) {
	vm, err := m.linuxVM(id)
	if err != nil {
		return nil, err
	}
	if pattern == "" || strings.HasPrefix(pattern, "-") || strings.ContainsAny(pattern, "\r\n\x00") {
		return nil, errors.New("give a pattern such as tracepoint:net:* or kprobe:vfs_*")
	}
	flag := "-l"
	if args {
		flag = "-lv"
	}
	r, err := vm.QGA().Exec(ctx, "/bin/sh", []string{"-c", `command -v bpftrace >/dev/null || { echo ` + bpfMissing + `; exit 1; }
bpftrace "$1" "$2" 2>&1 | head -n "$3"`, "sh", flag, pattern, fmt.Sprint(limit + 1)}, nil, 1<<20)
	if err := bpfOK(r, err); err != nil {
		return nil, err
	}
	out := []string{}
	for _, l := range strings.Split(r.Stdout, "\n") {
		if l = strings.TrimRight(l, " \r"); l != "" {
			out = append(out, l)
		}
	}
	if len(out) > 0 && strings.Contains(out[0], "ERROR: ") {
		return nil, errors.New("bpftrace: " + strings.Join(out[:min(len(out), 5)], "\n"))
	}
	if len(out) > limit {
		out = append(out[:limit], "... (more: narrow the pattern)")
	}
	return out, nil
}

func bpfOK(r *qga.ExecResult, err error) error {
	if err == nil && strings.Contains(r.Stdout, bpfMissing) {
		return errNoBPFTrace
	}
	return guestOK(r, err)
}

// BPFRun runs a bpftrace program in a Linux guest.
func (m *Manager) BPFRun(ctx context.Context, id string, o BPFOptions) (*Task, error) {
	vm, err := m.linuxVM(id)
	if err != nil {
		return nil, err
	}
	switch {
	case strings.TrimSpace(o.Program) == "":
		return nil, errors.New("program: what to run, in bpftrace's language")
	case (o.Shell == "") == (o.Seconds <= 0):
		return nil, errors.New("give shell, a command to run meanwhile, or seconds")
	case strings.ContainsRune(o.Program+o.Shell, 0):
		return nil, errors.New("a NUL in the program or the command")
	}
	title := "Watch with bpftrace"
	if o.Shell != "" {
		title = "bpftrace around " + o.Shell
	}
	if r := []rune(title); len(r) > 100 {
		title = string(r[:100]) + "…"
	}
	return m.StartTask(ctx, "bpf_run", id, title, func(ctx context.Context, t *TaskRun) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Duration(max(o.TimeoutS, o.Seconds))*time.Second+15*time.Minute)
		defer cancel()
		return m.bpfRun(ctx, vm, o, t)
	}), nil
}

func (m *Manager) bpfRun(ctx context.Context, vm *VM, o BPFOptions, t *TaskRun) (*bpf.Result, error) {
	g := vm.QGA()
	run := func(path string, args []string, stdin []byte, maxOut int) (*qga.ExecResult, error) {
		pid, err := g.Start(ctx, "/bin/sh", append([]string{"-c", ownGroup, "sh", path}, args...), stdin)
		if err != nil {
			return nil, err
		}
		r, err := m.followExec(ctx, vm, pid, maxOut, t)
		if err == nil && !r.Exited {
			err = cmpErr(ctx.Err(), errors.New("it timed out"))
		}
		if err != nil {
			kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			m.killExec(kctx, vm, pid)
		}
		return r, err
	}
	script := `command -v bpftrace >/dev/null || { echo ` + bpfMissing + `; exit 1; }`
	if o.Install {
		script = bpfInstall
	}
	if err := bpfOK(run("/bin/sh", []string{"-c", script}, nil, 64<<10)); err != nil {
		if o.Install {
			err = fmt.Errorf("installing bpftrace: %w", err)
		}
		return nil, err
	}
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	in, err := json.Marshal(o.Spec)
	if err != nil {
		return nil, err
	}
	r, err := run(helper, []string{"bpf"}, in, 12<<20)
	if err := guestOK(r, err); err != nil {
		return nil, err
	}
	var res bpf.Result
	if err := json.Unmarshal([]byte(r.Stdout), &res); err != nil {
		return nil, fmt.Errorf("the helper's answer: %w (%d bytes)", err, len(r.Stdout))
	}
	return &res, nil
}
