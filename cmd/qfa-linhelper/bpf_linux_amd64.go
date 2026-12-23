package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"qfa/internal/bpf"
)

// "qfa-linhelper bpf" runs a bpftrace program (bpf_run): a bpf.Spec on stdin,
// a bpf.Result on stdout. The command to watch runs in a cgroup of its own, by
// which the program can tell it and its children from all others. It is not
// left to bpftrace's -c, which has uprobes see that one process only.

const cgroupRoot = "/sys/fs/cgroup"

func bpfMain() error {
	var spec bpf.Spec
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		return err
	}
	res, err := bpfRun(&spec)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func bpfRun(spec *bpf.Spec) (*bpf.Result, error) {
	dir, err := os.MkdirTemp("", "qfa-bpf-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := func(n string) string { return filepath.Join(dir, n) }

	var group string
	program := spec.Program
	if spec.Shell != "" {
		var id uint64
		if group, id, err = newCgroup(filepath.Base(dir)); err == nil {
			defer closeCgroup(group)
			program, _ = bpf.Traced(program, id)
		}
	}
	if _, used := bpf.Traced(program, 0); used {
		if spec.Shell == "" {
			return nil, errors.New("TRACED stands for the command in shell, and there is none")
		}
		return nil, fmt.Errorf("TRACED needs cgroup v2 at %s: %w", cgroupRoot, err)
	}
	if err := os.WriteFile(path("program"), []byte(program), 0o600); err != nil {
		return nil, err
	}
	args := []string{"-f", "json"}
	limit := time.Duration(spec.Seconds) * time.Second
	if spec.Unsafe {
		args = append(args, "--unsafe")
	}
	if spec.Shell != "" {
		limit = time.Duration(spec.TimeoutS) * time.Second
	}
	cmd := exec.Command("bpftrace", append(args, path("program"))...)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, err := os.Create(path("bpftrace.err"))
	if err != nil {
		return nil, err
	}
	defer stderr.Close()
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	attached, ended := make(chan struct{}), make(chan struct{})
	stop := make(chan os.Signal, 1) // the task was cancelled
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	type outcome struct {
		code   *int
		late   bool
		detach time.Duration
		err    error
	}
	watched := make(chan outcome, 1)
	// Stopped, it has seconds, and the kernel may take longer to detach the
	// probes of a bpftrace that was killed: that is not waited for.
	quit := func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if group != "" {
			closeCgroup(group)
		}
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	go func() {
		var o outcome
		defer func() { watched <- o }()
		// It says what is in its maps when it is interrupted, not when killed,
		// and once it has detached all probes: hundreds take a minute.
		defer func() {
			if o.err == errStopped {
				quit()
			}
			start := time.Now()
			_ = cmd.Process.Signal(syscall.SIGINT)
			select {
			case <-ended:
			case <-stop:
				quit()
			case <-time.After(5 * time.Minute):
				o.err = errors.New("bpftrace did not end within 5 minutes: use fewer probes")
			}
			o.detach = time.Since(start)
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}()
		select { // compiling takes a while of its own
		case <-attached:
			o.err = awaitProbes(cmd.Process.Pid, ended, stop)
		case <-ended:
			return
		case <-stop:
			o.err = errStopped
		case <-time.After(2 * time.Minute):
			o.err = errors.New("bpftrace took over 2 minutes to start")
		}
		select {
		case <-ended:
			return
		default:
		}
		if o.err != nil {
			return
		}
		var done chan int // never, without a command
		if spec.Shell != "" {
			var c *exec.Cmd
			if c, done, o.err = bpfCommand(spec.Shell, group, dir); o.err != nil {
				return
			}
			defer func() {
				if o.code == nil { // else what it left running may go on
					_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
				}
			}()
		}
		select {
		case n := <-done:
			o.code = &n
			release(group)
			time.Sleep(200 * time.Millisecond) // for it to read the last events
		case <-ended:
		case <-stop:
			o.err = errStopped
		case <-time.After(limit):
			o.late = true
		}
	}()
	r := &bpf.Reader{Top: spec.Top, MaxBytes: spec.MaxBytes}
	running := false
	in := bufio.NewReaderSize(stdout, 1<<16)
	for {
		b, err := in.ReadBytes('\n')
		r.Line(b)
		if r.Probes > 0 && !running {
			running = true
			close(attached)
		}
		if err != nil {
			break
		}
	}
	err = cmd.Wait()
	close(ended)
	o := <-watched
	says := strings.TrimSpace(strings.ReplaceAll(head(path("bpftrace.err"), 16<<10), path("program"), "program"))
	if o.err != nil {
		return nil, o.err
	}
	if err != nil {
		return nil, fmt.Errorf("bpftrace: %s", firstOf(says, err.Error()))
	}
	res := r.Finish()
	if says != "" {
		res.Notes = append(res.Notes, "bpftrace: "+says)
	}
	if o.detach > 10*time.Second {
		res.Notes = append(res.Notes, fmt.Sprintf("detaching %d probes took %d s", res.Probes, int(o.detach.Seconds())))
	}
	if spec.Shell != "" {
		res.Stdout, res.Stderr = head(path("out"), 8<<10), head(path("err"), 8<<10)
		res.ExitCode, res.TimedOut = o.code, o.late
		if o.code == nil && !o.late {
			res.Notes = append(res.Notes, "the program ended before the command, which was stopped")
		}
	}
	return res, nil
}

var errStopped = errors.New("stopped")

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func head(path string, n int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return strings.ToValidUTF8(string(b), "?")
}

func newCgroup(name string) (string, uint64, error) {
	if _, err := os.Stat(cgroupRoot + "/cgroup.procs"); err != nil {
		return "", 0, err
	}
	path := filepath.Join(cgroupRoot, name)
	if err := os.Mkdir(path, 0o755); err != nil {
		return "", 0, err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return "", 0, err
	}
	return path, st.Ino, nil // its ID in BPF
}

// release lets go of what a command that is over left running.
func release(group string) {
	if group == "" {
		return
	}
	for _, p := range strings.Fields(head(group+"/cgroup.procs", 1<<16)) {
		_ = os.WriteFile(cgroupRoot+"/cgroup.procs", []byte(p), 0)
	}
}

// closeCgroup ends what is still in it.
func closeCgroup(group string) {
	for i := range 50 {
		if os.Remove(group) == nil {
			return
		}
		if i == 0 && os.WriteFile(group+"/cgroup.kill", []byte("1"), 0) == nil { // Linux 5.14
			continue
		}
		for _, p := range strings.Fields(head(group+"/cgroup.procs", 1<<16)) {
			if n, err := strconv.Atoi(p); err == nil && n > 1 {
				_ = syscall.Kill(n, syscall.SIGKILL)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// awaitProbes waits until bpftrace waits for events: it says how many probes
// it attaches before it does.
func awaitProbes(pid int, ended chan struct{}, stop chan os.Signal) error {
	path := fmt.Sprintf("/proc/%d/syscall", pid)
	for start, seen := time.Now(), 0; seen < 3; {
		n, _, _ := strings.Cut(head(path, 64), " ")
		if n == strconv.Itoa(syscall.SYS_EPOLL_WAIT) || n == strconv.Itoa(sysEpollPwait) {
			seen++
		} else {
			seen = 0
		}
		if time.Since(start) > 2*time.Minute {
			return errors.New("bpftrace took over 2 minutes to attach the probes")
		}
		select {
		case <-ended:
			return nil
		case <-stop:
			return errStopped
		case <-time.After(5 * time.Millisecond):
		}
	}
	return nil
}

const sysEpollPwait = 281

// bpfCommand starts the command, its output going to files; the channel gets
// its exit code.
func bpfCommand(shell, group, dir string) (*exec.Cmd, chan int, error) {
	cmd := exec.Command("/bin/sh", "-c", shell)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if group != "" {
		g, err := os.Open(group)
		if err != nil {
			return nil, nil, err
		}
		defer g.Close()
		cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, int(g.Fd())
	}
	for n, to := range map[string]*io.Writer{"out": &cmd.Stdout, "err": &cmd.Stderr} {
		f, err := os.Create(filepath.Join(dir, n))
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		*to = f
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	done := make(chan int, 1)
	go func() {
		_ = cmd.Wait()
		code := cmd.ProcessState.ExitCode()
		if s, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && s.Signaled() {
			code = 128 + int(s.Signal())
		}
		done <- code
	}()
	return cmd, done, nil
}
