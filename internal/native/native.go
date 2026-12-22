// Package native runs VMs as plain QEMU processes of the host instead of
// containers: on macOS, where Docker's containers live in a Linux VM that
// has no KVM and cannot reach Hypervisor.framework (HVF).
//
// Runtime keeps the shape of the Docker client qfa's VM manager uses
// (create, start, stop, inspect, by name), so a VM's life cycle is the same
// code on both. A "container" here is a record in <root>/native/<name>.json:
// the command line, and the process running it. Processes are detached:
// they survive a qfa-server restart, as containers do.
package native

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"qfa/internal/dockerapi"
	"qfa/internal/hostinfo"
)

// LabelPower is the spec label naming a QMP socket (relative to the
// WorkingDir) kept for Stop, which presses the power button through it.
const LabelPower = "qfa.power"

// record is a VM process as kept on disk.
type record struct {
	Name     string                  `json:"name"`
	Spec     dockerapi.ContainerSpec `json:"spec"`
	PID      int                     `json:"pid,omitempty"`
	Birth    string                  `json:"birth,omitempty"` // the process's start time: a reused PID has another
	Started  time.Time               `json:"started,omitzero"`
	Finished time.Time               `json:"finished,omitzero"`
	ExitCode int                     `json:"exit_code"`
}

// Runtime runs VMs as host processes.
type Runtime struct {
	dir string
	mu  sync.Mutex
	// exited: processes this server started, closed when they end.
	exited map[string]chan struct{}
}

// New returns a Runtime keeping its records under root.
func New(root string) (*Runtime, error) {
	dir := filepath.Join(root, "native")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Runtime{dir: dir, exited: map[string]chan struct{}{}}, nil
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func notFound(name string) error {
	return &dockerapi.APIError{Status: http.StatusNotFound, Message: "no VM process record " + name}
}

func (r *Runtime) path(name string) string { return filepath.Join(r.dir, name+".json") }
func (r *Runtime) log(name string) string  { return filepath.Join(r.dir, name+".log") }

func (r *Runtime) load(name string) (*record, error) {
	if !nameRe.MatchString(name) {
		return nil, notFound(name)
	}
	b, err := os.ReadFile(r.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, notFound(name)
	}
	if err != nil {
		return nil, err
	}
	var rec record
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("%s: %w", r.path(name), err)
	}
	return &rec, nil
}

func (r *Runtime) save(rec *record) error {
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path(rec.Name) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path(rec.Name))
}

// PullIfMissing has nothing to pull: QEMU is the host's.
func (r *Runtime) PullIfMissing(context.Context, string) error { return nil }

// Create records a VM's command line (spec.Entrypoint, run in
// spec.WorkingDir). The name is the id.
func (r *Runtime) Create(_ context.Context, name string, spec dockerapi.ContainerSpec) (string, error) {
	if !nameRe.MatchString(name) || len(spec.Entrypoint) == 0 {
		return "", fmt.Errorf("native: invalid VM process %q", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := os.Stat(r.path(name)); err == nil {
		return "", &dockerapi.APIError{Status: http.StatusConflict, Message: "VM process " + name + " exists"}
	}
	return name, r.save(&record{Name: name, Spec: spec})
}

// Start runs the VM's process, detached from the server.
func (r *Runtime) Start(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, err := r.load(name)
	if err != nil {
		return err
	}
	if r.alive(rec) {
		return nil
	}
	lf, err := os.OpenFile(r.log(name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	cmd := exec.Command(rec.Spec.Entrypoint[0], rec.Spec.Entrypoint[1:]...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = rec.Spec.WorkingDir, lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", filepath.Base(rec.Spec.Entrypoint[0]), err)
	}
	rec.PID, rec.Birth, rec.Started, rec.Finished, rec.ExitCode = cmd.Process.Pid, birth(cmd.Process.Pid), time.Now().UTC(), time.Time{}, 0
	err = r.save(rec)
	if err != nil {
		_ = cmd.Process.Kill()
	}
	done := make(chan struct{})
	r.exited[name] = done
	go func() {
		_ = cmd.Wait()
		r.mu.Lock()
		// Removed meanwhile, or started again: not this process's record.
		if cur, err := r.load(name); err == nil && cur.PID == cmd.Process.Pid {
			cur.PID, cur.Birth, cur.Finished, cur.ExitCode = 0, "", time.Now().UTC(), cmd.ProcessState.ExitCode()
			_ = r.save(cur)
		}
		if r.exited[name] == done {
			delete(r.exited, name)
		}
		r.mu.Unlock()
		close(done)
	}()
	return err
}

// alive reports whether the record's process runs. The caller holds r.mu.
func (r *Runtime) alive(rec *record) bool {
	if rec.PID == 0 {
		return false
	}
	if r.exited[rec.Name] != nil {
		return true // our child, not reaped yet
	}
	return syscall.Kill(rec.PID, 0) == nil && rec.Birth != "" && birth(rec.PID) == rec.Birth
}

// birth is a process's start time as ps prints it ("" if it is gone).
func birth(pid int) string { return ps(pid, "lstart=") }

func ps(pid int, format string) string {
	cmd := exec.Command("ps", "-o", format, "-p", strconv.Itoa(pid))
	cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (r *Runtime) running(name string) (*record, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, err := r.load(name)
	if err != nil {
		return nil, false, err
	}
	return rec, r.alive(rec), nil
}

// wait blocks until the process is gone, or d passes.
func (r *Runtime) wait(ctx context.Context, name string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if _, up, err := r.running(name); err != nil || !up {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// signal sends sig to the record's process, if it still is that process.
func (r *Runtime) signal(name string, sig syscall.Signal) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, err := r.load(name)
	if err != nil {
		return err
	}
	if !r.alive(rec) {
		return nil
	}
	if err := syscall.Kill(rec.PID, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// Stop presses the VM's power button (ACPI) and kills it after timeout.
func (r *Runtime) Stop(ctx context.Context, name string, timeout time.Duration) error {
	rec, up, err := r.running(name)
	if err != nil || !up {
		return err
	}
	if sock := rec.Spec.Labels[LabelPower]; sock != "" && powerdown(rec.Spec.WorkingDir, sock) == nil {
		if r.wait(ctx, name, timeout) {
			return nil
		}
	}
	return r.Kill(context.WithoutCancel(ctx), name)
}

// Kill ends the VM's process at once: SIGTERM lets QEMU close its disk
// images, SIGKILL follows if it does not go.
func (r *Runtime) Kill(ctx context.Context, name string) error {
	for _, s := range []struct {
		sig  syscall.Signal
		wait time.Duration
	}{{syscall.SIGTERM, 3 * time.Second}, {syscall.SIGKILL, 5 * time.Second}} {
		if err := r.signal(name, s.sig); err != nil {
			return err
		}
		if r.wait(context.WithoutCancel(ctx), name, s.wait) {
			return nil
		}
	}
	return fmt.Errorf("native: VM process %s does not end", name)
}

// Remove kills the VM's process and forgets it. An unknown name is not an
// error.
func (r *Runtime) Remove(ctx context.Context, name string) error {
	if _, _, err := r.running(name); dockerapi.IsNotFound(err) {
		return nil
	}
	if err := r.Kill(ctx, name); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_ = os.Remove(r.log(name))
	return os.Remove(r.path(name))
}

// Inspect returns the VM process's state.
func (r *Runtime) Inspect(_ context.Context, name string) (*dockerapi.State, error) {
	rec, up, err := r.running(name)
	if err != nil {
		return nil, err
	}
	return &dockerapi.State{Status: rec.status(up), Running: up, ExitCode: rec.ExitCode, StartedAt: rec.Started, FinishedAt: rec.Finished, Image: rec.Spec.Image}, nil
}

func (rec *record) status(up bool) string {
	switch {
	case up:
		return "running"
	case rec.Started.IsZero():
		return "created"
	}
	return "exited"
}

// Stats samples the VM process's CPU and memory use.
func (r *Runtime) Stats(_ context.Context, name string) (*dockerapi.Stats, error) {
	rec, up, err := r.running(name)
	if err != nil {
		return nil, err
	}
	if !up {
		return &dockerapi.Stats{}, nil
	}
	f := strings.Fields(ps(rec.PID, "%cpu=,rss="))
	if len(f) != 2 {
		return nil, fmt.Errorf("native: ps %d: %q", rec.PID, f)
	}
	cpu, _ := strconv.ParseFloat(f[0], 64)
	rss, _ := strconv.ParseUint(f[1], 10, 64)
	return &dockerapi.Stats{CPUPercent: cpu, MemBytes: rss << 10, MemLimit: hostinfo.Mem().Total}, nil
}

// ListByLabel lists the VM processes, running or not, carrying label.
func (r *Runtime) ListByLabel(_ context.Context, label string) ([]dockerapi.Summary, error) {
	files, err := filepath.Glob(filepath.Join(r.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []dockerapi.Summary
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		rec, up, err := r.running(name)
		if err != nil {
			continue
		}
		if _, ok := rec.Spec.Labels[label]; ok {
			out = append(out, dockerapi.Summary{ID: name, Names: []string{name}, State: rec.status(up), Labels: rec.Spec.Labels})
		}
	}
	return out, nil
}

// Logs returns the last tail lines QEMU printed.
func (r *Runtime) Logs(_ context.Context, name string, tail int) (string, error) {
	if !nameRe.MatchString(name) {
		return "", notFound(name)
	}
	b, err := os.ReadFile(r.log(name))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	l := strings.SplitAfter(string(b), "\n")
	return strings.Join(l[max(0, len(l)-tail-1):], ""), nil
}

// powerdown sends system_powerdown over the VM's spare QMP socket.
func powerdown(dir, sock string) error {
	c, err := dialUnix(filepath.Join(dir, sock))
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	rd := bufio.NewReader(c)
	if _, err := rd.ReadString('\n'); err != nil { // greeting
		return err
	}
	for _, cmd := range []string{"qmp_capabilities", "system_powerdown"} {
		if _, err := fmt.Fprintf(c, "{\"execute\":%q}\n", cmd); err != nil {
			return err
		}
		for {
			l, err := rd.ReadString('\n')
			if err != nil {
				return err
			}
			if strings.Contains(l, `"error"`) {
				return fmt.Errorf("%s: %s", cmd, strings.TrimSpace(l))
			}
			if strings.Contains(l, `"return"`) {
				break // events come in between
			}
		}
	}
	return nil
}
