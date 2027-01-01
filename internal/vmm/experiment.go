package vmm

// experiment_run: try something once in a throwaway fork of a VM. Unlike
// repro_run, which counts outcomes over many runs, it reports one run in
// full: every command's output, the crash, and the files it made.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"qfa/internal/events"
)

// ExperimentOptions configures Experiment.
type ExperimentOptions struct {
	Name  string // of the fork
	Push  []ExperimentPush
	Steps []ExperimentCommand
	// Files are guest paths (* and ? match) collected after the commands.
	Files []string
	// KeepGoing runs the next commands although one failed or timed out.
	KeepGoing    bool
	CrashWait    time.Duration // after the last command, how long a crash may take to show
	CrashMemory  bool          // the crash archive has the guest's memory
	ModuleBuilds []string      // for the crash report
	Keep         string        // keep the fork: never (default), crash, failure (any outcome but ok) or always
	Note         string        // on the collected files
	MaxBytes     int           // per command and stream
}

// ExperimentPush is a file of the host to copy into the fork first.
type ExperimentPush struct {
	Src, Dest string
}

// ExperimentCommand is one command of an experiment.
type ExperimentCommand struct {
	Shell   string // or
	Path    string
	Args    []string
	Timeout time.Duration
}

func (c ExperimentCommand) String() string {
	if c.Shell != "" {
		return c.Shell
	}
	return strings.Join(append([]string{c.Path}, c.Args...), " ")
}

// ExperimentStep is how a command went.
type ExperimentStep struct {
	Command   string  `json:"command"`
	Outcome   string  `json:"outcome"` // ok (exit 0), failed, timeout, crash, error
	ExitCode  *int    `json:"exit_code,omitempty"`
	Signal    *int    `json:"signal,omitempty"`
	Stdout    string  `json:"stdout"`
	Stderr    string  `json:"stderr"`
	Truncated bool    `json:"output_truncated,omitempty"`
	Error     string  `json:"error,omitempty"`
	Seconds   float64 `json:"seconds"`
}

// ExperimentResult is an experiment task's result.
type ExperimentResult struct {
	Fork    string `json:"fork_vm_id"`
	Outcome string `json:"outcome"` // ok, or the first other outcome of a step; crash before all
	// Steps are the commands that ran: fewer than asked for if one ended it.
	Steps     []ExperimentStep `json:"steps"`
	Skipped   int              `json:"steps_skipped,omitempty"`
	Crash     *CrashReport     `json:"crash,omitempty"`
	Artifacts []Artifact       `json:"artifacts"`
	Kept      bool             `json:"kept"` // the fork is still there
	Seconds   float64          `json:"seconds"`
	Notes     []string         `json:"notes,omitempty"`
}

// Experiment runs commands in a fork of VM id, collects what they leave and
// destroys the fork, as a task with an ExperimentResult.
func (m *Manager) Experiment(ctx context.Context, id string, o ExperimentOptions) (*Task, error) {
	src, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if len(o.Steps) == 0 {
		return nil, errors.New("no command: give shell or steps")
	}
	for i, c := range o.Steps {
		if (c.Shell == "") == (c.Path == "") {
			return nil, fmt.Errorf("step %d: give shell or path, one of them", i+1)
		}
	}
	switch o.Keep {
	case "", "never", "crash", "failure", "always":
	default:
		return nil, fmt.Errorf("keep must be never, crash, failure or always, not %q", o.Keep)
	}
	if err := rrRefuse(src, "experiment_run"); err != nil {
		return nil, err
	}
	if o.Name == "" {
		o.Name = firstNonEmpty(src.Name, src.ID) + "-experiment"
	}
	title := []rune(o.Steps[0].String())
	if len(title) > 80 {
		title = append(title[:80], '…')
	}
	return m.StartTask(ctx, "experiment", id, "Experiment: "+string(title), func(ctx context.Context, t *TaskRun) (any, error) {
		start := time.Now()
		fr, err := m.Fork(ctx, id, ForkOptions{Count: 1, Names: []string{o.Name}, Start: true})
		if err != nil {
			return nil, fmt.Errorf("fork: %w", err)
		}
		vm, err := m.Get(fr.Clones[0])
		if err != nil {
			return nil, err
		}
		t.Logf("fork %s (%s) in %s", vm.ID, o.Name, time.Since(start).Round(time.Second))
		res := &ExperimentResult{Fork: vm.ID, Steps: []ExperimentStep{}, Artifacts: []Artifact{}}
		finished := false
		discard := func() {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			if err := m.Destroy(dctx, vm.ID); err != nil {
				res.Kept = true
				res.Notes = append(res.Notes, fmt.Sprintf("fork %s could not be destroyed (%v): vm_destroy it", vm.ID, err))
				t.Logf("destroy fork %s: %v", vm.ID, err)
			}
		}
		defer func() {
			if finished {
				return
			}
			// Without a result (stopped, or failed) it leaves nothing behind.
			discard()
			for _, a := range res.Artifacts {
				_ = m.DeleteArtifact(a.ID)
			}
		}()
		if err := m.experiment(ctx, vm, o, t, res); err != nil {
			return nil, err
		}
		finished = true
		res.Kept = o.Keep == "always" || o.Keep == "failure" && res.Outcome != "ok" || o.Keep == "crash" && res.Outcome == "crash"
		if res.Kept {
			res.Notes = append(res.Notes, "fork "+vm.ID+" is kept as the experiment left it: vm_destroy it when done")
		} else {
			discard()
		}
		res.Seconds = time.Since(start).Seconds()
		return res, nil
	}), nil
}

// experiment runs o in vm, a fork made for it. Its error means there is no
// result: what goes wrong in the guest is in res.
func (m *Manager) experiment(ctx context.Context, vm *VM, o ExperimentOptions, t *TaskRun, res *ExperimentResult) error {
	if o.CrashWait <= 0 {
		o.CrashWait = 5 * time.Second
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 32 << 10
	}
	if o.Note == "" {
		o.Note = "experiment " + t.ID
	}
	seq := vm.Events.Last()
	if err := m.waitAgent(ctx, vm, vm.patience(time.Minute)); err != nil {
		return err
	}
	for _, p := range o.Push {
		b, err := os.ReadFile(p.Src)
		if err == nil {
			err = vm.QGA().WriteFile(ctx, p.Dest, b)
		}
		if err != nil {
			return fmt.Errorf("copy to %s: %w", p.Dest, err)
		}
		t.Logf("copied %d bytes to %s", len(b), p.Dest)
	}

	res.Outcome = "ok"
	for i, c := range o.Steps {
		t.SetProgress(float64(i) / float64(len(o.Steps)+1))
		t.Logf("$ %s", c)
		s := m.experimentStep(ctx, vm, c, seq, o.MaxBytes, t)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t.Logf("%s in %.1f s", s.Outcome, s.Seconds)
		res.Steps = append(res.Steps, s)
		if s.Outcome == "ok" {
			continue
		}
		if res.Outcome == "ok" || s.Outcome == "crash" {
			res.Outcome = s.Outcome
		}
		if s.Outcome == "crash" || s.Outcome == "error" || !o.KeepGoing {
			break
		}
	}
	res.Skipped = len(o.Steps) - len(res.Steps)

	// A crash may show after the command that caused it.
	wctx, cancel := context.WithTimeout(ctx, o.CrashWait)
	crashes := vm.Events.Wait(wctx, seq, []string{events.ClassCrash})
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(crashes) > 0 {
		res.Outcome = "crash"
		t.Logf("the guest crashed: %s", crashes[0].Detail)
		rep, err := m.CrashReport(ctx, vm.ID, CrashReportOptions{Seq: crashes[0].Seq, ModuleBuilds: o.ModuleBuilds, MaxBytes: 4096})
		if err != nil {
			res.Notes = append(res.Notes, "crash_report: "+err.Error())
		}
		res.Crash = rep
		task, err := m.CrashCollect(ctx, vm.ID, CrashCollectOptions{Seq: crashes[0].Seq, Memory: o.CrashMemory, ModuleBuilds: o.ModuleBuilds, Note: o.Note})
		m.experimentFiles(ctx, "crash_collect", task, err, res)
	}
	if len(o.Files) > 0 {
		// A dead guest gives no files; a VM that is paused (panic) neither.
		if err := m.agentAlive(ctx, vm); err != nil {
			res.Notes = append(res.Notes, "files not collected: "+err.Error())
			return ctx.Err()
		}
		for _, f := range o.Files {
			task, err := m.PullFiles(ctx, vm.ID, PullOptions{Path: f, Note: o.Note})
			m.experimentFiles(ctx, f, task, err, res)
		}
	}
	return ctx.Err()
}

func (m *Manager) agentAlive(ctx context.Context, vm *VM) error {
	q, err := vm.QMP()
	if err != nil {
		return errors.New("the VM stopped")
	}
	var st struct {
		Running bool   `json:"running"`
		Status  string `json:"status"`
	}
	if err := q.Execute(ctx, "query-status", nil, &st); err != nil {
		return err
	}
	if !st.Running {
		return errors.New("the VM is " + st.Status)
	}
	return m.waitAgent(ctx, vm, vm.patience(5*time.Second))
}

// experimentFiles adds the artifacts of a task, or why there are none.
func (m *Manager) experimentFiles(ctx context.Context, what string, task *Task, err error, res *ExperimentResult) {
	if task, err = m.join(ctx, task, err); err != nil {
		res.Notes = append(res.Notes, what+": "+err.Error())
		return
	}
	if r, ok := task.Result.(*PullResult); ok {
		res.Artifacts = append(res.Artifacts, r.Artifacts...)
		res.Notes = append(res.Notes, r.Failed...)
	}
}

// experimentStep runs a command until it exits, the guest crashes (an event
// after seq) or its time is up; then it is killed, for what it printed.
func (m *Manager) experimentStep(ctx context.Context, vm *VM, c ExperimentCommand, seq int64, maxOut int, t *TaskRun) (s ExperimentStep) {
	s.Command = c.String()
	start := time.Now()
	defer func() { s.Seconds = time.Since(start).Seconds() }()
	path, args := c.Path, c.Args
	switch {
	case c.Shell != "" && vm.OS == "windows":
		path, args = `C:\Windows\System32\cmd.exe`, []string{"/c", c.Shell}
	case c.Shell != "":
		path, args = "/bin/sh", []string{"-c", c.Shell}
	}
	if vm.OS != "windows" {
		path, args = "/bin/sh", append([]string{"-c", ownGroup, "sh", path}, args...)
	}
	if c.Timeout <= 0 {
		c.Timeout = time.Minute
	}
	ectx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	go func() {
		if vm.Events.Wait(ectx, seq, []string{events.ClassCrash}) != nil {
			cancel()
		}
	}()
	crashed := func() bool { return len(vm.Events.Since(seq, []string{events.ClassCrash})) > 0 }
	pid, err := vm.QGA().Start(ectx, path, args, nil)
	if err != nil {
		if s.Outcome, s.Error = "error", err.Error(); crashed() {
			s.Outcome, s.Error = "crash", ""
		}
		return s
	}
	r, err := m.followExec(ectx, vm, pid, maxOut, t)
	timedOut := err == nil && !r.Exited && ctx.Err() == nil && !crashed()
	if timedOut {
		kctx, kcancel := context.WithTimeout(ctx, vm.patience(30*time.Second))
		defer kcancel()
		m.killExec(kctx, vm, pid)
		if kr, kerr := m.followExec(kctx, vm, pid, maxOut, t); kerr == nil {
			r = kr
		}
	}
	s.Stdout, s.Stderr, s.Truncated = r.Stdout, r.Stderr, r.StdoutTruncated || r.StderrTruncated
	switch {
	case crashed():
		s.Outcome = "crash"
	case timedOut:
		s.Outcome, s.Error = "timeout", "stopped after "+c.Timeout.String()
	case err != nil:
		s.Outcome, s.Error = "error", err.Error()
	case r.ExitCode != nil && *r.ExitCode == 0:
		s.Outcome, s.ExitCode = "ok", r.ExitCode
	default:
		s.Outcome, s.ExitCode, s.Signal = "failed", r.ExitCode, r.Signal
	}
	return s
}
