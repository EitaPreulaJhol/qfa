package vmm

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"qfa/internal/events"
)

// Event rules: what the server does by itself when something happens to a
// VM, e.g. on a crash collect it, restore a snapshot and run the test
// again. A VM's rules run one at a time.

// Rule is an event rule of a VM.
type Rule struct {
	Name     string       `json:"name"`
	On       []string     `json:"on"`              // event types or classes
	Match    string       `json:"match,omitempty"` // regexp on the event's detail
	Do       []RuleAction `json:"do"`
	MaxRuns  int          `json:"max_runs"`
	SettleS  int          `json:"settle_s"` // wait before acting: a crash report takes a moment
	Disabled string       `json:"disabled,omitempty"`
	User     string       `json:"user,omitempty"` // who set it

	Runs    int        `json:"runs"`
	Last    *time.Time `json:"last,omitempty"`
	LastRun string     `json:"last_task,omitempty"`
	Seen    []string   `json:"seen,omitempty"` // signatures new_only skips
}

// RuleAction is one step of a rule.
type RuleAction struct {
	Action   string `json:"action" jsonschema:"crash_collect, guest_file_pull (path), snapshot_restore (snapshot), wait_agent, guest_exec (shell), vm_reset or vm_stop"`
	NewOnly  bool   `json:"new_only,omitempty" jsonschema:"crash_collect: only crashes whose signature this rule has not collected yet"`
	NoMemory bool   `json:"no_memory,omitempty" jsonschema:"crash_collect: without the memory dump"`
	Path     string `json:"path,omitempty" jsonschema:"guest_file_pull: guest path, * and ? allowed"`
	Snapshot string `json:"snapshot,omitempty" jsonschema:"snapshot_restore: its name"`
	Shell    string `json:"shell,omitempty" jsonschema:"guest_exec: the command; it is over when it exits or the guest crashes"`
	TimeoutS int    `json:"timeout_s,omitempty" jsonschema:"guest_exec (default 300) and wait_agent (default 120), max 86400"`
}

// RuleRun is the result of a rule's task.
type RuleRun struct {
	Rule      string     `json:"rule"`
	Event     string     `json:"event"`
	Signature string     `json:"signature,omitempty"`
	Steps     []string   `json:"steps"`
	Artifacts []Artifact `json:"artifacts,omitempty"`
}

const (
	rulesPerVM   = 16
	ruleSeenKept = 200
	ruleSource   = "rule" // of the events rules publish, which trigger none
)

var ruleNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func (r *Rule) check() error {
	if !ruleNameRe.MatchString(r.Name) {
		return errors.New("name: letters, digits, _ . and -, at most 64")
	}
	if len(r.On) == 0 || len(r.On) > 16 || slices.Contains(r.On, "") {
		return errors.New(`on: give event types or classes, e.g. ["crash"]`)
	}
	if _, err := regexp.Compile(r.Match); err != nil {
		return fmt.Errorf("match: %w", err)
	}
	if r.MaxRuns < 1 || r.MaxRuns > 10000 {
		return errors.New("max_runs: 1 to 10000")
	}
	if r.SettleS < 0 || r.SettleS > 600 {
		return errors.New("settle_s: 0 to 600")
	}
	if len(r.Do) == 0 || len(r.Do) > 16 {
		return errors.New("do: give 1 to 16 actions")
	}
	for i := range r.Do {
		a := &r.Do[i]
		def := 0
		switch a.Action {
		case "crash_collect", "vm_reset", "vm_stop":
		case "guest_file_pull":
			if a.Path == "" {
				return errors.New("guest_file_pull: path is missing")
			}
		case "snapshot_restore":
			if !snapNameRe.MatchString(a.Snapshot) {
				return errors.New("snapshot_restore: snapshot is missing or not a name")
			}
		case "wait_agent":
			def = 120
		case "guest_exec":
			if def = 300; a.Shell == "" {
				return errors.New("guest_exec: shell is missing")
			}
		default:
			return fmt.Errorf("unknown action %q", a.Action)
		}
		if a.TimeoutS == 0 {
			a.TimeoutS = def
		}
		if a.TimeoutS < 0 || a.TimeoutS > 86400 {
			return errors.New("timeout_s: at most 86400")
		}
	}
	return nil
}

// Rules returns a VM's rules.
func (vm *VM) Rules() []Rule {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	return append([]Rule{}, vm.EventRules...)
}

// editRules changes the rules through fn and saves them. The slice is
// replaced, not changed: copies of Meta share it.
func (vm *VM) editRules(fn func([]Rule) []Rule) error {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	vm.EventRules = fn(append([]Rule{}, vm.EventRules...))
	if len(vm.EventRules) == 0 {
		vm.EventRules = nil
	}
	return vm.saveMeta()
}

// SetRule adds a rule, or replaces the one of its name (its counts begin
// again). Events from now on trigger it.
func (m *Manager) SetRule(ctx context.Context, id string, r Rule) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	if err := r.check(); err != nil {
		return err
	}
	r.User, r.Runs, r.Last, r.LastRun, r.Seen, r.Disabled = ownerOf(ctx), 0, nil, "", nil, ""
	for _, a := range r.Do {
		if a.Action == "snapshot_restore" {
			if ok, err := m.hasSnapshot(ctx, id, a.Snapshot); err == nil && !ok {
				return fmt.Errorf("no snapshot named %q", a.Snapshot)
			}
		}
	}
	full := false
	err = vm.editRules(func(l []Rule) []Rule {
		i := slices.IndexFunc(l, func(x Rule) bool { return x.Name == r.Name })
		switch {
		case i >= 0:
			l[i] = r
		case len(l) >= rulesPerVM:
			full = true
		default:
			if len(l) == 0 {
				vm.ruleCursor = vm.Events.Last()
			}
			l = append(l, r)
		}
		return l
	})
	if full {
		return fmt.Errorf("a VM has at most %d rules", rulesPerVM)
	}
	return err
}

// RemoveRule removes a rule. A run under way goes on (task_cancel).
func (m *Manager) RemoveRule(id, name string) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	found := false
	err = vm.editRules(func(l []Rule) []Rule {
		return slices.DeleteFunc(l, func(x Rule) bool {
			found = found || x.Name == name
			return x.Name == name
		})
	})
	if err == nil && !found {
		return fmt.Errorf("no rule %q", name)
	}
	return err
}

// RuleEngine runs the VMs' rules until ctx ends. Events from while the
// server was down trigger nothing.
func (m *Manager) RuleEngine(ctx context.Context) {
	for _, vm := range m.List() {
		vm.mu.Lock()
		vm.ruleCursor = vm.Events.Last()
		vm.mu.Unlock()
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, vm := range m.List() {
			m.fireRules(ctx, vm)
		}
	}
}

// fireRules starts the rule the VM's next events trigger, if any.
func (m *Manager) fireRules(ctx context.Context, vm *VM) {
	vm.mu.Lock()
	rules, busy, cur := vm.EventRules, vm.ruleBusy, vm.ruleCursor
	vm.mu.Unlock()
	if len(rules) == 0 || busy {
		return
	}
	last := vm.Events.Last()
	if last == cur {
		return
	}
	var hit *Rule
	var ev events.Event
	if !vm.Debugging() { // someone is looking at it
	search:
		for _, e := range vm.Events.Since(cur, nil) {
			if e.Source == ruleSource || e.Seq > last {
				continue
			}
			for i := range rules {
				if rules[i].Disabled == "" && rules[i].matches(e) {
					hit, ev = &rules[i], e
					break search
				}
			}
		}
	}
	vm.mu.Lock()
	vm.ruleCursor, vm.ruleBusy = last, hit != nil
	vm.mu.Unlock()
	if hit == nil {
		return
	}
	r := *hit
	m.StartTask(withOwner(ctx, r.User), "rule", vm.ID, fmt.Sprintf("Rule %s (%s)", r.Name, ev.Type), func(ctx context.Context, t *TaskRun) (any, error) {
		return m.runRule(ctx, vm, r, ev, t)
	})
}

func (r *Rule) matches(e events.Event) bool {
	if !slices.Contains(r.On, e.Type) && !slices.Contains(r.On, e.Class) {
		return false
	}
	ok, err := regexp.MatchString(r.Match, e.Detail)
	return err == nil && ok
}

func (m *Manager) runRule(ctx context.Context, vm *VM, r Rule, ev events.Event, t *TaskRun) (*RuleRun, error) {
	restored := int64(-1) // the event log's end when a snapshot was last restored
	run := &RuleRun{Rule: r.Name, Event: strings.TrimSpace(ev.Type + " " + ev.Detail), Steps: []string{}}
	publish := func(typ, detail string) {
		vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: typ, Source: ruleSource, Detail: detail, Data: map[string]any{"rule": r.Name, "task": t.ID}})
	}
	now := time.Now().UTC()
	r.Runs++
	n := r.Runs
	m.updateRule(vm, r.Name, func(x *Rule) { x.Runs, x.Last, x.LastRun = n, &now, t.ID })
	publish("rule_started", fmt.Sprintf("%s: run %d of %d, on %s", r.Name, n, r.MaxRuns, ev.Type))

	err := func() error {
		if err := sleep(ctx, time.Duration(r.SettleS)*time.Second); err != nil {
			return err
		}
		for i, a := range r.Do {
			t.SetProgress(float64(i) / float64(len(r.Do)))
			said, err := m.ruleAction(ctx, vm, &r, a, run, &restored, t)
			if err != nil {
				return fmt.Errorf("%s: %w", a.Action, err)
			}
			t.Logf("%s: %s", a.Action, said)
			run.Steps = append(run.Steps, a.Action+": "+said)
		}
		return nil
	}()
	why := ""
	switch {
	case err != nil && ctx.Err() != nil:
		why = "a run was cancelled"
	case err != nil:
		why = "a run failed: " + err.Error()
	case n >= r.MaxRuns:
		why = fmt.Sprintf("max_runs (%d) reached", r.MaxRuns)
	}
	seen := r.Seen
	m.updateRule(vm, r.Name, func(x *Rule) {
		if x.LastRun == t.ID { // not replaced meanwhile
			x.Seen, x.Disabled = seen, why
		}
	})
	if why != "" {
		publish("rule_disabled", r.Name+": "+why)
	} else {
		publish("rule_done", r.Name+": "+strings.Join(run.Steps, "; "))
	}
	vm.mu.Lock()
	// What happened before the restore is undone, and this run's own doing.
	// What came after it, such as the crash of the command run again, counts.
	if vm.ruleCursor = vm.Events.Last(); restored >= 0 {
		vm.ruleCursor = restored
	}
	vm.ruleBusy = false
	vm.mu.Unlock()
	return run, err
}

// updateRule changes a rule if it is still there and was not replaced.
func (m *Manager) updateRule(vm *VM, name string, fn func(*Rule)) {
	_ = vm.editRules(func(l []Rule) []Rule {
		if i := slices.IndexFunc(l, func(x Rule) bool { return x.Name == name }); i >= 0 {
			fn(&l[i])
		}
		return l
	})
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (m *Manager) ruleAction(ctx context.Context, vm *VM, r *Rule, a RuleAction, run *RuleRun, restored *int64, t *TaskRun) (string, error) {
	timeout := time.Duration(a.TimeoutS) * time.Second
	switch a.Action {
	case "crash_collect":
		if a.NewOnly {
			rep, err := m.CrashReport(ctx, vm.ID, CrashReportOptions{MaxBytes: 16 << 10})
			if err != nil {
				return "", err
			}
			run.Signature = rep.Signature
			if rep.Signature != "" && slices.Contains(r.Seen, rep.Signature) {
				return "seen before: " + rep.Signature, nil
			}
		}
		task, err := m.CrashCollect(ctx, vm.ID, CrashCollectOptions{Memory: !a.NoMemory, Note: "rule " + r.Name})
		said, err := m.ruleCollect(ctx, task, err, run)
		if err == nil && run.Signature != "" {
			r.Seen = append(slices.Clone(r.Seen), run.Signature)
			r.Seen = r.Seen[max(0, len(r.Seen)-ruleSeenKept):]
		}
		return said, err
	case "guest_file_pull":
		task, err := m.PullFiles(ctx, vm.ID, PullOptions{Path: a.Path, Note: "rule " + r.Name})
		return m.ruleCollect(ctx, task, err, run)
	case "snapshot_restore":
		if vm.Debugging() || vm.kdSession() != nil {
			return "", errors.New("a debugger is attached")
		}
		d, err := m.LoadSnapshot(ctx, vm.ID, a.Snapshot)
		if err != nil {
			return "", err
		}
		*restored = vm.Events.Last()
		vm.QGA().Close() // the guest agent's state went back with the snapshot
		return fmt.Sprintf("%s (%s)", a.Snapshot, d.Round(time.Millisecond)), nil
	case "wait_agent":
		return "answers", m.waitAgent(ctx, vm, timeout)
	case "guest_exec":
		if err := m.waitAgent(ctx, vm, 30*time.Second); err != nil {
			return "", err
		}
		return m.ruleExec(ctx, vm, a.Shell, timeout, t)
	case "vm_reset":
		return "reset", m.Reset(ctx, vm.ID)
	case "vm_stop":
		return "stopped", m.Stop(ctx, vm.ID, true)
	}
	return "", errors.New("unknown action")
}

func (m *Manager) waitAgent(ctx context.Context, vm *VM, d time.Duration) error {
	for end := time.Now().Add(d); ; {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := vm.QGA().Ping(pctx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the guest agent does not answer: %w", err)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// join waits for a task that was just started, as part of another one.
func (m *Manager) join(ctx context.Context, task *Task, err error) (*Task, error) {
	if err != nil {
		return nil, err
	}
	for task.Ended == nil {
		if ctx.Err() != nil {
			_ = m.CancelTask(task.ID)
			return nil, ctx.Err()
		}
		if task, err = m.TaskInfo(ctx, task.ID, time.Minute); err != nil {
			return nil, err
		}
	}
	if task.State != "done" {
		return nil, errors.New(task.Error)
	}
	return task, nil
}

// ruleCollect waits for a task that makes artifacts.
func (m *Manager) ruleCollect(ctx context.Context, task *Task, err error, run *RuleRun) (string, error) {
	if task, err = m.join(ctx, task, err); err != nil {
		return "", err
	}
	var names []string
	if res, ok := task.Result.(*PullResult); ok {
		for _, a := range res.Artifacts {
			names = append(names, a.Name+" ("+a.ID+")")
		}
		run.Artifacts = append(run.Artifacts, res.Artifacts...)
	}
	return strings.Join(names, ", "), nil
}

// ruleExec runs a command until it exits, the guest crashes or time is up.
func (m *Manager) ruleExec(ctx context.Context, vm *VM, cmd string, timeout time.Duration, t *TaskRun) (string, error) {
	seq := vm.Events.Last()
	path, args := "/bin/sh", []string{"-c", ownGroup, "sh", "/bin/sh", "-c", cmd}
	if vm.OS == "windows" {
		path, args = `C:\Windows\System32\cmd.exe`, []string{"/c", cmd}
	}
	pid, err := vm.QGA().Start(ctx, path, args, nil)
	if err != nil {
		return "", err
	}
	ectx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	go func() {
		if vm.Events.Wait(ectx, seq, []string{events.ClassCrash}) != nil {
			cancel()
		}
	}()
	r, err := m.followExec(ectx, vm, pid, 4096, t)
	switch {
	case ctx.Err() != nil:
		return "", ctx.Err()
	case len(vm.Events.Since(seq, []string{events.ClassCrash})) > 0:
		return "the guest crashed", nil
	case err != nil:
		return "", err
	case !r.Exited:
		kctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		m.killExec(kctx, vm, pid)
		return "stopped after " + timeout.String(), nil
	case r.ExitCode != nil:
		return fmt.Sprintf("exit code %d", *r.ExitCode), nil
	}
	return "killed", nil
}
