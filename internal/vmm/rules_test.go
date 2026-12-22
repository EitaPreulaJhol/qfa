package vmm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qfa/internal/events"
)

func rulesVM(t *testing.T, rules ...Rule) (*Manager, *VM) {
	t.Helper()
	m, vm, _ := collectVM(t)
	vm.Events = events.NewLog(200)
	crash(vm, "from before the rule")
	for _, r := range rules {
		if err := m.SetRule(context.Background(), vm.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.RuleEngine(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(200 * time.Millisecond) // it begins with the events from now on
	return m, vm
}

func crash(vm *VM, detail string) {
	vm.Events.Publish(events.Event{Class: events.ClassCrash, Type: "oops", Source: "serial", Detail: detail})
}

// waitRule waits until the VM's first rule has run n times and rests.
func waitRule(t *testing.T, m *Manager, vm *VM, n int) Rule {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		vm.mu.Lock()
		r, busy := vm.EventRules[0], vm.ruleBusy
		vm.mu.Unlock()
		if r.Runs >= n && !busy {
			return r
		}
	}
	t.Fatalf("no run %d: %+v %+v", n, vm.Rules(), m.Tasks(vm.ID, false, 0))
	return Rule{}
}

func TestRules(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	m, vm := rulesVM(t, Rule{Name: "r", On: []string{"crash"}, Match: "BUG", MaxRuns: 2, Do: []RuleAction{
		{Action: "crash_collect", NoMemory: true}, {Action: "guest_exec", Shell: "echo x >> " + out}}})
	time.Sleep(1200 * time.Millisecond) // two ticks
	if r := vm.Rules()[0]; r.Runs != 0 {
		t.Fatalf("an old event triggered it: %+v", r)
	}
	crash(vm, "something else")
	crash(vm, "BUG: one")
	crash(vm, "BUG: the same one, on the console")
	r := waitRule(t, m, vm, 1)
	task, err := m.TaskInfo(context.Background(), r.LastRun, 0)
	if err != nil || task.State != "done" || len(task.Result.(*RuleRun).Artifacts) != 1 {
		t.Fatalf("%+v %v", task, err)
	}
	time.Sleep(1200 * time.Millisecond)
	if r = vm.Rules()[0]; r.Runs != 1 || r.Disabled != "" {
		t.Fatalf("one crash is one run: %+v", r)
	}
	crash(vm, "BUG: two")
	if r = waitRule(t, m, vm, 2); !strings.Contains(r.Disabled, "max_runs") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(out); string(b) != "x\nx\n" {
		t.Fatalf("ran %q", b)
	}
	b, _ := os.ReadFile(filepath.Join(vm.dir, "vm.json"))
	if !strings.Contains(string(b), "max_runs (2) reached") {
		t.Fatalf("not saved: %s", b)
	}
	if err := m.RemoveRule(vm.ID, "r"); err != nil || len(vm.Rules()) != 0 || m.RemoveRule(vm.ID, "r") == nil {
		t.Fatalf("remove: %v %+v", err, vm.Rules())
	}
}

// A command that crashes the guest ends its step; one that fails, or a
// cancelled run, disables the rule.
func TestRuleEnds(t *testing.T) {
	m, vm := rulesVM(t, Rule{Name: "r", On: []string{"oops"}, MaxRuns: 9, Do: []RuleAction{{Action: "guest_exec", Shell: "sleep 60"}}})
	crash(vm, "a")
	running := func() string {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if l := m.Tasks(vm.ID, true, 0); len(l) == 1 {
				return l[0].ID
			}
		}
		t.Fatal("no task")
		return ""
	}
	running()
	time.Sleep(500 * time.Millisecond)
	crash(vm, "b: of the command")
	if r := waitRule(t, m, vm, 1); r.Disabled != "" {
		t.Fatalf("%+v", r)
	}
	crash(vm, "c")
	id := running()
	time.Sleep(200 * time.Millisecond)
	if err := m.CancelTask(id); err != nil {
		t.Fatal(err)
	}
	if r := waitRule(t, m, vm, 2); !strings.Contains(r.Disabled, "cancelled") {
		t.Fatalf("%+v", r)
	}
}

func TestRuleCheck(t *testing.T) {
	ok := Rule{Name: "r", On: []string{"crash"}, MaxRuns: 1, Do: []RuleAction{{Action: "wait_agent"}}}
	if err := ok.check(); err != nil || ok.Do[0].TimeoutS != 120 {
		t.Fatalf("%v %+v", err, ok)
	}
	for name, change := range map[string]func(*Rule){
		"name":     func(r *Rule) { r.Name = "a b" },
		"on":       func(r *Rule) { r.On = nil },
		"match":    func(r *Rule) { r.Match = "(" },
		"runs":     func(r *Rule) { r.MaxRuns = 0 },
		"action":   func(r *Rule) { r.Do = []RuleAction{{Action: "rm"}} },
		"shell":    func(r *Rule) { r.Do = []RuleAction{{Action: "guest_exec"}} },
		"snapshot": func(r *Rule) { r.Do = []RuleAction{{Action: "snapshot_restore", Snapshot: "../x"}} },
	} {
		r := Rule{Name: "r", On: []string{"crash"}, MaxRuns: 1, Do: []RuleAction{{Action: "wait_agent"}}}
		if change(&r); r.check() == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
