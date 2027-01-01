package vmm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qfa/internal/events"
	"qfa/internal/qga"
)

// The part after the fork, on an agent that runs the commands here.
func TestExperiment(t *testing.T) {
	m, vm, _ := collectVM(t)
	vm.Events = events.NewLog(200)
	crash(vm, "from before the fork")
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("pushed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh := func(s ...string) (c []ExperimentCommand) {
		for _, x := range s {
			c = append(c, ExperimentCommand{Shell: x, Timeout: 20 * time.Second})
		}
		return c
	}
	run := func(o ExperimentOptions) *ExperimentResult {
		t.Helper()
		o.CrashWait = 300 * time.Millisecond
		res := &ExperimentResult{}
		if err := m.experiment(context.Background(), vm, o, &TaskRun{Task: Task{ID: "t"}}, res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	outcomes := func(r *ExperimentResult) string {
		var s []string
		for _, x := range r.Steps {
			s = append(s, x.Outcome)
		}
		return r.Outcome + ": " + strings.Join(s, " ")
	}

	dst := filepath.Join(dir, "dst")
	r := run(ExperimentOptions{Push: []ExperimentPush{{src, dst}}, Steps: sh("cat "+dst, "echo x > "+dir+"/a.log; echo e >&2"), Files: []string{dir + "/*.log", dir + "/none"}})
	if outcomes(r) != "ok: ok ok" || r.Steps[0].Stdout != "pushed\n" || r.Steps[1].Stderr != "e\n" || len(r.Artifacts) != 1 || r.Artifacts[0].Note != "experiment t" || len(r.Notes) != 1 {
		t.Fatalf("%s %+v", outcomes(r), r)
	}

	// A failure ends it, unless told to go on; its files are still taken.
	o := ExperimentOptions{Steps: sh("exit 3", "echo later"), Files: []string{dir + "/a.log"}}
	if r = run(o); outcomes(r) != "failed: failed" || *r.Steps[0].ExitCode != 3 || r.Skipped != 1 || len(r.Artifacts) != 1 {
		t.Fatalf("%s %+v", outcomes(r), r)
	}
	o.KeepGoing = true
	if r = run(o); outcomes(r) != "failed: failed ok" || r.Skipped != 0 {
		t.Fatalf("%s %+v", outcomes(r), r)
	}

	// Out of time: killed, with what it printed.
	r = run(ExperimentOptions{Steps: []ExperimentCommand{{Path: "/bin/sh", Args: []string{"-c", "echo so far; sleep 60"}, Timeout: time.Second}}})
	if outcomes(r) != "timeout: timeout" || r.Steps[0].Stdout != "so far\n" || r.Steps[0].Seconds > 15 {
		t.Fatalf("%s %+v", outcomes(r), r)
	}

	// A crash ends the command that hangs in it, and is archived.
	time.AfterFunc(time.Second, func() { crash(vm, "BUG: in the experiment") })
	r = run(ExperimentOptions{Steps: sh("sleep 15", "echo later"), KeepGoing: true})
	if outcomes(r) != "crash: crash" || r.Skipped != 1 || r.Steps[0].Seconds > 10 || len(r.Artifacts) != 1 || r.Artifacts[0].Kind != "crash" {
		t.Fatalf("%s %+v", outcomes(r), r)
	}
	// The agent goes away before the crash is known, as in a blue screen.
	good := vm.qga
	time.AfterFunc(500*time.Millisecond, func() {
		vm.mu.Lock()
		vm.qga = qga.New(filepath.Join(dir, "nobody"))
		vm.mu.Unlock()
	})
	time.AfterFunc(3*time.Second, func() { crash(vm, "BUG: blue") })
	r = run(ExperimentOptions{Steps: sh("sleep 15")})
	vm.mu.Lock()
	vm.qga = good
	vm.mu.Unlock()
	if outcomes(r) != "crash: crash" {
		t.Fatalf("%s %+v", outcomes(r), r)
	}
	// One that shows after the last command counts too.
	time.AfterFunc(400*time.Millisecond, func() { crash(vm, "BUG: late") })
	o = ExperimentOptions{Steps: sh("sleep 0.3")}
	if r = run(o); r.Outcome != "crash" {
		t.Fatalf("%s %+v", outcomes(r), r)
	}
}

func TestExperimentRefuses(t *testing.T) {
	m, vm, _ := collectVM(t)
	ok := []ExperimentCommand{{Shell: "true"}}
	for want, o := range map[string]ExperimentOptions{
		"no command":    {},
		"step 2":        {Steps: append(ok, ExperimentCommand{})},
		"shell or path": {Steps: []ExperimentCommand{{Shell: "x", Path: "/x"}}},
		"keep must be":  {Steps: ok, Keep: "yes"},
	} {
		if _, err := m.Experiment(context.Background(), vm.ID, o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	if len(m.Tasks("", false, 0)) != 0 {
		t.Error("a refused experiment started a task")
	}
}
