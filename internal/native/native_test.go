package native

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qfa/internal/dockerapi"
)

func spec(dir string, argv ...string) dockerapi.ContainerSpec {
	return dockerapi.ContainerSpec{Entrypoint: argv, WorkingDir: dir, Labels: map[string]string{"qfa.vm": "x"}}
}

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	r, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.Create(ctx, "vm-a", spec(root, "/bin/sh", "-c", "echo hello; exec sleep 60"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Create(ctx, "vm-a", spec(root, "/bin/sh")); err == nil {
		t.Error("a second Create of the same name worked")
	}
	if st, _ := r.Inspect(ctx, id); st.Status != "created" || st.Running {
		t.Errorf("before Start: %+v", st)
	}
	if err := r.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.Inspect(ctx, id); !st.Running {
		t.Errorf("after Start: %+v", st)
	}
	time.Sleep(200 * time.Millisecond)
	if l, _ := r.Logs(ctx, id, 10); !strings.Contains(l, "hello") {
		t.Errorf("log %q", l)
	}
	if st, err := r.Stats(ctx, id); err != nil || st.MemBytes == 0 {
		t.Errorf("stats %+v %v", st, err)
	}

	// Another server (a restart) finds the same process and can end it.
	r2, _ := New(root)
	l, _ := r2.ListByLabel(ctx, "qfa.vm")
	if len(l) != 1 || l[0].State != "running" || l[0].ID != id {
		t.Fatalf("after a restart: %+v", l)
	}
	if err := r2.Kill(ctx, id); err != nil {
		t.Fatal(err)
	}
	if st, _ := r2.Inspect(ctx, id); st.Running || st.Status != "exited" {
		t.Errorf("after Kill: %+v", st)
	}
	if err := r.Remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Inspect(ctx, id); !dockerapi.IsNotFound(err) {
		t.Errorf("after Remove: %v", err)
	}
	if err := r.Remove(ctx, id); err != nil {
		t.Errorf("a second Remove: %v", err)
	}
}

func TestExitCode(t *testing.T) {
	ctx := context.Background()
	r, _ := New(t.TempDir())
	id, _ := r.Create(ctx, "vm-b", spec(t.TempDir(), "/bin/sh", "-c", "exit 3"))
	if err := r.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	r.wait(ctx, id, 5*time.Second)
	if st, _ := r.Inspect(ctx, id); st.Running || st.ExitCode != 3 {
		t.Errorf("%+v", st)
	}
}

// A record whose PID now is some other process's must not be signalled.
func TestReusedPID(t *testing.T) {
	ctx := context.Background()
	r, _ := New(t.TempDir())
	id, _ := r.Create(ctx, "vm-c", spec(t.TempDir(), "/bin/sh"))
	rec, _ := r.load(id)
	rec.PID, rec.Birth, rec.Started = os.Getpid(), "Thu Jan  1 00:00:00 1970", time.Now()
	if err := r.save(rec); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.Inspect(ctx, id); st.Running {
		t.Error("a reused PID counts as the VM")
	}
	if err := r.Remove(ctx, id); err != nil { // would kill this test
		t.Error(err)
	}
}

func TestCheckRoot(t *testing.T) {
	if err := CheckRoot(t.TempDir()); err != nil {
		t.Error(err)
	}
	if err := CheckRoot(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing root passed")
	}
	if err := CheckRoot("/x,y"); err == nil {
		t.Error("a comma passed")
	}
}
