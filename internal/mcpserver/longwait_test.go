package mcpserver

import (
	"context"
	"errors"
	"testing"
	"time"

	"qfa/internal/vmm"
)

func TestOrTask(t *testing.T) {
	m, err := vmm.New(vmm.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{mgr: m}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	none := 0

	// In time: the result, or the error.
	out, task, err := orTask(ctx, s, time.Now(), nil, "k", "", "fast", func(context.Context, *vmm.TaskRun) (lifecycleOut, error) {
		return lifecycleOut{OK: true, Message: "up"}, nil
	})
	if err != nil || task != nil || out.Message != "up" {
		t.Errorf("fast: %+v %+v %v", out, task, err)
	}
	if _, task, err = orTask(ctx, s, time.Now(), nil, "k", "", "bad", func(context.Context, *vmm.TaskRun) (int, error) {
		return 0, errors.New("no agent")
	}); err == nil || err.Error() != "no agent" || task != nil {
		t.Errorf("failed: %+v %v", task, err)
	}

	// Not in time: the task, which outlives the call and has the result. The
	// time the call took before counts.
	for name, c := range map[string]struct {
		start time.Time
		wait  *int
	}{"wait 0": {time.Now(), &none}, "late": {time.Now().Add(-time.Minute), nil}} {
		release := make(chan struct{})
		cctx, hangup := context.WithCancel(ctx)
		out, task, err := orTask(cctx, s, c.start, c.wait, "k", "", name, func(ctx context.Context, _ *vmm.TaskRun) (lifecycleOut, error) {
			select {
			case <-release:
				return lifecycleOut{Message: "up"}, nil
			case <-ctx.Done():
				return lifecycleOut{}, ctx.Err()
			}
		})
		hangup()
		if err != nil || task == nil || task.State != "running" || out.Message != "" {
			t.Fatalf("%s: %+v %+v %v", name, out, task, err)
		}
		close(release)
		task, err = m.TaskInfo(ctx, task.ID, 10*time.Second)
		if err != nil || task.State != "done" || task.Result.(lifecycleOut).Message != "up" {
			t.Errorf("%s, later: %+v %v", name, task, err)
		}
	}
}
