package vmm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTasks(t *testing.T) {
	root := t.TempDir()
	m, err := New(Config{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	// done, with progress and a log
	res, err := m.RunTask(context.Background(), "test", "abcd0123", "ok", func(ctx context.Context, tr *TaskRun) (any, error) {
		tr.SetProgress(0.5)
		tr.Logf("half")
		return 42, nil
	})
	if err != nil || res != 42 {
		t.Fatalf("RunTask = %v, %v", res, err)
	}
	// failed
	if _, err := m.RunTask(context.Background(), "test", "", "bad", func(context.Context, *TaskRun) (any, error) {
		return nil, errors.New("boom")
	}); err == nil || err.Error() != "boom" {
		t.Fatalf("failed task: %v", err)
	}
	// cancelled while running
	started := make(chan struct{})
	bg := m.StartTask(context.Background(), "test", "", "slow", func(ctx context.Context, _ *TaskRun) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	<-started
	if running := m.Tasks("", true, 0); len(running) != 1 || running[0].ID != bg.ID {
		t.Fatalf("running tasks: %+v", running)
	}
	if err := m.CancelTask(bg.ID); err != nil {
		t.Fatal(err)
	}
	info, err := m.TaskInfo(context.Background(), bg.ID, 5*time.Second)
	if err != nil || info.State != "cancelled" {
		t.Fatalf("cancelled task: %+v, %v", info, err)
	}
	if err := m.CancelTask(bg.ID); err == nil {
		t.Fatal("cancelling a finished task worked")
	}
	all := m.Tasks("", false, 0)
	if len(all) != 3 || all[0].Title != "slow" {
		t.Fatalf("tasks: %+v", all)
	}
	if mine := m.Tasks("abcd0123", false, 0); len(mine) != 1 || mine[0].State != "done" || mine[0].Progress != 1 {
		t.Fatalf("VM tasks: %+v", mine)
	}
	// kept across restarts
	if _, err := os.Stat(filepath.Join(root, tasksFile)); err != nil {
		t.Fatal(err)
	}
	m2, _ := New(Config{Root: root})
	again := m2.Tasks("", false, 0)
	if len(again) != 3 {
		t.Fatalf("reloaded tasks: %+v", again)
	}
	full, _ := m2.TaskInfo(context.Background(), again[len(again)-1].ID, 0)
	if full.Title != "ok" || len(full.Log) != 2 || full.Log[0][9:] != "half" {
		t.Fatalf("reloaded log: %+v", full)
	}
}

func TestMetricSet(t *testing.T) {
	s := metricSet{}
	base := int64(1_700_000_000) / 1800 * 1800
	for i := range 40 { // 400 s of samples, 10 s apart
		s.add(MetricPoint{T: base + int64(i)*10, CPU: float64(i % 2 * 100), Mem: 1000})
	}
	if n := len(s["hour"].Points); n != 39 {
		t.Fatalf("hour points: %d", n)
	}
	day := s["day"]
	if len(day.Points) != 1 || day.Points[0].T != base || day.Points[0].CPU != 50 || day.Points[0].Mem != 1000 {
		t.Fatalf("day: %+v", day.Points)
	}
	if len(day.Acc) != 10 { // 300..390 s: the step being filled
		t.Fatalf("day acc: %d", len(day.Acc))
	}
	if len(s["week"].Points) != 0 {
		t.Fatalf("week: %+v", s["week"].Points)
	}
}
