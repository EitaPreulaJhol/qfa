package vmm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"qfa/internal/tailout"
)

// Tasks are qfa's long operations (backups, restores, copies, clones,
// deploys, downloads): a state, a progress, a
// log, and a way to cancel them. Finished tasks are kept in
// QFA_ROOT/tasks.jsonl (the last tasksKept).

// Task is one long operation.
type Task struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	VM       string     `json:"vm,omitempty"`
	User     string     `json:"user,omitempty"` // who started it (access control on)
	Title    string     `json:"title"`
	State    string     `json:"state"` // queued, running, done, failed, cancelled
	Progress float64    `json:"progress"`
	Step     string     `json:"step,omitempty"` // of a vm_create task: download, create, boot, ready
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended,omitempty"`
	Error    string     `json:"error,omitempty"`
	Result   any        `json:"result,omitempty"`
	// Output is what the guest command of a guest_exec task wrote so far;
	// once it has ended, Result has it.
	Output *tailout.Output `json:"output,omitempty"`
	Log    []string        `json:"log,omitempty"`
}

// TaskRun is a task being run: what the operation reports to.
type TaskRun struct {
	Task
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}

	partial string // guest file with the command's output so far
}

const (
	tasksKept   = 200
	taskLogKept = 400
	tasksFile   = "tasks.jsonl"
)

type taskBook struct {
	mu    sync.Mutex
	tasks map[string]*TaskRun
	order []string // oldest first
	ready bool
	file  sync.Mutex // held while tasks.jsonl is written
}

// Logf adds a line to the task's log.
func (t *TaskRun) Logf(format string, args ...any) {
	line := time.Now().UTC().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	t.mu.Lock()
	t.Log = append(t.Log, line)
	if len(t.Log) > taskLogKept {
		t.Log = append(t.Log[:1:1], t.Log[len(t.Log)-taskLogKept+1:]...)
	}
	t.mu.Unlock()
}

// SetProgress sets the task's progress (0 to 1).
func (t *TaskRun) SetProgress(p float64) {
	t.mu.Lock()
	t.Progress = min(max(p, 0), 1)
	t.mu.Unlock()
}

func (t *TaskRun) setState(s string) {
	t.mu.Lock()
	t.State = s
	t.mu.Unlock()
}

func (t *TaskRun) setOutput(o *tailout.Output) {
	t.mu.Lock()
	t.Output = o
	t.mu.Unlock()
}

// view is a copy of the task to return (logTail lines of its log; -1: all).
func (t *TaskRun) view(logTail int) Task {
	t.mu.Lock()
	defer t.mu.Unlock()
	v := t.Task
	v.Log = nil
	if logTail < 0 || logTail >= len(t.Log) {
		v.Log = append([]string(nil), t.Log...)
	} else if logTail > 0 {
		v.Log = append([]string(nil), t.Log[len(t.Log)-logTail:]...)
	}
	return v
}

func (m *Manager) loadTasks() {
	b := &m.tasks
	if b.ready {
		return
	}
	b.ready, b.tasks = true, map[string]*TaskRun{}
	data, err := os.ReadFile(filepath.Join(m.cfg.Root, tasksFile))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		t := &TaskRun{}
		if json.Unmarshal(sc.Bytes(), &t.Task) != nil || t.ID == "" {
			continue
		}
		if _, dup := b.tasks[t.ID]; !dup {
			b.order = append(b.order, t.ID)
		}
		b.tasks[t.ID] = t
	}
	b.trim()
}

func (b *taskBook) trim() {
	for len(b.order) > tasksKept {
		id := b.order[0]
		if t := b.tasks[id]; t != nil && t.Ended == nil {
			break // a running task stays
		}
		delete(b.tasks, id)
		b.order = b.order[1:]
	}
}

// persistTasks rewrites tasks.jsonl with the finished tasks.
func (m *Manager) persistTasks() {
	b := &m.tasks
	b.file.Lock() // tasks that end together write one after the other
	defer b.file.Unlock()
	var buf bytes.Buffer
	b.mu.Lock()
	for _, id := range b.order {
		t := b.tasks[id]
		if t == nil || t.Ended == nil {
			continue
		}
		v := t.view(-1)
		if line, err := json.Marshal(&v); err == nil {
			buf.Write(line)
			buf.WriteByte('\n')
		}
	}
	b.mu.Unlock()
	tmp := filepath.Join(m.cfg.Root, "."+tasksFile+".tmp")
	if os.WriteFile(tmp, buf.Bytes(), 0o644) == nil {
		_ = os.Rename(tmp, filepath.Join(m.cfg.Root, tasksFile))
	}
}

// StartTask runs fn as a task in the background and returns it at once.
// ctx gives who starts it; the task outlives it.
func (m *Manager) StartTask(ctx context.Context, kind, vm, title string, fn func(ctx context.Context, t *TaskRun) (any, error)) *Task {
	t := m.newTask(kind, vm, title, ownerOf(ctx))
	go m.runTask(context.WithoutCancel(ctx), t, fn)
	v := t.view(0)
	return &v
}

// RunTask runs fn as a task and waits for it (the caller's ctx cancels it
// too): the operation shows in the task list while the caller waits.
func (m *Manager) RunTask(ctx context.Context, kind, vm, title string, fn func(ctx context.Context, t *TaskRun) (any, error)) (any, error) {
	t := m.newTask(kind, vm, title, ownerOf(ctx))
	m.runTask(ctx, t, fn)
	v := t.view(0)
	if v.State != "done" {
		return v.Result, errors.New(v.Error)
	}
	return v.Result, nil
}

func (m *Manager) newTask(kind, vm, title, user string) *TaskRun {
	t := &TaskRun{Task: Task{ID: newID(), Kind: kind, VM: vm, User: user, Title: title, State: "running", Started: time.Now().UTC()}, done: make(chan struct{})}
	b := &m.tasks
	b.mu.Lock()
	m.loadTasks()
	b.tasks[t.ID] = t
	b.order = append(b.order, t.ID)
	b.trim()
	b.mu.Unlock()
	return t
}

func (m *Manager) runTask(parent context.Context, t *TaskRun, fn func(ctx context.Context, t *TaskRun) (any, error)) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	t.mu.Lock()
	t.cancel = cancel
	t.mu.Unlock()
	var res any
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("panic: %v", r)
			}
		}()
		res, err = fn(ctx, t)
	}()
	cancel()
	now := time.Now().UTC()
	t.mu.Lock()
	t.Ended, t.Result = &now, res
	switch {
	case err == nil:
		t.State, t.Progress = "done", 1
	case t.State == "cancelling" || errors.Is(err, context.Canceled):
		t.State, t.Error = "cancelled", err.Error()
	default:
		t.State, t.Error = "failed", err.Error()
	}
	t.mu.Unlock()
	if err != nil {
		t.Logf("%s: %v", t.State, err)
	} else {
		t.Logf("done")
	}
	m.persistTasks() // before done: who waits for the task may restart the server
	close(t.done)
}

// Tasks lists the tasks, newest first (vm: only that VM's; running:
// only unfinished ones).
func (m *Manager) Tasks(vm string, running bool, limit int) []Task {
	b := &m.tasks
	b.mu.Lock()
	m.loadTasks()
	list := make([]*TaskRun, 0, len(b.order))
	for _, id := range b.order {
		list = append(list, b.tasks[id])
	}
	b.mu.Unlock()
	out := []Task{}
	for i := len(list) - 1; i >= 0; i-- {
		v := list[i].view(1)
		if vm != "" && v.VM != vm || running && v.Ended != nil {
			continue
		}
		out = append(out, v)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	// Unfinished first, then by start time.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ended == nil && out[j].Ended != nil })
	return out
}

// TaskInfo returns a task with its whole log; wait > 0 waits that long for
// it to end.
func (m *Manager) TaskInfo(ctx context.Context, id string, wait time.Duration) (*Task, error) {
	b := &m.tasks
	b.mu.Lock()
	m.loadTasks()
	t := b.tasks[id]
	b.mu.Unlock()
	if t == nil {
		return nil, fmt.Errorf("no task %q", id)
	}
	if wait > 0 && t.done != nil {
		select {
		case <-t.done:
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	v := t.view(-1)
	return &v, nil
}

// CancelTask asks a running task to stop.
func (m *Manager) CancelTask(id string) error {
	b := &m.tasks
	b.mu.Lock()
	t := b.tasks[id]
	b.mu.Unlock()
	if t == nil {
		return fmt.Errorf("no task %q", id)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Ended != nil || t.cancel == nil {
		return fmt.Errorf("task %s is not running", id)
	}
	t.State = "cancelling"
	t.cancel()
	return nil
}

var qemuImgProgressRe = regexp.MustCompile(`\((\d+(?:\.\d+)?)/100%\)`)

// qemuImg runs qemu-img with -p, mapping its progress into the task's
// [from, to].
func qemuImg(ctx context.Context, t *TaskRun, from, to float64, args ...string) error {
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		for i, c := range data {
			if c == '\r' || c == '\n' {
				return i + 1, data[:i], nil
			}
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	for sc.Scan() {
		if mm := qemuImgProgressRe.FindSubmatch(sc.Bytes()); mm != nil && t != nil {
			p, _ := strconv.ParseFloat(string(mm[1]), 64)
			t.SetProgress(from + (to-from)*p/100)
		}
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("qemu-img %s: %v: %s", args[0], err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}
