package vmm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"qfa/internal/events"
	"qfa/internal/qga"
	"qfa/internal/qmp"
)

// hostAgent is a guest agent whose guest is this machine.
func hostAgent(t *testing.T, path string) {
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type proc struct {
		out  bytes.Buffer
		err  bytes.Buffer
		cmd  *exec.Cmd
		done chan struct{}
	}
	var mu sync.Mutex
	files, procs := map[int]*os.File{}, map[int]*proc{}
	handle := func(cmd string, a json.RawMessage) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		var r struct {
			ID     int64    `json:"id"`
			Path   string   `json:"path"`
			Arg    []string `json:"arg"`
			Handle int      `json:"handle"`
			Offset int64    `json:"offset"`
			Whence string   `json:"whence"`
			Count  int      `json:"count"`
			PID    int      `json:"pid"`
			Mode   string   `json:"mode"`
			Buf    []byte   `json:"buf-b64"`
		}
		_ = json.Unmarshal(a, &r)
		switch cmd {
		case "guest-ping":
			return map[string]any{}, nil
		case "guest-sync-delimited":
			return r.ID, nil
		case "guest-file-open":
			flag := os.O_RDONLY
			if r.Mode == "wb" {
				flag = os.O_CREATE | os.O_TRUNC | os.O_WRONLY
			}
			f, err := os.OpenFile(r.Path, flag, 0o644)
			if err != nil {
				return nil, err
			}
			h := len(files) + 1
			files[h] = f
			return h, nil
		case "guest-file-seek":
			n, err := files[r.Handle].Seek(r.Offset, map[string]int{"set": 0, "end": 2}[r.Whence])
			return map[string]any{"position": n, "eof": false}, err
		case "guest-file-read":
			b := make([]byte, r.Count)
			n, err := io.ReadFull(files[r.Handle], b)
			return map[string]any{"count": n, "buf-b64": base64.StdEncoding.EncodeToString(b[:n]), "eof": err != nil}, nil
		case "guest-file-write":
			n, err := files[r.Handle].Write(r.Buf)
			return map[string]any{"count": n, "eof": false}, err
		case "guest-file-flush":
			return map[string]any{}, nil
		case "guest-file-close":
			return map[string]any{}, files[r.Handle].Close()
		case "guest-exec":
			p := &proc{cmd: exec.Command(r.Path, r.Arg...), done: make(chan struct{})}
			p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.err
			if err := p.cmd.Start(); err != nil {
				return nil, err
			}
			go func() { _ = p.cmd.Wait(); close(p.done) }()
			procs[p.cmd.Process.Pid] = p
			return map[string]any{"pid": p.cmd.Process.Pid}, nil
		case "guest-exec-status":
			p := procs[r.PID]
			if p == nil {
				return nil, os.ErrNotExist
			}
			select {
			case <-p.done:
			default:
				return map[string]any{"exited": false}, nil
			}
			delete(procs, r.PID)
			return map[string]any{"exited": true, "exitcode": p.cmd.ProcessState.ExitCode(), "out-data": base64.StdEncoding.EncodeToString(p.out.Bytes()),
				"err-data": base64.StdEncoding.EncodeToString(p.err.Bytes())}, nil
		}
		return nil, os.ErrInvalid
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				rd := bufio.NewReader(c)
				for {
					line, err := rd.ReadBytes('\n')
					if err != nil {
						return
					}
					var req struct {
						Execute   string          `json:"execute"`
						Arguments json.RawMessage `json:"arguments"`
					}
					_ = json.Unmarshal(bytes.TrimLeft(line, "\xff"), &req)
					ret, err := handle(req.Execute, req.Arguments)
					if req.Execute == "guest-sync-delimited" {
						_, _ = c.Write([]byte{0xff})
					}
					if err != nil {
						_ = json.NewEncoder(c).Encode(map[string]any{"error": map[string]any{"class": "GenericError", "desc": err.Error()}})
						continue
					}
					_ = json.NewEncoder(c).Encode(map[string]any{"return": ret})
				}
			}()
		}
	}()
}

// fakeQMP answers every command with query-status's reply.
func fakeQMP(t *testing.T, path string, running *atomic.Bool) *qmp.Client {
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		enc := json.NewEncoder(c)
		_ = enc.Encode(map[string]any{"QMP": map[string]any{"version": map[string]any{}, "capabilities": []string{}}})
		sc := bufio.NewScanner(c)
		for sc.Scan() {
			var req struct {
				ID any `json:"id"`
			}
			_ = json.Unmarshal(sc.Bytes(), &req)
			_ = enc.Encode(map[string]any{"id": req.ID, "return": map[string]any{"running": running.Load(), "status": "x"}})
		}
	}()
	q, err := qmp.Dial(context.Background(), path, func(qmp.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func collectVM(t *testing.T) (*Manager, *VM, *atomic.Bool) {
	t.Helper()
	m, err := New(Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	sock, err := os.MkdirTemp("", "qfa") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	running := &atomic.Bool{}
	running.Store(true)
	hostAgent(t, filepath.Join(sock, "a"))
	vm := &VM{dir: filepath.Join(m.cfg.Root, "vms", "0123abcd"), Events: events.NewLog(10), log: m.cfg.Log}
	vm.ID, vm.Name, vm.OS, vm.Owner = "0123abcd", "t", "linux", "alice"
	vm.qga, vm.qmp = qga.New(filepath.Join(sock, "a")), fakeQMP(t, filepath.Join(sock, "q"), running)
	if err := os.MkdirAll(vm.RunDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	m.vms[vm.ID] = vm
	return m, vm, running
}

func waitDone(t *testing.T, m *Manager, task *Task, err error) *Task {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.TaskInfo(context.Background(), task.ID, 30*time.Second)
	if err != nil || r.Ended == nil {
		t.Fatalf("task %+v: %v", r, err)
	}
	return r
}

func TestPullFiles(t *testing.T) {
	m, vm, _ := collectVM(t)
	ctx := context.Background()
	src := t.TempDir()
	big := bytes.Repeat([]byte("0123456789abcdef"), 200<<10) // 3.1 MiB: several reads
	for name, data := range map[string][]byte{"big one.sys": big, "a b.dmp": []byte("A"), "c'd.dmp": []byte("CD"), "x.txt": nil} {
		if err := os.WriteFile(filepath.Join(src, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vm.Events.Publish(events.Event{Class: events.ClassCrash, Type: "oops"})

	pull := func(o PullOptions) *Task {
		t.Helper()
		task, err := m.PullFiles(ctx, vm.ID, o)
		return waitDone(t, m, task, err)
	}
	r := pull(PullOptions{Path: filepath.Join(src, "big one.sys"), Note: "n"})
	if r.State != "done" {
		t.Fatalf("%+v", r)
	}
	a := r.Result.(*PullResult).Artifacts[0]
	got, _ := os.ReadFile(a.Path)
	if !bytes.Equal(got, big) || a.Size != int64(len(big)) || a.Truncated || a.CrashSeq == 0 || a.Owner != "alice" || len(a.SHA256) != 64 {
		t.Fatalf("artifact %+v (%d bytes read)", a, len(got))
	}
	r = pull(PullOptions{Path: filepath.Join(src, "big one.sys"), Offset: 10, MaxBytes: 6})
	part := r.Result.(*PullResult).Artifacts[0]
	if got, _ := os.ReadFile(part.Path); string(got) != "abcdef" || !part.Truncated {
		t.Fatalf("part %q %+v", got, part)
	}
	r = pull(PullOptions{Path: filepath.Join(src, "big one.sys"), Offset: int64(len(big)) - 6, MaxBytes: 6})
	if r.Result.(*PullResult).Artifacts[0].Truncated {
		t.Fatal("the end of the file is not truncated")
	}
	r = pull(PullOptions{Path: filepath.Join(src, "*.dmp")})
	if n := len(r.Result.(*PullResult).Artifacts); n != 2 {
		t.Fatalf("glob: %d artifacts, log %v", n, r.Log)
	}
	if r = pull(PullOptions{Path: filepath.Join(src, "none*")}); r.State != "failed" {
		t.Fatalf("no match: %+v", r)
	}
	if r = pull(PullOptions{Path: filepath.Join(src, "none")}); r.State != "failed" {
		t.Fatalf("missing file: %+v", r)
	}

	list, err := m.Artifacts(vm.ID)
	if err != nil || len(list) != 5 {
		t.Fatalf("%d artifacts, %v", len(list), err)
	}
	// They outlive the VM, and so does who may use them.
	delete(m.vms, vm.ID)
	if owner, _, ok := m.FormerAccess(vm.ID); !ok || owner != "alice" {
		t.Fatalf("former access %q %v", owner, ok)
	}
	// A copy cut off by a server restart goes; finished ones stay.
	stray := filepath.Join(m.collectDir(vm.ID), "deadbeef")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	m.cleanCollected()
	if _, err := os.Stat(stray); err == nil {
		t.Fatal("unfinished copy kept")
	}
	for _, a := range list {
		if err := m.DeleteArtifact(a.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(m.collectDir(vm.ID)); err == nil {
		t.Fatal("empty directory kept")
	}
}

func TestSaveArtifact(t *testing.T) {
	m, vm, _ := collectVM(t)
	ctx := context.Background()
	if _, err := m.SaveArtifact(ctx, vm.ID, "dump", ""); err == nil {
		t.Fatal("no dump: want an error")
	}
	dumps := filepath.Join(vm.RunDir(), "dumps")
	_ = os.MkdirAll(dumps, 0o755)
	_ = os.WriteFile(filepath.Join(dumps, "20260101T000000.dmp"), []byte("old"), 0o644)
	_ = os.WriteFile(filepath.Join(dumps, "20260102T000000.vmcore"), []byte("new"), 0o644)
	task, err := m.SaveArtifact(ctx, vm.ID, "dump", "")
	a := waitDone(t, m, task, err).Result.(*PullResult).Artifacts[0]
	_ = os.RemoveAll(dumps) // as the next dump does
	if b, _ := os.ReadFile(a.Path); string(b) != "new" || a.SHA256 != "11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437" {
		t.Fatalf("%q %+v", b, a)
	}
}

func TestExecTask(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	m, vm, running := collectVM(t)
	ctx := context.Background()
	start := func(sh string, d time.Duration) *Task {
		t.Helper()
		task, err := m.ExecTask(ctx, vm.ID, ExecOptions{Path: "/bin/sh", Args: []string{"-c", sh}, Title: sh, Timeout: d})
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	r := waitDone(t, m, start("echo hi; exit 3", time.Minute), nil)
	if e := r.Result.(*qga.ExecResult); r.State != "done" || *e.ExitCode != 3 || e.Stdout != "hi\n" {
		t.Fatalf("%+v %+v", r, e)
	}

	// Stopping the task stops the command's children too.
	pidFile := filepath.Join(t.TempDir(), "pid")
	alive := func() bool {
		b, _ := os.ReadFile(pidFile)
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return false
		}
		if syscall.Kill(pid, 0) != nil {
			return false
		}
		st, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		return !strings.Contains(string(st), ") Z ") // nobody reaps it here
	}
	child := "sleep 300 & echo $! > " + pidFile + "; wait"
	task := start(child, time.Minute)
	for i := 0; i < 100 && !alive(); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if !alive() {
		t.Fatal("the child did not start")
	}
	if err := m.CancelTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if r = waitDone(t, m, task, nil); r.State != "cancelled" || alive() {
		t.Fatalf("cancel: %s, child alive %v, log %v", r.State, alive(), r.Log)
	}
	if r = waitDone(t, m, start(child, 500*time.Millisecond), nil); r.State != "failed" || !r.Result.(*qga.ExecResult).TimedOut || alive() {
		t.Fatalf("timeout: %+v, child alive %v", r, alive())
	}

	// A paused VM is waited for, not given up on.
	running.Store(false)
	task = start("echo late", time.Minute)
	time.Sleep(300 * time.Millisecond)
	if v, _ := m.TaskInfo(ctx, task.ID, 0); v.Ended != nil {
		t.Fatalf("ended while paused: %+v", v)
	}
	running.Store(true)
	if r = waitDone(t, m, task, nil); r.Result.(*qga.ExecResult).Stdout != "late\n" {
		t.Fatalf("%+v", r)
	}
}

func TestArtifactName(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Windows\System32\ntoskrnl.exe`: "ntoskrnl.exe",
		"/etc/..":                          "_.",
		"/a/.bashrc":                       "_bashrc",
		"/a/x\"\r\ny":                      "x___y",
		"/":                                "file",
		"/a/" + strings.Repeat("x", 300) + ".dmp": strings.Repeat("x", 116) + ".dmp",
	} {
		if got := artifactName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
