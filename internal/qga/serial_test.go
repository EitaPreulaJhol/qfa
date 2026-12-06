package qga

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// serialAgent records every request and the bytes written to each guest
// file, and fails the test if a request exceeds limit.
type serialAgent struct {
	mu    sync.Mutex
	files map[string][]byte
	execs [][]string
	big   int
}

func fakeSerialAgent(t *testing.T, limit int) (string, *serialAgent) {
	t.Helper()
	a := &serialAgent{files: map[string][]byte{}}
	path := filepath.Join(t.TempDir(), "qga.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				rd := bufio.NewReader(conn)
				handles := map[int]string{}
				next := 1
				for {
					line, err := rd.ReadBytes('\n')
					if err != nil {
						return
					}
					line = bytes.TrimLeft(line, "\xff")
					a.mu.Lock()
					if len(line) > limit {
						a.big = max(a.big, len(line))
					}
					a.mu.Unlock()
					var req struct {
						Execute   string         `json:"execute"`
						Arguments map[string]any `json:"arguments"`
					}
					_ = json.Unmarshal(line, &req)
					enc := json.NewEncoder(conn)
					ret := func(v any) { _ = enc.Encode(map[string]any{"return": v}) }
					switch req.Execute {
					case "guest-sync-delimited":
						_, _ = conn.Write([]byte{0xff})
						ret(req.Arguments["id"])
					case "guest-file-open":
						h := next
						next++
						handles[h] = req.Arguments["path"].(string)
						a.mu.Lock()
						a.files[handles[h]] = nil
						a.mu.Unlock()
						ret(h)
					case "guest-file-write":
						b, _ := base64.StdEncoding.DecodeString(req.Arguments["buf-b64"].(string))
						p := handles[int(req.Arguments["handle"].(float64))]
						a.mu.Lock()
						a.files[p] = append(a.files[p], b...)
						a.mu.Unlock()
						ret(map[string]any{"count": len(b), "eof": false})
					case "guest-file-close", "guest-file-flush":
						ret(map[string]any{})
					case "guest-exec":
						var args []string
						for _, x := range req.Arguments["arg"].([]any) {
							args = append(args, x.(string))
						}
						a.mu.Lock()
						a.execs = append(a.execs, append([]string{req.Arguments["path"].(string)}, args...))
						a.mu.Unlock()
						ret(map[string]any{"pid": 7})
					case "guest-exec-status":
						ret(map[string]any{"exited": true, "exitcode": 0})
					default:
						_ = enc.Encode(map[string]any{"error": map[string]any{"class": "CommandNotFound", "desc": req.Execute}})
					}
				}
			}(conn)
		}
	}()
	return path, a
}

func TestSerialLimitChunksWrites(t *testing.T) {
	path, a := fakeSerialAgent(t, SerialRequestMax)
	c := New(path)
	c.SetMaxRequest(SerialRequestMax)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte("0123456789abcdef"), 4000) // 64000 bytes
	if err := c.WriteFile(ctx, `C:\x.bin`, data); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.files[`C:\x.bin`], data) {
		t.Fatalf("wrote %d bytes, want %d", len(a.files[`C:\x.bin`]), len(data))
	}
	if a.big > 0 {
		t.Fatalf("a request of %d bytes", a.big)
	}
}

func TestSerialLimitStagesBigScripts(t *testing.T) {
	path, a := fakeSerialAgent(t, SerialRequestMax)
	c := New(path)
	c.SetMaxRequest(SerialRequestMax)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	script := "Write-Output '" + strings.Repeat("x", 10000) + "'"
	if _, err := c.Exec(ctx, "powershell.exe", []string{"-NoProfile", "-Command", script}, nil, 1024); err != nil {
		t.Fatal(err)
	}
	if a.big > 0 {
		t.Fatalf("a request of %d bytes", a.big)
	}
	if len(a.execs) != 2 {
		t.Fatalf("execs %q", a.execs)
	}
	run := a.execs[0]
	file := run[len(run)-1]
	if run[0] != "powershell.exe" || run[1] != "-NoProfile" || run[len(run)-2] != "-File" || !strings.HasSuffix(file, ".ps1") {
		t.Fatalf("staged run %q", run)
	}
	if got := string(a.files[file]); got != "\xef\xbb\xbf"+script {
		t.Fatalf("staged script %d bytes", len(got))
	}
	if del := a.execs[1]; !strings.HasSuffix(del[0], "cmd.exe") || del[len(del)-1] != file {
		t.Fatalf("cleanup %q", del)
	}
	// other requests too big fail
	if _, err := c.Exec(ctx, "cmd.exe", []string{"/c", strings.Repeat("y", 5000)}, nil, 1024); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err %v", err)
	}
}
