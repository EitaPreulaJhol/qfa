package qga

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAgent answers guest-sync-delimited, guest-exec and guest-exec-status.
func fakeAgent(t *testing.T, alive bool) string {
	t.Helper()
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
				polls := 0
				for {
					line, err := rd.ReadBytes('\n')
					if err != nil {
						return
					}
					if !alive {
						continue
					}
					for len(line) > 0 && line[0] == 0xff {
						line = line[1:]
					}
					var req struct {
						Execute   string         `json:"execute"`
						Arguments map[string]any `json:"arguments"`
					}
					_ = json.Unmarshal(line, &req)
					enc := json.NewEncoder(conn)
					switch req.Execute {
					case "guest-sync-delimited":
						_, _ = conn.Write([]byte{0xff})
						_ = enc.Encode(map[string]any{"return": req.Arguments["id"]})
					case "guest-exec":
						pid := 7
						if req.Arguments["path"] == "/slow" {
							pid = 8
						}
						_ = enc.Encode(map[string]any{"return": map[string]any{"pid": pid}})
					case "guest-exec-status":
						if req.Arguments["pid"] == 8.0 {
							time.Sleep(200 * time.Millisecond)
						}
						polls++
						if polls < 2 {
							_ = enc.Encode(map[string]any{"return": map[string]any{"exited": false}})
							continue
						}
						_ = enc.Encode(map[string]any{"return": map[string]any{
							"exited": true, "exitcode": 3,
							"out-data": base64.StdEncoding.EncodeToString([]byte("0123456789")),
							"err-data": base64.StdEncoding.EncodeToString([]byte("boom")),
						}})
					default:
						_ = enc.Encode(map[string]any{"error": map[string]any{"class": "CommandNotFound", "desc": req.Execute}})
					}
				}
			}(conn)
		}
	}()
	return path
}

func TestExecCapsOutputKeepingTail(t *testing.T) {
	c := New(fakeAgent(t, true))
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.Exec(ctx, "/bin/sh", []string{"-c", "x"}, nil, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Exited || res.ExitCode == nil || *res.ExitCode != 3 {
		t.Fatalf("res = %+v", res)
	}
	if res.Stdout != "…[truncated]…6789" || !res.StdoutTruncated || res.Stderr != "boom" {
		t.Fatalf("stdout=%q trunc=%v stderr=%q", res.Stdout, res.StdoutTruncated, res.Stderr)
	}
	var qerr *Error
	if err := c.Call(ctx, "guest-bogus", nil, nil); err == nil {
		t.Fatal("expected error")
	} else if e, ok := err.(*Error); !ok || e.Class != "CommandNotFound" {
		t.Fatalf("err = %v (%T) %v", err, err, qerr)
	}
}

func TestMissingAgentFailsFast(t *testing.T) {
	old := syncTimeout
	syncTimeout = 200 * time.Millisecond
	defer func() { syncTimeout = old }()
	c := New(fakeAgent(t, false))
	defer c.Close()
	start := time.Now()
	if err := c.Ping(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestSlowAgent(t *testing.T) {
	c := New(fakeAgent(t, true))
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.PollTimeout = 50 * time.Millisecond
	if _, err := c.Exec(ctx, "/slow", nil, nil, 0); err == nil || !strings.Contains(err.Error(), "did not say within 50ms") {
		t.Fatalf("err = %v", err)
	}
	c.PollTimeout = 3 * time.Second
	if res, err := c.Exec(ctx, "/slow", nil, nil, 0); err != nil || !res.Exited {
		t.Fatalf("%+v %v", res, err)
	}
}
