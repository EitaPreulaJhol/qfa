package qmp

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// fakeQEMU speaks just enough QMP for the client tests.
func fakeQEMU(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "qmp.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		w := json.NewEncoder(conn)
		_ = w.Encode(map[string]any{"QMP": map[string]any{"version": map[string]any{}, "capabilities": []string{}}})
		sc := bufio.NewScanner(conn)
		jobPolls := 0
		for sc.Scan() {
			var req struct {
				Execute   string         `json:"execute"`
				Arguments map[string]any `json:"arguments"`
				ID        any            `json:"id"`
			}
			_ = json.Unmarshal(sc.Bytes(), &req)
			switch req.Execute {
			case "qmp_capabilities":
				_ = w.Encode(map[string]any{"return": map[string]any{}, "id": req.ID})
			case "query-status":
				_ = w.Encode(map[string]any{"event": "STOP", "data": map[string]any{}, "timestamp": map[string]any{"seconds": 1, "microseconds": 2}})
				_ = w.Encode(map[string]any{"return": map[string]any{"status": "paused", "running": false}, "id": req.ID})
			case "snapshot-save":
				_ = w.Encode(map[string]any{"return": map[string]any{}, "id": req.ID})
			case "query-jobs":
				jobPolls++
				status := "running"
				if jobPolls > 2 {
					status = "concluded"
				}
				_ = w.Encode(map[string]any{"return": []any{map[string]any{"id": "x", "status": "running"}, map[string]any{"id": lastJob, "status": status, "error": "boom"}}, "id": req.ID})
			case "job-dismiss":
				_ = w.Encode(map[string]any{"return": map[string]any{}, "id": req.ID})
			default:
				_ = w.Encode(map[string]any{"error": map[string]any{"class": "CommandNotFound", "desc": "nope"}, "id": req.ID})
			}
			if req.Execute == "snapshot-save" {
				lastJob, _ = req.Arguments["job-id"].(string)
			}
		}
	}()
	return path
}

var lastJob string

func TestExecuteAndEvents(t *testing.T) {
	path := fakeQEMU(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	evs := make(chan Event, 4)
	c, err := Dial(ctx, path, func(e Event) { evs <- e })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var st struct {
		Status string `json:"status"`
	}
	if err := c.Execute(ctx, "query-status", nil, &st); err != nil || st.Status != "paused" {
		t.Fatalf("query-status = %+v, %v", st, err)
	}
	select {
	case e := <-evs:
		if e.Event != "STOP" || e.Time().Unix() != 1 {
			t.Fatalf("event = %+v", e)
		}
	case <-ctx.Done():
		t.Fatal("no event")
	}

	err = c.Execute(ctx, "bogus", nil, nil)
	if qe, ok := err.(*Error); !ok || qe.Class != "CommandNotFound" {
		t.Fatalf("bogus err = %v", err)
	}
}

func TestRunJobReportsError(t *testing.T) {
	path := fakeQEMU(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.RunJob(ctx, "snapshot-save", map[string]any{"tag": "t"})
	if err == nil || err.Error() != "snapshot-save: boom" {
		t.Fatalf("RunJob err = %v", err)
	}
}

func TestClosedConnection(t *testing.T) {
	path := fakeQEMU(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	<-c.Done()
	if err := c.Execute(ctx, "query-status", nil, nil); err != ErrClosed {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
}
