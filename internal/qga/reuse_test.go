package qga

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A guest that gives every command the PID 7, and an agent that keeps the
// results nobody fetched, as qemu-ga does.
func TestReusedPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qga.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type entry struct {
		out   string
		polls int // until it has exited
	}
	var list []*entry
	reboot := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		rd, enc := bufio.NewReader(conn), json.NewEncoder(conn)
		for {
			line, err := rd.ReadBytes('\n')
			if err != nil {
				return
			}
			for len(line) > 0 && line[0] == 0xff {
				line = line[1:]
			}
			var req struct {
				Execute   string
				Arguments struct {
					ID   any
					Path string
					Arg  []string
				}
			}
			_ = json.Unmarshal(line, &req)
			ret := func(v any) { _ = enc.Encode(map[string]any{"return": v}) }
			switch req.Execute {
			case "guest-sync-delimited":
				_, _ = conn.Write([]byte{0xff})
				ret(req.Arguments.ID)
			case "guest-exec":
				select {
				case <-reboot:
					list = nil
				default:
				}
				list = append(list, &entry{req.Arguments.Path, len(req.Arguments.Arg)})
				ret(map[string]any{"pid": 7})
			case "guest-exec-status":
				switch {
				case len(list) == 0:
					_ = enc.Encode(map[string]any{"error": map[string]any{"class": "GenericError", "desc": "PID 7 does not exist"}})
				case list[0].polls > 0:
					list[0].polls--
					ret(map[string]any{"exited": false})
				default:
					ret(map[string]any{"exited": true, "exitcode": 0, "out-data": base64.StdEncoding.EncodeToString([]byte(list[0].out))})
					list = list[1:]
				}
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := New(path)
	exec := func(name string, polls int) {
		t.Helper()
		r, err := c.Exec(ctx, name, make([]string, polls), nil, 100)
		if err != nil || r.Stdout != name {
			t.Fatalf("%s: %+v, %v", name, r, err)
		}
	}
	forget := func() {
		if _, err := c.Launch(ctx, "nobody asks", []string{}); err != nil {
			t.Fatal(err)
		}
	}
	exec("first", 1)
	forget()
	exec("runs a while", 3)
	forget()
	exec("over at once", 0)
	exec("after that", 1)
	forget()
	reboot <- true // the agent forgets, the client does not know
	exec("after a reboot", 0)
	forget()
	reboot <- true
	exec("after a reboot, slow", 2)
	if len(c.pending) != 0 {
		t.Errorf("pending: %v", c.pending)
	}
}
