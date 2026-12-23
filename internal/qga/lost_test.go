package qga

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// lossyAgent serves a file, but never answers its second read.
func lossyAgent(t *testing.T, data []byte) string {
	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		pos, reads := int64(0), 0
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			for rd := bufio.NewReader(c); ; {
				line, err := rd.ReadBytes('\n')
				if err != nil {
					break
				}
				var q struct {
					Execute   string `json:"execute"`
					Arguments struct {
						ID     int64 `json:"id"`
						Offset int64 `json:"offset"`
						Count  int64 `json:"count"`
					} `json:"arguments"`
				}
				_ = json.Unmarshal(bytes.Trim(line, "\xff\n"), &q)
				var ret any = map[string]any{}
				switch q.Execute {
				case "guest-sync-delimited":
					ret = q.Arguments.ID
					_, _ = c.Write([]byte{0xff})
				case "guest-file-open":
					ret = 7
				case "guest-file-seek":
					pos = q.Arguments.Offset
					ret = map[string]any{"position": pos}
				case "guest-file-read":
					n := min(q.Arguments.Count, 1000, int64(len(data))-pos)
					b := data[pos : pos+n]
					pos += n
					if reads++; reads == 2 {
						continue
					}
					ret = map[string]any{"count": n, "buf-b64": base64.StdEncoding.EncodeToString(b), "eof": pos == int64(len(data))}
				}
				b, _ := json.Marshal(map[string]any{"return": ret})
				_, _ = c.Write(append(b, '\n'))
			}
			c.Close()
		}
	}()
	return path
}

func TestLostAnswer(t *testing.T) {
	was := readTimeout
	readTimeout = 200 * time.Millisecond
	defer func() { readTimeout = was }()
	data := bytes.Repeat([]byte("0123456789abcde"), 300)
	got, eof, err := New(lossyAgent(t, data)).ReadFile(context.Background(), "f", 0, 1<<20)
	if err != nil || !eof || !bytes.Equal(got, data) {
		t.Errorf("%d of %d bytes, eof %v, %v", len(got), len(data), eof, err)
	}
}

func TestBusyAgent(t *testing.T) {
	c := New(lossyAgent(t, make([]byte, 5000)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, _, err := c.ReadFile(ctx, "f", 0, 1<<20); done <- err }()
	time.Sleep(300 * time.Millisecond) // it waits for the lost answer
	short, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if err := c.Ping(short); err == nil {
		t.Error("the agent was not busy")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("canceled, without an error")
		}
	case <-time.After(3 * time.Second):
		t.Error("cancel does not end the call")
	}
	if err := c.Ping(context.Background()); err != nil {
		t.Errorf("after the cancel: %v", err)
	}
}
