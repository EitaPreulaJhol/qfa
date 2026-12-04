package serial

import (
	"context"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func pair(t *testing.T, max int, onLine func(string, int64)) (*Console, net.Conn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "serial.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	con, err := Dial(context.Background(), path, max, onLine)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { con.Close() })
	guest := <-accepted
	t.Cleanup(func() { guest.Close() })
	return con, guest
}

func waitEnd(t *testing.T, c *Console, n int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for c.End() < n {
		if time.Now().After(deadline) {
			t.Fatalf("End() = %d, want >= %d", c.End(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestReadCursorsAndTrim(t *testing.T) {
	con, guest := pair(t, 100, nil)
	_, _ = guest.Write([]byte(strings.Repeat("a", 90) + strings.Repeat("b", 40)))
	waitEnd(t, con, 130)

	// Tail read.
	data, next, _, _ := con.Read(-1, 10)
	if string(data) != strings.Repeat("b", 10) || next != 130 {
		t.Fatalf("tail = %q next=%d", data, next)
	}
	// Buffer was trimmed to the last 100 bytes, so offset 0 is gone.
	data, next, dropped, more := con.Read(0, 20)
	if !dropped || !more || next != 50 || string(data) != strings.Repeat("a", 20) {
		t.Fatalf("read(0) = %q next=%d dropped=%v more=%v", data, next, dropped, more)
	}
}

func TestLinesAndCrashOffsets(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	var ends []int64
	con, guest := pair(t, 1<<20, func(l string, end int64) {
		mu.Lock()
		lines, ends = append(lines, l), append(ends, end)
		mu.Unlock()
	})
	_, _ = guest.Write([]byte("hello\r\n\x1b[1;31mBUG: oops\x1b[0m\npartial"))
	waitEnd(t, con, 35)
	// onLine runs after the buffer is updated; wait for both callbacks.
	for i := 0; i < 300; i++ {
		mu.Lock()
		n := len(lines)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 2 || lines[0] != "hello" || lines[1] != "BUG: oops" {
		t.Fatalf("lines = %q", lines)
	}
	if ends[0] != 7 {
		t.Fatalf("ends = %v", ends)
	}
}

func TestWaitForLeavesRestUnread(t *testing.T) {
	con, guest := pair(t, 1<<20, nil)
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = guest.Write([]byte("Debian login: \x1b[0mtrailing"))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, next, err := con.WaitFor(ctx, 0, regexp.MustCompile(`login: `))
	if err != nil || got != "Debian login: " {
		t.Fatalf("WaitFor = %q, %v", got, err)
	}
	waitEnd(t, con, 26)
	data, _, _, _ := con.Read(next, 100)
	if Clean(string(data)) != "trailing" {
		t.Fatalf("rest = %q", data)
	}
}

func TestWaitForTimeout(t *testing.T) {
	con, _ := pair(t, 1<<20, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := con.WaitFor(ctx, 0, regexp.MustCompile(`never`)); err == nil {
		t.Fatal("expected timeout")
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[=3hBdsDxe: loading\r\n": "BdsDxe: loading\n",
		"\x1b[1;32mok\x1b[0m":         "ok",
		"\x1b[?25l\x1b[2J\x1b[H$ ":    "$ ",
		"\x1b(Bplain":                 "plain",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanerSplitEscape(t *testing.T) {
	var c Cleaner
	var got string
	for _, chunk := range []string{"root# \x1b", "[?2004l\r\nok\x1b[?20", "04hroot# ", "\x1b[0m", "done"} {
		got += c.Clean(chunk)
	}
	if want := "root# \nokroot# done"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// A lone ESC followed by text is not held forever.
	c = Cleaner{}
	if got := c.Clean("\x1b") + c.Clean("x"); got != "\x1bx" {
		t.Errorf("lone ESC: %q", got)
	}
}
