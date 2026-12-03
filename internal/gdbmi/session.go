package gdbmi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Error is an ^error result.
type Error struct{ Msg string }

func (e *Error) Error() string { return "gdb: " + e.Msg }

// ErrExited means gdb is gone.
var ErrExited = errors.New("gdb exited")

// Session is a running gdb in MI3 mode. Commands are serialized.
type Session struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser

	cmdMu sync.Mutex // one command at a time

	mu       sync.Mutex
	token    int
	pending  map[int]chan Record
	capture  *strings.Builder // console/log output of the current command
	running  bool
	lastStop *Record
	stopCh   chan struct{} // closed and replaced on every stop
	done     chan struct{}

	// OnStop, if set, is called (on the reader goroutine) for *stopped.
	OnStop func(Record)
}

// Start launches gdb in directory dir with the given extra arguments.
func Start(dir, gdbPath string, args ...string) (*Session, error) {
	cmd := exec.Command(gdbPath, append([]string{"-q", "-nx", "--interpreter=mi3"}, args...)...)
	cmd.Dir = dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s := &Session{cmd: cmd, stdin: stdin, pending: map[int]chan Record{}, stopCh: make(chan struct{}), done: make(chan struct{})}
	go s.readLoop(stdout)
	go func() { _ = cmd.Wait() }()
	return s, nil
}

func (s *Session) readLoop(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		rec, ok := Parse(sc.Text())
		if !ok {
			continue
		}
		var stopped *Record
		s.mu.Lock()
		switch rec.Kind {
		case '~', '&', '@':
			if s.capture != nil {
				s.capture.WriteString(rec.Text)
			}
		case '^':
			if rec.Class == "running" {
				s.running = true
			}
			if ch, ok := s.pending[rec.Token]; ok {
				delete(s.pending, rec.Token)
				ch <- rec
			}
		case '*':
			switch rec.Class {
			case "running":
				s.running = true
			case "stopped":
				s.running = false
				r := rec
				s.lastStop = &r
				close(s.stopCh)
				s.stopCh = make(chan struct{})
				stopped = &r
			}
		}
		cb := s.OnStop
		s.mu.Unlock()
		if stopped != nil && cb != nil {
			cb(*stopped)
		}
	}
	s.mu.Lock()
	for t, ch := range s.pending {
		ch <- Record{Kind: '^', Class: "error", Data: map[string]any{"msg": ErrExited.Error()}}
		delete(s.pending, t)
	}
	s.mu.Unlock()
	close(s.done)
}

// Exec runs an MI command (e.g. "-stack-list-frames") and returns its
// result record and any console/log output it produced.
func (s *Session) Exec(ctx context.Context, command string) (Record, string, error) {
	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()
	select {
	case <-s.done:
		return Record{}, "", ErrExited
	default:
	}
	ch := make(chan Record, 1)
	var buf strings.Builder
	s.mu.Lock()
	s.token++
	tok := s.token
	s.pending[tok] = ch
	s.capture = &buf
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.capture = nil
		delete(s.pending, tok)
		s.mu.Unlock()
	}()
	if _, err := fmt.Fprintf(s.stdin, "%d%s\n", tok, command); err != nil {
		return Record{}, "", err
	}
	select {
	case rec := <-ch:
		s.mu.Lock()
		out := buf.String()
		s.mu.Unlock()
		if rec.Class == "error" {
			msg, _ := rec.Data["msg"].(string)
			return rec, out, &Error{Msg: msg}
		}
		return rec, out, nil
	case <-ctx.Done():
		return Record{}, "", ctx.Err()
	case <-s.done:
		return Record{}, "", ErrExited
	}
}

// Console runs a CLI command and returns its console output.
func (s *Session) Console(ctx context.Context, cli string) (string, error) {
	_, out, err := s.Exec(ctx, "-interpreter-exec console "+Quote(cli))
	return out, err
}

// Running reports whether the target is executing.
func (s *Session) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// LastStop returns the most recent *stopped record, if any.
func (s *Session) LastStop() *Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastStop
}

// WaitStopped waits until the target stops (returns immediately if it is
// not running) or ctx ends.
func (s *Session) WaitStopped(ctx context.Context) (*Record, error) {
	s.mu.Lock()
	if !s.running {
		r := s.lastStop
		s.mu.Unlock()
		return r, nil
	}
	ch := s.stopCh
	s.mu.Unlock()
	select {
	case <-ch:
		return s.LastStop(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, ErrExited
	}
}

// Done is closed when gdb exits.
func (s *Session) Done() <-chan struct{} { return s.done }

// Close asks gdb to exit and kills it if it does not.
func (s *Session) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _, _, _ = s.Exec(ctx, "-gdb-exit") }()
	select {
	case <-s.done:
	case <-ctx.Done():
		_ = s.cmd.Process.Kill()
	}
}
