// Package events keeps a bounded, sequence-numbered log of things that
// happened to a VM, which agents can long-poll.
package events

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Classes group event types so agents can wait on "crash" without listing
// every crash type.
const (
	ClassCrash     = "crash"
	ClassLifecycle = "lifecycle"
	ClassSnapshot  = "snapshot"
	ClassInfo      = "info"
)

// Event is something that happened to a VM.
type Event struct {
	Seq    int64          `json:"seq"`
	Time   time.Time      `json:"time"`
	Class  string         `json:"class"`
	Type   string         `json:"type"`
	Source string         `json:"source"`
	Detail string         `json:"detail,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

// Log is a bounded event log. It is safe for concurrent use.
type Log struct {
	mu     sync.Mutex
	max    int
	seq    int64
	events []Event
	notify chan struct{}

	// Persistence (Open): every event is appended to path as a JSON line;
	// the file is rewritten with the kept events when it grows past
	// compactFactor times max lines.
	path    string
	f       *os.File
	written int
}

const compactFactor = 4

// NewLog returns an in-memory log keeping at most max events.
func NewLog(max int) *Log { return &Log{max: max, notify: make(chan struct{})} }

// Open returns a log persisted at path (JSON lines), loaded with the last
// max events already there; sequence numbers continue after them, so
// cursors stay valid across server restarts. A damaged line is skipped.
func Open(path string, max int) (*Log, error) {
	l := NewLog(max)
	l.path = path
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.Seq <= l.seq {
				continue
			}
			l.seq = e.Seq
			l.events = append(l.events, e)
			l.written++
			if len(l.events) > 2*max {
				l.events = append([]Event(nil), l.events[len(l.events)-max:]...)
			}
		}
		f.Close()
		if len(l.events) > max {
			l.events = append([]Event(nil), l.events[len(l.events)-max:]...)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	l.f = f
	if l.written > compactFactor*max {
		l.compact()
	}
	return l, nil
}

// compact rewrites the file with the kept events (l.mu held).
func (l *Log) compact() {
	tmp := l.path + ".tmp"
	var buf bytes.Buffer
	for _, e := range l.events {
		b, _ := json.Marshal(e)
		buf.Write(append(b, '\n'))
	}
	if os.WriteFile(tmp, buf.Bytes(), 0o644) != nil || os.Rename(tmp, l.path) != nil {
		_ = os.Remove(tmp)
		return
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	l.f.Close()
	l.f, l.written = f, len(l.events)
}

// Close closes the log's file (a persisted log keeps working in memory).
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// Publish appends an event and wakes waiters.
func (l *Log) Publish(e Event) Event {
	l.mu.Lock()
	l.seq++
	e.Seq = l.seq
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	l.events = append(l.events, e)
	if len(l.events) > l.max {
		l.events = append([]Event(nil), l.events[len(l.events)-l.max:]...)
	}
	if l.f != nil {
		if b, err := json.Marshal(e); err == nil {
			_, _ = l.f.Write(append(b, '\n'))
			l.written++
			if l.written > compactFactor*l.max {
				l.compact()
			}
		}
	}
	old := l.notify
	l.notify = make(chan struct{})
	l.mu.Unlock()
	close(old)
	return e
}

// Last returns the sequence number of the newest event (0 if none).
func (l *Log) Last() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq
}

func matches(e Event, filter []string) bool {
	if len(filter) == 0 {
		return true
	}
	for _, f := range filter {
		if f == e.Type || f == e.Class {
			return true
		}
	}
	return false
}

// Since returns events with Seq > after that match filter (by type or class).
func (l *Log) Since(after int64, filter []string) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.since(after, filter)
}

func (l *Log) since(after int64, filter []string) []Event {
	var out []Event
	for _, e := range l.events {
		if e.Seq > after && matches(e, filter) {
			out = append(out, e)
		}
	}
	return out
}

// Wait blocks until at least one matching event with Seq > after exists or
// ctx ends, and returns the matching events.
func (l *Log) Wait(ctx context.Context, after int64, filter []string) []Event {
	for {
		l.mu.Lock()
		out := l.since(after, filter)
		notify := l.notify
		l.mu.Unlock()
		if len(out) > 0 {
			return out
		}
		select {
		case <-ctx.Done():
			return nil
		case <-notify:
		}
	}
}
