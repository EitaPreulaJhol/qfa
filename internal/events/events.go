// Package events keeps a bounded, sequence-numbered log of things that
// happened to a VM, which agents can long-poll.
package events

import (
	"context"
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
}

// NewLog returns a log keeping at most max events.
func NewLog(max int) *Log { return &Log{max: max, notify: make(chan struct{})} }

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
