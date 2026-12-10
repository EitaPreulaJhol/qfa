// Package activity keeps the recent MCP tool calls in memory, as they start
// and finish, for the web UI's live view of what an agent is doing.
package activity

import (
	"sync"
	"time"
)

// Call is one tool call. A running call has State "running"; it is
// published again with "ok" or "error" when it finishes.
type Call struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"`
	Tool       string    `json:"tool"`
	Session    string    `json:"session,omitempty"`
	User       string    `json:"user,omitempty"` // access control on: who called
	VMID       string    `json:"vm_id,omitempty"`
	Args       any       `json:"args,omitempty"`
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"`
	Output     string    `json:"output,omitempty"` // JSON, truncated
	DurationMS int64     `json:"duration_ms"`
}

// Log is a bounded log of calls with live subscribers. Safe for concurrent use.
type Log struct {
	mu    sync.Mutex
	seq   int64
	max   int
	calls []Call // oldest first
	subs  map[chan Call]struct{}
}

// New returns a log keeping the last max calls.
func New(max int) *Log { return &Log{max: max, subs: map[chan Call]struct{}{}} }

// Start records a call that has just begun and returns its id.
func (l *Log) Start(tool, session, user, vmID string, args any) int64 {
	l.mu.Lock()
	l.seq++
	c := Call{ID: l.seq, Time: time.Now().UTC(), Tool: tool, Session: session, User: user, VMID: vmID, Args: args, State: "running"}
	l.calls = append(l.calls, c)
	if len(l.calls) > l.max {
		l.calls = append([]Call(nil), l.calls[len(l.calls)-l.max:]...)
	}
	l.publish(c)
	l.mu.Unlock()
	return c.ID
}

// Finish completes the call id.
func (l *Log) Finish(id int64, output string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.calls) - 1; i >= 0; i-- {
		c := &l.calls[i]
		if c.ID != id {
			continue
		}
		c.DurationMS = time.Since(c.Time).Milliseconds()
		c.Output = output
		c.State = "ok"
		if err != nil {
			c.State, c.Error = "error", err.Error()
		}
		l.publish(*c)
		return
	}
}

// publish sends c to every subscriber; a subscriber that does not keep up
// misses calls rather than slowing the tools down. l.mu is held.
func (l *Log) publish(c Call) {
	for ch := range l.subs {
		select {
		case ch <- c:
		default:
		}
	}
}

// Recent returns up to n of the latest calls, oldest first.
func (l *Log) Recent(n int) []Call {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.calls) {
		n = len(l.calls)
	}
	return append([]Call{}, l.calls[len(l.calls)-n:]...)
}

// Subscribe returns a channel receiving calls as they start and finish, and
// a function that ends the subscription.
func (l *Log) Subscribe() (<-chan Call, func()) {
	ch := make(chan Call, 256)
	l.mu.Lock()
	l.subs[ch] = struct{}{}
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		delete(l.subs, ch)
		l.mu.Unlock()
	}
}
