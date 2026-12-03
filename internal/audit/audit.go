// Package audit appends one JSON line per tool call to an append-only file.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Entry is one audited call.
type Entry struct {
	Time       time.Time `json:"time"`
	Tool       string    `json:"tool"`
	Session    string    `json:"session,omitempty"`
	Args       any       `json:"args"`
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	DurationMS int64     `json:"duration_ms"`
}

// Log is an append-only JSONL audit log.
type Log struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens (or creates) the audit file.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Log{f: f}, nil
}

// Write records an entry. Failures to write are not fatal to the caller.
func (l *Log) Write(e Entry) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.f.Write(append(b, '\n'))
}
