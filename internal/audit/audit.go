// Package audit appends one JSON line per tool call to an append-only file.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Entry is one audited call.
type Entry struct {
	Time    time.Time `json:"time"`
	Tool    string    `json:"tool"`
	Session string    `json:"session,omitempty"`
	// User: who called (access control on: QFA_AUTH=users).
	User       string `json:"user,omitempty"`
	Args       any    `json:"args"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Log is an append-only JSONL audit log. Past MaxBytes the file is rotated
// (path.1, path.2, ... up to Keep files; the oldest is dropped).
type Log struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
	// MaxBytes rotates the file once it is this large (0: never).
	MaxBytes int64
	// Keep is how many rotated files are kept.
	Keep int
}

// DefaultMaxBytes and DefaultKeep bound the audit log to ~256 MiB.
const (
	DefaultMaxBytes = 64 << 20
	DefaultKeep     = 3
)

// Open opens (or creates) the audit file.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	l := &Log{path: path, f: f, MaxBytes: DefaultMaxBytes, Keep: DefaultKeep}
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
	return l, nil
}

// Files returns the audit files at path, oldest first (rotated ones, then
// the current one), for readers of the whole history.
func Files(path string) []string {
	var out []string
	for i := 9; i >= 1; i-- {
		if _, err := os.Stat(fmt.Sprintf("%s.%d", path, i)); err == nil {
			out = append(out, fmt.Sprintf("%s.%d", path, i))
		}
	}
	return append(out, path)
}

// rotate shifts path -> path.1 -> path.2 ... (l.mu held).
func (l *Log) rotate() {
	keep := max(l.Keep, 1)
	_ = os.Remove(fmt.Sprintf("%s.%d", l.path, keep))
	for i := keep - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1))
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	l.f.Close()
	l.f, l.size = f, 0
}

// Write records an entry. Failures to write are not fatal to the caller.
func (l *Log) Write(e Entry) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.MaxBytes > 0 && l.size > 0 && l.size+int64(len(b))+1 > l.MaxBytes {
		l.rotate()
	}
	n, _ := l.f.Write(append(b, '\n'))
	l.size += int64(n)
}
