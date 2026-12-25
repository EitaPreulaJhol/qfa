// Package tailout lets the output of a guest command be seen while it runs:
// the guest agent gives it only at the end. qfa's helper starts the command,
// passes its output on, and keeps the end of it in a small file, which
// qfa-server reads.
package tailout

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Output is what a command wrote so far.
type Output struct {
	Stdout      string    `json:"stdout,omitempty"` // the end of it
	Stderr      string    `json:"stderr,omitempty"`
	StdoutBytes int64     `json:"stdout_bytes"` // in all
	StderrBytes int64     `json:"stderr_bytes"`
	At          time.Time `json:"at,omitzero"` // when it was read
}

const (
	kept  = 8 << 10
	every = time.Second
)

// tail passes on what is written, and keeps the end.
type tail struct {
	mu  sync.Mutex
	to  io.Writer
	n   int64
	end []byte
}

func (t *tail) Write(b []byte) (int, error) {
	t.mu.Lock()
	t.n += int64(len(b))
	if len(b) >= kept {
		t.end = append(t.end[:0], b[len(b)-kept:]...)
	} else {
		if over := len(t.end) + len(b) - kept; over > 0 {
			t.end = append(t.end[:0], t.end[over:]...)
		}
		t.end = append(t.end, b...)
	}
	t.mu.Unlock()
	return t.to.Write(b)
}

// text is the end as text, without the pieces of characters at its edges.
func (t *tail) text() (string, int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.end
	if t.n > int64(len(b)) {
		for i := 0; i < utf8.UTFMax && len(b) > 0 && !utf8.RuneStart(b[0]); i++ {
			b = b[1:]
		}
	}
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if c >= utf8.RuneSelf && !utf8.FullRune(b[len(b)-i:]) {
				b = b[:len(b)-i]
			}
			break
		}
	}
	return strings.ToValidUTF8(string(b), "\uFFFD"), t.n
}

// Run runs cmd with this process's input and output until it ends. Until
// then file has its Output.
func Run(cmd *exec.Cmd, file string) error {
	out, errs := &tail{to: os.Stdout}, &tail{to: os.Stderr}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, out, errs
	if err := cmd.Start(); err != nil {
		return err
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer os.Remove(file)
		tick := time.NewTicker(every)
		defer tick.Stop()
		last := int64(-1)
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			var o Output
			o.Stdout, o.StdoutBytes = out.text()
			o.Stderr, o.StderrBytes = errs.text()
			if n := o.StdoutBytes + o.StderrBytes; n != last && write(file, o) == nil {
				last = n
			}
		}
	}()
	err := cmd.Wait()
	close(stop)
	<-stopped
	return err
}

// write replaces the file at once. It fails while it is being read on
// Windows: the next time will do.
func write(file string, o Output) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	tmp := file + ".new"
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}
