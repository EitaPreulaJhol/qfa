package devio

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Msg is a line that the process making the calls tells its parent.
type Msg struct {
	TID    int         `json:"tid,omitempty"`
	Path   string      `json:"path,omitempty"`
	Access string      `json:"access,omitempty"`
	Error  string      `json:"error,omitempty"`
	Call   *CallResult `json:"call,omitempty"`
	PCs    []uint64    `json:"pcs,omitempty"`
	NoCov  string      `json:"no_cov,omitempty"`
	Done   bool        `json:"done,omitempty"`
}

// Say writes a Msg.
func Say(w io.Writer, m Msg) {
	b, err := json.Marshal(m)
	if err == nil {
		_, _ = w.Write(append(b, '\n'))
	}
}

// openTimeout is the least that starting and opening get; a variable for the
// tests.
var openTimeout = time.Minute

// Supervise runs the process that makes spec's calls, and gives up on it
// when a call takes too long. A driver can keep that process from ending,
// so nothing here waits for it for good. grace is what it gets beyond the
// timeout, to cancel the call by itself. thread, if set, says whether the
// thread that makes the calls is still there (an oops ends only that one, and
// the process waits forever) and where it is in the kernel.
func Supervise(cmd *exec.Cmd, spec *Spec, grace time.Duration, thread func(pid, tid int) (stack string, alive bool)) (*Result, error) {
	in, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		_, _ = stdin.Write(in)
		_ = stdin.Close()
	}()
	msgs := make(chan Msg)
	go func() {
		defer close(msgs)
		r := bufio.NewReader(out)
		for {
			l, err := r.ReadBytes('\n')
			var m Msg
			if json.Unmarshal(l, &m) == nil {
				msgs <- m
			}
			if err != nil {
				return
			}
		}
	}()
	res := &Result{Calls: []CallResult{}}
	limit := time.Duration(spec.TimeoutMS)*time.Millisecond + grace
	// Starting and opening may be slow in an emulated guest.
	opening := max(limit, openTimeout)
	timer := time.NewTimer(opening)
	defer timer.Stop()
	poll := time.NewTicker(300 * time.Millisecond)
	defer poll.Stop()
	tid, gone, done := 0, 0, false
	for open := true; open && !done; {
		var m Msg
		select {
		case m, open = <-msgs:
			if !open {
				continue
			}
		case <-timer.C:
			res.Hung = true
			if res.Path == "" {
				res.Error = fmt.Sprintf("opening %s did not return within %s", spec.Device, opening)
			}
			if thread != nil {
				res.Stack, _ = thread(cmd.Process.Pid, tid)
			}
			done = true
			continue
		case <-poll.C:
			if thread == nil || tid == 0 {
				continue
			}
			if _, alive := thread(cmd.Process.Pid, tid); alive {
				gone = 0
			} else if gone++; gone == 3 { // what it last said would be here
				res.Died = "the kernel ended its thread"
				done = true
			}
			continue
		}
		if m.TID != 0 {
			tid = m.TID
		}
		if m.Path != "" {
			res.Path, res.Access = m.Path, m.Access
		}
		if res.Path != "" {
			timer.Reset(limit)
		}
		if m.Error != "" {
			res.Error = m.Error
		}
		if m.NoCov != "" {
			res.NoCov = m.NoCov
		}
		if m.Call != nil {
			res.Calls = append(res.Calls, *m.Call)
		}
		if m.PCs != nil {
			res.PCs = m.PCs
		}
		done = m.Done
	}
	go func() {
		for range msgs { //nolint:revive // let the reader end
		}
	}()
	// Closing the device may hang as well.
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	wait := limit
	if res.Hung || res.Died != "" {
		_ = cmd.Process.Kill()
		wait = 3 * time.Second
	}
	select {
	case err = <-ended:
	case <-time.After(wait):
		_ = cmd.Process.Kill()
		select {
		case err = <-ended:
		case <-time.After(2 * time.Second):
			res.Stuck = true
			return res, nil
		}
	}
	if !done && res.Error == "" {
		res.Died = "ended early"
		if err != nil {
			res.Died = err.Error()
		}
		if s := strings.TrimSpace(stderr.String()); s != "" {
			res.Died += ": " + s[:min(len(s), 2000)]
		}
	}
	return res, nil
}
