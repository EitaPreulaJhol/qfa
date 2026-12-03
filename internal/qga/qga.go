// Package qga is a client for the QEMU guest agent (qemu-ga) protocol over
// the host side of a virtio-serial chardev.
package qga

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"qfa/internal/unixsock"
	"strings"
	"sync"
	"time"
)

// Error is an error reported by the guest agent.
type Error struct {
	Class string `json:"class"`
	Desc  string `json:"desc"`
}

func (e *Error) Error() string { return "qga: " + e.Class + ": " + e.Desc }

// syncTimeout bounds the initial handshake with the agent.
var syncTimeout = 5 * time.Second

// Client talks to qemu-ga. Calls are serialized.
type Client struct {
	path string
	pipe bool
	mu   sync.Mutex
	conn conn
	rd   *bufio.Reader
}

type conn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// New returns a client for the guest agent socket at path. It connects lazily.
func New(path string) *Client { return &Client{path: path} }

// NewPipe returns a client for an agent behind QEMU's "pipe" chardev at
// base: it writes to the FIFO base.in and reads base.out. Unlike a socket,
// the chardev stays open whether or not a client is there, so connecting
// and disconnecting changes nothing the guest sees (which record/replay
// needs: QEMU does not log a socket's connection events).
func NewPipe(base string) *Client { return &Client{path: base, pipe: true} }

// pipeConn is the two FIFOs of a pipe chardev.
type pipeConn struct{ in, out *os.File }

func (p *pipeConn) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error) { return p.in.Write(b) }
func (p *pipeConn) Close() error {
	p.in.Close()
	return p.out.Close()
}
func (p *pipeConn) SetDeadline(t time.Time) error {
	p.in.SetDeadline(t)
	return p.out.SetDeadline(t)
}

func dialPipe(base string) (conn, error) {
	// O_RDWR: opening a FIFO this way never blocks, and reads never see EOF.
	in, err := os.OpenFile(base+".in", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile(base+".out", os.O_RDWR, 0)
	if err != nil {
		in.Close()
		return nil, err
	}
	return &pipeConn{in: in, out: out}, nil
}

// Close drops the connection.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reset()
}

func (c *Client) reset() {
	if c.conn != nil {
		c.conn.Close()
	}
	c.conn, c.rd = nil, nil
}

func withDefaultDeadline(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}

// Call runs a guest agent command.
func (c *Client) Call(ctx context.Context, cmd string, args any, out any) error {
	ctx, cancel := withDefaultDeadline(ctx, 30*time.Second)
	defer cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		if err := c.connect(ctx); err != nil {
			c.reset()
			return err
		}
	}
	err := c.call(ctx, cmd, args, out)
	var qerr *Error
	if err != nil && !errors.As(err, &qerr) {
		c.reset() // resync on the next call
	}
	return err
}

func (c *Client) connect(ctx context.Context) error {
	var conn conn
	var err error
	if c.pipe {
		conn, err = dialPipe(c.path)
	} else {
		conn, err = unixsock.Dial(ctx, c.path)
	}
	if err != nil {
		return err
	}
	c.conn, c.rd = conn, bufio.NewReaderSize(conn, 1<<20)
	// A live agent answers the sync instantly; don't make callers wait the
	// full call timeout when the guest has no agent running.
	dl := time.Now().Add(syncTimeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)
	// guest-sync-delimited: the agent answers with 0xFF followed by the
	// response, which lets us discard any stale data in the channel.
	id := rand.Int63n(1 << 40)
	req, _ := json.Marshal(map[string]any{"execute": "guest-sync-delimited", "arguments": map[string]any{"id": id}})
	if _, err := conn.Write(append([]byte{0xff}, append(req, '\n')...)); err != nil {
		return err
	}
	for {
		if _, err := c.rd.ReadBytes(0xff); err != nil {
			return fmt.Errorf("qga: guest agent not responding: %w", err)
		}
		line, err := c.rd.ReadBytes('\n')
		if err != nil {
			return fmt.Errorf("qga: guest agent not responding: %w", err)
		}
		var resp struct {
			Return int64 `json:"return"`
		}
		if json.Unmarshal(bytes.TrimSpace(line), &resp) == nil && resp.Return == id {
			return nil
		}
	}
}

func (c *Client) call(ctx context.Context, cmd string, args any, out any) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(dl)
	}
	req := map[string]any{"execute": cmd}
	if args != nil {
		req["arguments"] = args
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := c.conn.Write(append(b, '\n')); err != nil {
		return err
	}
	for {
		line, err := c.rd.ReadBytes('\n')
		if err != nil {
			return err
		}
		line = bytes.Trim(line, "\xff \r\n\t")
		if len(line) == 0 {
			continue
		}
		var resp struct {
			Return json.RawMessage `json:"return"`
			Error  *Error          `json:"error"`
		}
		if json.Unmarshal(line, &resp) != nil {
			continue
		}
		if resp.Error != nil {
			return resp.Error
		}
		if resp.Return == nil {
			continue
		}
		if out != nil {
			return json.Unmarshal(resp.Return, out)
		}
		return nil
	}
}

// Ping checks that the agent answers.
func (c *Client) Ping(ctx context.Context) error {
	return c.Call(ctx, "guest-ping", nil, nil)
}

// ExecResult is the outcome of a guest command.
type ExecResult struct {
	PID             int    `json:"pid"`
	Exited          bool   `json:"exited"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	Signal          *int   `json:"signal,omitempty"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	TimedOut        bool   `json:"timed_out,omitempty"`
}

// Exec runs path with args in the guest and waits for it to exit or for
// ctx to end. Output beyond maxOut bytes per stream is cut.
func (c *Client) Exec(ctx context.Context, path string, args []string, input []byte, maxOut int) (*ExecResult, error) {
	if args == nil {
		args = []string{} // the agent rejects "arg": null
	}
	req := map[string]any{"path": path, "arg": args, "capture-output": true}
	if len(input) > 0 {
		req["input-data"] = base64.StdEncoding.EncodeToString(input)
	}
	var started struct {
		PID int `json:"pid"`
	}
	if err := c.Call(ctx, "guest-exec", req, &started); err != nil {
		return nil, err
	}
	res := &ExecResult{PID: started.PID}
	delay := 50 * time.Millisecond
	for {
		var st struct {
			Exited   bool   `json:"exited"`
			ExitCode *int   `json:"exitcode"`
			Signal   *int   `json:"signal"`
			OutData  string `json:"out-data"`
			ErrData  string `json:"err-data"`
			OutTrunc bool   `json:"out-truncated"`
			ErrTrunc bool   `json:"err-truncated"`
		}
		pollCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err := c.Call(pollCtx, "guest-exec-status", map[string]any{"pid": started.PID}, &st)
		cancel()
		if err != nil {
			return res, err
		}
		if st.Exited {
			res.Exited, res.ExitCode, res.Signal = true, st.ExitCode, st.Signal
			res.Stdout, res.StdoutTruncated = decodeCapped(st.OutData, maxOut, st.OutTrunc)
			res.Stderr, res.StderrTruncated = decodeCapped(st.ErrData, maxOut, st.ErrTrunc)
			return res, nil
		}
		select {
		case <-ctx.Done():
			res.TimedOut = true
			return res, nil
		case <-time.After(delay):
		}
		if delay < 500*time.Millisecond {
			delay *= 2
		}
	}
}

func decodeCapped(b64 string, max int, trunc bool) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", trunc
	}
	if max > 0 && len(b) > max {
		// keep the tail: errors usually come last
		return "…[truncated]…" + string(b[len(b)-max:]), true
	}
	return string(b), trunc
}

// ReadFile reads up to max bytes of a guest file.
func (c *Client) ReadFile(ctx context.Context, path string, max int) (data []byte, eof bool, err error) {
	var h int
	if err := c.Call(ctx, "guest-file-open", map[string]any{"path": path, "mode": "rb"}, &h); err != nil {
		return nil, false, err
	}
	defer c.closeFile(ctx, h)
	for len(data) < max {
		n := max - len(data)
		if n > 1<<20 {
			n = 1 << 20
		}
		var r struct {
			Count int    `json:"count"`
			Buf   string `json:"buf-b64"`
			EOF   bool   `json:"eof"`
		}
		if err := c.Call(ctx, "guest-file-read", map[string]any{"handle": h, "count": n}, &r); err != nil {
			return data, false, err
		}
		b, err := base64.StdEncoding.DecodeString(r.Buf)
		if err != nil {
			return data, false, err
		}
		data = append(data, b...)
		if r.EOF || r.Count == 0 {
			return data, true, nil
		}
	}
	return data, false, nil
}

// WriteFile creates or truncates a guest file and writes data to it.
func (c *Client) WriteFile(ctx context.Context, path string, data []byte) error {
	var h int
	if err := c.Call(ctx, "guest-file-open", map[string]any{"path": path, "mode": "wb"}, &h); err != nil {
		return err
	}
	defer c.closeFile(ctx, h)
	for off := 0; off < len(data) || off == 0; {
		end := off + 1<<20
		if end > len(data) {
			end = len(data)
		}
		var r struct {
			Count int `json:"count"`
		}
		if err := c.Call(ctx, "guest-file-write", map[string]any{"handle": h, "buf-b64": base64.StdEncoding.EncodeToString(data[off:end])}, &r); err != nil {
			return err
		}
		if end == len(data) {
			break
		}
		if r.Count <= 0 {
			return errors.New("qga: short write")
		}
		off += r.Count
	}
	return c.Call(ctx, "guest-file-flush", map[string]any{"handle": h}, nil)
}

// closeFile closes a guest file handle. After a timed-out call the client
// reconnects and the agent may still be busy with the old request; a handle
// left open keeps the file locked (unexecutable, unrenamable) until the
// agent restarts, so the close is retried for a while.
func (c *Client) closeFile(ctx context.Context, h int) {
	ctx = context.WithoutCancel(ctx)
	for i := 0; i < 6; i++ {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := c.Call(cctx, "guest-file-close", map[string]any{"handle": h}, nil)
		cancel()
		if err == nil || strings.Contains(err.Error(), "handle") { // closed, or unknown (already gone)
			return
		}
		time.Sleep(5 * time.Second)
	}
}
