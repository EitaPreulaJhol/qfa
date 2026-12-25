// Package qga is a client for the QEMU guest agent (qemu-ga) protocol over
// the host side of a virtio-serial chardev.
package qga

import (
	"bufio"
	"bytes"
	"cmp"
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

// readTimeout bounds one guest-file-read (at most 1 MiB).
var readTimeout = 30 * time.Second

// Client talks to qemu-ga. Calls are serialized.
type Client struct {
	// PollTimeout is how long Exec waits for one answer about a running
	// command (0: 10 s). Set it before the first call.
	PollTimeout time.Duration

	path   string
	pipe   bool
	maxReq int           // bytes per request; 0: unlimited
	turn   chan struct{} // full while somebody uses what follows and maxReq
	conn   conn
	rd     *bufio.Reader

	emu     sync.Mutex
	pending map[int]*execStatus // commands whose result was not fetched; see begun
}

type conn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// New returns a client for the guest agent socket at path. It connects lazily.
func New(path string) *Client { return &Client{path: path, turn: make(chan struct{}, 1)} }

// ErrTooLarge is a request bigger than the channel carries in one piece.
var ErrTooLarge = errors.New("qga: request too large for the agent's serial channel")

// SerialRequestMax bounds a request to an agent on an emulated UART: the
// guest's serial driver drops what its receive buffer (about 4 KiB) cannot
// hold while the agent is not reading, and nothing slows the host down. A
// request no bigger always arrives whole, since the client waits for each
// answer before it sends the next.
const SerialRequestMax = 3000

// SetMaxRequest bounds the size of each request (SerialRequestMax for an
// agent on a serial port): file writes go in pieces that fit, PowerShell
// scripts too big for a guest-exec are staged in a file, and other
// requests that do not fit fail with ErrTooLarge.
func (c *Client) SetMaxRequest(n int) {
	c.turn <- struct{}{}
	c.maxReq = n
	<-c.turn
}

func (c *Client) maxRequest() int {
	c.turn <- struct{}{}
	defer func() { <-c.turn }()
	return c.maxReq
}

// NewPipe returns a client for an agent behind QEMU's "pipe" chardev at
// base: it writes to the FIFO base.in and reads base.out. Unlike a socket,
// the chardev stays open whether or not a client is there, so connecting
// and disconnecting changes nothing the guest sees (which record/replay
// needs: QEMU does not log a socket's connection events).
func NewPipe(base string) *Client {
	return &Client{path: base, pipe: true, turn: make(chan struct{}, 1)}
}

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
	c.turn <- struct{}{}
	defer func() { <-c.turn }()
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
	select {
	case c.turn <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("qga: the guest agent is busy with another call: %w", ctx.Err())
	}
	defer func() { <-c.turn }()
	if c.conn == nil {
		if err := c.connect(ctx); err != nil {
			c.reset()
			return err
		}
	}
	conn := c.conn
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) }) // a canceled call lets the next one in
	err := c.call(ctx, cmd, args, out)
	var qerr *Error
	if !stop() || err != nil && !errors.As(err, &qerr) {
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
	if c.maxReq > 0 && len(b)+1 > c.maxReq {
		return fmt.Errorf("%w: %s is %d bytes, the limit %d", ErrTooLarge, cmd, len(b)+1, c.maxReq)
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
	if lim := c.maxRequest(); lim > 0 {
		if b, _ := json.Marshal(args); len(b)+len(path)+base64.StdEncoding.EncodedLen(len(input))+200 > lim {
			if script, rest, ok := psScript(path, args); ok {
				return c.execStaged(ctx, path, script, rest, input, maxOut)
			}
		}
	}
	pid, err := c.Start(ctx, path, args, input)
	if err != nil {
		return nil, err
	}
	delay := 50 * time.Millisecond
	for {
		wait := cmp.Or(c.PollTimeout, 10*time.Second)
		pollCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait)
		res, err := c.ExecStatus(pollCtx, pid, maxOut)
		cancel()
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return res, fmt.Errorf("the guest agent did not say within %s whether the command (pid %d) ended: %w", wait, pid, err)
		}
		if err != nil || res.Exited {
			return res, err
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

// Start runs path with args in the guest and returns its PID at once;
// ExecStatus follows it.
func (c *Client) Start(ctx context.Context, path string, args []string, input []byte) (int, error) {
	if args == nil {
		args = []string{} // the agent rejects "arg": null
	}
	req := map[string]any{"path": path, "arg": args, "capture-output": true}
	if len(input) > 0 {
		req["input-data"] = base64.StdEncoding.EncodeToString(input)
	}
	return c.begin(ctx, req)
}

// Launch is Start for a command whose output is not wanted.
func (c *Client) Launch(ctx context.Context, path string, args []string) (int, error) {
	return c.begin(ctx, map[string]any{"path": path, "arg": args, "capture-output": false})
}

type execStatus struct {
	Exited   bool   `json:"exited"`
	ExitCode *int   `json:"exitcode"`
	Signal   *int   `json:"signal"`
	OutData  string `json:"out-data"`
	ErrData  string `json:"err-data"`
	OutTrunc bool   `json:"out-truncated"`
	ErrTrunc bool   `json:"err-truncated"`
}

// begin starts a command. The agent keeps the result of a command until it
// is asked for it, by PID, the oldest first. Where nobody asked (it timed
// out, or ran in the background) and the guest gives the PID to another
// command, as Windows soon does, that one would get the old result.
func (c *Client) begin(ctx context.Context, req map[string]any) (int, error) {
	var started struct {
		PID int `json:"pid"`
	}
	if err := c.Call(ctx, "guest-exec", req, &started); err != nil {
		return started.PID, err
	}
	pid := started.PID
	c.emu.Lock()
	_, reused := c.pending[pid]
	if c.pending == nil {
		c.pending = map[int]*execStatus{}
	}
	c.pending[pid] = nil
	c.emu.Unlock()
	if !reused {
		return pid, nil
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var st, next execStatus
	if c.Call(sctx, "guest-exec-status", map[string]any{"pid": pid}, &st) != nil || !st.Exited {
		return pid, nil
	}
	// That was the old one, unless the agent had forgotten it (the guest
	// rebooted): then there is no other, and it is the new one's result.
	var unknown *Error
	if err := c.Call(sctx, "guest-exec-status", map[string]any{"pid": pid}, &next); errors.As(err, &unknown) {
		next = st
	} else if err != nil || !next.Exited {
		return pid, nil
	}
	c.emu.Lock()
	c.pending[pid] = &next
	c.emu.Unlock()
	return pid, nil
}

// ExecStatus reports on a command begun with Start. The agent gives its
// output only once it has exited, and only once: it then forgets the PID.
func (c *Client) ExecStatus(ctx context.Context, pid, maxOut int) (*ExecResult, error) {
	res := &ExecResult{PID: pid}
	var st execStatus
	c.emu.Lock()
	early := c.pending[pid]
	c.emu.Unlock()
	if early != nil {
		st = *early
	} else if err := c.Call(ctx, "guest-exec-status", map[string]any{"pid": pid}, &st); err != nil {
		return res, err
	}
	if st.Exited {
		c.emu.Lock()
		delete(c.pending, pid)
		c.emu.Unlock()
		res.Exited, res.ExitCode, res.Signal = true, st.ExitCode, st.Signal
		res.Stdout, res.StdoutTruncated = decodeCapped(st.OutData, maxOut, st.OutTrunc)
		res.Stderr, res.StderrTruncated = decodeCapped(st.ErrData, maxOut, st.ErrTrunc)
	}
	return res, nil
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

// ReadFile reads up to max bytes of a guest file, from offset off.
func (c *Client) ReadFile(ctx context.Context, path string, off int64, max int) (data []byte, eof bool, err error) {
	var buf bytes.Buffer
	eof, err = c.CopyFile(ctx, path, off, int64(max), &buf, nil)
	return buf.Bytes(), eof, err
}

// CopyFile writes up to max bytes of a guest file, from offset off, to w.
// progress, if set, is told before the first read and after each one what
// was copied and the file's size (-1: unknown, as in /proc); its error
// ends the copy. eof: the file ended before max.
func (c *Client) CopyFile(ctx context.Context, path string, off, max int64, w io.Writer, progress func(done, size int64) error) (eof bool, err error) {
	if off < 0 {
		return false, errors.New("offset must not be negative")
	}
	var h int
	if err := c.Call(ctx, "guest-file-open", map[string]any{"path": path, "mode": "rb"}, &h); err != nil {
		return false, err
	}
	defer c.closeFile(ctx, h)
	seek := func(off int64, whence string) (int64, error) {
		var r struct {
			Position int64 `json:"position"`
		}
		err := c.Call(ctx, "guest-file-seek", map[string]any{"handle": h, "offset": off, "whence": whence}, &r)
		return r.Position, err
	}
	size := int64(-1)
	if progress != nil {
		if n, err := seek(0, "end"); err == nil {
			if n > 0 { // files in /proc and /sys say 0
				size = n
			}
			if _, err := seek(off, "set"); err != nil {
				return false, err
			}
		} else if off > 0 {
			if _, err := seek(off, "set"); err != nil {
				return false, err
			}
		}
		if err := progress(0, size); err != nil {
			return false, err
		}
	} else if off > 0 {
		if _, err := seek(off, "set"); err != nil {
			return false, err
		}
	}
	for done := int64(0); done < max; {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var r struct {
			Count int    `json:"count"`
			Buf   string `json:"buf-b64"`
			EOF   bool   `json:"eof"`
		}
		// An answer can get lost. The agent keeps the file open, so ask
		// again on a new connection, from the same place.
		for try := 1; ; try++ {
			rctx, cancel := context.WithTimeout(ctx, readTimeout)
			err := c.Call(rctx, "guest-file-read", map[string]any{"handle": h, "count": min(max-done, 1<<20)}, &r)
			cancel()
			var qerr *Error
			if err == nil {
				break
			}
			if errors.As(err, &qerr) || ctx.Err() != nil || try == 3 {
				return false, err
			}
			if _, serr := seek(off+done, "set"); serr != nil {
				return false, err
			}
		}
		b, err := base64.StdEncoding.DecodeString(r.Buf)
		if err != nil {
			return false, err
		}
		if _, err := w.Write(b); err != nil {
			return false, err
		}
		done += int64(len(b))
		if progress != nil {
			if err := progress(done, size); err != nil {
				return false, err
			}
		}
		if r.EOF || r.Count == 0 {
			return true, nil
		}
	}
	return false, nil
}

// psScript finds the script of a PowerShell command line (-Command <script>
// or -EncodedCommand <base64 UTF-16>) and the other arguments.
func psScript(path string, args []string) (script string, rest []string, ok bool) {
	base := strings.ToLower(path[strings.LastIndexAny(path, `\/`)+1:])
	if base != "powershell.exe" && base != "powershell" && base != "pwsh.exe" && base != "pwsh" {
		return "", nil, false
	}
	for i, a := range args {
		switch strings.ToLower(a) {
		case "-command", "-c":
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " "), args[:i], true
			}
		case "-encodedcommand", "-enc", "-e":
			if i+1 < len(args) {
				raw, err := base64.StdEncoding.DecodeString(args[i+1])
				if err != nil || len(raw)%2 != 0 {
					return "", nil, false
				}
				u := make([]uint16, len(raw)/2)
				for j := range u {
					u[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
				}
				return string(utf16Decode(u)), append(args[:i:i], args[i+2:]...), true
			}
		}
	}
	return "", nil, false
}

func utf16Decode(u []uint16) []rune {
	var r []rune
	for i := 0; i < len(u); i++ {
		c := rune(u[i])
		if c >= 0xD800 && c < 0xDC00 && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] < 0xE000 {
			c = (c-0xD800)<<10 + rune(u[i+1]-0xDC00) + 0x10000
			i++
		}
		r = append(r, c)
	}
	return r
}

// execStaged runs a PowerShell script too big for one request from a
// temporary file, written in pieces.
func (c *Client) execStaged(ctx context.Context, path, script string, rest []string, input []byte, maxOut int) (*ExecResult, error) {
	file := fmt.Sprintf(`C:\Windows\Temp\qfa-%x.ps1`, rand.Int63())
	if err := c.WriteFile(ctx, file, append([]byte("\xef\xbb\xbf"), script...)); err != nil {
		return nil, fmt.Errorf("staging the script: %w", err)
	}
	args := append(append([]string{}, rest...), "-ExecutionPolicy", "Bypass", "-File", file)
	res, err := c.Exec(ctx, path, args, input, maxOut)
	_, _ = c.Exec(context.WithoutCancel(ctx), `C:\Windows\System32\cmd.exe`, []string{"/c", "del", "/f", "/q", file}, nil, 1024)
	return res, err
}

// WriteFile creates or truncates a guest file and writes data to it.
func (c *Client) WriteFile(ctx context.Context, path string, data []byte) error {
	var h int
	if err := c.Call(ctx, "guest-file-open", map[string]any{"path": path, "mode": "wb"}, &h); err != nil {
		return err
	}
	defer c.closeFile(ctx, h)
	chunk := 1 << 20
	if lim := c.maxRequest(); lim > 0 {
		chunk = max(3, (lim-200)/4*3) // base64 and the request around it
	}
	for off := 0; off < len(data) || off == 0; {
		end := off + chunk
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
