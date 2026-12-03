// Package qmp is a minimal QEMU Machine Protocol client over a unix socket.
package qmp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"qfa/internal/unixsock"
	"sync"
	"time"
)

// Event is an asynchronous QMP event.
type Event struct {
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp struct {
		Seconds      int64 `json:"seconds"`
		Microseconds int64 `json:"microseconds"`
	} `json:"timestamp"`
}

// Time returns the event timestamp.
func (e Event) Time() time.Time {
	return time.Unix(e.Timestamp.Seconds, e.Timestamp.Microseconds*1000)
}

// Error is an error returned by QEMU for a command.
type Error struct {
	Class string `json:"class"`
	Desc  string `json:"desc"`
}

func (e *Error) Error() string { return "qmp: " + e.Class + ": " + e.Desc }

// ErrClosed is returned when the connection to QEMU is gone.
var ErrClosed = errors.New("qmp: connection closed")

type message struct {
	Event  string          `json:"event"`
	Return json.RawMessage `json:"return"`
	Error  *Error          `json:"error"`
	ID     *uint64         `json:"id"`
}

type result struct {
	ret json.RawMessage
	err error
}

// Client is a QMP connection. It is safe for concurrent use.
type Client struct {
	conn    net.Conn
	wmu     sync.Mutex
	mu      sync.Mutex
	nextID  uint64
	pending map[uint64]chan result
	onEvent func(Event)
	done    chan struct{}
}

// Dial connects to a QMP unix socket, negotiates capabilities and starts
// delivering events to onEvent (which may be nil). onEvent runs on the
// reader goroutine and must not block.
func Dial(ctx context.Context, path string, onEvent func(Event)) (*Client, error) {
	conn, err := unixsock.Dial(ctx, path)
	if err != nil {
		return nil, err
	}
	c := &Client{conn: conn, pending: map[uint64]chan result{}, onEvent: onEvent, done: make(chan struct{})}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	deadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)
	if !sc.Scan() {
		conn.Close()
		return nil, fmt.Errorf("qmp: no greeting: %v", sc.Err())
	}
	_ = conn.SetReadDeadline(time.Time{})
	go c.readLoop(sc)
	if err := c.Execute(ctx, "qmp_capabilities", nil, nil); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) readLoop(sc *bufio.Scanner) {
	for sc.Scan() {
		var m message
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			continue
		}
		if m.Event != "" {
			if c.onEvent != nil {
				var ev Event
				if json.Unmarshal(sc.Bytes(), &ev) == nil {
					c.onEvent(ev)
				}
			}
			continue
		}
		if m.ID == nil {
			continue
		}
		c.mu.Lock()
		ch := c.pending[*m.ID]
		delete(c.pending, *m.ID)
		c.mu.Unlock()
		if ch == nil {
			continue
		}
		if m.Error != nil {
			ch <- result{err: m.Error}
		} else {
			ch <- result{ret: m.Return}
		}
	}
	c.mu.Lock()
	for id, ch := range c.pending {
		ch <- result{err: ErrClosed}
		delete(c.pending, id)
	}
	c.mu.Unlock()
	close(c.done)
}

// Execute runs a QMP command. args may be nil; out may be nil to discard
// the return value.
func (c *Client) Execute(ctx context.Context, cmd string, args any, out any) error {
	raw, err := c.ExecuteRaw(ctx, cmd, args)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// ExecuteRaw runs a QMP command and returns the raw "return" value.
func (c *Client) ExecuteRaw(ctx context.Context, cmd string, args any) (json.RawMessage, error) {
	select {
	case <-c.done:
		return nil, ErrClosed
	default:
	}
	ch := make(chan result, 1)
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.mu.Unlock()

	req := map[string]any{"execute": cmd, "id": id}
	if args != nil {
		req["arguments"] = args
	}
	b, err := json.Marshal(req)
	if err != nil {
		c.forget(id)
		return nil, err
	}
	c.wmu.Lock()
	_, err = c.conn.Write(append(b, '\n'))
	c.wmu.Unlock()
	if err != nil {
		c.forget(id)
		return nil, err
	}
	select {
	case r := <-ch:
		return r.ret, r.err
	case <-ctx.Done():
		c.forget(id)
		return nil, ctx.Err()
	case <-c.done:
		return nil, ErrClosed
	}
}

func (c *Client) forget(id uint64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// Done is closed when the connection to QEMU ends.
func (c *Client) Done() <-chan struct{} { return c.done }

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// RunJob starts a job-based command (snapshot-save, snapshot-load, ...),
// waits for it to conclude, dismisses it and returns its error, if any.
func (c *Client) RunJob(ctx context.Context, cmd string, args map[string]any) error {
	jobID := fmt.Sprintf("qfa-%d", time.Now().UnixNano())
	args["job-id"] = jobID
	if err := c.Execute(ctx, cmd, args, nil); err != nil {
		return err
	}
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		var jobs []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		if err := c.Execute(ctx, "query-jobs", nil, &jobs); err != nil {
			return err
		}
		found := false
		for _, j := range jobs {
			if j.ID != jobID {
				continue
			}
			found = true
			if j.Status == "concluded" {
				_ = c.Execute(ctx, "job-dismiss", map[string]any{"id": jobID}, nil)
				if j.Error != "" {
					return fmt.Errorf("%s: %s", cmd, j.Error)
				}
				return nil
			}
		}
		if !found {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
