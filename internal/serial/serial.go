// Package serial attaches to a QEMU serial chardev unix socket and keeps a
// bounded, cursor-addressable buffer of everything the guest printed.
package serial

import (
	"context"
	"net"
	"qfa/internal/unixsock"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Console is a connection to a guest serial port.
type Console struct {
	conn   net.Conn
	mu     sync.Mutex
	buf    []byte
	base   int64 // absolute offset of buf[0]
	max    int
	line   []byte
	onLine func(line string, end int64)
	notify chan struct{}
	done   chan struct{}

	wmu       sync.Mutex // one paced write at a time
	paceBytes int
	paceDelay time.Duration
}

// Dial connects to the serial socket. onLine (may be nil) receives every
// complete line, cleaned of terminal escapes, with the absolute offset just
// after it, on the reader goroutine.
func Dial(ctx context.Context, path string, maxBuf int, onLine func(line string, end int64)) (*Console, error) {
	conn, err := unixsock.Dial(ctx, path)
	if err != nil {
		return nil, err
	}
	c := &Console{conn: conn, max: maxBuf, onLine: onLine, notify: make(chan struct{}), done: make(chan struct{})}
	go c.readLoop()
	return c, nil
}

func (c *Console) readLoop() {
	defer close(c.done)
	chunk := make([]byte, 32<<10)
	for {
		n, err := c.conn.Read(chunk)
		if n > 0 {
			c.append(chunk[:n])
		}
		if err != nil {
			return
		}
	}
}

func (c *Console) append(p []byte) {
	type line struct {
		text string
		end  int64
	}
	var lines []line
	c.mu.Lock()
	startAbs := c.base + int64(len(c.buf))
	c.buf = append(c.buf, p...)
	if len(c.buf) > c.max+c.max/4 {
		drop := len(c.buf) - c.max
		c.buf = append([]byte(nil), c.buf[drop:]...)
		c.base += int64(drop)
	}
	for i, b := range p {
		if b == '\n' {
			lines = append(lines, line{Clean(string(c.line)), startAbs + int64(i) + 1})
			c.line = c.line[:0]
			continue
		}
		if len(c.line) < 8192 {
			c.line = append(c.line, b)
		}
	}
	old := c.notify
	c.notify = make(chan struct{})
	c.mu.Unlock()
	close(old)
	if c.onLine != nil {
		for _, l := range lines {
			c.onLine(l.text, l.end)
		}
	}
}

// End returns the absolute offset just after the last byte received.
func (c *Console) End() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.base + int64(len(c.buf))
}

// Read returns up to maxBytes starting at cursor. A negative cursor means
// "the last maxBytes". dropped reports that the cursor pointed at data that
// was already discarded; more reports that data remains after next.
func (c *Console) Read(cursor int64, maxBytes int) (data []byte, next int64, dropped, more bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := c.base + int64(len(c.buf))
	if cursor < 0 {
		cursor = end - int64(maxBytes)
		if cursor < c.base {
			cursor = c.base
		}
	}
	if cursor < c.base {
		dropped = true
		cursor = c.base
	}
	if cursor > end {
		cursor = end
	}
	n := end - cursor
	if n > int64(maxBytes) {
		n = int64(maxBytes)
		more = true
	}
	start := cursor - c.base
	data = append([]byte(nil), c.buf[start:start+n]...)
	return data, cursor + n, dropped, more
}

// Wait blocks until output past cursor exists, the connection ends or ctx
// ends.
func (c *Console) Wait(ctx context.Context, cursor int64) error {
	for {
		c.mu.Lock()
		end := c.base + int64(len(c.buf))
		notify := c.notify
		c.mu.Unlock()
		if end > cursor {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
			return net.ErrClosed
		case <-notify:
		}
	}
}

// WaitFor waits until re matches the output received after cursor. It
// returns the matched output (cursor..end of match) and the new cursor.
func (c *Console) WaitFor(ctx context.Context, cursor int64, re *regexp.Regexp) (string, int64, error) {
	for {
		c.mu.Lock()
		if cursor < c.base {
			cursor = c.base
		}
		start := cursor - c.base
		text := Clean(string(c.buf[start:]))
		raw := c.buf[start:]
		notify := c.notify
		c.mu.Unlock()
		if loc := re.FindStringIndex(text); loc != nil {
			// Map the end of the match in the cleaned text back to a raw
			// offset, so output after the match stays unread.
			lo, hi := 0, len(raw)
			for lo < hi {
				mid := (lo + hi) / 2
				if len(Clean(string(raw[:mid]))) >= loc[1] {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			return text[:loc[1]], cursor + int64(lo), nil
		}
		select {
		case <-ctx.Done():
			return text, cursor, ctx.Err()
		case <-c.done:
			return text, cursor, net.ErrClosed
		case <-notify:
		}
	}
}

// Write sends bytes to the guest serial port (paced, see SetPace).
func (c *Console) Write(p []byte) error {
	if c.paceBytes <= 0 {
		_, err := c.conn.Write(p)
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for i := 0; i < len(p); i += c.paceBytes {
		if _, err := c.conn.Write(p[i:min(i+c.paceBytes, len(p))]); err != nil {
			return err
		}
		time.Sleep(c.paceDelay)
	}
	return nil
}

// SetPace makes Write send at most n bytes at a time, d apart: a guest
// under QEMU's record mode gets serial input without flow control, and its
// UART's 16-byte FIFO overruns on bursts.
func (c *Console) SetPace(n int, d time.Duration) { c.paceBytes, c.paceDelay = n, d }

// Done is closed when the serial connection ends.
func (c *Console) Done() <-chan struct{} { return c.done }

// Close closes the connection.
func (c *Console) Close() error { return c.conn.Close() }

var ansi = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b[()][A-Z0-9]|\x1b[=>]`)

// Clean strips terminal escape sequences and carriage returns.
func Clean(s string) string {
	s = ansi.ReplaceAllString(s, "")
	return strings.ReplaceAll(s, "\r", "")
}

// partialANSI matches the start of an escape sequence that has not ended.
var partialANSI = regexp.MustCompile(`^\x1b(?:\[[0-?]*[ -/]*|[()])?$`)

// Cleaner cleans a stream read in chunks: an escape sequence split between
// two chunks is held back until its end arrives, instead of leaking out as
// text. The zero value is ready to use.
type Cleaner struct{ pending string }

// Clean returns chunk cleaned, without a trailing unfinished escape sequence,
// which it keeps for the next call.
func (c *Cleaner) Clean(chunk string) string {
	s := c.pending + chunk
	c.pending = ""
	if i := strings.LastIndexByte(s, 0x1b); i >= 0 && len(s)-i <= 32 && partialANSI.MatchString(s[i:]) {
		s, c.pending = s[:i], s[i:]
	}
	return Clean(s)
}
