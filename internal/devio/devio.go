// Package devio is what qfa-server and its guest helpers share for
// ioctl_send: the calls to make on a device, their results, and the
// helpers' supervision of the process that makes them.
package devio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

// Limits of a Spec.
const (
	MaxCalls = 256
	MaxBuf   = 1 << 20 // of one buffer
	MaxTotal = 8 << 20 // of all of them

	guard     = 4096 // after each buffer, to see writes past its end
	guardByte = 0xa5
)

// The operations.
const (
	Ioctl = "ioctl"
	Read  = "read"
	Write = "write"
)

// Pointer is memory that an input buffer points to.
type Pointer struct {
	At   int    `json:"at"` // where in the buffer its address goes, 8 bytes
	Data []byte `json:"data,omitempty"`
	Len  int    `json:"len,omitempty"` // its size, when more than Data
}

// Call is one operation on the device.
type Call struct {
	Op       string    `json:"op"`
	Code     uint32    `json:"code,omitempty"`
	In       []byte    `json:"in,omitempty"`
	Out      int       `json:"out,omitempty"` // bytes of room for output
	Arg      *uint64   `json:"arg,omitempty"` // Linux: the argument is this number, not a buffer
	Pointers []Pointer `json:"pointers,omitempty"`
}

// Spec is what the helper is told.
type Spec struct {
	Device    string `json:"device"`
	Access    string `json:"access,omitempty"` // r, w, rw, none (Windows); empty: the most that opens
	UID       int    `json:"uid,omitempty"`    // Linux
	TimeoutMS int    `json:"timeout_ms"`       // of one call
	MaxOut    int    `json:"max_out"`          // bytes returned of each buffer
	Coverage  bool   `json:"coverage,omitempty"`
	Calls     []Call `json:"calls"`
	Mark      []byte `json:"mark,omitempty"` // see Mark
}

// PtrResult is what a call left in memory that its input points to.
type PtrResult struct {
	At   int    `json:"at"`
	Data []byte `json:"data"`
	Len  int    `json:"len"`
	Past int    `json:"past,omitempty"`
}

// CallResult is how a call went.
type CallResult struct {
	OK       bool        `json:"ok"`
	Status   string      `json:"status,omitempty"`  // errno's or NTSTATUS's name or number
	Message  string      `json:"message,omitempty"` // what it means
	Ret      int64       `json:"ret"`               // Linux: the return value; Windows: bytes returned
	Out      []byte      `json:"out,omitempty"`
	OutLen   int         `json:"out_len,omitempty"` // of the output, Out may be cut
	Past     int         `json:"past,omitempty"`    // bytes written after the end of the buffer
	Pointers []PtrResult `json:"pointers,omitempty"`
	Points   int         `json:"points,omitempty"` // coverage
	US       int64       `json:"us"`
}

// Result is what the helper answers.
type Result struct {
	Path   string       `json:"path,omitempty"`
	Access string       `json:"access,omitempty"`
	Error  string       `json:"error,omitempty"` // nothing was called
	Calls  []CallResult `json:"calls"`
	Hung   bool         `json:"hung,omitempty"` // the call after Calls did not return
	Stack  string       `json:"stack,omitempty"`
	Stuck  bool         `json:"stuck,omitempty"` // nor could its process be killed
	Died   string       `json:"died,omitempty"`  // the process ended in the call after Calls
	PCs    []uint64     `json:"pcs,omitempty"`
	NoCov  string       `json:"no_cov,omitempty"` // why there is no coverage
	Log    []string     `json:"log,omitempty"`    // what the kernel said meanwhile
}

// Check says what is wrong with a spec.
func (s *Spec) Check(windows bool) error {
	switch {
	case s.Device == "":
		return errors.New("give the device")
	case len(s.Calls) == 0 || len(s.Calls) > MaxCalls:
		return fmt.Errorf("give 1 to %d calls", MaxCalls)
	case windows && s.UID != 0:
		return errors.New("uid is for Linux guests")
	case windows && s.Coverage:
		return errors.New("coverage is for Linux guests (KCOV)")
	case s.UID < 0:
		return errors.New("uid: not a user id")
	}
	switch s.Access {
	case "", "r", "w", "rw":
	case "none":
		if !windows {
			return errors.New("access none is for Windows guests")
		}
	default:
		return fmt.Errorf("access %q: r, w, rw or none", s.Access)
	}
	total := 0
	add := func(n int) error {
		if n < 0 || n > MaxBuf {
			return fmt.Errorf("a buffer has at most %d bytes", MaxBuf)
		}
		if total += n; total > MaxTotal {
			return fmt.Errorf("the buffers have more than %d bytes together", MaxTotal)
		}
		return nil
	}
	for i, c := range s.Calls {
		if err := c.check(windows, add); err != nil {
			return fmt.Errorf("call %d: %w", i, err)
		}
	}
	return nil
}

func (c *Call) check(windows bool, add func(int) error) error {
	switch c.Op {
	case Ioctl:
		if c.Arg != nil && windows {
			return errors.New("arg is for Linux guests")
		}
		if c.Arg != nil && (len(c.In) > 0 || c.Out > 0 || len(c.Pointers) > 0) {
			return errors.New("arg is passed as the argument itself: not with data, out_len or pointers")
		}
	case Read:
		if len(c.In) > 0 || c.Out == 0 {
			return errors.New("a read has out_len, and no data")
		}
	case Write:
		if len(c.In) == 0 || c.Out > 0 {
			return errors.New("a write has data, and no out_len")
		}
	default:
		return fmt.Errorf("op %q: ioctl, read or write", c.Op)
	}
	if c.Op != Ioctl && (c.Code != 0 || c.Arg != nil) {
		return errors.New("code and arg are for ioctl")
	}
	for _, n := range []int{len(c.In), c.Out} {
		if err := add(n); err != nil {
			return err
		}
	}
	size := len(c.In)
	if !windows {
		size = c.LinuxSize()
	}
	for i, p := range c.Pointers {
		if p.At < 0 || p.At > size-8 {
			return fmt.Errorf("pointer %d: its 8 bytes at %d are not in the input's %d", i, p.At, size)
		}
		if p.Len < 0 || p.size() == 0 {
			return fmt.Errorf("pointer %d: give data or len", i)
		}
		if err := add(p.size()); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pointer) size() int { return max(len(p.Data), p.Len) }

// LinuxSize is the size of the one buffer a Linux ioctl has: at least what
// its number says.
func (c *Call) LinuxSize() int {
	n := max(len(c.In), c.Out)
	if c.Op == Ioctl {
		n = max(n, int(c.Code>>16&0x3fff))
	}
	return n
}

// Describe decodes an ioctl number.
func Describe(code uint32, windows bool) string {
	if windows {
		method := [4]string{"METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER"}[code&3]
		access := [4]string{"any access", "read access", "write access", "read and write access"}[code>>14&3]
		return fmt.Sprintf("device type 0x%x, function 0x%x, %s, %s", code>>16, code>>2&0xfff, method, access)
	}
	nr, size := code&0xff, code>>16&0x3fff
	t := fmt.Sprintf("0x%x", code>>8&0xff)
	if c := byte(code >> 8); c > 0x20 && c < 0x7f {
		t = fmt.Sprintf("'%c'", c)
	}
	if code>>30 == 0 && size == 0 {
		return fmt.Sprintf("_IO(%s, %d)", t, nr)
	}
	// By the kernel's names: _IOW is what user space writes.
	dir := [4]string{"_IOC_NONE", "_IOW", "_IOR", "_IOWR"}[code>>30]
	return fmt.Sprintf("%s(%s, %d, %d bytes)", dir, t, nr, size)
}

// Buffer is memory for a driver, with a guard behind it.
type Buffer struct {
	b    []byte
	n    int
	was  []byte
	ptrs []*Buffer
	at   []int
}

// NewBuffer is n bytes that begin with data.
func NewBuffer(n int, data []byte, ptrs []Pointer) *Buffer {
	b := &Buffer{b: make([]byte, n+guard), n: n}
	copy(b.b[:n], data)
	for i := n; i < len(b.b); i++ {
		b.b[i] = guardByte
	}
	for _, p := range ptrs {
		t := NewBuffer(p.size(), p.Data, nil)
		binary.LittleEndian.PutUint64(b.b[p.At:n], uint64(t.Addr()))
		b.ptrs, b.at = append(b.ptrs, t), append(b.at, p.At)
	}
	b.was = bytes.Clone(b.b[:n])
	return b
}

// Addr is where it is; Keep it until the driver is done with it.
func (b *Buffer) Addr() uintptr { return uintptr(unsafe.Pointer(&b.b[0])) }

// Len is its size without the guard.
func (b *Buffer) Len() int { return b.n }

// Keep keeps the memory, and all that it points to, from being freed.
func (b *Buffer) Keep() {
	runtime.KeepAlive(b)
}

// Bytes is what is in it now.
func (b *Buffer) Bytes() []byte { return b.b[:b.n] }

// Changed is how many bytes there are up to the last one that is not as
// before.
func (b *Buffer) Changed() int {
	for i := b.n; i > 0; i-- {
		if b.b[i-1] != b.was[i-1] {
			return i
		}
	}
	return 0
}

// Past is how many bytes were written after its end.
func (b *Buffer) Past() int {
	for i := len(b.b); i > b.n; i-- {
		if b.b[i-1] != guardByte {
			return i - b.n
		}
	}
	return 0
}

// Pointed is what is now in the memory it points to: where that changed, or
// was only there to be filled.
func (b *Buffer) Pointed(maxOut int) []PtrResult {
	var out []PtrResult
	for i, p := range b.ptrs {
		if past := p.Past(); past > 0 || p.Changed() > 0 {
			out = append(out, PtrResult{At: b.at[i], Data: Cut(p.Bytes(), maxOut), Len: p.n, Past: past})
		}
	}
	return out
}

// Cut is a copy of at most n bytes of b.
func Cut(b []byte, n int) []byte { return bytes.Clone(b[:min(len(b), n)]) }

// MarkSize is the length of a mark.
const MarkSize = 16

// Mark is a page that says which call is being made, for qfa to find in the
// guest's memory once a crash took the rest: the mark's bytes, inverted (the
// request that brought them is in memory too), and the call's number twice.
type Mark struct{ page []byte }

// NewMark uses a page that stays in memory.
func NewMark(page, mark []byte) *Mark {
	if len(mark) != MarkSize || len(page) < MarkSize+8 {
		return nil
	}
	m := &Mark{page}
	m.Set(-1)
	for i, c := range mark {
		page[i] = ^c
	}
	return m
}

// Set says that call i is next.
func (m *Mark) Set(i int) {
	if m != nil {
		binary.LittleEndian.PutUint32(m.page[MarkSize:], uint32(i))
		binary.LittleEndian.PutUint32(m.page[MarkSize+4:], ^uint32(i))
	}
}

// FindMark looks for a mark in pages of memory, and says which call it
// tells of (-1: none is being made).
func FindMark(pages, mark []byte) (call int, ok bool) {
	inv := make([]byte, len(mark))
	for i, c := range mark {
		inv[i] = ^c
	}
	for ; len(pages) >= 4096; pages = pages[4096:] {
		if bytes.Equal(pages[:len(inv)], inv) {
			i, j := binary.LittleEndian.Uint32(pages[MarkSize:]), binary.LittleEndian.Uint32(pages[MarkSize+4:])
			if i == ^j {
				return int(int32(i)), true
			}
		}
	}
	return 0, false
}
