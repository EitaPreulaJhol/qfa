// Package winfiles is the file service between qfa-server and
// qfa-winhelper.exe in a Windows debugger VM, over the virtio-serial port
// org.qfa.files.0 (run/files.sock on the host). The guest asks, the host
// answers, one request at a time:
//
//	guest: "GET <path>\n"
//	host:  "<status> <size>\n" then records, ending with an end record
//
// A record is a type byte and a big-endian uint32 length, followed by the
// data for a data record. Zero records stand for that many zero bytes; a
// deflate record carries the uncompressed length (uint32) and that many
// compressed bytes. Memory dumps are about a quarter zero pages and the rest
// deflates to ~45%, which matters on a port that moves ~40 MB/s.
//
// Paths are "sym/<file>/<id>/<file>" (symbol server layout, answered by
// qfa-server's symbol cache) and "dump/<name>" (a crash dump being opened).
package winfiles

import (
	"bufio"
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
)

const (
	recData  = 0
	recZeros = 1
	recEnd   = 2
	recFlate = 3

	chunk = 1 << 20
)

// Handler answers a request: an HTTP-like status, the body size and the
// body (nil when status is not 200).
type Handler func(path string) (status int, size int64, body io.ReadCloser)

// Serve answers requests on conn until it fails.
func Serve(conn io.ReadWriter, h Handler) error {
	rd := bufio.NewReader(conn)
	wr := bufio.NewWriterSize(conn, 256<<10)
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return err
		}
		verb, path, ok := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		status, size, body := 400, int64(0), io.ReadCloser(nil)
		if ok && verb == "GET" {
			status, size, body = h(path)
		}
		if body == nil {
			size = 0
		}
		fmt.Fprintf(wr, "%d %d\n", status, size)
		err = writeBody(wr, body)
		if body != nil {
			body.Close()
		}
		if err == nil {
			err = wr.Flush()
		}
		if err != nil {
			return err
		}
	}
}

// encoded is one chunk, ready to send.
type encoded struct {
	typ  byte
	raw  int
	data []byte
}

func encode(b []byte) encoded {
	if allZero(b) {
		return encoded{typ: recZeros, raw: len(b)}
	}
	var out bytes.Buffer
	fw, _ := flate.NewWriter(&out, flate.BestSpeed)
	fw.Write(b)
	fw.Close()
	if out.Len() < len(b)*9/10 {
		return encoded{typ: recFlate, raw: len(b), data: out.Bytes()}
	}
	return encoded{typ: recData, raw: len(b), data: b}
}

// writeBody reads, encodes (in parallel) and writes the body in order.
func writeBody(w *bufio.Writer, body io.Reader) error {
	if body != nil {
		workers := max(2, min(runtime.NumCPU(), 8))
		results := make(chan chan encoded, workers*2)
		go func() {
			defer close(results)
			for {
				buf := make([]byte, chunk)
				n, err := io.ReadFull(body, buf)
				if n > 0 {
					ch := make(chan encoded, 1)
					results <- ch
					go func(b []byte) { ch <- encode(b) }(buf[:n])
				}
				if err != nil {
					// EOF, or a truncated body: the guest sees a short file.
					return
				}
			}
		}()
		var werr error
		for ch := range results {
			e := <-ch
			if werr != nil {
				continue // drain the reader
			}
			switch e.typ {
			case recZeros:
				writeHdr(w, recZeros, e.raw)
			case recFlate:
				writeHdr(w, recFlate, len(e.data))
				writeU32(w, e.raw)
				_, werr = w.Write(e.data)
			default:
				writeHdr(w, recData, len(e.data))
				_, werr = w.Write(e.data)
			}
		}
		if werr != nil {
			return werr
		}
	}
	writeHdr(w, recEnd, 0)
	return nil
}

func writeU32(w *bufio.Writer, n int) {
	w.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

func writeHdr(w *bufio.Writer, typ byte, n int) {
	w.Write([]byte{typ, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Sink receives a response body. Zeros(n) may seek instead of writing.
type Sink interface {
	io.Writer
	Zeros(n int64) error
}

// WriterSink turns an io.Writer into a Sink that writes zero runs out.
type WriterSink struct{ W io.Writer }

func (s WriterSink) Write(p []byte) (int, error) { return s.W.Write(p) }

var zeroBuf = make([]byte, 64<<10)

func (s WriterSink) Zeros(n int64) error {
	for n > 0 {
		k := min(n, int64(len(zeroBuf)))
		if _, err := s.W.Write(zeroBuf[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

// Client sends requests over the port.
type Client struct {
	rd   *bufio.Reader
	w    io.Writer
	zbuf []byte
}

func NewClient(rw io.ReadWriter) *Client {
	return &Client{rd: bufio.NewReaderSize(rw, 1<<20), w: rw}
}

// Response is the head of an answer; its body must be read with Body before
// the next request.
type Response struct {
	Status int
	Size   int64
}

// Get sends a request and reads the status line.
func (c *Client) Get(path string) (*Response, error) {
	if strings.ContainsAny(path, "\r\n") {
		return nil, errors.New("bad path")
	}
	if _, err := io.WriteString(c.w, "GET "+path+"\n"); err != nil {
		return nil, err
	}
	line, err := c.rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	f := strings.Fields(line)
	if len(f) != 2 {
		return nil, fmt.Errorf("bad response %q", line)
	}
	st, err1 := strconv.Atoi(f[0])
	size, err2 := strconv.ParseInt(f[1], 10, 64)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("bad response %q", line)
	}
	return &Response{Status: st, Size: size}, nil
}

// Body copies the records of the current response into s (nil discards)
// and returns the number of bytes they stand for.
func (c *Client) Body(s Sink) (int64, error) {
	var total int64
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c.rd, hdr); err != nil {
			return total, err
		}
		n := int64(hdr[1])<<24 | int64(hdr[2])<<16 | int64(hdr[3])<<8 | int64(hdr[4])
		switch hdr[0] {
		case recEnd:
			return total, nil
		case recZeros:
			if s != nil {
				if err := s.Zeros(n); err != nil {
					return total, err
				}
			}
		case recFlate:
			raw := make([]byte, 4)
			if _, err := io.ReadFull(c.rd, raw); err != nil {
				return total, err
			}
			want := int64(raw[0])<<24 | int64(raw[1])<<16 | int64(raw[2])<<8 | int64(raw[3])
			if cap(c.zbuf) < int(n) {
				c.zbuf = make([]byte, n)
			}
			z := c.zbuf[:n]
			if _, err := io.ReadFull(c.rd, z); err != nil {
				return total, err
			}
			var w io.Writer = io.Discard
			if s != nil {
				w = s
			}
			got, err := io.Copy(w, flate.NewReader(bytes.NewReader(z)))
			if err != nil {
				return total, err
			}
			if got != want {
				return total, fmt.Errorf("deflate record: %d bytes, want %d", got, want)
			}
			total += want
			continue
		case recData:
			var w io.Writer = io.Discard
			if s != nil {
				w = s
			}
			if _, err := io.CopyN(w, c.rd, n); err != nil {
				return total, err
			}
		default:
			return total, fmt.Errorf("bad record type %d", hdr[0])
		}
		total += n
	}
}
