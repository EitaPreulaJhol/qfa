package winfiles

import (
	"bytes"
	"io"
	"math/rand/v2"
	"net"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	// A body with data, a long zero run and a short tail.
	body := append(bytes.Repeat([]byte("abc"), 50000), make([]byte, 3*chunk+17)...)
	noise := make([]byte, chunk+5) // incompressible: sent as data records
	rand.NewChaCha8([32]byte{1}).Read(noise)
	body = append(body, noise...)
	body = append(body, []byte("tail")...)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go Serve(a, func(p string) (int, int64, io.ReadCloser) {
		if p != "dump/x.dmp" {
			return 404, 0, nil
		}
		return 200, int64(len(body)), io.NopCloser(bytes.NewReader(body))
	})
	c := NewClient(b)
	for i := 0; i < 2; i++ { // the connection is reusable
		r, err := c.Get("dump/x.dmp")
		if err != nil || r.Status != 200 || r.Size != int64(len(body)) {
			t.Fatalf("get: %+v %v", r, err)
		}
		var got bytes.Buffer
		n, err := c.Body(WriterSink{&got})
		if err != nil || n != int64(len(body)) || !bytes.Equal(got.Bytes(), body) {
			t.Fatalf("body: n=%d err=%v equal=%v", n, err, bytes.Equal(got.Bytes(), body))
		}
	}
	r, err := c.Get("sym/missing")
	if err != nil || r.Status != 404 {
		t.Fatalf("404: %+v %v", r, err)
	}
	if n, err := c.Body(nil); err != nil || n != 0 {
		t.Fatalf("404 body: %d %v", n, err)
	}
}
