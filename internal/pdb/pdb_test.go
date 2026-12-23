package pdb

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func open(t *testing.T) (*File, []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/drv.pdb")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return f, b
}

// testdata/drv.c.txt, built with clang -g -gcodeview -O1; the addresses
// are llvm-objdump's and the lines llvm-symbolizer's.
func TestLookup(t *testing.T) {
	f, _ := open(t)
	if g := f.GUID(); len(g) != 32 {
		t.Errorf("GUID %q", g)
	}
	s, n := f.Find("entry", 10)
	if n != 1 || s[0].RVA != 0x1000 || !s[0].Func || s[0].Size == 0 {
		t.Fatalf("entry: %d %+v", n, s)
	}
	if s, _ = f.Find("counter", 10); len(s) != 1 || s[0].Func {
		t.Fatalf("counter: %+v", s)
	}
	if _, n = f.Find("*", 1); n < 4 {
		t.Fatalf("*: %d", n)
	}
	if a, ok := f.At(0x1024); !ok || a.Name != "helper" || a.RVA > 0x1024 {
		t.Fatalf("at 0x1024: %+v %v", a, ok)
	}
	if a, ok := f.At(0x10); ok {
		t.Fatalf("the headers are no symbol's: %+v", a)
	}
	for rva, want := range map[uint32]int{0x1000: 6, 0x1010: 8, 0x1024: 4} {
		if file, line := f.Line(rva); !strings.HasSuffix(file, "drv.c") || line != want {
			t.Errorf("0x%x: %s:%d", rva, file, line)
		}
	}
}

// Damaged files give errors, not panics or huge allocations.
func TestCorrupt(t *testing.T) {
	_, b := open(t)
	for i := 0; i < len(b); i += 37 {
		c := bytes.Clone(b)
		c[i] ^= 0xff
		if f, err := Open(bytes.NewReader(c), int64(len(c))); err == nil {
			f.Find("*", 10)
			f.At(0x1010)
			f.Line(0x1010)
		}
	}
	for _, n := range []int{0, 10, 60, 4096, len(b) / 2} {
		if _, err := Open(bytes.NewReader(b[:n]), int64(n)); err == nil {
			t.Errorf("%d bytes: no error", n)
		}
	}
}
