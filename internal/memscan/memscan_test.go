package memscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"slices"
	"testing"
)

func find(t *testing.T, mem []byte, base uint64, piece int, ps ...Pattern) *Scanner {
	t.Helper()
	s, err := New(Spec{Patterns: ps, Limit: 1000, Context: 32})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(mem); i += piece {
		s.Feed(base+uint64(i), mem[i:min(i+piece, len(mem))])
	}
	s.Flush()
	return s
}

func addrs(s *Scanner, pattern int) (out []uint64) {
	for _, h := range s.Hits {
		if h.Pattern == pattern {
			out = append(out, h.Addr)
		}
	}
	slices.Sort(out)
	return out
}

// However the memory is cut, the same is found, once.
func TestPieces(t *testing.T) {
	mem := make([]byte, 20000)
	r := rand.New(rand.NewSource(1))
	r.Read(mem)
	const base = 0xffff800000001000
	want := make([][]uint64, 6)
	put := func(p int, off int, b string) {
		copy(mem[off:], b)
		want[p] = append(want[p], base+uint64(off))
	}
	put(0, 0, "\x48\x8b\x99\x05\x77")
	put(0, 4094, "\x48\x8b\x11\x05\x77")
	put(0, len(mem)-5, "\x48\x8b\x11\x05\x77")
	put(1, 8190, "NeedLe")
	put(1, 9001, "n\x00E\x00e\x00d\x00l\x00e\x00")
	ptr := binary.LittleEndian.AppendUint64(nil, 0xffffc90000001238)
	put(2, 12000, string(ptr))
	copy(mem[12101:], ptr) // not aligned
	put(3, 13311, "key=0123456789abcdef;")
	put(4, 15000, "\xab\xcd")
	want[4] = nil
	for i := 0; i+2 <= len(mem); i++ {
		if mem[i]&0xf0 == 0xa0 && mem[i+1]&0x0f == 0x0d {
			want[4] = append(want[4], base+uint64(i))
		}
	}
	put(5, 17000, "aaaa")
	want[5] = []uint64{base + 17000, base + 17001, base + 17002}
	ps := []Pattern{{Hex: "488b ?? 05 77"}, {Text: "needle", IgnoreCase: true}, {Pointer: "ffffc900`00001000", Span: 0x1000},
		{Regexp: `key=[0-9a-f]+`}, {Hex: "a? ?d"}, {Text: "aaa\x00"[:2] + "a"}}
	want[5] = want[5][:2]
	for _, piece := range []int{1, 7, 4096, 5000, 1 << 20} {
		s := find(t, mem, base, piece, ps...)
		for i := range ps {
			if got := addrs(s, i); !slices.Equal(got, want[i]) || s.Counts[i] != len(want[i]) {
				t.Errorf("pieces of %d, pattern %d: %x, want %x (count %d)", piece, i, got, want[i], s.Counts[i])
			}
		}
		if s.Scanned != uint64(len(mem)) {
			t.Errorf("scanned %d", s.Scanned)
		}
		for _, h := range s.Hits {
			if off := h.At - base; !bytes.Equal(h.Bytes, mem[off:off+uint64(len(h.Bytes))]) || h.At > h.Addr {
				t.Fatalf("pieces of %d: context of %x is not what is there", piece, h.Addr)
			}
			if h.Pattern == 3 && h.Len != 20 {
				t.Errorf("pieces of %d: regexp matched %d bytes", piece, h.Len)
			}
		}
	}
}

func TestGapEndsAMatch(t *testing.T) {
	s, _ := New(Spec{Patterns: []Pattern{{Text: "abcd"}}, Limit: 9, Context: 8})
	s.Feed(0x1000, []byte("..ab"))
	s.Feed(0x2000, []byte("cd..abcd"))
	s.Flush()
	if len(s.Hits) != 1 || s.Hits[0].Addr != 0x2004 {
		t.Fatalf("%+v", s.Hits)
	}
}

func TestLimitCounts(t *testing.T) {
	s, _ := New(Spec{Patterns: []Pattern{{Hex: "41"}}, Limit: 3, Context: 8})
	s.Feed(0, bytes.Repeat([]byte("A"), 5000))
	s.Flush()
	if len(s.Hits) != 3 || s.Counts[0] != 5000 {
		t.Fatalf("%d hits, count %d", len(s.Hits), s.Counts[0])
	}
}

func TestBadPatterns(t *testing.T) {
	for _, p := range []Pattern{{}, {Hex: "4"}, {Hex: "zz"}, {Hex: "????"}, {Hex: "41", Text: "a"}, {Pointer: "qq"}, {Regexp: "a*"}, {Regexp: "("},
		{Text: "a", Span: 4}, {Hex: "41", IgnoreCase: true}, {Pointer: "ffffffffffffffff", Span: 9}} {
		if _, err := New(Spec{Patterns: []Pattern{p}}); err == nil {
			t.Errorf("%+v was accepted", p)
		}
	}
	if _, err := New(Spec{}); err == nil {
		t.Error("no patterns were accepted")
	}
}

func BenchmarkScan(b *testing.B) {
	mem := make([]byte, 16<<20)
	rand.New(rand.NewSource(1)).Read(mem)
	for _, p := range []Pattern{{Text: "needle in here"}, {Text: "needle", IgnoreCase: true}, {Pointer: "ffffc90000001000", Span: 4096}, {Regexp: "key=[0-9]+"}} {
		b.Run(fmt.Sprintf("%+v", p), func(b *testing.B) {
			b.SetBytes(int64(len(mem)))
			for b.Loop() {
				s, _ := New(Spec{Patterns: []Pattern{p}, Limit: 1, Context: 8})
				s.Feed(0, mem)
				s.Flush()
			}
		})
	}
}
