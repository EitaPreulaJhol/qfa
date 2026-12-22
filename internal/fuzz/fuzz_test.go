package fuzz

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

func TestRecords(t *testing.T) {
	var b []byte
	want := [][]byte{[]byte("a"), {}, bytes.Repeat([]byte("x"), 5000)}
	for _, r := range want {
		b = AppendRecord(b, r)
	}
	got, err := Records(b)
	if err != nil || len(got) != 3 || !bytes.Equal(got[2], want[2]) || len(got[1]) != 0 {
		t.Fatalf("%v %v", len(got), err)
	}
	if got, err := Records(b[:len(b)-1]); err == nil || len(got) != 2 {
		t.Fatalf("cut short: %d %v", len(got), err)
	}
	if _, err := Records([]byte{0xff, 0xff, 0xff, 0xff}); err == nil {
		t.Fatal("damaged: no error")
	}
}

func TestOps(t *testing.T) {
	ops := []Op{{Call: 1, Data: []byte{1, 2, 3, 4}}, {Call: 0, Scalar: true, Data: []byte{5, 0, 0, 0}}, {Call: 2, Data: []byte("hi")}, {Call: 3, Data: make([]byte, 9)}}
	in := EncodeOps(ops)
	if got := ParseOps(in, 2); !reflect.DeepEqual(got, ops) {
		t.Fatalf("%+v", got)
	}
	want := []string{"ioctl(0x20, {01020304})", "ioctl(0x10, 0x5)", "write(6869)", "read(9)"}
	if got := Describe(in, []uint32{0x10, 0x20}); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// Whatever goes in, what comes out is a valid input within its bounds.
func TestMutate(t *testing.T) {
	for _, ioctls := range []int{-1, 0, 3} {
		m := &Mutator{R: rand.New(rand.NewPCG(1, 2)), Dict: [][]byte{[]byte("MAGIC")}, MaxLen: 200, Ioctls: ioctls}
		a, b := []byte{}, []byte("other input")
		changed, dict := 0, 0
		for range 20000 {
			c := m.Mutate(a, b)
			if len(c) > m.MaxLen {
				t.Fatalf("%d bytes", len(c))
			}
			if !bytes.Equal(a, c) {
				changed++
			}
			if bytes.Contains(c, m.Dict[0]) {
				dict++
			}
			if len(ParseOps(c, max(ioctls, 0))) > maxOps {
				t.Fatal("too many calls")
			}
			a, b = c, a
		}
		if changed < 15000 || dict == 0 {
			t.Errorf("ioctls %d: %d changed, %d with the dictionary's word", ioctls, changed, dict)
		}
	}
}

func TestHints(t *testing.T) {
	m := &Mutator{R: rand.New(rand.NewPCG(1, 2))}
	in := []byte{9, 0x11, 0x22, 0x33, 0x44, 9}
	got := m.Hints(in, []Cmp{{Size: 4, Const: true, A: 0xdeadbeef, B: 0x44332211}, {Size: 1, A: 9, B: 7}, {Size: 2, Const: true, A: 1, B: 0x7777}}, 10)
	want := [][]byte{{7, 0x11, 0x22, 0x33, 0x44, 9}, {9, 0x11, 0x22, 0x33, 0x44, 7}, {9, 0xef, 0xbe, 0xad, 0xde, 9}}
	slices.SortFunc(got, bytes.Compare)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%x", got)
	}
	if len(m.learned) != 2 { // the constants
		t.Fatalf("learned %x", m.learned)
	}
	if got := m.Hints(make([]byte, 500), []Cmp{{Size: 2, Const: true, A: 0x6f67}}, 100); len(got) != 100 {
		t.Fatalf("limit: %d", len(got))
	}
}
