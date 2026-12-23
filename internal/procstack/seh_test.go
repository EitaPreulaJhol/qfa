package procstack

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestSEH(t *testing.T) {
	const base, stack = uint64(0xfffff80000000000), uint64(0xffffa00000001000)
	le := binary.LittleEndian
	img, stk := make([]byte, 0x3000), make([]byte, 0x400)
	s := &SEH{Read: func(at uint64, b []byte) error {
		switch {
		case at >= base && at+uint64(len(b)) <= base+uint64(len(img)):
			copy(b, img[at-base:])
		case at >= stack && at+uint64(len(b)) <= stack+uint64(len(stk)):
			copy(b, stk[at-stack:])
		default:
			return ErrMemory
		}
		return nil
	}}
	n := uint32(0)
	fn := func(begin, end uint32, info string) {
		at := 0x2000 + 12*n
		inf := 0x2400 + 64*n
		le.PutUint32(img[at:], begin)
		le.PutUint32(img[at+4:], end)
		le.PutUint32(img[at+8:], inf)
		copy(img[inf:], info)
		n++
	}
	// The scheduler's: sub rsp, 0x20; push rbx; push rbp. Version 2, with an epilogue.
	fn(0x1000, 0x1100, "\x02\x06\x05\x00"+"\x04\x16\x00\x06"+"\x06\x32\x02\x30\x01\x50")
	// A frame pointer: push rbp; sub rsp, 0x100 (large); lea rbp, [rsp+0x20]; rbx is saved at 0x30.
	fn(0x1100, 0x1200, "\x01\x10\x06\x25"+"\x10\x34\x06\x00"+"\x0b\x03\x06\x01\x20\x00\x01\x50")
	// An interrupt's: a machine frame with an error code.
	fn(0x1300, 0x1400, "\x01\x04\x02\x00"+"\x04\x02\x00\x1a")
	// Interrupted in its prologue, between push rbp and sub rsp, 0x20.
	fn(0x1500, 0x1600, "\x01\x05\x02\x00"+"\x05\x32\x01\x50")
	s.Table = func(pc uint64) (Table, bool) {
		return Table{Base: base, RVA: 0x2000, Length: 12 * n}, pc >= base && pc < base+uint64(len(img))
	}
	put := func(off int, v uint64) { le.PutUint64(stk[off:], v) }
	put(0x20, 0x1111)      // rbx
	put(0x28, stack+0x60)  // rbp: the next function's frame
	put(0x30, base+0x1150) // returns to it
	// Its rsp was 0x40 (rbp - 0x20); it may have moved since. rbp is pushed at 0x140.
	put(0x70, 0x2222) // rbx
	put(0x140, 0x3333)
	put(0x148, base+0x1350) // the interrupt handler, sub rsp, 8 (at 0x150)
	put(0x158, 0)           // error code
	put(0x160, base+0x1501) // interrupted here
	put(0x168, 0x10)
	put(0x178, stack+0x200)
	put(0x200, 0x4444)
	put(0x208, base+0x1250) // a leaf, without an entry
	put(0x210, base+0x1350) // a system call's
	put(0x220, 0)
	put(0x228, 0x7ff600001000)
	put(0x230, 0x33)
	put(0x240, 0x1000)
	r := SEHRegs{RIP: base + 0x1050}
	r.GP[4] = stack
	f, err := s.Walk(r, false, 64)
	want := []uint64{0x1050, 0x1150, 0x1350, 0x1501, 0x1250, 0x1350}
	if err != nil || len(f) != len(want) {
		t.Fatalf("%+v, %v", f, err)
	}
	for i, w := range want {
		if f[i].PC != base+w || f[i].Exact != (i == 3) {
			t.Errorf("frame %d: %+v, want 0x%x", i, f[i], w)
		}
	}
	put(0x208, 0xffffc00000000000)
	if f, err = s.Walk(r, false, 64); len(f) != 5 || !errors.Is(err, errNoModule) {
		t.Errorf("outside of modules: %+v, %v", f, err)
	}
	put(0x28, stack+0x10000)
	if _, err = s.Walk(r, false, 64); !errors.Is(err, ErrMemory) {
		t.Errorf("a stack that is not there: %v", err)
	}
}
