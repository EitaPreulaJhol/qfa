package modcmp

import (
	"bytes"
	"debug/elf"
	"os"
	"slices"
	"strings"
	"testing"
)

func check(t *testing.T, got, want []byte, wantMeaning string, target uint64) {
	t.Helper()
	r := &Report{}
	r.compare(area{addr: 0x140001000, rva: 0x1000, want: want, got: got, skip: make([]bool, len(want)), code: true, bits: 64})
	if len(r.Patches) != 1 || r.Patches[0].Target != target || !strings.Contains(r.Patches[0].Meaning, wantMeaning) {
		t.Errorf("%x: %+v, want %q 0x%x", got, r.Patches, wantMeaning, target)
	}
}

func TestMeaning(t *testing.T) {
	was := []byte("\x48\x83\xec\x08\xba\x0a\x00\x00\x00\x31\xf6\xe8\x01\x02\x03\x04\x5b\x5d\x41\x5c")
	over := func(at int, b string) []byte {
		out := bytes.Clone(was)
		copy(out[at:], b)
		return out
	}
	check(t, over(0, "\xe9\xfb\x0f\x00\x00"), was, "jmp 0x140002000", 0x140002000)
	check(t, over(0, "\xff\x25\x00\x00\x00\x00\x88\x77\x66\x55\x44\x33\x22\x11"), was, "jmp 0x1122334455667788", 0x1122334455667788)
	check(t, over(0, "\x48\xb8\x88\x77\x66\x55\x44\x33\x22\x11\xff\xe0"), was, "by a register", 0x1122334455667788) // the first byte is the same
	check(t, over(0, "\x68\x44\x33\x22\x11\xc3"), was, "push 0x11223344; ret", 0x11223344)
	check(t, over(12, "\x00\x00\x00\x00"), was, "call 0x140001010, was 0x", 0x140001010)
	check(t, over(3, "\xcc"), was, "breakpoint", 0)
	check(t, over(0, "\xc3"), was, "ret", 0)
	check(t, over(0, "\x90\x90\x90\x90"), was, "nops", 0)
}

func TestGapsAndDrop(t *testing.T) {
	want, got := make([]byte, 64), make([]byte, 64)
	got[3], got[6], got[20], got[40] = 1, 1, 1, 1 // 3 and 6: one patch
	skip := make([]bool, 64)
	skip[20] = true
	r := &Report{}
	r.compare(area{want: want, got: got, skip: skip, present: func(i int) bool { return i < 60 }})
	if r.Total != 2 || r.Bytes != 3 || r.Unread != 4 || r.Compared != 60 || r.Patches[0].Len != 4 {
		t.Errorf("%+v", r)
	}
	r.Drop(func(p Patch) bool { return p.RVA == 3 })
	if r.Total != 1 || r.Bytes != 1 || len(r.Patches) != 1 {
		t.Errorf("after Drop: %+v", r)
	}
}

func TestPE(t *testing.T) {
	file, err := os.ReadFile("../pdb/testdata/drv.dll")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePE(file)
	if err != nil {
		t.Fatal(err)
	}
	// "Load" it 1 MiB higher.
	base := p.Base + 1<<20
	img := p.mapFile(file)
	v := view{img, p}
	relocs := 0
	v.blocks(uint64(p.dirs[5][0]), uint64(p.dirs[5][1]), func(page, e uint64, n int) {
		for i := 0; i < n; i += 2 {
			if x := v.u16(e + uint64(i)); x>>12 == 10 {
				at := page + uint64(x&0xfff)
				le.PutUint64(img[at:], le.Uint64(img[at:])+1<<20)
				relocs++
			}
		}
	})
	r, err := ComparePE(img, file, base, nil)
	if err != nil || r.Total != 0 || r.Compared == 0 {
		t.Fatalf("untouched (%d relocations): %+v, %v", relocs, r, err)
	}
	i := slices.IndexFunc(p.Sections, func(s Section) bool { return s.Name == ".text" })
	at := int(p.Sections[i].VA)
	copy(img[at:], "\xe9\x00\x01\x00\x00")
	r, _ = ComparePE(img, file, base, nil)
	if r.Total != 1 || r.Patches[0].Addr != base+uint64(at) || r.Patches[0].Target != base+uint64(at)+0x105 {
		t.Errorf("hooked: %+v", r)
	}
	d, err := DumpPE(img, base)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParsePE(d)
	if err != nil || q.Base != base || q.Sections[i].Raw != q.Sections[i].VA {
		t.Errorf("dump: %+v, %v", q, err)
	}
	le.PutUint32(img[int(le.Uint32(img[0x3c:]))+8:], 1)
	if _, err := ComparePE(img, file, base, nil); err == nil {
		t.Error("another build was compared")
	}
	if _, err := ParsePE(file[:100]); err == nil {
		t.Error("a cut header was read")
	}
}

func TestServiceTable(t *testing.T) {
	const rva, base = 0x8000, 0xfffff80000000000
	want, got := make([]byte, 400), make([]byte, 400)
	for i := range 40 {
		fn := uint32(0x10000 + 64*i)
		le.PutUint32(want[4*i:], fn)
		le.PutUint32(got[4*i:], (fn-rva)<<4|3)
	}
	for i := range 40 { // a second table, as win32k has
		fn := uint32(0x20000 + 64*i)
		le.PutUint32(want[200+4*i:], fn)
		le.PutUint32(got[200+4*i:], (fn-rva-200)<<4)
	}
	le.PutUint32(got[4*5:], 0x123<<4)
	a := area{rva: rva, want: want, got: got, skip: make([]bool, 400)}
	h := serviceTables(a, base, 0x100000)
	if len(h) != 1 || h[rva+20].target != base+rva+0x123 || !strings.HasPrefix(h[rva+20].text, "system call 5 ") {
		t.Errorf("%+v", h)
	}
	r := &Report{}
	if r.compare(a); r.Total != 1 {
		t.Errorf("%+v", r)
	}
}

func TestELF(t *testing.T) {
	file, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	mem := func(hook uint64) func(addr uint64, n int) ([]byte, func(int) bool) {
		f, _ := elf.NewFile(bytes.NewReader(file))
		return func(addr uint64, n int) ([]byte, func(int) bool) {
			b := make([]byte, n)
			for _, p := range f.Progs {
				if p.Type == elf.PT_LOAD && p.Vaddr+0x10000 == addr {
					_, _ = p.ReadAt(b[:min(uint64(n), p.Filesz)], 0)
				}
			}
			if hook >= addr && hook < addr+uint64(n) {
				b[hook-addr] ^= 0xff
			}
			return b, nil
		}
	}
	if r, err := CompareELF(file, 0x10000, mem(0)); err != nil || r.Total != 0 || r.Compared == 0 {
		t.Fatalf("untouched: %+v, %v", r, err)
	}
	f, _ := elf.NewFile(bytes.NewReader(file))
	r, err := CompareELF(file, 0x10000, mem(f.Entry+0x10000))
	if err != nil || r.Total != 1 || r.Patches[0].Addr != f.Entry+0x10000 || r.Patches[0].Section != ".text" {
		t.Errorf("hooked: %+v, %v", r, err)
	}
	if d, err := DumpELF(file, 0x10000, mem(f.Entry+0x10000)); err != nil || len(d) != len(file) || bytes.Equal(d, file) {
		t.Errorf("dump: %d bytes, %v", len(d), err)
	}
}
