package vmm

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// skMemory is physical memory with an image at 0x10000, which its header puts
// at base, and page tables at top that map its two pages there.
func skMemory(base uint64, pdb string) []byte {
	mem := make([]byte, 1<<20)
	le := binary.LittleEndian
	img := mem[0x10000:]
	copy(img, "MZ")
	le.PutUint32(img[0x3c:], 0x80)
	copy(img[0x80:], "PE\x00\x00")
	le.PutUint32(img[0x88:], 0x1234)  // timestamp
	le.PutUint16(img[0x94:], 240)     // size of the optional header
	o := img[0x98:]                   //
	le.PutUint16(o, 0x20b)            // PE32+
	le.PutUint64(o[24:], base)        //
	le.PutUint32(o[56:], 0x2000)      // SizeOfImage
	le.PutUint32(o[60:], 0x400)       //
	le.PutUint32(o[108:], 16)         //
	le.PutUint32(o[112+6*8:], 0x1000) // debug directory
	le.PutUint32(o[112+6*8+4:], 28)   //
	dbg := img[0x1000:]               //
	le.PutUint32(dbg[12:], 2)         // CodeView
	le.PutUint32(dbg[16:], 24+uint32(len(pdb))+1)
	le.PutUint32(dbg[20:], 0x1100)
	copy(dbg[0x100:], "RSDS")
	le.PutUint32(dbg[0x100+20:], 1)
	copy(dbg[0x100+24:], pdb)
	return mem
}

func mapImage(mem []byte, top, base, pa uint64, self bool) {
	set := func(table, i, e uint64) { binary.LittleEndian.PutUint64(mem[table+i*8:], e) }
	set(top, base>>39&511, top+0x1000|3)
	set(top+0x1000, base>>30&511, top+0x2000|3)
	set(top+0x2000, base>>21&511, top+0x3000|3)
	for i := range uint64(2) {
		set(top+0x3000, base>>12&511+i, pa+i<<12|1)
	}
	if self {
		set(top, 440, top|3)
	}
}

func TestSecureKernels(t *testing.T) {
	const base = 0xfffff8005e400000
	find := func(mem []byte) []foundSK {
		s := &kernelScan{tops: map[uint64][]byte{}}
		for at := 0; at < len(mem); at += 0x20000 {
			s.feed(uint64(at), mem[at:at+0x20000])
		}
		return s.secureKernels(&pageTables{depth: 4, ram: []memRange{{0, 0, 1 << 20}}, tables: map[uint64][]byte{},
			phys: func(pa uint64, n int) ([]byte, error) { return bytes.Clone(mem[pa : pa+uint64(n)]), nil }})
	}
	mem := skMemory(base, `d:\x\securekernel.pdb`)
	mapImage(mem, 0x20000, base, 0x30000, true)  // NT's: something else is there
	mapImage(mem, 0x40000, base, 0x10000, false) // not a top-level table of Windows
	if got := find(mem); len(got) != 0 {
		t.Fatalf("found %+v", got)
	}
	mapImage(mem, 0x50000, base, 0x10000, true)
	got := find(mem)
	if len(got) != 1 || got[0].cr3 != 0x50000 || got[0].base != base || got[0].pa != 0x10000 || got[0].pe.Stamp != 0x1234 {
		t.Fatalf("found %+v", got)
	}
	if want := "securekernel.pdb/000000000000000000000000000000001/securekernel.pdb"; got[0].pdb != want {
		t.Errorf("pdb %q", got[0].pdb)
	}
	// A secure process maps it too, and has a user half.
	mapImage(mem, 0x48000, base, 0x10000, true)
	mem[0x48000] = 1
	if got = find(mem); len(got) != 1 || got[0].cr3 != 0x50000 || !slices.Equal(got[0].procs, []uint64{0x48000}) {
		t.Errorf("with a secure process: %+v", got)
	}

	other := skMemory(base, "ntkrnlmp.pdb")
	mapImage(other, 0x50000, base, 0x10000, true)
	if got := find(other); len(got) != 0 {
		t.Errorf("found %+v", got)
	}
	user := skMemory(0x180000000, "securekernel.pdb") // the file's own base: a copy, not loaded
	mapImage(user, 0x50000, 0x180000000, 0x10000, true)
	if got := find(user); len(got) != 0 {
		t.Errorf("found %+v", got)
	}
	// An earlier boot's is left in memory: both are candidates.
	old := slices.Clone(mem)
	copy(old[0x80000:], skMemory(base+0x200000, "securekernel.pdb")[0x10000:0x12000])
	mapImage(old, 0x90000, base+0x200000, 0x80000, true)
	if got := find(old); len(got) != 2 {
		t.Errorf("found %d", len(got))
	}
}
