package vmm

import (
	"encoding/binary"
	"reflect"
	"testing"
)

func TestRAMRanges(t *testing.T) {
	out := `FlatView #0
 AS "I/O", root: io
 Root memory region: io
  0000000000000000-0000000000000007 (prio 0, i/o): dma-chan

FlatView #1
 AS "memory", root: system
 AS "cpu-memory-0", root: system
 Root memory region: system
  0000000000000000-000000000009ffff (prio 0, ram): pc.ram
  00000000000a0000-00000000000bffff (prio 1, i/o): vga-lowmem
  00000000000c0000-00000000000c3fff (prio 0, rom): pc.ram @00000000000c0000
  00000000000c4000-000000007fffffff (prio 0, ram): pc.ram @00000000000c4000
  00000000fd000000-00000000fdffffff (prio 1, ram): vga.vram
  0000000100000000-000000017fffffff (prio 0, ram): pc.ram @0000000080000000

FlatView #2
 AS "cpu-smm-0", root: x
  0000000000000000-000000007fffffff (prio 0, ram): pc.ram
`
	want := []memRange{{0, 0, 0xa0000}, {0xc4000, 0xc4000, 0x7ff3c000}, {1 << 32, 1 << 32, 2 << 30}}
	if got := parseRAM(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("%x", got)
	}
}

func TestMappedRanges(t *testing.T) {
	mem := map[uint64][]byte{}
	set := func(table uint64, i int, e uint64) {
		if mem[table] == nil {
			mem[table] = make([]byte, 4096)
		}
		binary.LittleEndian.PutUint64(mem[table][i*8:], e)
	}
	read := func(pa uint64) ([]byte, error) { return mem[pa], nil }
	// Low half: three 4K pages, the first two contiguous. High half: 2M.
	set(0x1000, 0, 0x2000|1)
	set(0x2000, 0, 0x3000|1)
	set(0x3000, 0, 0x4000|1)
	set(0x4000, 1, 0x10000|1|pteNX)
	set(0x4000, 2, 0x11000|1)
	set(0x4000, 3, 0x20000|1)
	set(0x1000, 511, 0x5000|1)
	set(0x5000, 510, 0x6000|1)
	set(0x6000, 8, 0x40000000|ptePS|1)
	const high = 0xffffffff81000000
	for _, c := range []struct {
		from, to uint64
		want     []memRange
	}{
		{0, 1<<47 - 1, []memRange{{0x1000, 0x10000, 0x2000}, {0x3000, 0x20000, 0x1000}}},
		{0x1800, 0x2fff, []memRange{{0x1800, 0x10800, 0x1800}}},
		{high + 0x100, high + 0x10ff, []memRange{{high + 0x100, 0x40000100, 0x1000}}},
		{1 << 63, 1<<64 - 1, []memRange{{high, 0x40000000, 2 << 20}}},
		{0x5000, 0x6000, nil},
	} {
		got, err := mappedRanges(0x1000|0x18, 4, c.from, c.to, read)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%x-%x: %x, %v", c.from, c.to, got, err)
		}
	}
	// The same tables below a fifth level, which has them twice: for the low
	// half, and at its end for the kernel's.
	set(0x7000, 0, 0x1000|1)
	set(0x7000, 511, 0x1000|1)
	for _, c := range []struct {
		from, to uint64
		want     []memRange
	}{
		{0, 1<<47 - 1, []memRange{{0x1000, 0x10000, 0x2000}, {0x3000, 0x20000, 0x1000}}},
		{high + 0x100, high + 0x10ff, []memRange{{high + 0x100, 0x40000100, 0x1000}}},
	} {
		if got, err := mappedRanges(0x7000, 5, c.from, c.to, read); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("5 levels, %x-%x: %x, %v", c.from, c.to, got, err)
		}
	}
	if got := inRAM([]memRange{{0x7000, 0xf000, 0x3000}}, []memRange{{0, 0, 0x10000}, {0x11000, 0x11000, 0x1000}}); !reflect.DeepEqual(got, []memRange{{0x7000, 0xf000, 0x1000}, {0x9000, 0x11000, 0x1000}}) {
		t.Errorf("inRAM: %x", got)
	}
}
