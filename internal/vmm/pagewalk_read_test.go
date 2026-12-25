package vmm

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestPageTablesRead(t *testing.T) {
	mem := make([]byte, 8<<20)
	for i := range mem {
		mem[i] = byte(i>>12) ^ byte(i)
	}
	set := func(table, i, e uint64) { binary.LittleEndian.PutUint64(mem[table+i*8:], e) }
	for _, at := range []int{0x1000, 0x2000, 0x3000, 0x4000} {
		clear(mem[at : at+4096])
	}
	set(0x1000, 0, 0x2000|1)
	set(0x2000, 0, 0x3000|1)
	set(0x3000, 0, 0x4000|1)
	for i := range uint64(256) { // 1 MiB of 4K pages, in two runs
		pa := 0x100000 + i<<12
		if i >= 128 {
			pa += 0x100000
		}
		set(0x4000, i, pa|1)
	}
	set(0x3000, 1, 0x400000|ptePS|1) // 2M
	set(0x3000, 2, 0x900000|1)       // a table outside of RAM
	calls, small := 0, 0
	p := &pageTables{depth: 4, ram: []memRange{{0, 0, 8 << 20}}, tables: map[uint64][]byte{}, phys: func(pa uint64, n int) ([]byte, error) {
		calls++
		if pa >= uint64(len(mem)) {
			if small++; n != 8 {
				t.Errorf("read %d bytes at 0x%x", n, pa)
			}
			return make([]byte, n), nil
		}
		return bytes.Clone(mem[pa : pa+uint64(n)]), nil
	}}
	got, err := p.read(0x1000, 0, 1<<20)
	if err != nil || !bytes.Equal(got, append(bytes.Clone(mem[0x100000:0x180000]), mem[0x280000:0x300000]...)) {
		t.Fatal("4K pages", err)
	}
	if calls != 6 {
		t.Errorf("%d calls, want 4 tables and 2 runs", calls)
	}
	if got, err = p.read(0x1000, 0x2ffff0, 32); err != nil || !bytes.Equal(got, mem[0x4ffff0:0x500010]) || calls != 7 {
		t.Error("a 2M page", err, calls)
	}
	if got, err = p.read(0x1000, 0x7fffd, 6); err != nil || !bytes.Equal(got, append(bytes.Clone(mem[0x17fffd:0x180000]), mem[0x280000:0x280003]...)) {
		t.Error("across the runs", err)
	}
	if _, err = p.read(0x1000, 0xffff0, 32); err == nil || !strings.Contains(err.Error(), "0x100000 is not mapped") {
		t.Error("a hole:", err)
	}
	if _, err = p.read(0x1000, 0x400000, 8); err == nil || small != 1 {
		t.Error("a table outside of RAM:", err, small)
	}
}
