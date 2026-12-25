package vmm

import (
	"context"
	"errors"
	"fmt"
)

const (
	readMost       = 1 << 20 // bytes in one call
	readMostRanges = 256
)

// MemRange is a piece of guest memory to read.
type MemRange struct {
	Addr string // hex, or symbol[+offset]
	Len  int
	Phys bool
	CR3  uint64 // translate with these page tables; 0: the vCPU's
}

// MemRead is what was read of a MemRange.
type MemRead struct {
	Addr uint64
	Data []byte
	Err  error
}

// ReadRanges reads several pieces of guest memory. What cannot be read has
// its own error. The guest is not paused: they are not of one instant.
func (m *Manager) ReadRanges(ctx context.Context, id string, rs []MemRange, cpu int) ([]MemRead, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if len(rs) > readMostRanges {
		return nil, fmt.Errorf("at most %d ranges", readMostRanges)
	}
	total := 0
	for _, r := range rs {
		if r.Len <= 0 || r.Len > readMost {
			return nil, fmt.Errorf("len must be 1..%d", readMost)
		}
		total += r.Len
	}
	if total > readMost {
		return nil, fmt.Errorf("%d bytes in all: at most %d", total, readMost)
	}
	if _, err := vm.QMP(); err != nil {
		return nil, err
	}
	var pt *pageTables
	out := make([]MemRead, len(rs))
	for i, r := range rs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		o := &out[i]
		if r.CR3 == 0 || r.Phys {
			o.Addr, o.Data, o.Err = m.ReadMemory(ctx, id, r.Addr, r.Len, r.Phys, cpu)
			continue
		}
		if o.Addr, o.Err = m.ResolveAddress(vm, r.Addr); o.Err != nil {
			continue
		}
		if o.Addr+uint64(r.Len-1) < o.Addr {
			o.Err = errors.New("past the end of the address space")
			continue
		}
		if pt == nil {
			if pt, err = m.pageTables(ctx, vm); err != nil {
				return nil, err
			}
		}
		o.Data, o.Err = pt.read(r.CR3, o.Addr, r.Len)
	}
	return out, nil
}
