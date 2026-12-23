package procstack

import (
	"encoding/binary"
	"errors"
	"sort"
)

// Unwinding x64 Windows code by its function tables, as RtlVirtualUnwind
// does. For the kernel's stacks, which are read from outside.

// SEHRegs are the registers that unwinding needs, by their x86 numbers.
type SEHRegs struct {
	RIP uint64
	GP  [16]uint64 // rax rcx rdx rbx rsp rbp rsi rdi r8...
}

const (
	regRSP        = 4
	unwindChained = 4
)

var (
	// ErrMemory is memory that is not there.
	ErrMemory   = errors.New("memory that is paged out")
	errUnwind   = errors.New("damaged unwind information")
	errTooDeep  = errors.New("the stack does not end")
	errNoModule = errors.New("code outside of the loaded modules")
)

// Table is a module's function table.
type Table struct {
	Base        uint64
	RVA, Length uint32
}

// SEH unwinds with Read, which fills b or fails, and Table, which finds the
// module that has an address.
type SEH struct {
	Read  func(addr uint64, b []byte) error
	Table func(pc uint64) (Table, bool)
}

func (s *SEH) u64(at uint64) (uint64, error) {
	var b [8]byte
	err := s.Read(at, b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

type function struct{ begin, end, info uint32 }

func (s *SEH) function(at uint64) (function, error) {
	var b [12]byte
	err := s.Read(at, b[:])
	le := binary.LittleEndian
	return function{le.Uint32(b[:]), le.Uint32(b[4:]), le.Uint32(b[8:])}, err
}

// find looks up the function that has rva.
func (s *SEH) find(t Table, rva uint32) (f function, ok bool, err error) {
	n := int(t.Length / 12)
	i := sort.Search(n, func(i int) bool {
		if err != nil {
			return true
		}
		var g function
		g, err = s.function(t.Base + uint64(t.RVA) + 12*uint64(i))
		return g.begin > rva
	})
	if err != nil || i == 0 {
		return f, false, err
	}
	f, err = s.function(t.Base + uint64(t.RVA) + 12*uint64(i-1))
	return f, rva < f.end, err
}

// Walk lists the frames from r on, until the code that user space entered the
// kernel from, or the thread's start. exact says that r.RIP is not a return
// address. An error says why the walk ended early.
func (s *SEH) Walk(r SEHRegs, exact bool, limit int) (out []Frame, err error) {
	for len(out) < limit {
		if r.RIP == 0 || r.RIP < 1<<63 {
			return out, nil
		}
		t, ok := s.Table(r.RIP)
		out = append(out, Frame{PC: r.RIP, Exact: exact})
		if !ok {
			return out, errNoModule
		}
		was := r.GP[regRSP]
		user := false
		if exact, user, err = s.step(t, &r, exact); err != nil || user {
			return out, err
		}
		if r.GP[regRSP] == was {
			return out, errUnwind
		}
	}
	return out, errTooDeep
}

// step unwinds one function. trap: r is where an interrupt or exception came
// from.
func (s *SEH) step(t Table, r *SEHRegs, exact bool) (trap, user bool, err error) {
	rva := uint32(r.RIP - t.Base)
	at := rva
	if !exact {
		at-- // a call can be a function's last instruction
	}
	f, ok, err := s.find(t, at)
	if err != nil {
		return false, false, err
	}
	pop := func(reg *uint64) error {
		v, err := s.u64(r.GP[regRSP])
		r.GP[regRSP] += 8
		*reg = v
		return err
	}
	if !ok { // a leaf function
		return false, false, pop(&r.RIP)
	}
	le := binary.LittleEndian
	offset, whole := rva-f.begin, false // whole: past the prologue
	for range 32 {
		if f.info&1 != 0 { // another entry has the information
			if f, err = s.function(t.Base + uint64(f.info&^1)); err != nil {
				return false, false, err
			}
			continue
		}
		var h [4]byte
		info := t.Base + uint64(f.info)
		if err := s.Read(info, h[:]); err != nil {
			return false, false, err
		}
		if v := h[0] & 7; v != 1 && v != 2 {
			return false, false, errUnwind
		}
		n := int(h[2])
		codes := make([]byte, 2*n+4)
		if n > 0 {
			if err := s.Read(info+4, codes[:2*n]); err != nil {
				return false, false, err
			}
		}
		whole = whole || offset >= uint32(h[1])
		frame := r.GP[regRSP]
		if reg := h[3] & 15; reg != 0 {
			set := whole
			for i := 0; i < n && !set; i += slots(codes[2*i+1]) {
				set = codes[2*i+1]&15 == 3 && offset >= uint32(codes[2*i])
			}
			if set {
				frame = r.GP[reg] - uint64(h[3]>>4)*16
			}
		}
		for i := 0; i < n; i += slots(codes[2*i+1]) {
			op, arg := codes[2*i+1]&15, codes[2*i+1]>>4
			if op == 6 || !whole && offset < uint32(codes[2*i]) {
				continue
			}
			if 2*(i+slots(codes[2*i+1])) > 2*n {
				return false, false, errUnwind
			}
			near, far := uint64(le.Uint16(codes[2*i+2:])), uint64(0)
			if slots(codes[2*i+1]) == 3 {
				far = uint64(le.Uint32(codes[2*i+2:]))
			}
			switch op {
			case 0:
				err = pop(&r.GP[arg])
			case 1:
				if arg == 0 {
					r.GP[regRSP] += near * 8
				} else {
					r.GP[regRSP] += far
				}
			case 2:
				r.GP[regRSP] += uint64(arg)*8 + 8
			case 3:
				r.GP[regRSP] = frame
			case 4:
				r.GP[arg], err = s.u64(frame + near*8)
			case 5:
				r.GP[arg], err = s.u64(frame + far)
			case 8, 9: // xmm registers
			case 10: // the processor pushed rip, cs, rflags, rsp, ss
				if arg != 0 {
					r.GP[regRSP] += 8 // and an error code
				}
				var m [32]byte
				if err := s.Read(r.GP[regRSP], m[:]); err != nil {
					return false, false, err
				}
				r.RIP, r.GP[regRSP] = le.Uint64(m[:]), le.Uint64(m[24:])
				trap, user = true, m[8]&3 != 0
			default:
				return false, false, errUnwind
			}
			if err != nil {
				return false, false, err
			}
		}
		if h[0]>>3&unwindChained == 0 {
			if trap {
				return true, user, nil
			}
			return false, false, pop(&r.RIP)
		}
		if f, err = s.function(info + 4 + 2*uint64((n+1)&^1)); err != nil {
			return false, false, err
		}
		whole = true
	}
	return false, false, errUnwind
}

// slots is how many slots an unwind code takes.
func slots(b byte) int {
	switch b & 15 {
	case 1:
		if b>>4 == 0 {
			return 2
		}
		return 3
	case 4, 8:
		return 2
	case 5, 9:
		return 3
	}
	return 1
}
