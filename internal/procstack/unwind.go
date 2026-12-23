package procstack

import (
	"encoding/binary"
	"errors"
	"sort"
)

// NReg is how many registers are followed.
const NReg = 17

// Arch is what differs between x86-64 and i386: the size of a word and the
// DWARF numbers of the frame pointer, stack pointer and program counter.
type Arch struct {
	Word       uint64
	BP, SP, PC int
}

// The architectures.
var (
	AMD64 = &Arch{8, 6, 7, 16}
	I386  = &Arch{4, 5, 4, 8}
)

func (a *Arch) mask(v uint64) uint64 {
	if a.Word == 4 {
		return uint64(uint32(v))
	}
	return v
}

func (a *Arch) word(b []byte) uint64 {
	if a.Word == 4 {
		return uint64(le.Uint32(b))
	}
	return le.Uint64(b)
}

// Regs are a frame's registers; Known has a bit for each that is known.
type Regs struct {
	V     [NReg]uint64
	Known uint32
}

// Set gives register n a value.
func (r *Regs) Set(n int, v uint64) { r.V[n] = v; r.Known |= 1 << n }

func (r *Regs) get(n uint64) (uint64, bool) {
	if n >= NReg {
		return 0, false
	}
	return r.V[n], r.Known&(1<<n) != 0
}

// Unwinder walks stacks with the .eh_frame tables that programs
// carry in memory.
type Unwinder struct {
	*Arch
	// Read reads the process's memory.
	Read func(addr uint64, b []byte) error
	// Tables is the address of the .eh_frame_hdr of the module that addr is
	// in (0: it has none). ok: addr is executable memory.
	Tables func(addr uint64) (hdr uint64, ok bool)
}

var (
	le     = binary.LittleEndian
	errCFI = errors.New("bad unwind table")
	errNo  = errors.New("no unwind information")
)

func (u *Unwinder) readWord(addr uint64) (uint64, error) {
	var b [8]byte
	err := u.Read(u.mask(addr), b[:u.Word])
	return u.word(b[:]), err
}

// Walk returns the frames of a stack, innermost first, at most limit.
// whole is false when it did not reach the stack's end.
func (u *Unwinder) Walk(r Regs, limit int) (out []Frame, whole bool) {
	exact := true
	for len(out) < limit {
		pc, ok := r.get(uint64(u.PC))
		if !ok || pc == 0 && len(out) > 0 {
			return out, true
		}
		f := Frame{PC: pc, Exact: exact}
		at := pc
		if !exact {
			at-- // the call: the return address may be the next function's
		}
		hdr, mapped := u.Tables(at)
		if !mapped && len(out) > 0 {
			return out, false
		}
		sp := r.V[u.SP]
		next, signal, err := u.step(hdr, at, &r)
		if !exact && !signal && hdr != 0 {
			// Nothing called a signal trampoline: its first byte is what the
			// handler returns to.
			if n, s, e := u.step(hdr, pc, &r); e == nil && s {
				next, signal, err, f.Exact = n, s, nil, true
			}
		}
		if err != nil {
			next, ok = u.guess(&r, len(out) == 0 && !mapped)
			if !ok {
				return append(out, f), false
			}
			if len(out) > 0 || mapped {
				f.Guess = true
			}
			signal = false
		}
		out = append(out, f)
		if _, ok := next.get(uint64(u.PC)); !ok {
			return out, true
		}
		// A signal may have been handled on another stack.
		if next.V[u.SP] <= sp && !signal {
			return out, false
		}
		r, exact = next, signal
	}
	return out, false
}

// guess is for code without tables (JITs, assembly): it takes the frame register for a
// frame pointer. After a call to a bad address, the return address is on top
// of the stack.
func (u *Unwinder) guess(r *Regs, badCall bool) (Regs, bool) {
	next := *r
	sp := r.V[u.SP]
	if badCall {
		pc, err := u.readWord(sp)
		if err != nil {
			return next, false
		}
		next.Set(u.PC, pc)
		next.Set(u.SP, sp+u.Word)
	} else {
		bp, ok := r.get(uint64(u.BP))
		if !ok || bp < sp || bp%u.Word != 0 {
			return next, false
		}
		up, err := u.readWord(bp)
		pc, err2 := u.readWord(bp + u.Word)
		if err != nil || err2 != nil {
			return next, false
		}
		next = Regs{}
		next.Set(u.BP, up)
		next.Set(u.PC, pc)
		next.Set(u.SP, bp+2*u.Word)
	}
	if next.V[u.PC] == 0 {
		return next, true
	}
	_, ok := u.Tables(next.V[u.PC] - 1)
	return next, ok
}

// cursor reads a table in the process's memory.
type cursor struct {
	u   *Unwinder
	at  uint64
	end uint64
	buf []byte // what is at bufAt
	off uint64
	err error
}

func (c *cursor) bytes(n uint64) []byte {
	if c.err != nil || n > 64 || c.end != 0 && c.at+n > c.end {
		c.err = errCFI
		return make([]byte, min(n, 64))
	}
	if c.at < c.off || c.at+n > c.off+uint64(len(c.buf)) {
		c.buf = make([]byte, 256)
		c.off = c.at
		if c.u.Read(c.at, c.buf) != nil { // the end of the mapping?
			c.buf = make([]byte, n)
			if err := c.u.Read(c.at, c.buf); err != nil {
				c.err = err
			}
		}
	}
	b := c.buf[c.at-c.off:][:n]
	c.at += n
	return b
}

func (c *cursor) u8() byte { return c.bytes(1)[0] }

func (c *cursor) uleb() (v uint64) {
	for s := uint(0); s < 70; s += 7 {
		b := c.u8()
		if s < 64 {
			v |= uint64(b&0x7f) << s
		}
		if b&0x80 == 0 {
			break
		}
	}
	return v
}

func (c *cursor) sleb() (v int64) {
	for s := uint(0); s < 70; {
		b := c.u8()
		if s < 64 {
			v |= int64(b&0x7f) << s
		}
		s += 7
		if b&0x80 == 0 {
			if b&0x40 != 0 && s < 64 {
				v |= -1 << s
			}
			break
		}
	}
	return v
}

// ptr reads a pointer encoded as enc (DW_EH_PE_*).
func (c *cursor) ptr(enc byte, data uint64) (v uint64) {
	at := c.at
	switch enc & 0xf {
	case 0:
		v = c.u.word(c.bytes(c.u.Word))
	case 4, 12:
		v = le.Uint64(c.bytes(8))
	case 1:
		v = c.uleb()
	case 2:
		v = uint64(le.Uint16(c.bytes(2)))
	case 3:
		v = uint64(le.Uint32(c.bytes(4)))
	case 9:
		v = uint64(c.sleb())
	case 10:
		v = uint64(int16(le.Uint16(c.bytes(2))))
	case 11:
		v = uint64(int32(le.Uint32(c.bytes(4))))
	default:
		c.err = errCFI
	}
	switch enc & 0x70 {
	case 0:
	case 0x10:
		v += at
	case 0x30:
		v += data
	default:
		c.err = errCFI
	}
	if enc&0x80 != 0 && c.err == nil {
		v, c.err = c.u.readWord(v)
	}
	return c.u.mask(v)
}

// findFDE looks pc up in an .eh_frame_hdr's sorted table.
func (u *Unwinder) findFDE(hdr, pc uint64) (uint64, error) {
	c := &cursor{u: u, at: hdr}
	h := c.bytes(4)
	if h[0] != 1 || h[2] == 0xff || h[3] != 0x3b {
		return 0, errNo // no table, or one no linker writes
	}
	enc := h[1]
	c.ptr(enc, hdr)
	n := c.ptr(h[2], hdr)
	if c.err != nil {
		return 0, c.err
	}
	table := c.at
	var rerr error
	entry := func(i int) (loc, fde uint64) {
		var b [8]byte
		if err := u.Read(table+8*uint64(i), b[:]); err != nil {
			rerr = err
		}
		return u.mask(hdr + uint64(int64(int32(le.Uint32(b[:]))))), u.mask(hdr + uint64(int64(int32(le.Uint32(b[4:])))))
	}
	if n > 1<<26 {
		return 0, errCFI
	}
	i := sort.Search(int(n), func(i int) bool { loc, _ := entry(i); return loc > pc })
	if rerr != nil {
		return 0, rerr
	}
	if i == 0 {
		return 0, errNo
	}
	_, fde := entry(i - 1)
	return fde, rerr
}

type ruleKind byte

const (
	same ruleKind = iota
	undefined
	offset    // saved at CFA+n
	valOffset // is CFA+n
	register
	expression    // saved at the expression's value
	valExpression // is the expression's value
)

type rule struct {
	kind ruleKind
	n    int64
	at   uint64 // of an expression
}

type row struct {
	cfaReg uint64
	cfaOff int64
	cfa    rule // an expression, if set
	regs   [NReg]rule
}

// step finds the caller's registers. signal: the frame is a signal
// handler's trampoline, so its caller was interrupted, not calling.
func (u *Unwinder) step(hdr, pc uint64, r *Regs) (next Regs, signal bool, err error) {
	if hdr == 0 {
		return next, false, errNo
	}
	fde, err := u.findFDE(hdr, pc)
	if err != nil {
		return next, false, err
	}
	open := func(at uint64) *cursor {
		c := &cursor{u: u, at: at}
		n := uint64(le.Uint32(c.bytes(4)))
		if n == 0xffffffff {
			n = le.Uint64(c.bytes(8))
		}
		if n == 0 || n > 1<<24 {
			c.err = errCFI
		}
		c.end = c.at + n
		return c
	}
	f := open(fde)
	back := f.at
	id := uint64(le.Uint32(f.bytes(4)))
	if f.err != nil || id == 0 {
		return next, false, errCFI
	}

	// The CIE that FDEs share.
	c := open(back - id)
	if le.Uint32(c.bytes(4)) != 0 {
		return next, false, errCFI
	}
	c.u8() // version
	aug := ""
	for b := c.u8(); b != 0 && len(aug) < 16; b = c.u8() {
		aug += string(rune(b))
	}
	codeAlign, dataAlign, ra := c.uleb(), c.sleb(), c.uleb()
	enc, sized := byte(0), false
	if len(aug) > 0 && aug[0] == 'z' {
		sized = true
		n := c.uleb()
		body := c.at + n
		for _, a := range aug[1:] {
			switch a {
			case 'R':
				enc = c.u8()
			case 'P':
				p := c.u8()
				c.ptr(p&0x7f, 0)
			case 'L':
				c.u8()
			case 'S':
				signal = true
			}
		}
		c.at = body
	} else if aug != "" {
		return next, false, errCFI
	}
	if c.err != nil {
		return next, false, c.err
	}
	if ra >= NReg {
		return next, false, errCFI
	}

	start := f.ptr(enc, 0)
	size := f.ptr(enc&0xf, 0)
	if f.err != nil {
		return next, false, f.err
	}
	if pc < start || pc >= start+size {
		return next, false, errNo
	}
	if sized {
		n := f.uleb()
		f.at += n
	}

	var cur, initial row
	loc := start
	if err := run(c, &cur, nil, &loc, pc, codeAlign, dataAlign, enc); err != nil {
		return next, false, err
	}
	initial, loc = cur, start
	if err := run(f, &cur, &initial, &loc, pc, codeAlign, dataAlign, enc); err != nil {
		return next, false, err
	}

	var cfa uint64
	if cur.cfa.kind == expression {
		if cfa, err = u.eval(cur.cfa.at, r, nil); err != nil {
			return next, false, err
		}
	} else {
		v, ok := r.get(cur.cfaReg)
		if !ok {
			return next, false, errNo
		}
		cfa = u.mask(v + uint64(cur.cfaOff))
	}
	next = *r
	for i, ru := range cur.regs {
		at := uint64(0)
		switch ru.kind {
		case same:
			if i == int(ra) { // it was never pushed
				next.Known &^= 1 << i
			}
			continue
		case undefined:
			next.Known &^= 1 << i
			continue
		case valOffset:
			next.Set(i, u.mask(cfa+uint64(ru.n)))
			continue
		case register:
			if v, ok := r.get(uint64(ru.n)); ok {
				next.Set(i, v)
			} else {
				next.Known &^= 1 << i
			}
			continue
		case offset:
			at = cfa + uint64(ru.n)
		case expression, valExpression:
			if at, err = u.eval(ru.at, r, &cfa); err != nil {
				return next, false, err
			}
			if ru.kind == valExpression {
				next.Set(i, at)
				continue
			}
		}
		v, err := u.readWord(at)
		if err != nil {
			return next, false, err
		}
		next.Set(i, v)
	}
	if ra != uint64(u.PC) {
		v, ok := next.get(ra)
		next.Known &^= 1 << u.PC
		if ok {
			next.Set(u.PC, v)
		}
	}
	if cur.regs[u.SP].kind == same {
		next.Set(u.SP, cfa)
	}
	return next, signal, nil
}

// run runs call frame instructions until they are past pc.
func run(c *cursor, w, initial *row, loc *uint64, pc, codeAlign uint64, dataAlign int64, enc byte) error {
	var stack []row
	set := func(reg uint64, r rule) {
		if reg < NReg {
			w.regs[reg] = r
		}
	}
	expr := func() uint64 {
		n := c.uleb()
		at := c.at - uleblen(n)
		c.at += n
		return at
	}
	for c.err == nil && c.at < c.end {
		op := c.u8()
		low := uint64(op & 0x3f)
		adv := uint64(0)
		switch op >> 6 {
		case 1:
			adv = low
		case 2:
			set(low, rule{kind: offset, n: int64(c.uleb()) * dataAlign})
			continue
		case 3:
			if initial != nil && low < NReg {
				w.regs[low] = initial.regs[low]
			}
			continue
		}
		switch {
		case op>>6 == 1:
		case op == 0x00: // nop
		case op == 0x01: // set_loc
			*loc = c.ptr(enc, 0)
			if *loc > pc {
				return c.err
			}
		case op == 0x02:
			adv = uint64(c.u8())
		case op == 0x03:
			adv = uint64(le.Uint16(c.bytes(2)))
		case op == 0x04:
			adv = uint64(le.Uint32(c.bytes(4)))
		case op == 0x05: // offset_extended
			reg := c.uleb()
			set(reg, rule{kind: offset, n: int64(c.uleb()) * dataAlign})
		case op == 0x06: // restore_extended
			if reg := c.uleb(); initial != nil && reg < NReg {
				w.regs[reg] = initial.regs[reg]
			}
		case op == 0x07:
			set(c.uleb(), rule{kind: undefined})
		case op == 0x08:
			set(c.uleb(), rule{kind: same})
		case op == 0x09:
			reg := c.uleb()
			set(reg, rule{kind: register, n: int64(c.uleb())})
		case op == 0x0a: // remember_state
			if len(stack) > 64 {
				return errCFI
			}
			stack = append(stack, *w)
		case op == 0x0b: // restore_state
			if len(stack) == 0 {
				return errCFI
			}
			*w, stack = stack[len(stack)-1], stack[:len(stack)-1]
		case op == 0x0c: // def_cfa
			w.cfa = rule{}
			w.cfaReg = c.uleb()
			w.cfaOff = int64(c.uleb())
		case op == 0x0d:
			w.cfa = rule{}
			w.cfaReg = c.uleb()
		case op == 0x0e:
			w.cfaOff = int64(c.uleb())
		case op == 0x0f:
			w.cfa = rule{kind: expression, at: expr()}
		case op == 0x10:
			reg := c.uleb()
			set(reg, rule{kind: expression, at: expr()})
		case op == 0x11: // offset_extended_sf
			reg := c.uleb()
			set(reg, rule{kind: offset, n: c.sleb() * dataAlign})
		case op == 0x12: // def_cfa_sf
			w.cfa = rule{}
			w.cfaReg = c.uleb()
			w.cfaOff = c.sleb() * dataAlign
		case op == 0x13:
			w.cfaOff = c.sleb() * dataAlign
		case op == 0x14:
			reg := c.uleb()
			set(reg, rule{kind: valOffset, n: int64(c.uleb()) * dataAlign})
		case op == 0x15:
			reg := c.uleb()
			set(reg, rule{kind: valOffset, n: c.sleb() * dataAlign})
		case op == 0x16:
			reg := c.uleb()
			set(reg, rule{kind: valExpression, at: expr()})
		case op == 0x2e: // GNU_args_size
			c.uleb()
		default:
			return errCFI
		}
		if adv > 0 {
			*loc += adv * codeAlign
			if *loc > pc {
				return c.err
			}
		}
	}
	return c.err
}

func uleblen(v uint64) (n uint64) {
	for n = 1; v > 0x7f; v >>= 7 {
		n++
	}
	return n
}

// eval evaluates the DWARF expression at addr, which starts with its size:
// what PLTs and signal trampolines have. cfa, if given, is pushed first.
func (u *Unwinder) eval(addr uint64, r *Regs, cfa *uint64) (uint64, error) {
	c := &cursor{u: u, at: addr}
	n := c.uleb()
	c.end = c.at + n
	var st []uint64
	if cfa != nil {
		st = append(st, *cfa)
	}
	pop := func() (v uint64) {
		if len(st) == 0 {
			c.err = errCFI
			return 0
		}
		v, st = st[len(st)-1], st[:len(st)-1]
		return v
	}
	for steps := 0; c.err == nil && c.at < c.end; steps++ {
		if steps > 256 {
			return 0, errCFI
		}
		op := c.u8()
		switch {
		case op == 0x06: // deref
			v, err := u.readWord(pop())
			if err != nil {
				return 0, err
			}
			st = append(st, v)
		case op == 0x08:
			st = append(st, uint64(c.u8()))
		case op == 0x09:
			st = append(st, uint64(int8(c.u8())))
		case op == 0x0a:
			st = append(st, uint64(le.Uint16(c.bytes(2))))
		case op == 0x0b:
			st = append(st, uint64(int16(le.Uint16(c.bytes(2)))))
		case op == 0x0c:
			st = append(st, uint64(le.Uint32(c.bytes(4))))
		case op == 0x0d:
			st = append(st, uint64(int32(le.Uint32(c.bytes(4)))))
		case op == 0x0e || op == 0x0f:
			st = append(st, le.Uint64(c.bytes(8)))
		case op == 0x10:
			st = append(st, c.uleb())
		case op == 0x11:
			st = append(st, uint64(c.sleb()))
		case op == 0x12: // dup
			v := pop()
			st = append(st, v, v)
		case op == 0x13:
			pop()
		case op == 0x1a || op == 0x1c || op == 0x1e || op == 0x21 || op == 0x22 || op == 0x24 || op == 0x25 || op >= 0x29 && op <= 0x2e:
			b, a := pop(), pop()
			t := func(x bool) uint64 {
				if x {
					return 1
				}
				return 0
			}
			var v uint64
			switch op {
			case 0x1a:
				v = a & b
			case 0x1c:
				v = a - b
			case 0x1e:
				v = a * b
			case 0x21:
				v = a | b
			case 0x22:
				v = a + b
			case 0x24:
				v = a << b
			case 0x25:
				v = a >> b
			case 0x29:
				v = t(a == b)
			case 0x2a:
				v = t(int64(a) >= int64(b))
			case 0x2b:
				v = t(int64(a) > int64(b))
			case 0x2c:
				v = t(int64(a) <= int64(b))
			case 0x2d:
				v = t(int64(a) < int64(b))
			case 0x2e:
				v = t(a != b)
			}
			st = append(st, v)
		case op == 0x23: // plus_uconst
			v := pop()
			st = append(st, v+c.uleb())
		case op >= 0x30 && op <= 0x4f: // lit
			st = append(st, uint64(op-0x30))
		case op >= 0x70 && op <= 0x8f: // breg
			v, ok := r.get(uint64(op - 0x70))
			if !ok {
				return 0, errNo
			}
			st = append(st, v+uint64(c.sleb()))
		default:
			return 0, errCFI
		}
	}
	v := pop()
	return u.mask(v), c.err
}
