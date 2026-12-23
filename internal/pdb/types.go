package pdb

import (
	"errors"
	"fmt"
)

// Struct is the layout of a structure: its size and where its fields are.
type Struct struct {
	Size   uint32
	Fields map[string]uint32
}

const (
	lfFieldList = 0x1203
	lfBClass    = 0x1400
	lfIndex     = 0x1404
	lfVFuncTab  = 0x1409
	lfStructure = 0x1505
	lfMember    = 0x150d
	lfStMember  = 0x150e
	lfMethod    = 0x150f
	lfNestType  = 0x1510
	lfOneMethod = 0x1511
	forwardRef  = 0x80
)

// Structs finds the layouts of the named structures (e.g. _KTHREAD), which
// Microsoft's public PDBs of the kernel have as well.
func (f *File) Structs(names ...string) (out map[string]Struct, err error) {
	defer func() {
		if p := recover(); p != nil { // as in Open
			out, err = nil, fmt.Errorf("corrupt PDB: types: %v", p)
		}
	}()
	b, err := f.stream(2)
	if err != nil {
		return nil, err
	}
	return structs(b, names)
}

func structs(b []byte, names []string) (map[string]Struct, error) {
	if len(b) < 56 {
		return nil, errors.New("the PDB has no types")
	}
	first := le.Uint32(b[8:])
	b = b[le.Uint32(b[4:]):]
	type found struct{ size, fields uint32 }
	want := map[string]found{}
	for _, n := range names {
		want[n] = found{}
	}
	lists := map[uint32][]byte{}
	for at := first; len(b) >= 4; at++ {
		n := int(le.Uint16(b)) + 2
		r := b[4:n]
		switch le.Uint16(b[2:]) {
		case lfFieldList:
			lists[at] = r
		case lfStructure:
			size, rest := numeric(r[16:])
			name := cstr(rest)
			if _, ok := want[name]; ok && le.Uint16(r[2:])&forwardRef == 0 {
				want[name] = found{size, le.Uint32(r[4:])}
			}
		}
		b = b[n:]
	}
	out := map[string]Struct{}
	for name, w := range want {
		if w.fields == 0 {
			return nil, fmt.Errorf("the PDB has no structure %s", name)
		}
		s := Struct{Size: w.size, Fields: map[string]uint32{}}
		for i, next := 0, w.fields; next != 0; i++ {
			l, ok := lists[next]
			if !ok || i > 100 {
				return nil, fmt.Errorf("the PDB's fields of %s are damaged", name)
			}
			var err error
			if next, err = fields(l, s.Fields); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		out[name] = s
	}
	return out, nil
}

// fields reads a field list, and says which one continues it.
func fields(b []byte, out map[string]uint32) (next uint32, err error) {
	name := func(b []byte) (string, []byte) {
		s := cstr(b)
		return s, b[min(len(s)+1, len(b)):]
	}
	for len(b) >= 4 {
		if b[0] > 0xf0 { // LF_PADn
			b = b[b[0]&15:]
			continue
		}
		switch k := le.Uint16(b); k {
		case lfMember:
			off, rest := numeric(b[8:])
			var s string
			s, b = name(rest)
			out[s] = off
		case lfBClass:
			_, b = numeric(b[8:])
		case lfIndex:
			return le.Uint32(b[4:]), nil
		case lfVFuncTab:
			b = b[8:]
		case lfStMember, lfMethod, lfNestType:
			_, b = name(b[8:])
		case lfOneMethod:
			at := 8
			if m := le.Uint16(b[2:]) >> 2 & 7; m == 4 || m == 6 { // introduces a virtual function
				at += 4
			}
			_, b = name(b[at:])
		default:
			return 0, fmt.Errorf("a field of unknown kind 0x%x", k)
		}
	}
	return 0, nil
}

// numeric reads a number that is as long as it needs to be.
func numeric(b []byte) (uint32, []byte) {
	switch v := le.Uint16(b); v {
	case 0x8000:
		return uint32(b[2]), b[3:]
	case 0x8001, 0x8002:
		return uint32(le.Uint16(b[2:])), b[4:]
	case 0x8003, 0x8004:
		return le.Uint32(b[2:]), b[6:]
	case 0x8009, 0x800a:
		return le.Uint32(b[2:]), b[10:]
	default:
		return uint32(v), b[2:]
	}
}
