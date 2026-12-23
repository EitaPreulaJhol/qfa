package pdb

import (
	"slices"
	"testing"
)

func TestStructs(t *testing.T) {
	u16 := func(v ...uint16) (b []byte) {
		for _, x := range v {
			b = le.AppendUint16(b, x)
		}
		return b
	}
	b := make([]byte, 56)
	le.PutUint32(b[4:], 56)
	le.PutUint32(b[8:], 0x1000)
	add := func(kind uint16, parts ...[]byte) {
		p := slices.Concat(parts...)
		b = append(b, u16(uint16(len(p)+2), kind)...)
		b = append(b, p...)
	}
	// 0x1000: the end of the list; 0x1001: its start.
	add(lfFieldList, u16(lfMember, 3, 0x74, 0, 0x8002, 0x9000), []byte("Far\x00"))
	add(lfFieldList, u16(lfMember, 3, 0x74, 0, 8), []byte("State\x00\xf2\xf1"), u16(lfNestType, 0, 0x74, 0), []byte("In\x00\xf1"), u16(lfIndex, 0, 0x1000, 0))
	add(lfStructure, u16(0, forwardRef, 0, 0, 0, 0, 0, 0, 0), []byte("_T\x00"))
	add(lfStructure, u16(3, 0, 0x1001, 0, 0, 0, 0, 0, 0x8004, 0x9008, 0), []byte("_T\x00"))
	m, err := structs(b, []string{"_T"})
	if err != nil || m["_T"].Size != 0x9008 || m["_T"].Fields["State"] != 8 || m["_T"].Fields["Far"] != 0x9000 {
		t.Errorf("%+v, %v", m, err)
	}
	if _, err := structs(b, []string{"_U"}); err == nil {
		t.Error("found a structure that is not there")
	}
}
