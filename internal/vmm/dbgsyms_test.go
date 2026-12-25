package vmm

import (
	"strings"
	"testing"

	"qfa/internal/pdb"
)

func TestFindDebugSymbol(t *testing.T) {
	mods := []*debugModule{
		{name: "nt", base: 0x10000, syms: []pdb.Symbol{{Name: "Both", RVA: 0x10}, {Name: "Dup", RVA: 1}, {Name: "Dup", RVA: 2}, {Name: "?f@C@@QEAAXXZ", RVA: 0x30}}},
		{name: "securekernel", base: 0x20000, secure: true, syms: []pdb.Symbol{{Name: "Both", RVA: 0x20}, {Name: "Ium", RVA: 0x40}}},
	}
	for _, c := range []struct {
		in, name string
		addr     uint64
		secure   bool
		err      string
	}{
		{in: "Ium", name: "securekernel!Ium", addr: 0x20040, secure: true},
		{in: "securekernel.exe!Both+0x4", name: "securekernel!Both+0x4", addr: 0x20024, secure: true},
		{in: "ntoskrnl!Both", name: "nt!Both", addr: 0x10010},
		{in: "nt!?f@C@@QEAAXXZ", name: "nt!?f@C@@QEAAXXZ", addr: 0x10030},
		{in: "Both", err: "2 symbols"},
		{in: "nt!Dup", err: "2 symbols"},
		{in: "nt!Ium", err: "no symbol"},
		{in: "tcpip!Ium", err: "no symbols of tcpip"},
		{in: "*0x1234"},
		{in: "Unknown"},
	} {
		s, err := findDebugSymbol(mods, c.in)
		switch {
		case c.err != "":
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v, want %q", c.in, err, c.err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.in, err)
		case c.name == "":
			if s != nil {
				t.Errorf("%s: %+v, want nothing", c.in, s)
			}
		case s == nil || *s != (debugSymbol{c.name, c.addr, c.secure}):
			t.Errorf("%s: %+v", c.in, s)
		}
	}
}

func TestCheckModuleSymbols(t *testing.T) {
	win := &VM{}
	win.OS = "windows"
	for _, c := range []struct {
		vm *VM
		x  ModuleSymbols
		ok bool
	}{
		{win, ModuleSymbols{Module: "nt"}, true},
		{win, ModuleSymbols{}, false},
		{win, ModuleSymbols{Module: "nt", PDB: "a.pdb/1"}, false},
		{win, ModuleSymbols{PDB: "a.pdb/1"}, false},
		{win, ModuleSymbols{PDB: "a.pdb/1", Base: 1}, true},
		{&VM{}, ModuleSymbols{Module: "nt"}, false},
	} {
		if err := checkModuleSymbols(c.vm, []ModuleSymbols{c.x}); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.x, err)
		}
	}
}
