package pdb

import (
	"bytes"
	"debug/elf"
	"testing"
)

func TestELF(t *testing.T) {
	f, _ := open(t)
	b, err := f.ELF()
	if err != nil {
		t.Fatal(err)
	}
	e, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	syms, err := e.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	if len(syms) == 0 || f.Size() == 0 {
		t.Fatalf("%d symbols, size %d", len(syms), f.Size())
	}
	have := map[string]elf.Symbol{}
	for _, s := range syms {
		have[s.Name] = s
	}
	for _, s := range f.Symbols() {
		x, ok := have[s.Name]
		if !ok || !s.Func {
			continue
		}
		if elf.ST_TYPE(x.Info) != elf.STT_FUNC {
			t.Errorf("%s: %v", s.Name, x)
		}
		if sec := e.Sections[x.Section]; x.Value < sec.Addr || x.Value >= sec.Addr+sec.Size || sec.Flags&elf.SHF_EXECINSTR == 0 {
			t.Errorf("%s at 0x%x is not in the code section %s", s.Name, x.Value, sec.Name)
		}
	}
	f.machine = 0x14c
	if _, err := f.ELF(); err == nil {
		t.Error("a 32-bit PDB was taken")
	}
}
