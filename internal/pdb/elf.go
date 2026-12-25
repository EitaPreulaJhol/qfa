package pdb

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
)

const machineAMD64 = 0x8664

// ELF is the PDB's symbols as an ELF file without contents, for gdb, which
// does not read PDBs. Its addresses are relative to the image base.
func (f *File) ELF() ([]byte, error) {
	if f.machine != machineAMD64 {
		return nil, errors.New("not the PDB of an x64 image")
	}
	secs := f.final
	if len(secs) == 0 || len(secs) >= int(elf.SHN_LORESERVE)-4 {
		return nil, errors.New("the PDB has no usable section headers")
	}
	var strs, shstrs bytes.Buffer
	add := func(b *bytes.Buffer, s string) uint32 {
		if b.Len() == 0 {
			b.WriteByte(0)
		}
		at := b.Len()
		b.WriteString(s)
		b.WriteByte(0)
		return uint32(at)
	}
	hdr := []elf.Section64{{}}
	for _, s := range secs {
		flags := elf.SHF_ALLOC
		if s.flags&0x20000000 != 0 { // IMAGE_SCN_MEM_EXECUTE
			flags |= elf.SHF_EXECINSTR
		}
		if s.flags&0x80000000 != 0 { // IMAGE_SCN_MEM_WRITE
			flags |= elf.SHF_WRITE
		}
		hdr = append(hdr, elf.Section64{Name: add(&shstrs, s.name), Type: uint32(elf.SHT_NOBITS), Flags: uint64(flags),
			Addr: uint64(s.rva), Size: uint64(s.size), Addralign: 1})
	}
	syms := []elf.Sym64{{}}
	for _, s := range f.syms {
		in := 0
		for i, x := range secs {
			if s.RVA >= x.rva && s.RVA-x.rva < x.size {
				in = i + 1
				break
			}
		}
		if in == 0 {
			continue
		}
		t := elf.STT_OBJECT
		if s.Func {
			t = elf.STT_FUNC
		}
		syms = append(syms, elf.Sym64{Name: add(&strs, s.Name), Info: elf.ST_INFO(elf.STB_GLOBAL, t),
			Shndx: uint16(in), Value: uint64(s.RVA), Size: uint64(s.Size)})
	}
	const ehdr, shdr = 64, 64
	n := len(hdr)
	symtab, strtab, shstrtab := add(&shstrs, ".symtab"), add(&shstrs, ".strtab"), add(&shstrs, ".shstrtab")
	at := uint64(ehdr)
	section := func(name uint32, t elf.SectionType, size int, s elf.Section64) {
		s.Name, s.Type, s.Off, s.Size = name, uint32(t), at, uint64(size)
		hdr = append(hdr, s)
		at += uint64(size)
	}
	section(symtab, elf.SHT_SYMTAB, len(syms)*elf.Sym64Size, elf.Section64{Link: uint32(n + 1), Info: 1, Entsize: elf.Sym64Size, Addralign: 8})
	section(strtab, elf.SHT_STRTAB, strs.Len(), elf.Section64{Addralign: 1})
	section(shstrtab, elf.SHT_STRTAB, shstrs.Len(), elf.Section64{Addralign: 1})
	pad := -at & 7
	h := elf.Header64{Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1, Shoff: at + pad,
		Ehsize: ehdr, Shentsize: shdr, Shnum: uint16(len(hdr)), Shstrndx: uint16(n + 2)}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA], h.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1
	var out bytes.Buffer
	for _, x := range []any{h, syms, strs.Bytes(), shstrs.Bytes(), make([]byte, pad), hdr} {
		if err := binary.Write(&out, le, x); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

// Size is that of the loaded image, up to its last section's end.
func (f *File) Size() (n uint64) {
	for _, s := range f.final {
		n = max(n, uint64(s.rva)+uint64(s.size))
	}
	return n
}
