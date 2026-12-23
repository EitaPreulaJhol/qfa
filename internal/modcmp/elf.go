package modcmp

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Names finds the symbol of an address in a file.
type Names struct{ syms []elf.Symbol }

// NewNames reads f's function symbols.
func NewNames(f *elf.File) *Names {
	n := &Names{}
	for _, get := range []func() ([]elf.Symbol, error){f.Symbols, f.DynamicSymbols} {
		l, _ := get()
		for _, s := range l {
			if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Section != elf.SHN_UNDEF {
				n.syms = append(n.syms, s)
			}
		}
	}
	slices.SortStableFunc(n.syms, func(a, b elf.Symbol) int {
		if a.Section != b.Section && f.Type == elf.ET_REL {
			return int(a.Section) - int(b.Section)
		}
		if a.Value < b.Value {
			return -1
		} else if a.Value > b.Value {
			return 1
		}
		return 0
	})
	return n
}

func (n *Names) at(v uint64) string {
	i := sort.Search(len(n.syms), func(i int) bool { return n.syms[i].Value > v })
	if i == 0 || v >= n.syms[i-1].Value+max(n.syms[i-1].Size, 1) {
		return ""
	}
	return fmt.Sprintf("%s+0x%x", n.syms[i-1].Name, v-n.syms[i-1].Value)
}

func (n *Names) in(sec elf.SectionIndex, v uint64) string {
	for _, s := range n.syms {
		if s.Section == sec && v >= s.Value && v < s.Value+max(s.Size, 1) {
			return fmt.Sprintf("%s+0x%x", s.Name, v-s.Value)
		}
	}
	return ""
}

// CompareELF compares the read-only segments of a program or library loaded
// with bias (what is added to the file's addresses) with its file. read
// returns memory and which of its bytes could be read.
func CompareELF(file []byte, bias uint64, read func(addr uint64, n int) ([]byte, func(i int) bool)) (*Report, error) {
	f, err := elf.NewFile(bytes.NewReader(file))
	if err != nil {
		return nil, fmt.Errorf("the file: %w", err)
	}
	r := &Report{}
	names := NewNames(f)
	bits := 64
	if f.Class == elf.ELFCLASS32 {
		bits = 32
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_W != 0 || p.Filesz == 0 || p.Off > uint64(len(file)) || p.Filesz > uint64(len(file))-p.Off {
			continue
		}
		got, there := read(bias+p.Vaddr, int(p.Filesz))
		first := len(r.Patches)
		r.compare(area{name: "", addr: bias + p.Vaddr, rva: p.Vaddr, want: file[p.Off:][:p.Filesz], got: got,
			skip: make([]bool, p.Filesz), present: there, code: p.Flags&elf.PF_X != 0, bits: bits})
		for i := first; i < len(r.Patches); i++ {
			x := &r.Patches[i]
			x.Symbol = names.at(x.RVA)
			for _, s := range f.Sections {
				if s.Flags&elf.SHF_ALLOC != 0 && x.RVA >= s.Addr && x.RVA < s.Addr+s.Size {
					x.Section, x.Code = s.Name, s.Flags&elf.SHF_EXECINSTR != 0
				}
			}
			if !x.Code {
				x.Meaning, x.Target = "", 0
			}
		}
	}
	if v, _ := f.DynValue(elf.DT_TEXTREL); len(v) > 0 {
		r.Notes = append(r.Notes, "the program relocates its own code (DT_TEXTREL): such places are listed, too")
	}
	return r, nil
}

// DumpELF is the file with its segments as they are in memory.
func DumpELF(file []byte, bias uint64, read func(addr uint64, n int) ([]byte, func(i int) bool)) ([]byte, error) {
	f, err := elf.NewFile(bytes.NewReader(file))
	if err != nil {
		return nil, err
	}
	out := bytes.Clone(file)
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Off > uint64(len(file)) || p.Filesz > uint64(len(file))-p.Off {
			continue
		}
		b, there := read(bias+p.Vaddr, int(p.Filesz))
		for i := range b {
			if there == nil || there(i) {
				out[p.Off+uint64(i)] = b[i]
			}
		}
	}
	return out, nil
}

// KO is a loaded Linux kernel module.
type KO struct {
	File     []byte
	Sections map[string]uint64        // where each is, from /sys/module/*/sections
	Symbol   func(name string) uint64 // a kernel symbol's address, or 0
	Read     func(addr uint64, n int) ([]byte, func(i int) bool)
	f        *elf.File
	addr     []uint64 // by section index; 0: not loaded
}

func (k *KO) open() error {
	if k.f != nil {
		return nil
	}
	f, err := elf.NewFile(bytes.NewReader(k.File))
	if err != nil {
		return fmt.Errorf("the file: %w", err)
	}
	if f.Type != elf.ET_REL || f.Machine != elf.EM_X86_64 {
		return errors.New("the file is not an x86-64 kernel module")
	}
	k.f, k.addr = f, make([]uint64, len(f.Sections))
	for i, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC != 0 {
			k.addr[i] = k.Sections[s.Name]
		}
	}
	return nil
}

type rela struct {
	off    uint64
	typ    elf.R_X86_64
	target uint64 // S + A; 0: not known
	sec    elf.SectionIndex
	to     uint64 // offset in sec, with the addend
}

// relocs reads the relocations of section i.
func (k *KO) relocs(i int, syms []elf.Symbol) (out []rela) {
	for _, s := range k.f.Sections {
		if s.Type != elf.SHT_RELA || int(s.Info) != i {
			continue
		}
		b, err := s.Data()
		if err != nil {
			continue
		}
		for ; len(b) >= 24; b = b[24:] {
			info := le.Uint64(b[8:])
			r := rela{off: le.Uint64(b), typ: elf.R_X86_64(info & 0xffffffff)}
			add := le.Uint64(b[16:])
			if n := int(info >> 32); n > 0 && n <= len(syms) {
				y := syms[n-1]
				switch {
				case y.Section == elf.SHN_UNDEF:
					if k.Symbol != nil {
						if a := k.Symbol(y.Name); a != 0 {
							r.target = a + add
						}
					}
				case y.Section == elf.SHN_ABS:
					r.target = y.Value + add
				case int(y.Section) < len(k.addr):
					r.sec, r.to = y.Section, y.Value+add
					if a := k.addr[y.Section]; a != 0 && !strings.Contains(k.f.Sections[y.Section].Name, "percpu") {
						r.target = a + y.Value + add
					}
				}
			}
			out = append(out, r)
		}
	}
	return out
}

// patchSites are the places in the module's code that the kernel patches:
// tables in the module list them. By section, an offset and a length each.
func (k *KO) patchSites(syms []elf.Symbol) map[elf.SectionIndex][][2]uint64 {
	out := map[elf.SectionIndex][][2]uint64{}
	for i, s := range k.f.Sections {
		size := map[string]uint64{"__mcount_loc": 5, "__patchable_function_entries": 5, ".retpoline_sites": 7, ".return_sites": 5,
			".call_sites": 5, ".ibt_endbr_seal": 4, ".cfi_sites": 16, "__jump_table": 5, ".smp_locks": 1, ".static_call_sites": 5,
			".altinstructions": 1, ".parainstructions": 1}[s.Name]
		if size == 0 || s.Type != elf.SHT_PROGBITS {
			continue
		}
		data, _ := s.Data()
		rs := k.relocs(i, syms)
		slices.SortFunc(rs, func(a, b rela) int { return int(int64(a.off) - int64(b.off)) })
		for j, r := range rs {
			n := size
			byteAt := func(at uint64) uint64 {
				if at < uint64(len(data)) {
					return uint64(data[at])
				}
				return 0
			}
			switch s.Name {
			case "__jump_table":
				if r.off%16 != 0 {
					continue
				}
			case ".static_call_sites":
				if r.off%8 != 0 {
					continue
				}
			case ".parainstructions":
				n = byteAt(r.off + 9)
			case ".altinstructions": // two relocations an entry; its size changed over time
				if j%2 != 0 || len(rs) < 2 {
					continue
				}
				entry := uint64(len(data)) / uint64(len(rs)/2)
				if entry == 13 {
					n = byteAt(r.off + entry - 3)
				} else {
					n = byteAt(r.off + entry - 2)
				}
			}
			if r.sec != 0 {
				out[r.sec] = append(out[r.sec], [2]uint64{r.to, n})
			}
		}
	}
	return out
}

func (k *KO) symbols() []elf.Symbol {
	syms, _ := k.f.Symbols()
	return syms
}

// Compare compares the module's code and constants with its file.
func (k *KO) Compare() (*Report, error) {
	if err := k.open(); err != nil {
		return nil, err
	}
	r := &Report{}
	syms := k.symbols()
	names := NewNames(k.f)
	sites := k.patchSites(syms)
	for i, s := range k.f.Sections {
		code := s.Flags&elf.SHF_EXECINSTR != 0
		if k.addr[i] == 0 || s.Type != elf.SHT_PROGBITS || s.Flags&elf.SHF_WRITE != 0 || !code && !strings.HasPrefix(s.Name, ".rodata") ||
			strings.HasPrefix(s.Name, ".init") || strings.HasPrefix(s.Name, ".altinstr") || strings.HasPrefix(s.Name, ".static_call") {
			continue
		}
		want, err := s.Data()
		if err != nil {
			return nil, err
		}
		skip := make([]bool, len(want))
		for _, x := range k.relocs(i, syms) {
			n, v := 4, x.target
			switch x.typ {
			case elf.R_X86_64_64:
				n = 8
			case elf.R_X86_64_PC32, elf.R_X86_64_PLT32:
				v -= k.addr[i] + x.off
			case elf.R_X86_64_PC64:
				n, v = 8, v-(k.addr[i]+x.off)
			case elf.R_X86_64_32, elf.R_X86_64_32S:
			case elf.R_X86_64_NONE:
				continue
			default:
				x.target = 0
			}
			if x.target == 0 || x.off+uint64(n) > uint64(len(want)) {
				skipRange(skip, x.off, 8)
				continue
			}
			if n == 8 {
				le.PutUint64(want[x.off:], v)
			} else {
				le.PutUint32(want[x.off:], uint32(v))
			}
		}
		for _, p := range sites[elf.SectionIndex(i)] {
			skipRange(skip, p[0], int(p[1]))
		}
		got, there := k.Read(k.addr[i], len(want))
		first := len(r.Patches)
		r.compare(area{name: s.Name, addr: k.addr[i], want: want, got: got, skip: skip, present: there, code: code, bits: 64})
		for j := first; j < len(r.Patches); j++ {
			r.Patches[j].Symbol = names.in(elf.SectionIndex(i), r.Patches[j].RVA)
		}
	}
	return r, nil
}

// Dump is the module's file with its sections as they are in memory, at
// their addresses: linked, so without the relocations.
func (k *KO) Dump() ([]byte, error) {
	if err := k.open(); err != nil {
		return nil, err
	}
	out := bytes.Clone(k.File)
	le.PutUint16(out[16:], uint16(elf.ET_EXEC))
	shoff, shsize := le.Uint64(out[40:]), uint64(le.Uint16(out[58:]))
	for i, s := range k.f.Sections {
		h := shoff + uint64(i)*shsize
		if h+64 > uint64(len(out)) {
			return nil, errors.New("the file's section headers are damaged")
		}
		if s.Type == elf.SHT_RELA && int(s.Info) < len(k.addr) && k.addr[s.Info] != 0 {
			le.PutUint32(out[h+4:], uint32(elf.SHT_NULL))
		}
		if k.addr[i] == 0 {
			continue
		}
		le.PutUint64(out[h+16:], k.addr[i])
		if s.Type == elf.SHT_NOBITS || s.Offset+s.FileSize > uint64(len(out)) {
			continue
		}
		b, there := k.Read(k.addr[i], int(s.FileSize))
		for j := range b {
			if there == nil || there(j) {
				out[s.Offset+uint64(j)] = b[j]
			}
		}
	}
	for _, s := range k.f.Sections { // symbols: section offsets become addresses
		if s.Type != elf.SHT_SYMTAB {
			continue
		}
		for at := s.Offset; at+24 <= s.Offset+s.FileSize && at+24 <= uint64(len(out)); at += 24 {
			if n := int(le.Uint16(out[at+6:])); n > 0 && n < len(k.addr) && k.addr[n] != 0 {
				le.PutUint64(out[at+8:], le.Uint64(out[at+8:])+k.addr[n])
			}
		}
	}
	return out, nil
}

// BuildID is the file's build ID, in hex.
func (k *KO) BuildID() string {
	if k.open() != nil {
		return ""
	}
	s := k.f.Section(".note.gnu.build-id")
	if s == nil {
		return ""
	}
	b, _ := s.Data()
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%x", b[16:])
}
