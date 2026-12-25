// Package debuginfo finds the vmlinux, with debug information, of kernels
// that qfa did not build: on debuginfod servers by the kernel's build ID, or
// in the debug packages of Debian and Ubuntu.
package debuginfo

import (
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Kernel describes a vmlinux. Addresses are as linked, without KASLR.
type Kernel struct {
	BuildID    string `json:"build_id"`
	NotesAddr  uint64 `json:"notes_addr"` // the notes that hold the build ID
	NotesSize  uint64 `json:"notes_size"`
	DivideAddr uint64 `json:"divide_addr"` // the handler that the IDT's entry 0 points to
	// PerCPU: per-CPU variables are linked at 0, and KASLR leaves them there
	// (before Linux 6.15).
	PerCPU bool `json:"per_cpu_at_0,omitempty"`
}

// PerCPUSection holds the per-CPU variables.
const PerCPUSection = ".data..percpu"

// BuildIDRe matches a build ID.
var BuildIDRe = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// NoteBuildID finds the GNU build ID among ELF notes, such as those of
// /sys/kernel/notes.
func NoteBuildID(b []byte) string {
	for len(b) >= 12 {
		name, desc := uint64(binary.LittleEndian.Uint32(b)), uint64(binary.LittleEndian.Uint32(b[4:]))
		typ := binary.LittleEndian.Uint32(b[8:])
		b = b[12:]
		at := (name + 3) &^ 3
		end := at + (desc+3)&^3
		if end > uint64(len(b)) {
			return ""
		}
		if typ == 3 && string(b[:name]) == "GNU\x00" {
			return hex.EncodeToString(b[at : at+desc])
		}
		b = b[end:]
	}
	return ""
}

// Inspect reads a vmlinux. sysmap, if not nil, gets its symbols the way
// System.map has them.
func Inspect(file string, sysmap io.Writer) (*Kernel, error) {
	f, err := elf.Open(file)
	if err != nil {
		return nil, fmt.Errorf("not an ELF file: %w", err)
	}
	defer f.Close()
	if f.Machine != elf.EM_X86_64 || f.Type != elf.ET_EXEC {
		return nil, fmt.Errorf("not an x86-64 vmlinux (%v, %v)", f.Machine, f.Type)
	}
	k := &Kernel{}
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NOTE && k.BuildID == "" {
			if b, err := s.Data(); err == nil {
				k.BuildID = NoteBuildID(b)
			}
		}
	}
	if k.BuildID == "" {
		return nil, errors.New("it has no build ID")
	}
	if !slices.ContainsFunc(f.Sections, func(s *elf.Section) bool { return s.Name == ".debug_info" || s.Name == ".zdebug_info" }) {
		return nil, errors.New("it has no debug information")
	}
	if t := f.Section(".text"); t == nil || t.Type == elf.SHT_NOBITS {
		return nil, errors.New("it has debug information only, without the kernel's code")
	}
	if s := f.Section(PerCPUSection); s != nil {
		k.PerCPU = s.Addr == 0
	}
	syms, err := f.Symbols()
	if err != nil {
		return nil, fmt.Errorf("its symbols: %w", err)
	}
	slices.SortStableFunc(syms, func(a, b elf.Symbol) int {
		if a.Value != b.Value {
			if a.Value < b.Value {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	var stop uint64
	for _, s := range syms {
		switch s.Name {
		case "__start_notes":
			k.NotesAddr = s.Value
		case "__stop_notes":
			stop = s.Value
		case "asm_exc_divide_error":
			k.DivideAddr = s.Value
		case "divide_error": // before Linux 5.8
			if k.DivideAddr == 0 {
				k.DivideAddr = s.Value
			}
		}
		t := elf.ST_TYPE(s.Info)
		if sysmap == nil || s.Name == "" || s.Section == elf.SHN_UNDEF || t == elf.STT_FILE || t == elf.STT_SECTION {
			continue
		}
		if _, err := fmt.Fprintf(sysmap, "%016x %s %s\n", s.Value, symbolType(f, s), s.Name); err != nil {
			return nil, err
		}
	}
	if k.NotesAddr == 0 || stop <= k.NotesAddr || stop-k.NotesAddr > 64<<10 || k.DivideAddr == 0 {
		return nil, errors.New("it is stripped, or no Linux kernel")
	}
	k.NotesSize = stop - k.NotesAddr
	return k, nil
}

// symbolType is nm's letter for a symbol.
func symbolType(f *elf.File, s elf.Symbol) string {
	l := "r"
	switch {
	case s.Section == elf.SHN_ABS:
		l = "a"
	case int(s.Section) >= len(f.Sections):
		l = "n"
	default:
		sec := f.Sections[s.Section]
		switch {
		case sec.Flags&elf.SHF_EXECINSTR != 0:
			l = "t"
		case sec.Type == elf.SHT_NOBITS:
			l = "b"
		case sec.Flags&elf.SHF_WRITE != 0:
			l = "d"
		}
	}
	switch elf.ST_BIND(s.Info) {
	case elf.STB_GLOBAL:
		return strings.ToUpper(l)
	case elf.STB_WEAK:
		return "W"
	}
	return l
}

// IDTHandler is the address an IDT entry points to.
func IDTHandler(gate []byte) (uint64, error) {
	if len(gate) < 16 || gate[5]&0x80 == 0 {
		return 0, errors.New("the interrupt table has no entry 0: the kernel is not up")
	}
	return uint64(binary.LittleEndian.Uint16(gate)) | uint64(binary.LittleEndian.Uint16(gate[6:]))<<16 |
		uint64(binary.LittleEndian.Uint32(gate[8:]))<<32, nil
}

// Offset is how far KASLR moved a kernel whose IDT entry 0 points to handler.
// ok is false if it cannot be this kernel.
func (k *Kernel) Offset(handler uint64) (offset uint64, ok bool) {
	offset = handler - k.DivideAddr
	return offset, offset < 1<<30 && offset%(2<<20) == 0
}

// create makes a file that others may read (containers).
func create(file string) (*os.File, error) {
	return os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
}
