// Package modcmp compares a loaded module (a PE image, an ELF program or
// library, a Linux kernel module) with its file, and makes a file of what is
// in memory. What loading a module changes is taken into account:
// relocations, imports, and the places the system itself patches. What is
// left was changed by someone else.
package modcmp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
)

var le = binary.LittleEndian

// Patch is a run of bytes that memory has and the file has not.
type Patch struct {
	Addr    uint64 `json:"addr"`
	RVA     uint64 `json:"rva"` // from the module's base (a kernel module: from its section)
	Section string `json:"section,omitempty"`
	Symbol  string `json:"symbol,omitempty"`
	Len     int    `json:"len"`
	File    string `json:"file"` // hex, at most ShowBytes
	Memory  string `json:"memory"`
	Code    bool   `json:"code"`
	Meaning string `json:"meaning,omitempty"`
	Target  uint64 `json:"target,omitempty"` // where the code there goes now
}

// Report is what comparing found.
type Report struct {
	Patches  []Patch  `json:"patches,omitempty"`
	Total    int      `json:"total"`    // patches, listed or not
	Bytes    int      `json:"bytes"`    // that differ
	Compared int      `json:"compared"` // bytes
	Unread   int      `json:"unread"`   // bytes that were not in memory
	Notes    []string `json:"notes,omitempty"`
}

const (
	// MaxPatches is how many are listed.
	MaxPatches = 200
	// ShowBytes of each patch are shown.
	ShowBytes = 32
	joinGap   = 4 // equal bytes between two differences of one patch
)

// area is a part of the module to compare.
type area struct {
	name      string
	addr, rva uint64
	want, got []byte
	skip      []bool           // expected to differ
	present   func(i int) bool // nil: all of it
	code      bool
	bits      int
}

func (r *Report) compare(a area) {
	n := min(len(a.want), len(a.got))
	there := func(i int) bool { return a.present == nil || a.present(i) }
	diff := func(i int) bool { return a.want[i] != a.got[i] && !a.skip[i] && there(i) }
	for i := 0; i < n; i++ {
		if !there(i) {
			r.Unread++
			continue
		}
		r.Compared++
	}
	for i := 0; i < n; i++ {
		if !diff(i) {
			continue
		}
		end := i + 1 // of the last difference
		for j := end; j < n && j-end <= joinGap; j++ {
			if diff(j) {
				end = j + 1
			}
		}
		r.Total++
		for j := i; j < end; j++ {
			if diff(j) {
				r.Bytes++
			}
		}
		if len(r.Patches) < MaxPatches {
			show := min(end, i+ShowBytes)
			p := Patch{Addr: a.addr + uint64(i), RVA: a.rva + uint64(i), Section: a.name, Len: end - i, Code: a.code,
				File: hex.EncodeToString(a.want[i:show]), Memory: hex.EncodeToString(a.got[i:show])}
			if a.code {
				p.Meaning, p.Target = meaning(a, i, end)
			}
			r.Patches = append(r.Patches, p)
		}
		i = end
	}
}

// meaning says what the usual kinds of hooks do.
func meaning(a area, i, end int) (string, uint64) {
	at := func(n int) []byte { // what follows, as far as it is there
		b := make([]byte, n)
		copy(b, a.got[i:])
		return b
	}
	mask := func(v uint64) uint64 {
		if a.bits == 32 {
			return uint64(uint32(v))
		}
		return v
	}
	va := a.addr + uint64(i)
	rel := func(from uint64, b []byte) uint64 { return mask(from + 4 + uint64(int64(int32(le.Uint32(b))))) }
	b := at(16)
	all := func(c byte) bool {
		for _, x := range a.got[i:end] {
			if x != c {
				return false
			}
		}
		return true
	}
	switch {
	case all(0xcc):
		return "int3: a breakpoint", 0
	case all(0x90):
		return "nops: the code is cut out", 0
	case b[0] == 0xe9:
		t := rel(va+1, b[1:])
		return fmt.Sprintf("jmp 0x%x", t), t
	case b[0] == 0xe8:
		t := rel(va+1, b[1:])
		return fmt.Sprintf("call 0x%x", t), t
	case b[0] == 0xff && b[1] == 0x25 && a.bits == 64 && le.Uint32(b[2:]) == 0:
		t := le.Uint64(b[6:])
		return fmt.Sprintf("jmp 0x%x", t), t
	case b[0] == 0xff && b[1] == 0x25:
		p := uint64(le.Uint32(b[2:]))
		if a.bits == 64 {
			p = rel(va+2, b[2:])
		}
		return fmt.Sprintf("jmp [0x%x]", p), 0
	case (b[0] == 0x48 || b[0] == 0x49) && b[1]&0xf8 == 0xb8 && (b[10] == 0xff || b[10] == 0x41 && b[11] == 0xff || b[10] == 0x50 || b[10] == 0xc3):
		t := le.Uint64(b[2:])
		return fmt.Sprintf("jmp 0x%x, by a register", t), t
	case b[0] == 0x68 && b[5] == 0xc3:
		t := mask(uint64(int64(int32(le.Uint32(b[1:])))))
		return fmt.Sprintf("push 0x%x; ret", t), t
	case b[0] == 0xc3 || b[0] == 0xc2:
		return "ret: the function does nothing from here", 0
	case b[0] == 0xeb:
		t := mask(va + 2 + uint64(int64(int8(b[1]))))
		return fmt.Sprintf("jmp short 0x%x", t), t
	}
	if i > 0 && b[0]&0xf8 == 0xb8 && a.got[i-1]&0xfe == 0x48 { // mov reg, imm64 where the prefix was there already
		if text, t := meaning(a, i-1, end); t != 0 {
			return text, t
		}
	}
	// The operand of a call or jump that was there already.
	for k := 1; k <= 4 && k <= i && i+4-k+1 <= len(a.got); k++ {
		if op := a.got[i-k]; (op == 0xe8 || op == 0xe9) && end <= i-k+5 && i-k+5 <= len(a.got) {
			from := a.addr + uint64(i-k) + 1
			t, was := rel(from, a.got[i-k+1:]), rel(from, a.want[i-k+1:])
			return fmt.Sprintf("%s 0x%x, was 0x%x", map[byte]string{0xe8: "call", 0xe9: "jmp"}[op], t, was), t
		}
	}
	return "", 0
}

// Drop takes out the patches that f says are expected.
func (r *Report) Drop(f func(p Patch) bool) {
	r.Patches = slices.DeleteFunc(r.Patches, func(p Patch) bool {
		if !f(p) {
			return false
		}
		r.Total--
		for i := 0; i+1 < len(p.File); i += 2 {
			if p.File[i:i+2] != p.Memory[i:i+2] {
				r.Bytes--
			}
		}
		return true
	})
}

func skipRange(skip []bool, at uint64, n int) {
	for i := at; i < at+uint64(n) && i < uint64(len(skip)); i++ {
		skip[i] = true
	}
}

// Module is one module of a process, checked.
type Module struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Base  uint64 `json:"base"`
	Size  uint64 `json:"size"`
	Error string `json:"error,omitempty"` // why it was not compared
	*Report
}

// Region is executable memory that belongs to no module: a JIT's, or code
// that was unpacked or injected.
type Region struct {
	Addr  uint64 `json:"addr"`
	Size  uint64 `json:"size"`
	Prot  string `json:"prot"`
	Kind  string `json:"kind"`
	Image bool   `json:"image,omitempty"` // starts like a program or library
	Start string `json:"start"`           // its first bytes
}

// Process is what the guest helpers answer.
type Process struct {
	PID     int      `json:"pid"`
	Name    string   `json:"name"`
	Modules []Module `json:"modules,omitempty"`
	Regions []Region `json:"regions,omitempty"`
	Dumped  string   `json:"dumped,omitempty"` // the name of what the dump file has
	Notes   []string `json:"notes,omitempty"`
}

// KernelModule is what the Linux helper says of a kernel module.
type KernelModule struct {
	Name     string            `json:"name"`
	Path     string            `json:"path,omitempty"`
	Base     uint64            `json:"base"`
	Size     uint64            `json:"size"`
	Sections map[string]uint64 `json:"sections"`
	BuildID  string            `json:"build_id,omitempty"` // of what is loaded
	FileSize int64             `json:"file_size,omitempty"`
	Note     string            `json:"note,omitempty"`
}

// MaxRegions is how many regions are listed.
const MaxRegions = 100
