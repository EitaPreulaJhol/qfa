// Package pdb reads what symbol lookup needs of a program database: the
// public symbols, the functions and data of private PDBs, and source lines.
// The format is documented in LLVM's "The PDB File Format".
package pdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// Symbol is a named address, relative to the image base.
type Symbol struct {
	Name string
	RVA  uint32
	Size uint32 // of a function in a private PDB, else 0
	Func bool
}

// File is an open PDB.
type File struct {
	r       io.ReaderAt
	size    int64
	bs      uint32
	sizes   []uint32
	blocks  [][]uint32
	secs    []section // as the symbols count them
	final   []section // of the image as it is
	machine uint16
	omap    []omapEntry // original RVA to final RVA, if the image was reordered
	modules []module
	names   []byte   // the /names string table
	syms    []Symbol // by RVA
}

type section struct {
	rva, size, flags uint32
	name             string
}
type omapEntry struct{ from, to uint32 }
type module struct {
	stream           uint16
	symLen, c11, c13 uint32
}

const (
	magic      = "Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
	noStream   = 0xffff
	maxStream  = 1 << 30
	symPub32   = 0x110e
	symLData32 = 0x110c
	symGData32 = 0x110d
	symLProc32 = 0x110f
	symGProc32 = 0x1110
	symLProcID = 0x1146
	symGProcID = 0x1147
)

var le = binary.LittleEndian

// Open reads the symbols of a PDB of size bytes.
func Open(r io.ReaderAt, size int64) (f *File, err error) {
	defer func() {
		// Offsets in the file index slices all over: a corrupt one lands here.
		if p := recover(); p != nil {
			f, err = nil, fmt.Errorf("corrupt PDB: %v", p)
		}
	}()
	f = &File{r: r, size: size}
	if err := f.directory(); err != nil {
		return nil, err
	}
	if err := f.debugInfo(); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *File) directory() error {
	sb := make([]byte, 56)
	if _, err := f.r.ReadAt(sb, 0); err != nil {
		return fmt.Errorf("not a PDB: %w", err)
	}
	if string(sb[:32]) != magic {
		return errors.New("not a PDB (MSF 7.00)")
	}
	f.bs = le.Uint32(sb[32:])
	dirLen := le.Uint32(sb[44:])
	if f.bs < 512 || f.bs > 1<<16 || int64(dirLen) > f.size {
		return errors.New("corrupt PDB: superblock")
	}
	n := (dirLen + f.bs - 1) / f.bs
	b := make([]byte, n*4)
	if _, err := f.r.ReadAt(b, int64(le.Uint32(sb[52:]))*int64(f.bs)); err != nil {
		return err
	}
	dir, err := f.read(u32s(b), dirLen)
	if err != nil {
		return err
	}
	count := le.Uint32(dir)
	f.sizes = u32s(dir[4 : 4+count*4])
	at := 4 + count*4
	for i, s := range f.sizes {
		if s == 0xffffffff {
			f.sizes[i], s = 0, 0
		}
		n := (s + f.bs - 1) / f.bs
		f.blocks = append(f.blocks, u32s(dir[at:at+n*4]))
		at += n * 4
	}
	return nil
}

// GUID is the PDB's, as in its path on a symbol server.
func (f *File) GUID() string {
	b, err := f.stream(1)
	if err != nil || len(b) < 28 {
		return ""
	}
	g := b[12:28]
	return fmt.Sprintf("%08X%04X%04X%X", le.Uint32(g), le.Uint16(g[4:]), le.Uint16(g[6:]), g[8:])
}

func u32s(b []byte) []uint32 {
	out := make([]uint32, len(b)/4)
	for i := range out {
		out[i] = le.Uint32(b[i*4:])
	}
	return out
}

func (f *File) read(blocks []uint32, n uint32) ([]byte, error) {
	if n > maxStream || int64(n) > f.size {
		return nil, fmt.Errorf("corrupt PDB: a stream of %d bytes", n)
	}
	out := make([]byte, n)
	for i, b := range blocks {
		lo := uint32(i) * f.bs
		if _, err := f.r.ReadAt(out[lo:min(lo+f.bs, n)], int64(b)*int64(f.bs)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (f *File) stream(i int) ([]byte, error) {
	if i < 0 || i >= len(f.sizes) {
		return nil, fmt.Errorf("no stream %d", i)
	}
	return f.read(f.blocks[i], f.sizes[i])
}

func (f *File) debugInfo() error {
	dbi, err := f.stream(3)
	if err != nil {
		return err
	}
	if len(dbi) < 64 {
		return errors.New("the PDB has no debug information")
	}
	symRecs := le.Uint16(dbi[20:])
	f.machine = le.Uint16(dbi[58:])
	var sub [7]uint32 // modules, contributions, section map, sources, type servers, EC, debug header
	for i, o := range []int{24, 28, 32, 36, 40, 52, 48} {
		sub[i] = le.Uint32(dbi[o:])
	}
	mods := dbi[64 : 64+sub[0]]
	hdrAt := uint32(64)
	for _, n := range sub[:6] {
		hdrAt += n
	}
	hdr := dbi[hdrAt : hdrAt+sub[6]]
	debugStream := func(i int) []byte {
		if len(hdr) < i*2+2 || le.Uint16(hdr[i*2:]) == noStream {
			return nil
		}
		b, _ := f.stream(int(le.Uint16(hdr[i*2:])))
		return b
	}
	// A reordered image (OMAP) has symbols in its original layout.
	secs := debugStream(5)
	f.final = sections(secs)
	if om := debugStream(4); len(om) > 0 {
		for ; len(om) >= 8; om = om[8:] {
			f.omap = append(f.omap, omapEntry{le.Uint32(om), le.Uint32(om[4:])})
		}
		if orig := debugStream(10); len(orig) > 0 {
			secs = orig
		}
	}
	f.secs = sections(secs)
	if len(f.secs) == 0 {
		return errors.New("the PDB has no section headers")
	}
	for len(mods) >= 64 {
		m := module{le.Uint16(mods[34:]), le.Uint32(mods[36:]), le.Uint32(mods[40:]), le.Uint32(mods[44:])}
		if m.stream != noStream {
			f.modules = append(f.modules, m)
		}
		n := 64
		for range 2 { // module and object names
			n += bytes.IndexByte(mods[n:], 0) + 1
		}
		mods = mods[min((n+3)&^3, len(mods)):]
	}

	recs, err := f.stream(int(symRecs))
	if err != nil {
		return err
	}
	f.records(recs)
	for _, m := range f.modules {
		b, err := f.stream(int(m.stream))
		if err != nil {
			return err
		}
		if m.symLen > 4 {
			f.records(b[4:m.symLen])
		}
	}
	// A function shows as a public symbol and as a procedure, which has the size.
	sort.SliceStable(f.syms, func(i, j int) bool {
		a, b := f.syms[i], f.syms[j]
		if a.RVA != b.RVA {
			return a.RVA < b.RVA
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Size > b.Size
	})
	out := f.syms[:0]
	for _, s := range f.syms {
		if n := len(out); n > 0 && out[n-1].RVA == s.RVA && out[n-1].Name == s.Name {
			continue
		}
		out = append(out, s)
	}
	f.syms = out
	f.names = f.stringTable()
	return nil
}

// sections reads PE section headers.
func sections(b []byte) (out []section) {
	for ; len(b) >= 40; b = b[40:] {
		out = append(out, section{rva: le.Uint32(b[12:]), size: le.Uint32(b[8:]), flags: le.Uint32(b[36:]), name: cstr(b[:8])})
	}
	return out
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func (f *File) records(b []byte) {
	for len(b) >= 4 {
		n := int(le.Uint16(b)) + 2
		if n < 4 || n > len(b) {
			return
		}
		r := b[4:n]
		s := Symbol{}
		var off uint32
		var seg uint16
		switch le.Uint16(b[2:]) {
		case symPub32:
			off, seg, s.Name, s.Func = le.Uint32(r[4:]), le.Uint16(r[8:]), cstr(r[10:]), le.Uint32(r)&2 != 0
		case symGData32, symLData32:
			off, seg, s.Name = le.Uint32(r[4:]), le.Uint16(r[8:]), cstr(r[10:])
		case symGProc32, symLProc32, symGProcID, symLProcID:
			off, seg, s.Name, s.Func, s.Size = le.Uint32(r[28:]), le.Uint16(r[32:]), cstr(r[35:]), true, le.Uint32(r[12:])
		}
		b = b[n:]
		if rva, ok := f.rva(seg, off); ok && s.Name != "" {
			s.RVA = rva
			f.syms = append(f.syms, s)
		}
	}
}

// rva is the final address of an offset in a section (counted from 1).
func (f *File) rva(seg uint16, off uint32) (uint32, bool) {
	if seg == 0 || int(seg) > len(f.secs) {
		return 0, false // absolute, or discarded by the linker
	}
	v := f.secs[seg-1].rva + off
	if f.omap == nil {
		return v, true
	}
	i := sort.Search(len(f.omap), func(i int) bool { return f.omap[i].from > v }) - 1
	if i < 0 || f.omap[i].to == 0 {
		return 0, false
	}
	return f.omap[i].to + v - f.omap[i].from, true
}

// stringTable is the /names stream's strings (source file names).
func (f *File) stringTable() []byte {
	info, err := f.stream(1)
	if err != nil || len(info) < 32 {
		return nil
	}
	n := le.Uint32(info[28:])
	strs, t := info[32:32+n], info[32+n:]
	count := le.Uint32(t)
	t = t[8:]
	for range 2 { // the present and deleted bit vectors
		t = t[4+4*le.Uint32(t):]
	}
	for ; count > 0; count-- {
		if cstr(strs[le.Uint32(t):]) == "/names" {
			b, err := f.stream(int(le.Uint32(t[4:])))
			if err != nil || len(b) < 12 {
				return nil
			}
			return b[12:min(12+int(le.Uint32(b[8:])), len(b))]
		}
		t = t[8:]
	}
	return nil
}

// Symbols returns every symbol, by address.
func (f *File) Symbols() []Symbol { return f.syms }

// Find returns the symbols a name matches: exactly, or with * and ?, at
// most limit of them (total counts all).
func (f *File) Find(pattern string, limit int) (out []Symbol, total int) {
	glob := strings.ContainsAny(pattern, "*?")
	if glob {
		// Only * and ? are special: C++ names have brackets.
		pattern = strings.NewReplacer(`\`, `\\`, `[`, `\[`).Replace(pattern)
	}
	for _, s := range f.syms {
		ok := s.Name == pattern
		if glob {
			// path.Match stops * at a slash, which no symbol has.
			ok, _ = path.Match(pattern, s.Name)
		}
		if ok {
			if total++; len(out) < limit {
				out = append(out, s)
			}
		}
	}
	return out, total
}

// At returns the symbol an address is in or after (functions first) in its
// section.
func (f *File) At(rva uint32) (Symbol, bool) {
	i := sort.Search(len(f.syms), func(i int) bool { return f.syms[i].RVA > rva }) - 1
	if i < 0 {
		return Symbol{}, false
	}
	best := f.syms[i]
	for j := i; j >= 0 && f.syms[j].RVA == best.RVA; j-- {
		if s := f.syms[j]; s.Func && (!best.Func || s.Size > best.Size) {
			best = s
		}
	}
	// Not across sections: that is no symbol's memory.
	if f.omap == nil {
		for _, s := range f.secs {
			if rva >= s.rva && rva < s.rva+s.size {
				return best, best.RVA >= s.rva
			}
		}
		return Symbol{}, false
	}
	return best, true
}

// Line returns the source line of an address, if the PDB has lines for it.
func (f *File) Line(rva uint32) (file string, line int) {
	defer func() {
		if recover() != nil {
			file, line = "", 0
		}
	}()
	for _, m := range f.modules {
		if m.c13 == 0 {
			continue
		}
		b, err := f.stream(int(m.stream))
		if err != nil {
			continue
		}
		b = b[m.symLen+m.c11:][:m.c13]
		var sums []byte
		f.sections(b, func(kind uint32, d []byte) {
			if kind == 0xf4 {
				sums = d
			}
		})
		f.sections(b, func(kind uint32, d []byte) {
			if kind != 0xf2 || line != 0 {
				return
			}
			start, ok := f.rva(le.Uint16(d[4:]), le.Uint32(d))
			if !ok || rva < start || rva >= start+le.Uint32(d[8:]) {
				return
			}
			best := uint32(0)
			for d = d[12:]; len(d) >= 12; d = d[le.Uint32(d[8:]):] {
				n := le.Uint32(d[4:])
				for i := uint32(0); i < n; i++ {
					off, l := le.Uint32(d[12+i*8:]), le.Uint32(d[16+i*8:])&0xffffff
					// 0xfeefee and 0xf00f00 mark code without a line.
					if off <= rva-start && (line == 0 || off >= best) && l < 0xf00f00 {
						best, line = off, int(l)
						file = cstr(f.names[le.Uint32(sums[le.Uint32(d):]):])
					}
				}
			}
		})
		if line != 0 {
			return file, line
		}
	}
	return "", 0
}

func (f *File) sections(b []byte, fn func(kind uint32, data []byte)) {
	for len(b) >= 8 {
		n := le.Uint32(b[4:])
		fn(le.Uint32(b), b[8:8+n])
		b = b[min(int(8+(n+3)&^3), len(b)):]
	}
}
