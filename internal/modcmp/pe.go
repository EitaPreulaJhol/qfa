package modcmp

import (
	"bytes"
	"errors"
	"fmt"
)

// PE is a parsed PE header.
type PE struct {
	Bits      int
	Base      uint64 // preferred
	Size      uint32 // of the image
	Headers   uint32
	Stamp     uint32
	CheckSum  uint32
	Sections  []Section
	dirs      [16][2]uint32
	opt       int // offset of the optional header
	sectTable int
}

// Section is a PE section.
type Section struct {
	Name                       string
	VA, VSize, Raw, RawSize, C uint32
}

const (
	scnDiscard = 0x02000000
	scnExec    = 0x20000000
	scnWrite   = 0x80000000
)

var errPE = errors.New("not a PE image")

// ParsePE reads the headers at the start of b, a file or an image.
func ParsePE(b []byte) (*PE, error) {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return nil, errPE
	}
	at := int64(le.Uint32(b[0x3c:]))
	if at < 0 || at+24+240 > int64(len(b)) || !bytes.Equal(b[at:at+4], []byte("PE\x00\x00")) {
		return nil, errPE
	}
	h := b[at+4:]
	n, optSize := int(le.Uint16(h[2:])), int(le.Uint16(h[16:]))
	p := &PE{Stamp: le.Uint32(h[4:]), opt: int(at) + 24}
	o := b[p.opt:]
	dirs, count := 0, 0
	switch le.Uint16(o) {
	case 0x20b:
		p.Bits, p.Base, dirs, count = 64, le.Uint64(o[24:]), 112, int(le.Uint32(o[108:]))
	case 0x10b:
		p.Bits, p.Base, dirs, count = 32, uint64(le.Uint32(o[28:])), 96, int(le.Uint32(o[92:]))
	default:
		return nil, errPE
	}
	p.Size, p.Headers, p.CheckSum = le.Uint32(o[56:]), le.Uint32(o[60:]), le.Uint32(o[64:])
	if p.Size == 0 || p.Size > 1<<30 {
		return nil, errPE
	}
	for i := range min(max(count, 0), 16) {
		if dirs+8*i+8 > len(o) {
			break
		}
		p.dirs[i] = [2]uint32{le.Uint32(o[dirs+8*i:]), le.Uint32(o[dirs+8*i+4:])}
	}
	p.sectTable = p.opt + optSize
	for i := range n {
		s := p.sectTable + 40*i
		if s+40 > len(b) {
			return nil, errPE
		}
		x := b[s:]
		p.Sections = append(p.Sections, Section{Name: string(bytes.TrimRight(x[:8], "\x00")), VSize: le.Uint32(x[8:]), VA: le.Uint32(x[12:]),
			RawSize: le.Uint32(x[16:]), Raw: le.Uint32(x[20:]), C: le.Uint32(x[36:])})
	}
	return p, nil
}

// Dir is where a data directory is, by its number.
func (p *PE) Dir(i int) (rva, size uint32) { return p.dirs[i][0], p.dirs[i][1] }

// view reads the mapped image without going past its end.
type view struct {
	b []byte
	p *PE
}

func (v view) at(rva uint64, n int) []byte {
	if rva >= uint64(len(v.b)) || uint64(n) > uint64(len(v.b))-rva {
		return make([]byte, n)
	}
	return v.b[rva:][:n]
}
func (v view) u16(rva uint64) uint16 { return le.Uint16(v.at(rva, 2)) }
func (v view) u32(rva uint64) uint32 { return le.Uint32(v.at(rva, 4)) }
func (v view) ptr(rva uint64) uint64 {
	if v.p.Bits == 32 {
		return uint64(v.u32(rva))
	}
	return le.Uint64(v.at(rva, 8))
}

// mapFile lays a file out as it is in memory, not relocated.
func (p *PE) mapFile(file []byte) []byte {
	img := make([]byte, p.Size)
	copy(img, file[:min(uint64(p.Headers), uint64(len(file)))])
	for _, s := range p.Sections {
		n := s.RawSize
		if s.VSize != 0 {
			n = min(n, s.VSize)
		}
		lo, hi := uint64(s.Raw), uint64(s.Raw)+uint64(n)
		if uint64(s.VA) < uint64(len(img)) && lo < uint64(len(file)) {
			copy(img[s.VA:], file[lo:min(hi, uint64(len(file)))])
		}
	}
	return img
}

// blocks walks base relocation blocks.
func (v view) blocks(at, size uint64, fn func(page, entries uint64, n int)) {
	for end := at + size; at+8 <= end && at+8 <= uint64(len(v.b)); {
		page, sz := uint64(v.u32(at)), uint64(v.u32(at+4))
		if sz < 8 || at+sz > end {
			return
		}
		fn(page, at+8, int(sz-8))
		at += sz
	}
}

// ComparePE compares image, as it is at base, with its file. present says
// which bytes of image could be read (nil: all).
func ComparePE(image, file []byte, base uint64, present func(i int) bool) (*Report, error) {
	f, err := ParsePE(file)
	if err != nil {
		return nil, fmt.Errorf("the file: %w", err)
	}
	r := &Report{}
	m, err := ParsePE(image)
	switch {
	case err != nil:
		r.Notes = append(r.Notes, "the PE header in memory is gone or was overwritten")
	case m.Stamp != f.Stamp || m.Size != f.Size || m.Bits != f.Bits:
		return nil, errors.New("the file on disk is another build than the one in memory")
	}
	img := f.mapFile(file)
	v := view{img, f}
	skip := make([]bool, len(img))
	ptr := f.Bits / 8

	// Relocations: applied to the file's image.
	if delta := base - f.Base; delta != 0 {
		v.blocks(uint64(f.dirs[5][0]), uint64(f.dirs[5][1]), func(page, e uint64, n int) {
			for i := 0; i+2 <= n; i += 2 {
				x := v.u16(e + uint64(i))
				at := page + uint64(x&0xfff)
				switch x >> 12 {
				case 3:
					if at+4 <= uint64(len(img)) {
						le.PutUint32(img[at:], v.u32(at)+uint32(delta))
					}
				case 10:
					if at+8 <= uint64(len(img)) {
						le.PutUint64(img[at:], le.Uint64(img[at:])+delta)
					}
				}
			}
		})
	}
	rva := func(va uint64) uint64 { return va - base } // of a relocated pointer

	// Import addresses.
	skipRange(skip, uint64(f.dirs[12][0]), int(f.dirs[12][1]))
	thunks := func(at uint64) {
		for ; at != 0 && at < uint64(len(img)); at += uint64(ptr) {
			skipRange(skip, at, ptr)
			if v.ptr(at) == 0 {
				break
			}
		}
	}
	for at := uint64(f.dirs[1][0]); at != 0 && at+20 <= uint64(len(img)) && v.u32(at+12) != 0; at += 20 {
		thunks(uint64(v.u32(at + 16)))
	}
	for at := uint64(f.dirs[13][0]); at != 0 && at+32 <= uint64(len(img)) && v.u32(at+4) != 0; at += 32 {
		thunks(uint64(v.u32(at + 12)))
		skipRange(skip, uint64(v.u32(at+8)), ptr) // the module's handle
	}
	if cfg := uint64(f.dirs[10][0]); cfg != 0 {
		f.loadConfig(v, cfg, skip, rva)
	}

	left := false
	for _, s := range f.Sections {
		size := uint64(max(s.VSize, 1))
		if uint64(s.VA)+size > uint64(len(img)) || uint64(s.VA) >= uint64(len(image)) {
			continue
		}
		if s.C&scnWrite != 0 && s.C&scnExec == 0 || s.C&scnDiscard != 0 || s.Name == ".mrdata" {
			continue // data (.mrdata: read-only once it is filled in), and what is thrown away once the module runs
		}
		if s.C&scnWrite != 0 {
			left = true
		}
		off := int(s.VA)
		a := area{name: s.Name, addr: base + uint64(s.VA), rva: uint64(s.VA), want: img[s.VA:][:size], got: image[s.VA:min(uint64(s.VA)+size, uint64(len(image)))],
			skip: skip[s.VA:][:size], code: s.C&scnExec != 0, bits: f.Bits}
		if present != nil {
			a.present = func(i int) bool { return present(off + i) }
		}
		if a.code || f.Bits == 32 {
			r.compare(a)
			continue
		}
		hooks := serviceTables(a, base, uint64(f.Size))
		r.compare(a)
		for i := range r.Patches {
			if h, ok := hooks[r.Patches[i].RVA&^3]; ok {
				r.Patches[i].Meaning, r.Patches[i].Target = h.text, h.target
			}
		}
	}
	if left {
		r.Notes = append(r.Notes, "sections that are both writable and executable were compared, too: a packer's, or data that changes by itself")
	}
	return r, nil
}

type hook struct {
	text   string
	target uint64
}

// serviceTables finds the kernel's system call tables: the file has their
// functions' RVAs, which the kernel turns into offsets from the table, with
// the number of stack arguments in the low 4 bits. Entries that say the same
// are skipped; the others are hooks, by their RVA.
func serviceTables(a area, base, image uint64) map[uint64]hook {
	n := min(len(a.want), len(a.got))
	entry := func(table, at int) (want, got uint64, ok bool) {
		if at+4 > n {
			return 0, 0, false
		}
		want = uint64(le.Uint32(a.want[at:]))
		got = a.rva + uint64(table) + uint64(int64(int32(le.Uint32(a.got[at:])))>>4)
		return want, got, want != 0 && want < image
	}
	hooks := map[uint64]hook{}
	for i := 0; i+64 <= n; i += 4 {
		if le.Uint32(a.want[i:]) == le.Uint32(a.got[i:]) {
			continue
		}
		same := 0
		for k := range 16 {
			if w, g, ok := entry(i, i+4*k); ok && w == g {
				same++
			}
		}
		if same < 12 { // some may be hooked
			continue
		}
		table, at := i, i
		for ; ; at += 4 {
			w, g, ok := entry(table, at)
			if !ok || le.Uint32(a.want[at:]) == le.Uint32(a.got[at:]) {
				break
			}
			if w == g {
				skipRange(a.skip, uint64(at), 4)
				continue
			}
			t := base + g
			hooks[a.rva+uint64(at)] = hook{fmt.Sprintf("system call %d goes to 0x%x, was 0x%x", (at-table)/4, t, base+w), t}
		}
		i = at - 4
	}
	return hooks
}

// loadConfig skips what the loader fills in by the load configuration:
// Control Flow Guard's pointers, and the code the kernel rewrites by the
// dynamic value relocation table (retpolines, direct imports, addresses that
// are randomized).
func (p *PE) loadConfig(v view, cfg uint64, skip []bool, rva func(uint64) uint64) {
	size := uint64(v.u32(cfg))
	ptr := uint64(p.Bits / 8)
	fields, tableOff, tableSec := []uint64{88, 112, 120, 280, 288, 296, 304, 312}, uint64(224), uint64(228)
	if p.Bits == 32 {
		fields, tableOff, tableSec = []uint64{60, 72, 76, 172, 176, 180, 184, 188}, 136, 140
	}
	// The security cookie, and pointers to where a function's address goes:
	// CFG check and dispatch, XFG, CastGuard, memcpy.
	for _, f := range fields {
		if f+ptr <= size {
			if va := v.ptr(cfg + f); va != 0 {
				skipRange(skip, rva(va), int(ptr))
			}
		}
	}
	if tableSec+2 > size {
		return
	}
	off, sec := uint64(v.u32(cfg+tableOff)), int(v.u16(cfg+tableSec))
	if off == 0 || sec == 0 || sec > len(p.Sections) {
		return
	}
	at := uint64(p.Sections[sec-1].VA) + off
	if v.u32(at) != 1 {
		return
	}
	end := at + 8 + uint64(v.u32(at+4))
	for at += 8; at+ptr+4 <= end && at < uint64(len(v.b)); {
		sym, n := v.ptr(at), uint64(v.u32(at+ptr))
		at += ptr + 4
		if at+n > end {
			return
		}
		width, mask := uint64(2), 0
		switch sym {
		case 1, 2: // return flow guard: prologues, epilogues
			mask = 16
		case 3: // calls of imported functions
			width, mask = 4, 12
		case 4: // other indirect calls and jumps
			mask = 12
		case 5: // switch jumps
			mask = 8
		case 7: // function overrides have a layout of their own
			at += n
			continue
		}
		v.blocks(at, n, func(page, e uint64, n int) {
			for i := uint64(0); i+width <= uint64(n); i += width {
				x := v.u16(e + i)
				m := mask
				if sym > 0xff { // an address
					if m = int(ptr); x == 0 && i > 0 {
						continue // padding
					}
				}
				skipRange(skip, page+uint64(x&0xfff), m)
			}
		})
		at += n
	}
}

// DumpPE turns an image into a file that disassemblers load: sections lie in
// the file as in memory, at the address the image was at.
func DumpPE(image []byte, base uint64) ([]byte, error) {
	p, err := ParsePE(image)
	if err != nil {
		return nil, err
	}
	out := bytes.Clone(image)
	o := out[p.opt:]
	if p.Bits == 64 {
		le.PutUint64(o[24:], base)
	} else {
		le.PutUint32(o[28:], uint32(base))
	}
	le.PutUint32(o[36:], le.Uint32(o[32:])) // FileAlignment = SectionAlignment
	// The image is relocated already, and drivers' relocations are gone from
	// memory; signatures are not loaded.
	dirs := 112
	if p.Bits == 32 {
		dirs = 96
	}
	for _, d := range []int{4, 5} {
		if p.dirs[d] != [2]uint32{} {
			le.PutUint64(o[dirs+8*d:], 0)
		}
	}
	v := view{out, p}
	if cfg := uint64(p.dirs[10][0]); cfg != 0 {
		off := uint64(224) // of the dynamic relocations
		if p.Bits == 32 {
			off = 136
		}
		if size := uint64(v.u32(cfg)); off+6 <= size && cfg+off+6 <= uint64(len(out)) {
			clear(out[cfg+off:][:6])
		}
	}
	for at, n := uint64(p.dirs[6][0]), p.dirs[6][1]/28; n > 0 && at+28 <= uint64(len(out)); at, n = at+28, n-1 {
		le.PutUint32(out[at+24:], v.u32(at+20)) // where the PDB's name is in the file
	}
	for i, s := range p.Sections {
		x := out[p.sectTable+40*i:]
		size := max(s.VSize, 1)
		if uint64(s.VA)+uint64(size) > uint64(len(out)) {
			size = uint32(max(int64(len(out))-int64(s.VA), 0))
		}
		le.PutUint32(x[16:], size)
		le.PutUint32(x[20:], s.VA)
	}
	return out, nil
}
