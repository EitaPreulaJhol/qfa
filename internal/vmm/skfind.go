package vmm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
	"qfa/internal/modcmp"
	"qfa/internal/symcache"
)

// The Secure Kernel, found in the guest's physical memory: without kd, a
// reboot or the guest's help. winload writes where it puts an image into the
// image's own header (ImageBase). Which page tables have it there is told by
// the top-level table: Windows' map themselves by one of their entries, and
// VTL1's leads from that base back to the header.

const kernelHalf = 0xffff800000000000

type peHead struct {
	pa, base uint64
	pe       *modcmp.PE
}

// kernelScan collects, from physical memory, the headers of images that lie
// in the kernel's half of an address space, and the top-level page tables.
type kernelScan struct {
	heads []peHead
	tops  map[uint64][]byte
}

// feed scans whole pages at pa.
func (s *kernelScan) feed(pa uint64, b []byte) {
	le := binary.LittleEndian
	for ; len(b) >= 4096; pa, b = pa+4096, b[4096:] {
		p := b[:4096]
		if p[0] == 'M' && p[1] == 'Z' {
			if pe, err := modcmp.ParsePE(p); err == nil && pe.Bits == 64 && pe.Base >= kernelHalf && pe.Base&0xfff == 0 {
				s.heads = append(s.heads, peHead{pa, pe.Base, pe})
			}
			continue
		}
		for at := 2048; at < 4096; at += 8 {
			if e := le.Uint64(p[at:]); e&pteAddrMask == pa && e&(ptePresent|ptePS) == ptePresent && pa != 0 {
				s.tops[pa] = bytes.Clone(p)
				break
			}
		}
	}
}

// foundSK is a Secure Kernel in memory.
type foundSK struct {
	peHead
	cr3   uint64
	procs []uint64 // the page tables of secure processes, which map it too
	pdb   string
}

// userHalf says whether a top-level table maps anything for user mode.
func userHalf(table []byte) bool {
	for at := 0; at < 2048; at += 8 {
		if table[at]&ptePresent != 0 {
			return true
		}
	}
	return false
}

// secureKernels finds the scanned images that are the Secure Kernel and
// mapped where their header says.
func (s *kernelScan) secureKernels(pt *pageTables) (out []foundSK) {
	tops := make([]uint64, 0, len(s.tops))
	for t, b := range s.tops {
		tops = append(tops, t)
		pt.tables[t] = b
	}
	slices.Sort(tops)
	for _, h := range s.heads {
		f := foundSK{peHead: h}
		for _, cr3 := range tops {
			w, err := pt.walk(cr3, h.base)
			if err != nil || w.PA != fmt.Sprintf("0x%x", h.pa) {
				continue
			}
			if f.pdb != "" {
				if userHalf(s.tops[f.cr3]) && !userHalf(s.tops[cr3]) {
					f.cr3, cr3 = cr3, f.cr3
				}
				f.procs = append(f.procs, cr3)
				continue
			}
			rva, n := h.pe.Dir(6)
			key, err := symcache.MappedPDB(rva, n, func(rva uint32, b []byte) error {
				got, err := pt.read(cr3, h.base+uint64(rva), len(b))
				copy(b, got)
				return err
			})
			if err != nil {
				continue // paged out for this one, or not its tables
			}
			if !strings.HasPrefix(strings.ToLower(key), "securekernel") {
				break // another image: the same in all address spaces
			}
			f.cr3, f.pdb = cr3, key
		}
		if f.pdb != "" {
			out = append(out, f)
		}
	}
	return out
}

// alive tells which of several are in use: a reset leaves memory as it is, so
// that of an earlier boot may still be there. The data of the one that runs
// changes, with every secure call of NT's.
func (m *Manager) alive(ctx context.Context, pt *pageTables, all []foundSK) (out []foundSK) {
	data := func(f foundSK) (b []byte) {
		for _, s := range f.pe.Sections {
			for at := uint32(0); s.C&0x80000000 != 0 && at < min(s.VSize, 1<<20); at += 4096 {
				if p, err := pt.read(f.cr3, f.base+uint64(s.VA+at), 4096); err == nil {
					b = append(b, p...)
				}
			}
		}
		return b
	}
	before := make([][]byte, len(all))
	for i, f := range all {
		before[i] = data(f)
	}
	for range 5 {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
		for i, f := range all {
			if !bytes.Equal(before[i], data(f)) {
				out = append(out, f)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// findSecureKernel looks for the Secure Kernel of the current boot.
func (m *Manager) findSecureKernel(ctx context.Context, vm *VM) (*SecureKernel, []string, error) {
	pt, err := m.pageTables(ctx, vm)
	if err != nil {
		return nil, nil, err
	}
	known := vm.currentSK()
	if known != nil && known.CR3 != "" {
		cr3, err1 := strconv.ParseUint(known.CR3, 0, 64)
		base, err2 := strconv.ParseUint(known.Base, 0, 64)
		if h, err := pt.read(cr3, base, 4096); cmp.Or(err, err1, err2) == nil {
			if pe, err := modcmp.ParsePE(h); err == nil && fmt.Sprintf("0x%x", pe.Stamp) == known.Timestamp {
				return known, nil, nil
			}
		}
	}
	s := &kernelScan{tops: map[uint64][]byte{}}
	for _, r := range pt.ram {
		r.size &^= 0xfff
		for off := uint64(0); off < r.size; off += searchPiece {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			b, err := m.readPhys(ctx, vm, r.pa+off, int(min(r.size-off, searchPiece)))
			if err != nil {
				return nil, nil, err
			}
			s.feed(r.pa+off, b)
		}
	}
	all := s.secureKernels(pt)
	var notes []string
	if known != nil { // kd saw winload's report
		if i := slices.IndexFunc(all, func(f foundSK) bool { return fmt.Sprintf("0x%x", f.base) == known.Base }); i >= 0 {
			all = all[i : i+1]
		}
	}
	if len(all) > 1 {
		if live := m.alive(ctx, pt, all); len(live) == 1 {
			notes = append(notes, fmt.Sprintf("%d found, all but one left in memory by earlier boots", len(all)))
			all = live
		}
	}
	switch {
	case len(all) == 0:
		return nil, nil, errNoSK
	case len(all) > 1:
		var l []string
		for _, f := range all {
			l = append(l, fmt.Sprintf("base 0x%x with cr3 0x%x", f.base, f.cr3))
		}
		return nil, nil, fmt.Errorf("%d Secure Kernels are in memory, some left by earlier boots, and which one runs does not show (is the guest paused?): %s", len(all), strings.Join(l, "; "))
	}
	f := all[0]
	if len(f.procs) > 0 {
		var l []string
		for _, c := range f.procs {
			l = append(l, fmt.Sprintf("0x%x", c))
		}
		notes = append(notes, "secure processes' cr3: "+strings.Join(l, ", "))
	}
	sk := SecureKernel{Base: fmt.Sprintf("0x%x", f.base), Size: fmt.Sprintf("0x%x", f.pe.Size), CR3: fmt.Sprintf("0x%x", f.cr3),
		Timestamp: fmt.Sprintf("0x%x", f.pe.Stamp), PDB: f.pdb}
	if known != nil && known.Base == sk.Base {
		sk.Entry = known.Entry
	}
	ev := vm.Events.Publish(events.Event{Class: ClassDebug, Type: "securekernel", Source: "qfa",
		Detail: "securekernel.exe found at " + sk.Base + " (size " + sk.Size + "), cr3 " + sk.CR3,
		Data:   map[string]any{"base": sk.Base, "size": sk.Size, "cr3": sk.CR3}})
	sk.Seq = ev.Seq
	vm.mu.Lock()
	vm.sk = &sk
	vm.mu.Unlock()
	c := sk
	return &c, notes, nil
}

var errNoSK = errors.New("no Secure Kernel in the guest's memory: is VBS running (win_vbs)?")

// skSymbols resolves names in the Secure Kernel's PDB, from the symbol cache.
func (m *Manager) skSymbols(ctx context.Context, sk *SecureKernel, names []string) (map[string]string, []string, []string, error) {
	base, err := strconv.ParseUint(sk.Base, 0, 64)
	if err != nil {
		return nil, nil, nil, err
	}
	r, err := m.SymLookup(ctx, SymLookupOptions{PDB: sk.PDB, Base: base, Queries: names})
	if err != nil {
		return nil, nil, nil, err
	}
	out := map[string]string{}
	var missing []string
	for _, x := range r.Matches {
		if x.Error != "" {
			missing = append(missing, x.Query)
		} else {
			out[x.Name] = x.VA
		}
	}
	return out, missing, r.Notes, nil
}
