package vmm

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync/atomic"
)

// Page walks with an explicit CR3: virtual memory of any address space,
// read from outside the guest. QEMU's memsave translates with a vCPU's
// current page tables only, so the Secure Kernel's memory (VTL1) is
// unreadable once the vCPU is back in VTL0; with VTL1's CR3 (dbg_registers
// at a VTL1 breakpoint) it stays readable. x86-64, with 4 levels or, where the
// CPU has LA57 and the guest uses it (Linux does), 5.

const (
	pteAddrMask = 0x000ffffffffff000
	ptePresent  = 1 << 0
	pteWrite    = 1 << 1
	pteUser     = 1 << 2
	ptePS       = 1 << 7
	pteNX       = 1 << 63
)

// PageWalkStep is one paging-structure entry.
type PageWalkStep struct {
	Level     string `json:"level"` // PML5E, PML4E, PDPTE, PDE, PTE
	Index     int    `json:"index"`
	EntryAddr string `json:"entry_addr"` // physical
	Entry     string `json:"entry"`
}

// PageWalk translates one virtual address.
type PageWalk struct {
	VA       string         `json:"va"`
	CR3      string         `json:"cr3"`
	PA       string         `json:"pa,omitempty"`
	PageSize string         `json:"page_size,omitempty"` // 4K, 2M, 1G
	Writable bool           `json:"writable"`
	User     bool           `json:"user"`
	NX       bool           `json:"nx"`
	Steps    []PageWalkStep `json:"steps"`
	Fault    string         `json:"fault,omitempty"` // not present at this level
}

// memFile numbers the files that QEMU saves memory to.
var memFile atomic.Int64

// readPhys reads guest physical memory.
func (m *Manager) readPhys(ctx context.Context, vm *VM, pa uint64, n int) ([]byte, error) {
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("pmem-%d.bin", memFile.Add(1))
	if err := q.Execute(ctx, "pmemsave", map[string]any{"val": pa, "size": n, "filename": vm.inRun(name)}, nil); err != nil {
		return nil, err
	}
	p := filepath.Join(vm.RunDir(), name)
	defer os.Remove(p)
	b, err := os.ReadFile(p)
	if err == nil && len(b) != n {
		err = fmt.Errorf("short physical read at 0x%x", pa)
	}
	return b, err
}

// walk translates va with the page tables at cr3, which have 4 levels or 5.
// read returns 8 bytes of physical memory.
func walk(cr3, va uint64, depth int, read func(pa uint64) (uint64, error)) (*PageWalk, error) {
	w := &PageWalk{VA: fmt.Sprintf("0x%x", va), CR3: fmt.Sprintf("0x%x", cr3), Writable: true, User: true}
	table := cr3 & pteAddrMask
	levels := []struct {
		name  string
		shift uint
	}{{"PML5E", 48}, {"PML4E", 39}, {"PDPTE", 30}, {"PDE", 21}, {"PTE", 12}}
	levels = levels[len(levels)-depth:]
	for i, l := range levels {
		idx := int(va>>l.shift) & 0x1ff
		ea := table + uint64(idx)*8
		e, err := read(ea)
		if err != nil {
			return nil, err
		}
		w.Steps = append(w.Steps, PageWalkStep{Level: l.name, Index: idx, EntryAddr: fmt.Sprintf("0x%x", ea), Entry: fmt.Sprintf("0x%016x", e)})
		if e&ptePresent == 0 {
			w.Fault = l.name + " not present"
			return w, nil
		}
		w.Writable = w.Writable && e&pteWrite != 0
		w.User = w.User && e&pteUser != 0
		w.NX = w.NX || e&pteNX != 0
		last := i == len(levels)-1
		if !last && e&ptePS != 0 && l.shift < 39 {
			size := uint64(1) << l.shift
			w.PA = fmt.Sprintf("0x%x", (e&pteAddrMask&^(size-1))|va&(size-1))
			w.PageSize = map[uint]string{30: "1G", 21: "2M"}[l.shift]
			return w, nil
		}
		if last {
			w.PA = fmt.Sprintf("0x%x", e&pteAddrMask|va&0xfff)
			w.PageSize = "4K"
			return w, nil
		}
		table = e & pteAddrMask
	}
	return w, nil
}

// WalkPage translates va with the page tables at cr3 (0: vCPU cpu's
// current CR3).
func (m *Manager) WalkPage(ctx context.Context, id string, cr3, va uint64, cpu int) (*PageWalk, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if cr3 == 0 {
		if cr3, err = m.cpuCR3(ctx, vm, cpu); err != nil {
			return nil, err
		}
	}
	p, err := m.pageTables(ctx, vm)
	if err != nil {
		return nil, err
	}
	return p.walk(cr3, va)
}

// pageTables walks a guest's page tables. The tables it reads are kept, whole:
// the walks of neighbouring pages share theirs. So it is for one look only.
type pageTables struct {
	depth  int
	ram    []memRange
	phys   func(pa uint64, n int) ([]byte, error)
	tables map[uint64][]byte
}

func (m *Manager) pageTables(ctx context.Context, vm *VM) (*pageTables, error) {
	depth, err := m.pagingDepth(ctx, vm)
	if err != nil {
		return nil, err
	}
	ram, err := vm.ramRanges(ctx)
	if err != nil {
		return nil, err
	}
	return &pageTables{depth: depth, ram: ram, tables: map[uint64][]byte{},
		phys: func(pa uint64, n int) ([]byte, error) { return m.readPhys(ctx, vm, pa, n) }}, nil
}

func (p *pageTables) entry(pa uint64) (uint64, error) {
	at, off := pa&^0xfff, pa&0xfff
	t, ok := p.tables[at]
	if !ok {
		if len(inRAM([]memRange{{0, at, 4096}}, p.ram)) == 0 {
			// Firmware has tables in ROM. A wrong CR3 leads to devices, where
			// reading a whole page could do something.
			b, err := p.phys(pa, 8)
			if err != nil {
				return 0, err
			}
			return binary.LittleEndian.Uint64(b), nil
		}
		var err error
		if t, err = p.phys(at, 4096); err != nil {
			return 0, err
		}
		p.tables[at] = t
	}
	return binary.LittleEndian.Uint64(t[off:]), nil
}

func (p *pageTables) walk(cr3, va uint64) (*PageWalk, error) { return walk(cr3, va, p.depth, p.entry) }

// read reads n bytes at va, in as few pieces as they lie in.
func (p *pageTables) read(cr3, va uint64, n int) ([]byte, error) {
	var runs []memRange
	for left := uint64(n); left > 0; {
		w, err := p.walk(cr3, va)
		if err != nil {
			return nil, err
		}
		if w.PA == "" {
			return nil, fmt.Errorf("0x%x is not mapped (%s)", va, w.Fault)
		}
		pa, err := strconv.ParseUint(w.PA[2:], 16, 64)
		if err != nil {
			return nil, err
		}
		page := map[string]uint64{"4K": 4 << 10, "2M": 2 << 20, "1G": 1 << 30}[w.PageSize]
		size := min(left, page-va&(page-1))
		if i := len(runs) - 1; i >= 0 && runs[i].pa+runs[i].size == pa {
			runs[i].size += size
		} else {
			runs = append(runs, memRange{va, pa, size})
		}
		va, left = va+size, left-size
	}
	out := make([]byte, 0, n)
	for _, r := range runs {
		b, err := p.phys(r.pa, int(r.size))
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

var hmpCR3Re = regexp.MustCompile(`\bCR3=([0-9a-fA-F]+)`) // mid-line: "CR0=.. CR2=.. CR3=.. CR4=.."

// cpuCR3 reads a vCPU's CR3 from the monitor.
func (m *Manager) cpuCR3(ctx context.Context, vm *VM, cpu int) (uint64, error) {
	all, err := m.allCR3(ctx, vm)
	if err != nil {
		return 0, err
	}
	if cpu < 0 || cpu >= len(all) {
		return 0, fmt.Errorf("no CR3 for vCPU %d (%d vCPUs)", cpu, len(all))
	}
	return all[cpu], nil
}

// registers reads every vCPU's registers, as the monitor prints them.
func registers(ctx context.Context, vm *VM) (out string, err error) {
	q, err := vm.QMP()
	if err != nil {
		return "", err
	}
	err = q.Execute(ctx, "human-monitor-command", map[string]any{"command-line": "info registers -a"}, &out)
	return out, err
}

var hmpCR4Re = regexp.MustCompile(`\bCR4=([0-9a-fA-F]+)`)

// pagingDepth is how many levels the guest's page tables have.
func (m *Manager) pagingDepth(ctx context.Context, vm *VM) (int, error) {
	out, err := registers(ctx, vm)
	if err != nil {
		return 0, err
	}
	return depthOf(out), nil
}

func depthOf(regs string) int {
	if hexMatch(hmpCR4Re, regs)&(1<<12) != 0 { // LA57
		return 5
	}
	return 4
}

// allCR3 reads every vCPU's CR3.
func (m *Manager) allCR3(ctx context.Context, vm *VM) (all []uint64, err error) {
	out, err := registers(ctx, vm)
	if err != nil {
		return nil, err
	}
	for _, mm := range hmpCR3Re.FindAllStringSubmatch(out, -1) {
		v, err := strconv.ParseUint(mm[1], 16, 64)
		if err != nil {
			return nil, err
		}
		all = append(all, v)
	}
	return all, nil
}
