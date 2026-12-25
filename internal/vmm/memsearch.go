package vmm

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"qfa/internal/memscan"
)

// mem_search: where bytes, text or pointers are in a guest's memory. Physical
// memory and address spaces (by their page tables) are read from outside the
// guest, 16 MiB at a time; a process's memory by the helper, in the guest.

const (
	searchPiece  = 16 << 20
	searchTables = 200_000 // page tables read, at most
)

// MemSearchOptions says what to look for, and where: physical memory unless
// one of PID, Name, CR3 and Addr is given.
type MemSearchOptions struct {
	memscan.Spec
	PID  int
	Name string
	CR3  uint64
	CPU  int    // whose page tables, without CR3
	Addr string // with Len: a virtual range (Phys: physical)
	Len  uint64
	Phys bool
}

// MemHit is a place where a pattern was found.
type MemHit struct {
	Pattern int    `json:"pattern"`
	Addr    string `json:"addr"`
	Len     int    `json:"len"`
	As      string `json:"as,omitempty"`
	Region  string `json:"region,omitempty"`
	Dump    string `json:"hexdump"`
}

// MemSearchResult is what MemSearch found.
type MemSearchResult struct {
	Where   string   `json:"where"`
	Counts  []int    `json:"counts"` // per pattern, listed or not
	Hits    []MemHit `json:"hits"`
	Scanned uint64   `json:"scanned_bytes"`
	Notes   []string `json:"notes,omitempty"`
}

// memRange is guest memory: va is where the search says it is.
type memRange struct{ va, pa, size uint64 }

// MemSearch searches guest memory, as a task with a MemSearchResult.
func (m *Manager) MemSearch(ctx context.Context, id string, o MemSearchOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	proc := o.PID != 0 || o.Name != ""
	switch {
	case o.PID < 0 || o.PID != 0 && o.Name != "":
		return nil, errors.New("give pid or name")
	case proc && (o.CR3 != 0 || o.Addr != "" || o.Phys):
		return nil, errors.New("pid and name search a whole process: not with addr, cr3 or phys")
	case (o.Addr == "") != (o.Len == 0):
		return nil, errors.New("addr and len go together")
	case o.Phys && o.CR3 != 0:
		return nil, errors.New("cr3 is for virtual addresses, phys for physical ones")
	}
	if o.Limit <= 0 {
		o.Limit = 20
	}
	if o.Context <= 0 {
		o.Context = 48
	}
	o.Patterns = slices.Clone(o.Patterns)
	for i, p := range o.Patterns {
		if p.Pointer != "" { // may be a kernel symbol
			a, err := m.ResolveAddress(vm, p.Pointer)
			if err != nil {
				return nil, fmt.Errorf("pattern %d: %w", i, err)
			}
			o.Patterns[i].Pointer = fmt.Sprintf("0x%x", a)
		}
	}
	s, err := memscan.New(o.Spec)
	if err != nil {
		return nil, err
	}
	var addr uint64
	if o.Addr != "" {
		if addr, err = m.ResolveAddress(vm, o.Addr); err != nil {
			return nil, err
		}
		if addr+o.Len-1 < addr {
			return nil, errors.New("the range goes past the end of the address space")
		}
	}
	return m.StartTask(ctx, "mem_search", id, "Search memory", func(ctx context.Context, t *TaskRun) (any, error) {
		res := &MemSearchResult{Where: "physical memory"}
		found := &s.Result
		if proc {
			r, err := m.searchProcess(ctx, vm, o, t)
			if err != nil {
				return nil, err
			}
			found, res.Where = r, fmt.Sprintf("process %s (PID %d)", r.Name, r.PID)
		} else {
			ram, err := vm.ramRanges(ctx)
			if err != nil {
				return nil, err
			}
			ranges := ram
			switch {
			case o.Phys && o.Len != 0:
				ranges = inRAM([]memRange{{addr, addr, o.Len}}, ram)
			case o.CR3 != 0 || o.Addr != "":
				cr3, end := o.CR3, addr+o.Len-1
				if cr3 == 0 {
					if cr3, err = m.cpuCR3(ctx, vm, o.CPU); err != nil {
						return nil, err
					}
				}
				if o.Len == 0 {
					end = 1<<47 - 1
				}
				res.Where = fmt.Sprintf("0x%x-0x%x with CR3 0x%x", addr, end, cr3)
				t.Logf("reading the page tables")
				tables := 0
				depth, err := m.pagingDepth(ctx, vm)
				if err != nil {
					return nil, err
				}
				mapped, err := mappedRanges(cr3, depth, addr, end, func(pa uint64) ([]byte, error) {
					if tables++; tables > searchTables {
						return nil, errors.New("too much is mapped there: give a smaller range")
					}
					if len(inRAM([]memRange{{0, pa, 4096}}, ram)) == 0 {
						return nil, nil // not a page table
					}
					return m.readPhys(ctx, vm, pa, 4096)
				})
				if err != nil {
					return nil, err
				}
				ranges = inRAM(mapped, ram)
			}
			if len(ranges) == 0 {
				return nil, errors.New("no memory there")
			}
			var total, done uint64
			for _, r := range ranges {
				total += r.size
			}
			for _, r := range ranges {
				for off := uint64(0); off < r.size; {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					n := min(r.size-off, searchPiece)
					b, err := m.readPhys(ctx, vm, r.pa+off, int(n))
					if err != nil {
						return nil, err
					}
					s.Feed(r.va+off, b)
					off += n
					done += n
					t.SetProgress(float64(done) / float64(total))
				}
			}
			s.Flush()
		}
		res.Counts, res.Scanned, res.Hits = found.Counts, found.Scanned, []MemHit{}
		for _, h := range found.Hits {
			res.Hits = append(res.Hits, MemHit{Pattern: h.Pattern, Addr: fmt.Sprintf("0x%x", h.Addr), Len: h.Len, As: h.As,
				Region: strings.TrimSpace(h.Region), Dump: HexDump(h.At, h.Bytes)})
		}
		for i, n := range res.Counts {
			if n > o.Limit {
				res.Notes = append(res.Notes, fmt.Sprintf("pattern %d: the first %d of %d hits (limit)", i, o.Limit, n))
			}
		}
		return res, nil
	}), nil
}

// searchProcess has the helper search a process's memory.
func (m *Manager) searchProcess(ctx context.Context, vm *VM, o MemSearchOptions, t *TaskRun) (*memscan.Result, error) {
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	spec, err := json.Marshal(o.Spec)
	if err != nil {
		return nil, err
	}
	args := []string{"memsearch", fmt.Sprint(o.PID), string(spec)}
	if o.Name != "" { // the Windows agent loses empty arguments
		args = append(args, o.Name)
	}
	pid, err := vm.QGA().Start(ctx, helper, args, nil)
	if err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	r, err := m.followExec(tctx, vm, pid, 8<<20, t)
	if err != nil {
		return nil, err
	}
	if !r.Exited {
		m.killExec(context.WithoutCancel(ctx), vm, pid)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("the search timed out")
	}
	if r.ExitCode == nil || *r.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(r.Stderr + r.Stdout))
	}
	var res memscan.Result
	if err := json.Unmarshal([]byte(r.Stdout), &res); err != nil {
		return nil, fmt.Errorf("the helper's answer: %w", err)
	}
	return &res, nil
}

// ramRanges is where the guest's RAM is in its physical memory: reading
// anything else would be reading devices.
func (vm *VM) ramRanges(ctx context.Context) ([]memRange, error) {
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	var out string
	if err := q.Execute(ctx, "human-monitor-command", map[string]any{"command-line": "info mtree -f"}, &out); err != nil {
		return nil, err
	}
	r := parseRAM(out)
	if len(r) == 0 {
		return nil, errors.New("QEMU's memory map shows no RAM")
	}
	return r, nil
}

var mtreeRAMRe = regexp.MustCompile(`^\s*([0-9a-f]{16})-([0-9a-f]{16}) \(prio -?\d+, ram\): (\S+)`)

// parseRAM reads the flat view of the address space "memory".
func parseRAM(mtree string) []memRange {
	var out []memRange
	name := ""
	in := false
	for l := range strings.Lines(mtree) {
		l = strings.TrimRight(l, "\r\n")
		if strings.HasPrefix(l, "FlatView") {
			if len(out) > 0 {
				break
			}
			in = false
		}
		if strings.HasPrefix(strings.TrimSpace(l), `AS "memory"`) {
			in = true
		}
		mm := mtreeRAMRe.FindStringSubmatch(l)
		if !in || mm == nil || !(strings.HasPrefix(mm[3], "pc.ram") || strings.HasPrefix(mm[3], "mem") || strings.HasPrefix(mm[3], "ram")) {
			continue
		}
		lo, _ := strconv.ParseUint(mm[1], 16, 64)
		hi, _ := strconv.ParseUint(mm[2], 16, 64)
		if n := len(out); n > 0 && name == mm[3] && out[n-1].pa+out[n-1].size == lo {
			out[n-1].size += hi - lo + 1
			continue
		}
		name = mm[3]
		out = append(out, memRange{lo, lo, hi - lo + 1})
	}
	return out
}

// inRAM cuts ranges down to what is RAM.
func inRAM(rs, ram []memRange) []memRange {
	var out []memRange
	for _, r := range rs {
		for _, m := range ram {
			lo, hi := max(r.pa, m.pa), min(r.pa+r.size, m.pa+m.size)
			if lo < hi {
				out = append(out, memRange{r.va + lo - r.pa, lo, hi - lo})
			}
		}
	}
	return out
}

// mappedRanges lists what the page tables at cr3, of 4 or 5 levels, map in [from, to], in
// order, pages that follow each other joined. table returns a 4 KiB table.
func mappedRanges(cr3 uint64, depth int, from, to uint64, table func(pa uint64) ([]byte, error)) ([]memRange, error) {
	var out []memRange
	add := func(va, pa, size uint64) {
		// The first and the last page may be wanted in part.
		if va < from {
			pa, size, va = pa+from-va, size-(from-va), from
		}
		if va+(size-1) > to {
			size = to - va + 1
		}
		if n := len(out); n > 0 && out[n-1].va+out[n-1].size == va && out[n-1].pa+out[n-1].size == pa {
			out[n-1].size += size
			return
		}
		out = append(out, memRange{va, pa, size})
	}
	top := uint(12 + 9*(depth-1))
	var level func(pa, base uint64, shift uint) error
	level = func(pa, base uint64, shift uint) error {
		b, err := table(pa)
		if err != nil || len(b) < 4096 {
			return err
		}
		size := uint64(1) << shift
		for i := range uint64(512) {
			e := binary.LittleEndian.Uint64(b[i*8:])
			va := base + i<<shift
			if shift == top && i >= 256 {
				va |= ^uint64(0) << (top + 9)
			}
			if e&ptePresent == 0 || va+(size-1) < from || va > to {
				continue
			}
			switch {
			case shift == 12:
				add(va, e&pteAddrMask, size)
			case shift < 39 && e&ptePS != 0:
				add(va, e&pteAddrMask&^(size-1), size)
			default:
				if err := level(e&pteAddrMask, va, shift-9); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err := level(cr3&pteAddrMask, 0, top)
	return out, err
}
