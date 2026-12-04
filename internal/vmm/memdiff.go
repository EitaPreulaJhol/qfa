package vmm

// mem_diff: what changed in guest memory, region by region: around a
// command (e.g. the IOCTL under test), or between two snapshots, or a
// snapshot and now. Regions are kernel symbols (Linux, with offsets),
// virtual addresses (translated with a CPU's page tables) or physical ones.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// MemRegion is a range of guest memory.
type MemRegion struct {
	Addr  string // symbol[+off] (Linux kernel), 0x... virtual, or physical with Phys
	Len   int
	Phys  bool
	Label string
}

// MemDiffOptions configures MemDiff.
type MemDiffOptions struct {
	Regions []MemRegion
	CPU     int
	Shell   string // before/after this command
	Timeout time.Duration
	From    string // snapshot; with To ("" = now)
	To      string
}

// MemChange is a run of changed bytes.
type MemChange struct {
	Offset int    `json:"offset"`
	Addr   string `json:"addr"`
	Len    int    `json:"len"`
	Old    string `json:"old"` // hex, at most 64 bytes shown
	New    string `json:"new"`
}

// QwordChange is an aligned 64-bit value that changed.
type QwordChange struct {
	Addr string `json:"addr"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// RegionDiff is one region's changes.
type RegionDiff struct {
	Label        string        `json:"label"`
	Addr         string        `json:"addr"`
	Len          int           `json:"len"`
	ChangedBytes int           `json:"changed_bytes"`
	Changes      []MemChange   `json:"changes,omitempty"`
	Qwords       []QwordChange `json:"qwords,omitempty"`
	Error        string        `json:"error,omitempty"`
}

// MemDiffResult is a memory diff.
type MemDiffResult struct {
	Before  string         `json:"before"` // "before the command", a snapshot name, or "now"
	After   string         `json:"after"`
	Regions []RegionDiff   `json:"regions"`
	Exec    *ExecResultLit `json:"exec,omitempty"`
	Notes   []string       `json:"notes,omitempty"`
}

const memDiffTmp = "qfa-memdiff-now"

// MemDiff diffs guest memory regions.
func (m *Manager) MemDiff(ctx context.Context, id string, o MemDiffOptions) (*MemDiffResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if len(o.Regions) == 0 || len(o.Regions) > 32 {
		return nil, errors.New("give 1 to 32 regions")
	}
	total := 0
	for _, r := range o.Regions {
		if r.Len <= 0 || r.Len > 1<<20 {
			return nil, fmt.Errorf("region %s: len must be 1..1048576", r.Addr)
		}
		total += r.Len
	}
	if total > 8<<20 {
		return nil, errors.New("at most 8 MiB in all")
	}
	read := func() [][]byte {
		out := make([][]byte, len(o.Regions))
		for i, r := range o.Regions {
			_, b, err := m.ReadMemory(ctx, id, r.Addr, r.Len, r.Phys, o.CPU)
			if err == nil {
				out[i] = b
			}
		}
		return out
	}
	res := &MemDiffResult{}
	var before, after [][]byte
	switch {
	case o.Shell != "":
		if o.From != "" || o.To != "" {
			return nil, errors.New("give shell, or from (and to): not both")
		}
		if o.Timeout <= 0 {
			o.Timeout = 60 * time.Second
		}
		res.Before, res.After = "before the command", "after the command"
		before = read()
		path, args := "/bin/sh", []string{"-c", o.Shell}
		if vm.OS == "windows" {
			path, args = "cmd.exe", []string{"/c", o.Shell}
		}
		ectx, cancel := context.WithTimeout(ctx, o.Timeout)
		r, err := vm.QGA().Exec(ectx, path, args, nil, 16<<10)
		cancel()
		if err != nil {
			res.Notes = append(res.Notes, "command: "+err.Error())
		} else {
			res.Exec = &ExecResultLit{ExitCode: r.ExitCode, Stdout: r.Stdout, Stderr: r.Stderr, TimedOut: r.TimedOut}
		}
		after = read()
	case o.From != "":
		res.Before, res.After = o.From, o.To
		if o.To == "" {
			res.After = "now"
		}
		// Loading snapshots replaces the running state: keep it in a
		// temporary snapshot and come back to it.
		if _, err := m.SaveSnapshot(ctx, id, memDiffTmp, true); err != nil {
			return nil, fmt.Errorf("saving the current state: %w", err)
		}
		defer func() {
			bctx := context.WithoutCancel(ctx)
			if _, err := m.LoadSnapshot(bctx, id, memDiffTmp); err != nil {
				res.Notes = append(res.Notes, "could not return to the state before mem_diff: "+err.Error()+" (snapshot "+memDiffTmp+" keeps it)")
				return
			}
			vm.QGA().Close()
			_ = m.DeleteSnapshot(bctx, id, memDiffTmp)
		}()
		if o.To == "" {
			after = read()
		}
		if _, err := m.LoadSnapshot(ctx, id, o.From); err != nil {
			return nil, err
		}
		before = read()
		if o.To != "" {
			if _, err := m.LoadSnapshot(ctx, id, o.To); err != nil {
				return nil, err
			}
			after = read()
		}
		res.Notes = append(res.Notes, "the VM is back in the state it had before mem_diff")
	default:
		return nil, errors.New("give shell (diff around a command) or from (a snapshot; to: another one, default now)")
	}
	for i, r := range o.Regions {
		d := RegionDiff{Label: firstNonEmpty(r.Label, r.Addr), Addr: r.Addr, Len: r.Len}
		if a, err := m.ResolveAddress(vm, r.Addr); err == nil {
			d.Addr = fmt.Sprintf("0x%x", a)
			if before[i] == nil || after[i] == nil {
				d.Error = "unreadable (not mapped in one of the states?)"
			} else {
				d.ChangedBytes, d.Changes, d.Qwords = diffBytes(a, before[i], after[i])
			}
		} else {
			d.Error = err.Error()
		}
		res.Regions = append(res.Regions, d)
	}
	return res, nil
}

// diffBytes compares a and b (read at addr): changed byte runs (runs closer
// than 8 bytes merge) and changed aligned qwords.
func diffBytes(addr uint64, a, b []byte) (int, []MemChange, []QwordChange) {
	n := min(len(a), len(b))
	changed := 0
	var runs []MemChange
	for i := 0; i < n; {
		if a[i] == b[i] {
			i++
			continue
		}
		start, last := i, i
		for j := i; j < n && j-last <= 8; j++ {
			if a[j] != b[j] {
				last = j
				changed++
			}
		}
		end := last + 1
		show := min(end-start, 64)
		if len(runs) < 64 {
			runs = append(runs, MemChange{Offset: start, Addr: fmt.Sprintf("0x%x", addr+uint64(start)), Len: end - start,
				Old: hex.EncodeToString(a[start : start+show]), New: hex.EncodeToString(b[start : start+show])})
		}
		i = end
	}
	var qw []QwordChange
	base := int((8 - addr%8) % 8)
	for i := base; i+8 <= n && len(qw) < 64; i += 8 {
		x, y := binary.LittleEndian.Uint64(a[i:]), binary.LittleEndian.Uint64(b[i:])
		if x != y {
			qw = append(qw, QwordChange{Addr: fmt.Sprintf("0x%x", addr+uint64(i)), Old: fmt.Sprintf("0x%016x", x), New: fmt.Sprintf("0x%016x", y)})
		}
	}
	return changed, runs, qw
}
