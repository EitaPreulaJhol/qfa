package vmm

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// skEntry is the NT function all secure calls go through. Its second
// parameter is the secure service call number.
const skEntry = "nt!VslpEnterIumSecureMode"

// SKTraceOptions configures WinSKTrace.
type SKTraceOptions struct {
	Duration time.Duration // how long to trace (or the Shell's timeout)
	MaxHits  int           // stop counting after this many calls
	// Shell, if set, runs in the guest (cmd.exe /c) while tracing, and the
	// trace ends when it does.
	Shell string
}

// SKCaller is an NT function that made secure calls.
type SKCaller struct {
	Addr     string `json:"addr"`
	Function string `json:"function,omitempty"`
	Count    int    `json:"count"`
}

// SKCallStat counts one secure service.
type SKCallStat struct {
	SSCN    int        `json:"sscn"`
	Count   int        `json:"count"`
	Callers []SKCaller `json:"callers"`
}

// SKTraceResult is returned by WinSKTrace.
type SKTraceResult struct {
	Hits         int          `json:"hits"`
	LimitReached bool         `json:"limit_reached,omitempty"`
	DurationS    float64      `json:"duration_s"`
	Calls        []SKCallStat `json:"calls"`
	ShellOutput  string       `json:"shell_output,omitempty"`
	Artifacts    []Artifact   `json:"artifacts,omitempty"` // every call, in order
	Message      string       `json:"message,omitempty"`
}

// WinSKTrace counts the secure calls (VTL0 -> VTL1) NT makes for a while:
// per secure service call number (SSCN), with the NT functions that made
// them. It is a dbg_trace of skEntry, whose hits it adds up.
func (m *Manager) WinSKTrace(ctx context.Context, id string, o SKTraceOptions) (*SKTraceResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "windows" {
		return nil, errors.New("not a Windows VM")
	}
	if err := vm.breakpoints(); err != nil {
		return nil, err
	}
	if vm.Debugging() {
		return nil, errors.New("gdb is attached: dbg_detach first (win_sk_trace uses its own gdb session)")
	}
	if kdBroken(vm) {
		return nil, errors.New("kd has the guest stopped: resume it first (kd_command g)")
	}
	if o.Duration <= 0 {
		o.Duration = 30 * time.Second
	}
	if o.MaxHits <= 0 {
		o.MaxHits = 5000
	}
	var res *SKTraceResult
	_, err = m.RunTask(ctx, "win_sk_trace", id, "Trace secure calls", func(ctx context.Context, t *TaskRun) (any, error) {
		r, err := m.trace(ctx, vm, DebugTraceOptions{Points: []TracePoint{{Location: skEntry, Log: []string{"$rdx"}}},
			Stack: 1, Duration: o.Duration, MaxHits: o.MaxHits, Shell: o.Shell}, t)
		if err != nil {
			return nil, err
		}
		res, err = skResult(r)
		return res, err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// skResult adds up a trace of skEntry.
func skResult(r *DebugTraceResult) (*SKTraceResult, error) {
	res := &SKTraceResult{Hits: r.Hits, LimitReached: r.LimitReached, DurationS: r.DurationS, Calls: []SKCallStat{}, Artifacts: r.Artifacts}
	if r.Shell != nil {
		res.ShellOutput = tailStr(r.Shell.Stdout+r.Shell.Stderr, 4096)
	}
	notes := slices.Clone(r.Notes)
	if len(r.Artifacts) > 0 {
		f, err := os.Open(r.Artifacts[0].Path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		skipped := 0
		if res.Calls, skipped, err = secureCalls(f); err != nil {
			return nil, err
		}
		if skipped > 0 {
			notes = append(notes, fmt.Sprintf("%d calls not counted: their SSCN could not be read", skipped))
		}
	} else if r.Hits == 0 {
		notes = append(notes, "no secure calls: is VBS running (win_vbs)?")
	}
	res.Message = strings.Join(notes, "; ")
	return res, nil
}

// secureCalls counts the hits of a trace (JSON lines) per SSCN and caller.
// skipped are those whose SSCN could not be read.
func secureCalls(r io.Reader) (calls []SKCallStat, skipped int, err error) {
	by := map[int]*SKCallStat{}
	for d := json.NewDecoder(bufio.NewReader(r)); ; {
		var h TraceHit
		if err := d.Decode(&h); err == io.EOF {
			break
		} else if err != nil {
			return nil, 0, err
		}
		v, err := strconv.ParseUint(h.Values["$rdx"], 0, 64)
		if err != nil {
			skipped++
			continue
		}
		n := int(uint32(v)) // a 32-bit parameter: the upper half is garbage
		c := by[n]
		if c == nil {
			c = &SKCallStat{SSCN: n, Callers: []SKCaller{}}
			by[n] = c
		}
		c.Count++
		if len(h.Stack) == 0 {
			continue
		}
		f := h.Stack[0]
		i := slices.IndexFunc(c.Callers, func(x SKCaller) bool { return x.Addr == f.Addr })
		if i < 0 {
			i = len(c.Callers)
			c.Callers = append(c.Callers, SKCaller{Addr: f.Addr, Function: f.Func})
		}
		c.Callers[i].Count++
	}
	calls = []SKCallStat{}
	for _, c := range by {
		slices.SortFunc(c.Callers, func(a, b SKCaller) int { return cmp.Or(b.Count-a.Count, strings.Compare(a.Addr, b.Addr)) })
		calls = append(calls, *c)
	}
	slices.SortFunc(calls, func(a, b SKCallStat) int { return cmp.Or(b.Count-a.Count, a.SSCN-b.SSCN) })
	return calls, skipped, nil
}
