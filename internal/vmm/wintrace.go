package vmm

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"qfa/internal/etw"
	"qfa/internal/pdb"
	"qfa/internal/procstack"
)

// win_trace: Event Tracing for Windows around one command. qfa's helper
// records the trace into a file in the guest and sums it up there, since
// traces are large; symbols are added here. The file stays, so that it can be
// looked at again in another way.

// WinTraceOptions configures WinTrace.
type WinTraceOptions struct {
	Shell     string
	Seconds   int      // without a command
	Again     bool     // the last trace again
	Kernel    []string // groups of kernel events
	Providers []string // NAME[:LEVEL[:KEYWORDS]]
	Stacks    bool

	All    bool
	PIDs   []int
	Names  []string
	Match  string
	Failed bool
	Skip   int

	KeepETL  bool
	Note     string
	MaxBytes int
	MaxMB    int
	Timeout  time.Duration
}

// WinTraceRow sums up events of one kind.
type WinTraceRow struct {
	Name    string  `json:"name"`
	Count   int64   `json:"count"`
	Failed  int64   `json:"failed,omitempty"`
	TotalUS float64 `json:"total_us,omitempty"`
	MaxUS   float64 `json:"max_us,omitempty"`
	Bytes   int64   `json:"bytes,omitempty"`
}

// WinTraceStack is where events of one kind came from.
type WinTraceStack struct {
	Name    string   `json:"name"`
	Count   int64    `json:"count"`
	TotalUS float64  `json:"total_us,omitempty"`
	Stack   []string `json:"stack"` // innermost first
}

// WinTraceResult is a trace, summed up.
type WinTraceResult struct {
	Events    int64           `json:"events"`
	Summary   []WinTraceRow   `json:"summary"`
	More      int             `json:"more_kinds,omitempty"` // of events, not in summary
	Stacks    []WinTraceStack `json:"stacks,omitempty"`
	PoolLeft  []etw.PoolTag   `json:"pool_left,omitempty"`
	Outside   []etw.Outside   `json:"other_processes,omitempty"`
	Trace     string          `json:"trace"`
	Truncated bool            `json:"trace_truncated,omitempty"`
	Next      int             `json:"next_skip,omitempty"`
	Lost      uint32          `json:"lost_events,omitempty"`
	PID       uint32          `json:"pid,omitempty"`
	Exec      *ExecResultLit  `json:"exec,omitempty"`
	Artifact  *Artifact       `json:"artifact,omitempty"`
	Notes     []string        `json:"notes,omitempty"`
}

const (
	winTraceRows   = 60
	winTraceStacks = 15
	winTraceFile   = `C:\qfa\trace.etl`
)

// EventProviders lists a Windows guest's event providers.
func (m *Manager) EventProviders(ctx context.Context, id, pattern string) ([]string, error) {
	vm, err := m.windowsVM(id)
	if err != nil {
		return nil, err
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, err
	}
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	args := []string{"trace", "providers"}
	if pattern != "" {
		args = append(args, pattern)
	}
	r, err := vm.QGA().Exec(ctx, helper, args, nil, 4<<20)
	if err := guestOK(r, err); err != nil {
		return nil, err
	}
	var out []string
	return out, json.Unmarshal([]byte(r.Stdout), &out)
}

func (m *Manager) windowsVM(id string) (*VM, error) {
	vm, err := m.Get(id)
	if err == nil && vm.OS != "windows" {
		err = errors.New("win_trace is for Windows guests; trace_run for Linux")
	}
	return vm, err
}

// WinTrace traces a command in a Windows guest, or its last trace again.
func (m *Manager) WinTrace(ctx context.Context, id string, o WinTraceOptions) (*Task, error) {
	vm, err := m.windowsVM(id)
	if err != nil {
		return nil, err
	}
	spec := &etw.RunSpec{Shell: o.Shell, Seconds: o.Seconds, Kernel: o.Kernel, Stacks: o.Stacks, TimeoutS: int(o.Timeout / time.Second), MaxMB: o.MaxMB}
	switch {
	case o.Again && (o.Shell != "" || o.Seconds > 0 || len(o.Kernel)+len(o.Providers) > 0 || o.Stacks):
		return nil, errors.New("again looks at the last trace: what was recorded cannot change")
	case !o.Again && (o.Shell == "") == (o.Seconds <= 0):
		return nil, errors.New("give shell, the command to trace, or seconds")
	case o.Seconds > 0 && !o.All && len(o.PIDs)+len(o.Names) == 0:
		return nil, errors.New("seconds needs pids, names or all_processes: there is no command whose events to show")
	case strings.ContainsAny(o.Shell, "\r\n\x00"):
		return nil, errors.New("shell is one line")
	}
	if _, err := regexp.Compile(o.Match); err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	for _, p := range o.Providers {
		x, err := etw.ParseProvider(p)
		if err != nil {
			return nil, err
		}
		spec.Providers = append(spec.Providers, x)
	}
	if !o.Again && len(o.Kernel)+len(o.Providers) == 0 {
		spec.Kernel = etw.DefaultGroups
	}
	for _, g := range spec.Kernel {
		if _, err := etw.FindGroup(g); err != nil {
			return nil, err
		}
	}
	title := "Trace " + o.Shell
	if o.Shell == "" {
		title = "Trace the guest"
	}
	return m.StartTask(ctx, "win_trace", id, title, func(ctx context.Context, t *TaskRun) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, o.Timeout+30*time.Minute)
		defer cancel()
		return m.winTrace(ctx, vm, spec, o, t)
	}), nil
}

// traceHelper has the helper do something with a spec.
func (m *Manager) traceHelper(ctx context.Context, vm *VM, t *TaskRun, helper, what string, spec, res any) error {
	in, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	pid, err := vm.QGA().Start(ctx, helper, []string{"trace", what}, in)
	if err != nil {
		return err
	}
	r, err := m.followExec(ctx, vm, pid, 12<<20, t)
	if err == nil && !r.Exited {
		err = cmpErr(ctx.Err(), errors.New("it timed out"))
	}
	if err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		m.killExec(cctx, vm, pid)
		_, _ = vm.QGA().Exec(cctx, helper, []string{"trace", "stop", `C:\qfa`}, nil, 4096)
		return err
	}
	if err := guestOK(r, nil); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(r.Stdout), res); err != nil {
		return fmt.Errorf("the helper's answer: %w (%d bytes)", err, len(r.Stdout))
	}
	return nil
}

func (m *Manager) winTrace(ctx context.Context, vm *VM, spec *etw.RunSpec, o WinTraceOptions, t *TaskRun) (*WinTraceResult, error) {
	if !vm.traceMu.TryLock() { // there is one session, and one file
		return nil, errors.New("another win_trace of this VM is running")
	}
	defer vm.traceMu.Unlock()
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	spec.File = winTraceFile
	report := &etw.ReportSpec{File: spec.File, All: o.All, Names: o.Names, Match: o.Match, Failed: o.Failed, Skip: o.Skip, MaxBytes: o.MaxBytes, Top: winTraceStacks}
	for _, p := range o.PIDs {
		report.PIDs = append(report.PIDs, uint32(p))
	}
	var run etw.Run
	var notes []string
	if o.Again {
		r, err := vm.QGA().Exec(ctx, `C:\Windows\System32\cmd.exe`, []string{"/c", "type", spec.File + ".json"}, nil, 1<<20)
		if err := guestOK(r, err); err != nil {
			return nil, errors.New("this VM has no trace to look at again")
		}
		var saved struct{ Run *etw.Run }
		saved.Run = &run
		if err := json.Unmarshal([]byte(r.Stdout), &saved); err != nil {
			return nil, fmt.Errorf("the last trace: %w", err)
		}
	} else if err := m.traceHelper(ctx, vm, t, helper, "run", spec, &run); err != nil {
		return nil, err
	}
	report.Syscalls, notes = m.syscallNames(ctx, vm, run.Modules)
	var rep etw.Report
	if err := m.traceHelper(ctx, vm, t, helper, "report", report, &rep); err != nil {
		return nil, err
	}
	rep.Notes = append(rep.Notes, notes...)
	m.nameTrace(ctx, vm, &rep)
	res := traceResult(&rep, o)
	if o.KeepETL {
		a := Artifact{Kind: "trace", Name: "trace.etl", Source: cmp.Or(o.Shell, "the last trace"), Note: o.Note}
		if res.Artifact, err = m.pullFile(ctx, vm, spec.File, a, PullOptions{MaxBytes: pullDefaultMax}, t.SetProgress); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// syscallNames has the names of the system calls by address.
func (m *Manager) syscallNames(ctx context.Context, vm *VM, mods []procstack.Module) (map[string]string, []string) {
	out := map[string]string{}
	var notes []string
	for _, x := range mods {
		f, done, err := (*pdb.File)(nil), func() {}, errors.New("it names no PDB")
		if x.PDB != "" && m.cfg.SymCache != nil {
			f, done, err = m.openPDB(ctx, x.PDB)
		}
		if err != nil {
			notes = append(notes, fmt.Sprintf("system calls of %s have no names: %v", x.Path, err))
			continue
		}
		for _, s := range f.Symbols() {
			if etw.SyscallNames(s.Name) {
				out[fmt.Sprintf("%x", x.Base+uint64(s.RVA))] = s.Name
			}
		}
		done()
	}
	return out, notes
}

// nameTrace names the frames of a report from the PDBs.
func (m *Manager) nameTrace(ctx context.Context, vm *VM, rep *etw.Report) {
	// Most routines come up many times.
	at := map[procstack.Frame]*procstack.Frame{}
	var all []*procstack.Frame
	each := func(fn func(f *procstack.Frame)) {
		for i := range rep.Rows {
			fn(rep.Rows[i].Frame)
		}
		for i := range rep.Lines {
			fn(rep.Lines[i].Frame)
		}
		for i := range rep.Stacks {
			for j := range rep.Stacks[i].Frames {
				fn(&rep.Stacks[i].Frames[j])
			}
		}
	}
	each(func(f *procstack.Frame) {
		if f != nil && at[*f] == nil {
			x := *f
			at[*f] = &x
			all = append(all, &x)
		}
	})
	m.nameModuleFrames(ctx, vm, rep.Modules, all, &rep.Notes)
	each(func(f *procstack.Frame) {
		if f != nil {
			*f = *at[*f]
		}
	})
}

// traceResult puts a named report into words.
func traceResult(rep *etw.Report, o WinTraceOptions) *WinTraceResult {
	res := &WinTraceResult{Events: rep.Events, Summary: []WinTraceRow{}, PoolLeft: rep.Pool, Outside: rep.Outside, Lost: rep.Run.Lost, PID: rep.Run.PID, Notes: append(rep.Run.Notes, rep.Notes...)}
	index := map[string]int{}
	for _, r := range rep.Rows {
		name := r.Name
		if r.Frame != nil {
			f := *r.Frame // the function, wherever in it
			if f.Func != "" {
				f.Offset, f.Line = "", ""
			}
			name += " " + frameText(f)
		}
		i, ok := index[name]
		if !ok {
			i = len(res.Summary)
			index[name] = i
			res.Summary = append(res.Summary, WinTraceRow{Name: name})
		}
		s := &res.Summary[i]
		s.Count, s.Failed, s.TotalUS, s.MaxUS, s.Bytes = s.Count+r.Count, s.Failed+r.Failed, s.TotalUS+r.TotalUS, max(s.MaxUS, r.MaxUS), s.Bytes+r.Bytes
	}
	slices.SortStableFunc(res.Summary, func(a, b WinTraceRow) int { return cmp.Compare(b.Count, a.Count) })
	for i := range res.Summary {
		s := &res.Summary[i]
		s.TotalUS, s.MaxUS = round1(s.TotalUS), round1(s.MaxUS)
	}
	if n := len(res.Summary); n > winTraceRows {
		res.Summary, res.More = res.Summary[:winTraceRows], n-winTraceRows
	}
	res.More += rep.Other
	for _, s := range rep.Stacks {
		x := WinTraceStack{Name: s.Name, Count: s.Count, TotalUS: round1(s.TotalUS), Stack: []string{}}
		for _, f := range s.Frames {
			x.Stack = append(x.Stack, frameText(f))
		}
		res.Stacks = append(res.Stacks, x)
	}
	var sb strings.Builder
	lines := 0
	for _, l := range rep.Lines {
		text := l.Text
		if l.Frame != nil {
			f := *l.Frame
			if f.Func != "" && f.Offset == "+0x0" {
				f.Offset = ""
			}
			text += " " + frameText(f)
		}
		if sb.Len()+len(text) >= o.MaxBytes && lines > 0 {
			break
		}
		sb.WriteString(text + "\n")
		lines++
	}
	res.Trace = sb.String()
	if int64(o.Skip+lines) < rep.Matched {
		res.Truncated, res.Next = true, o.Skip+lines
	}
	if x := rep.Run; x.PID != 0 {
		res.Exec = &ExecResultLit{ExitCode: x.ExitCode, Stdout: x.Stdout, Stderr: x.Stderr, TimedOut: x.TimedOut}
	}
	if rep.Run.Full {
		res.Notes = append(res.Notes, "the trace reached max_mb: what came later is missing; raise it, or record fewer kinds of events")
	}
	if rep.Run.Lost > 0 {
		res.Notes = append(res.Notes, "events were lost: record fewer kinds of events")
	}
	if res.Events == 0 {
		n := "no such event"
		if !o.All {
			n += " in the command's processes; again=true with all_processes, pids or names looks at others"
		}
		res.Notes = append(res.Notes, n)
	}
	return res
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
