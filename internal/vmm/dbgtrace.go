package vmm

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"qfa/internal/events"
	"qfa/internal/gdbmi"
	"qfa/internal/qga"
)

// dbg_trace: breakpoints that log and go on by themselves. gdb stops the
// guest at each hit, qfa reads what was asked for and resumes it. It is
// driven over gdb's MI, not by a Python script in gdb: some builds of gdb
// (MacPorts') have no Python.

// TracePoint is a place to trace.
type TracePoint struct {
	Location string     // symbol, file:line, mod!symbol (Windows) or 0xADDR
	Cond     string     // gdb expression; hits where it is 0 do not count
	Log      []string   // gdb expressions; none and no Memory: the argument registers
	Memory   []TraceMem // memory to read
}

// TraceMem is guest memory to log at a hit.
type TraceMem struct {
	Addr string `json:"addr" jsonschema:"address: a gdb expression, e.g. $rdi, $rsp+0x28 or *(unsigned long*)($rcx+8)"`
	Len  int    `json:"len,omitempty" jsonschema:"bytes (default 64, max 4096)"`
	As   string `json:"as,omitempty" jsonschema:"hex (default), str (up to the first NUL) or wstr (UTF-16)"`
}

// DebugTraceOptions configures Trace.
type DebugTraceOptions struct {
	AttachOptions
	Points   []TracePoint
	Stack    int // frames per hit
	Duration time.Duration
	MaxHits  int
	Shell    string // runs in the guest while tracing; the trace ends with it
	Records  int    // hits returned with the result
	Note     string

	noSymbols bool // gdb cannot read the kernel build's
}

// TraceHit is one hit, a line of the trace.
type TraceHit struct {
	Time   float64           `json:"t"` // seconds since the trace began
	Point  string            `json:"point"`
	CPU    string            `json:"cpu,omitempty"`
	Values map[string]string `json:"values,omitempty"`
	Stack  []Frame           `json:"stack,omitempty"`
}

// TraceCount counts the hits of a point, or those from a caller.
type TraceCount struct {
	Name    string       `json:"name"`
	Addr    string       `json:"addr,omitempty"`
	Hits    int          `json:"hits"`
	Callers []TraceCount `json:"callers,omitempty"`
}

// DebugTraceResult is the result of a trace task.
type DebugTraceResult struct {
	Hits         int             `json:"hits"`
	LimitReached bool            `json:"limit_reached,omitempty"`
	DurationS    float64         `json:"duration_s"`
	Points       []TraceCount    `json:"points"`
	Records      []TraceHit      `json:"records"` // the first ones; all are in the artifact
	Shell        *qga.ExecResult `json:"shell,omitempty"`
	Artifacts    []Artifact      `json:"artifacts,omitempty"`
	Notes        []string        `json:"notes,omitempty"`
}

const (
	traceMaxPoints = 16
	traceHWPoints  = 4 // x86 has four debug registers
	traceCallers   = 10
)

var traceRegRe = regexp.MustCompile(`^\$(r[a-z0-9]+|e[a-d]x|e[sd]i|cr[0-8]|[fg]s_base|k_gs_base)$`)

// DebugTrace runs a trace as a task with a DebugTraceResult.
func (m *Manager) DebugTrace(ctx context.Context, id string, o DebugTraceOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if err := vm.breakpoints(); err != nil {
		return nil, err
	}
	if vm.Debugging() {
		return nil, errors.New("gdb is attached: dbg_detach first (dbg_trace uses its own gdb session)")
	}
	if len(o.Points) == 0 || len(o.Points) > traceMaxPoints {
		return nil, fmt.Errorf("points: give 1 to %d", traceMaxPoints)
	}
	if len(o.Points) > traceHWPoints && vm.OS == "windows" && vm.Accel != "tcg" {
		return nil, fmt.Errorf("at most %d points on Windows: more need software breakpoints, which change kernel code under PatchGuard", traceHWPoints)
	}
	for i := range o.Points {
		p := &o.Points[i]
		if p.Location = strings.TrimSpace(p.Location); p.Location == "" {
			return nil, errors.New("a point has no location")
		}
		if slices.ContainsFunc(o.Points[:i], func(x TracePoint) bool { return x.Location == p.Location }) {
			return nil, fmt.Errorf("%s is there twice", p.Location)
		}
		if len(p.Log)+len(p.Memory) > 32 {
			return nil, errors.New("at most 32 values per point")
		}
		for _, x := range append([]string{p.Location, p.Cond}, p.Log...) {
			if strings.ContainsAny(x, "\r\n") {
				return nil, errors.New("locations and expressions are one line each")
			}
		}
		for j := range p.Memory {
			r := &p.Memory[j]
			if r.Len == 0 {
				r.Len = 64
			}
			if r.Len < 1 || r.Len > 4096 || r.Addr == "" || strings.ContainsAny(r.Addr, "\r\n") || !slices.Contains([]string{"", "hex", "str", "wstr"}, r.As) {
				return nil, errors.New("memory: addr, len 1 to 4096, as hex, str or wstr")
			}
		}
		if len(p.Log)+len(p.Memory) == 0 {
			p.Log = []string{"$rdi", "$rsi", "$rdx", "$rcx", "$r8", "$r9"}
			if vm.OS == "windows" {
				p.Log = []string{"$rcx", "$rdx", "$r8", "$r9"}
			}
		}
	}
	title := o.Points[0].Location
	if n := len(o.Points); n > 1 {
		title += fmt.Sprintf(" and %d more", n-1)
	}
	return m.StartTask(ctx, "dbg_trace", id, "Trace "+title, func(ctx context.Context, t *TaskRun) (any, error) {
		return m.trace(ctx, vm, o, t)
	}), nil
}

func (m *Manager) trace(ctx context.Context, vm *VM, o DebugTraceOptions, t *TaskRun) (*DebugTraceResult, error) {
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	var st struct {
		Running bool `json:"running"`
	}
	if err := q.Execute(ctx, "query-status", nil, &st); err != nil {
		return nil, err
	}
	if !st.Running {
		return nil, errors.New("the VM is paused: dbg_trace needs it running")
	}
	res := &DebugTraceResult{Points: []TraceCount{}, Records: []TraceHit{}}

	// Without vmlinux gdb knows no names: resolve them before it halts the
	// guest, whose agent has to answer.
	names := &guestNames{m: m, vm: vm}
	symbols, inKernel := false, func(string) bool { return true }
	if !o.noSymbols {
		k, err := m.kernelFor(ctx, vm, o.KernelBuild, true)
		if err != nil && (o.KernelBuild != "" || vm.Kernel != "") {
			return nil, err
		}
		if symbols = err == nil; symbols && k.Distro {
			// Its modules' names are only in the guest.
			s := &symbolizer{m: m, kernel: k.ID}
			s.loadSysmap()
			inKernel = func(name string) bool { _, ok := s.sysmap[name]; return ok || !symbolRe.MatchString(name) }
		}
	}
	where := make([]string, len(o.Points))
	for i, p := range o.Points {
		addr := strings.TrimPrefix(p.Location, "*")
		switch {
		case strings.HasPrefix(addr, "0x") && hexAddrRe.MatchString(addr):
			where[i] = "*" + addr
		case symbols && inKernel(p.Location):
			where[i] = p.Location
		default:
			va, err := names.addr(ctx, p.Location)
			if err != nil {
				return nil, err
			}
			where[i] = fmt.Sprintf("*0x%x", va)
		}
	}

	o.quiet = true // no event per hit
	if _, err := m.DebugAttach(ctx, vm.ID, o.AttachOptions); err != nil {
		return nil, fmt.Errorf("attach gdb: %w", err)
	}
	attached := true
	detach := func() {
		if attached {
			attached = false
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_ = m.DebugDetach(dctx, vm.ID)
		}
	}
	defer detach()
	dbg, err := vm.debugger()
	if err != nil {
		return nil, err
	}
	if symbols && dbg.Symbols == "" {
		detach()
		o.noSymbols = true
		t.Logf("gdb cannot read the kernel build's vmlinux: names come from the guest")
		return m.trace(ctx, vm, o, t)
	}
	points := map[string]int{} // gdb's breakpoint number -> point
	for i, p := range o.Points {
		b, err := m.DebugBreak(ctx, vm.ID, where[i], len(o.Points) <= traceHWPoints, false, p.Cond)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.Location, err)
		}
		points[b.Number] = i
		c := TraceCount{Name: p.Location, Addr: b.Addr}
		if b.Pending != "" {
			c.Addr = ""
			res.Notes = append(res.Notes, p.Location+" is not known yet: traced once a module that has it loads")
		}
		res.Points = append(res.Points, c)
	}
	raw := filepath.Join(vm.RunDir(), "trace-"+t.ID+".jsonl")
	f, err := os.OpenFile(raw, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer os.Remove(raw)
	defer f.Close()
	w := bufio.NewWriter(f)

	start := time.Now()
	seq := vm.Events.Last()
	if _, err := m.DebugContinue(ctx, vm.ID, 0); err != nil {
		return nil, err
	}
	t.Logf("tracing %d points", len(o.Points))
	tctx, stop := context.WithTimeout(ctx, o.Duration)
	defer stop()
	crashed := false
	watch := make(chan struct{})
	go func() {
		defer close(watch)
		if vm.Events.Wait(tctx, seq, []string{events.ClassCrash}) != nil {
			crashed = true
			stop()
		}
	}()
	type shellEnd struct {
		r   *qga.ExecResult
		err error
	}
	var shell chan shellEnd
	if o.Shell != "" {
		shell = make(chan shellEnd, 1)
		go func() {
			r, err := m.traceShell(ctx, tctx, vm, o.Shell, t)
			shell <- shellEnd{r, err}
			stop()
		}()
	}

	other := 0
	err = func() error {
		for {
			stopped, err := dbg.s.WaitStopped(tctx)
			if tctx.Err() != nil {
				return nil
			}
			if err != nil {
				return err
			}
			info := stopFrom(stopped)
			i, ours := points[info.Bkpt]
			if ours {
				h, err := m.traceHit(tctx, vm, dbg, o, i, symbols)
				if tctx.Err() != nil {
					return nil
				}
				if err != nil {
					return err
				}
				h.Time, h.CPU = float64(time.Since(start).Microseconds())/1e6, info.ThreadID
				line, err := json.Marshal(h)
				if err != nil {
					return err
				}
				if _, err := w.Write(append(line, '\n')); err != nil {
					return err
				}
				res.Hits++
				res.Points[i].Hits++
				if res.Hits >= o.MaxHits {
					res.LimitReached = true
					return nil
				}
				t.SetProgress(max(float64(res.Hits)/float64(o.MaxHits), time.Since(start).Seconds()/o.Duration.Seconds()) * 0.9)
			} else if other++; other > 100 {
				return fmt.Errorf("the guest keeps stopping: %s %s", info.Reason, info.Signal)
			}
			if _, _, err := dbg.s.Exec(tctx, "-exec-continue"); err != nil && tctx.Err() == nil {
				return err
			}
		}
	}()
	res.DurationS = time.Since(start).Seconds()
	// Detached, the guest runs at full speed: a command cut short by the
	// hit limit gets to finish.
	detach()
	if res.LimitReached && shell != nil {
		t.Logf("hit limit reached; waiting for the command")
	} else {
		stop()
	}
	if shell != nil {
		e := <-shell
		res.Shell = e.r
		if e.err != nil {
			res.Notes = append(res.Notes, "the command: "+e.err.Error())
		}
	}
	stop()
	<-watch
	if crashed {
		res.Notes = append(res.Notes, "the guest crashed while traced (crash_report)")
	}
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	t.Logf("%d hits in %.1f s", res.Hits, res.DurationS)
	if res.Hits == 0 {
		return res, nil
	}
	return res, m.finishTrace(ctx, vm, o, raw, names, symbols, res)
}

// traceShell runs the trace's command: until it ends or tctx does.
func (m *Manager) traceShell(ctx, tctx context.Context, vm *VM, cmd string, t *TaskRun) (*qga.ExecResult, error) {
	path, args := "/bin/sh", []string{"-c", ownGroup, "sh", "/bin/sh", "-c", cmd}
	if vm.OS == "windows" {
		path, args = `C:\Windows\System32\cmd.exe`, []string{"/c", cmd}
	}
	pid, err := vm.QGA().Start(tctx, path, args, nil)
	if err != nil {
		return nil, err
	}
	r, err := m.followExec(tctx, vm, pid, 16<<10, t)
	if err == nil && !r.Exited {
		// The trace detaches gdb meanwhile, and the agent answers again.
		kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		r.TimedOut = true
		m.killExec(kctx, vm, pid)
	}
	return r, err
}

// traceHit reads what point i wants of a stopped guest. What cannot be
// read says so in its place.
func (m *Manager) traceHit(ctx context.Context, vm *VM, dbg *Debugger, o DebugTraceOptions, i int, symbols bool) (*TraceHit, error) {
	p := o.Points[i]
	h := &TraceHit{Point: p.Location, Values: map[string]string{}}
	var ge *gdbmi.Error
	for _, x := range p.Log {
		rec, _, err := dbg.s.Exec(ctx, "-data-evaluate-expression "+gdbmi.Quote(x))
		if errors.As(err, &ge) {
			h.Values[x] = "error: " + ge.Msg
			continue
		} else if err != nil {
			return nil, err
		}
		v, _ := rec.Data["value"].(string)
		if traceRegRe.MatchString(x) {
			v = hexValue(v)
		}
		h.Values[x] = v
	}
	for _, r := range p.Memory {
		b, err := readTarget(ctx, dbg, r.Addr, r.Len)
		if errors.As(err, &ge) {
			h.Values["["+r.Addr+"]"] = "error: " + ge.Msg
			continue
		} else if err != nil {
			return nil, err
		}
		h.Values["["+r.Addr+"]"] = showMemory(b, r.As)
	}
	switch {
	case o.Stack <= 0:
	case symbols:
		fr, err := m.DebugFrames(ctx, vm.ID, o.Stack+1)
		if err != nil && !errors.As(err, &ge) {
			return nil, err
		}
		h.Stack = fr
	default:
		// gdb cannot unwind without symbols, but at a function's first
		// instruction the return address is on top of the stack.
		if b, err := readTarget(ctx, dbg, "$rsp", 8); err == nil && len(b) == 8 {
			h.Stack = []Frame{{Level: "1", Addr: fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(b))}}
		} else if err != nil && !errors.As(err, &ge) {
			return nil, err
		}
	}
	return h, nil
}

func readTarget(ctx context.Context, dbg *Debugger, addr string, n int) ([]byte, error) {
	rec, _, err := dbg.s.Exec(ctx, fmt.Sprintf("-data-read-memory-bytes %s %d", gdbmi.Quote(addr), n))
	if err != nil {
		return nil, err
	}
	list, _ := rec.Data["memory"].([]any)
	if len(list) == 0 {
		return nil, &gdbmi.Error{Msg: "no memory there"}
	}
	b, _ := list[0].(map[string]any)
	s, _ := b["contents"].(string)
	return hex.DecodeString(s)
}

// hexValue turns gdb's decimal register values into hex.
func hexValue(v string) string {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return fmt.Sprintf("0x%x", uint64(n))
	}
	if n, err := strconv.ParseUint(v, 10, 64); err == nil {
		return fmt.Sprintf("0x%x", n)
	}
	return v
}

func showMemory(b []byte, as string) string {
	switch as {
	case "str":
		b, _, _ = bytes.Cut(b, []byte{0})
		return strings.ToValidUTF8(string(b), "\ufffd")
	case "wstr":
		var u []uint16
		for ; len(b) >= 2 && (b[0] != 0 || b[1] != 0); b = b[2:] {
			u = append(u, binary.LittleEndian.Uint16(b))
		}
		return string(utf16.Decode(u))
	}
	return hex.EncodeToString(b)
}

// finishTrace names the callers and stores the trace.
func (m *Manager) finishTrace(ctx context.Context, vm *VM, o DebugTraceOptions, raw string, names *guestNames, symbols bool, res *DebugTraceResult) error {
	each := func(fn func(h *TraceHit) error) error {
		f, err := os.Open(raw)
		if err != nil {
			return err
		}
		defer f.Close()
		for d := json.NewDecoder(bufio.NewReader(f)); d.More(); {
			h := &TraceHit{}
			if err := d.Decode(h); err != nil {
				return err
			}
			if err := fn(h); err != nil {
				return err
			}
		}
		return nil
	}
	caller := func(h *TraceHit) *Frame {
		for i := range h.Stack {
			if h.Stack[i].Level != "0" {
				return &h.Stack[i]
			}
		}
		return nil
	}
	index := map[string]int{}
	for i := range res.Points {
		index[res.Points[i].Name] = i
	}
	counts := make([]map[string]*TraceCount, len(res.Points))
	addrs := map[string]string{}
	if err := each(func(h *TraceHit) error {
		c := caller(h)
		if c == nil {
			return nil
		}
		i := index[h.Point]
		if counts[i] == nil {
			counts[i] = map[string]*TraceCount{}
		}
		if counts[i][c.Addr] == nil {
			counts[i][c.Addr] = &TraceCount{Name: c.Func, Addr: c.Addr}
		}
		counts[i][c.Addr].Hits++
		addrs[c.Addr] = c.Func
		return nil
	}); err != nil {
		return err
	}
	unnamed := map[string]string{} // with symbols: modules'
	for a, n := range addrs {
		if !symbols || n == "" || n == "??" {
			unnamed[a] = ""
		}
	}
	if len(unnamed) > 0 {
		if err := names.resolve(ctx, unnamed); err != nil {
			res.Notes = append(res.Notes, "callers not named: "+err.Error())
		} else {
			maps.Copy(addrs, unnamed)
		}
	}
	for i, c := range counts {
		for _, n := range c {
			n.Name = addrs[n.Addr]
			res.Points[i].Callers = append(res.Points[i].Callers, *n)
		}
		l := res.Points[i].Callers
		slices.SortFunc(l, func(a, b TraceCount) int { return cmp.Or(b.Hits-a.Hits, strings.Compare(a.Addr, b.Addr)) })
		res.Points[i].Callers = l[:min(len(l), traceCallers)]
	}
	a, err := m.collect(vm, Artifact{Kind: "trace", Name: "trace.jsonl", Source: fmt.Sprintf("dbg_trace: %d hits", res.Hits), Note: o.Note}, func(file string, a *Artifact) error {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		w := newHashWriter(f)
		enc := json.NewEncoder(w)
		if err := each(func(h *TraceHit) error {
			if c := caller(h); c != nil && c.Func == "" {
				c.Func = addrs[c.Addr]
			}
			if len(res.Records) < o.Records {
				res.Records = append(res.Records, *h)
			}
			return enc.Encode(h)
		}); err != nil {
			return err
		}
		a.SHA256 = w.sum()
		return f.Close()
	})
	if err != nil {
		return err
	}
	res.Artifacts = []Artifact{*a}
	return nil
}

// symbolRe matches a plain name, which file:line and name+offset are not.
var symbolRe = regexp.MustCompile(`^[A-Za-z_][\w.]*$`)

// guestNames resolves kernel symbols of a guest gdb has no symbols for:
// with /proc/kallsyms on Linux, the modules' PDBs on Windows.
type guestNames struct {
	m    *Manager
	vm   *VM
	syms []kallsym // by address
}

type kallsym struct {
	addr uint64
	name string // with " [module]"
}

func (g *guestNames) load(ctx context.Context) error {
	if g.syms != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	b, _, err := g.vm.QGA().ReadFile(ctx, "/proc/kallsyms", 0, 64<<20)
	if err != nil {
		return fmt.Errorf("without a kernel build's symbols, names come from the guest's /proc/kallsyms: %w", err)
	}
	if g.syms = parseKallsyms(b); len(g.syms) == 0 {
		return errors.New("the guest hides /proc/kallsyms (kernel.kptr_restrict=2)")
	}
	return nil
}

// parseKallsyms reads "ffffffff81000000 T name\t[module]" lines, sorted by
// address, without the absolute and hidden (0) ones.
func parseKallsyms(b []byte) []kallsym {
	out := []kallsym{}
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		a, err := strconv.ParseUint(f[0], 16, 64)
		if err != nil || a < 1<<63 {
			continue
		}
		out = append(out, kallsym{a, strings.Join(f[2:], " ")})
	}
	slices.SortStableFunc(out, func(a, b kallsym) int { return cmp.Compare(a.addr, b.addr) })
	return out
}

// addr finds a symbol's address.
func (g *guestNames) addr(ctx context.Context, name string) (uint64, error) {
	if g.vm.OS == "windows" {
		mod, sym, ok := strings.Cut(name, "!")
		if !ok {
			mod, sym = "nt", name
		}
		if mod != "nt" && !strings.Contains(mod, ".") {
			mod += ".sys"
		}
		r, err := g.m.SymLookup(ctx, SymLookupOptions{VM: g.vm.ID, Module: mod, Queries: []string{sym}, Limit: 2})
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		if x := r.Matches; len(x) != 1 || x[0].Error != "" || x[0].VA == "" {
			return 0, fmt.Errorf("%s: not one symbol of a loaded kernel module (sym_lookup): give its address", name)
		}
		return strconv.ParseUint(strings.TrimPrefix(r.Matches[0].VA, "0x"), 16, 64)
	}
	if err := g.load(ctx); err != nil {
		return 0, err
	}
	var found []uint64
	for _, s := range g.syms {
		if n, _, _ := strings.Cut(s.name, " "); n == name && !slices.Contains(found, s.addr) {
			found = append(found, s.addr)
		}
	}
	switch len(found) {
	case 0:
		return 0, fmt.Errorf("%s is not in the guest's /proc/kallsyms (inlined, or a module not loaded)", name)
	case 1:
		return found[0], nil
	}
	return 0, fmt.Errorf("%s: %d functions have that name; give an address, e.g. 0x%x", name, len(found), found[0])
}

// resolve names the addresses that are addrs' keys.
func (g *guestNames) resolve(ctx context.Context, addrs map[string]string) error {
	if g.vm.OS == "windows" {
		return g.resolveWindows(ctx, addrs)
	}
	if err := g.load(ctx); err != nil {
		return err
	}
	for a := range addrs {
		v, err := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 64)
		if err != nil {
			continue
		}
		addrs[a] = kallsymAt(g.syms, v)
	}
	return nil
}

func kallsymAt(syms []kallsym, v uint64) string {
	i, exact := slices.BinarySearchFunc(syms, v, func(s kallsym, v uint64) int { return cmp.Compare(s.addr, v) })
	if !exact {
		i--
	}
	if i < 0 || v-syms[i].addr > 1<<20 {
		return "" // past the last function of its area
	}
	name, mod, _ := strings.Cut(syms[i].name, " ")
	name = fmt.Sprintf("%s+0x%x", name, v-syms[i].addr)
	if mod != "" {
		name += " " + mod
	}
	return name
}

func (g *guestNames) resolveWindows(ctx context.Context, addrs map[string]string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	helper, err := pushWinHelper(ctx, g.vm.QGA())
	if err != nil {
		return err
	}
	r, err := g.vm.QGA().Exec(ctx, helper, []string{"modules"}, nil, 1<<20)
	if err := guestOK(r, err); err != nil {
		return err
	}
	by := map[string][]string{} // module -> addresses
	for a := range addrs {
		v, err := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 64)
		if err != nil {
			continue
		}
		if mod := moduleOf(r.Stdout, v); mod != "" && len(by[mod]) < 256 {
			by[mod] = append(by[mod], a)
		}
	}
	var failed error
	for mod, list := range by {
		r, err := g.m.SymLookup(ctx, SymLookupOptions{VM: g.vm.ID, Module: mod, Queries: list})
		if err != nil {
			failed = err
			continue
		}
		short := strings.TrimSuffix(mod, ".sys")
		if mod == "ntoskrnl.exe" {
			short = "nt"
		}
		for _, x := range r.Matches {
			if x.Name != "" {
				off := x.Offset
				if off == "" {
					off = "0x0"
				}
				addrs[x.Query] = short + "!" + x.Name + "+" + off
			}
		}
	}
	return failed
}

// moduleOf is the file name of the module that has address v, by the
// helper's list (which has no sizes: the nearest base below, within 64 MiB).
func moduleOf(list string, v uint64) string {
	var best uint64
	name := ""
	for l := range strings.Lines(list) {
		b, p, ok := strings.Cut(strings.TrimSpace(l), "\t")
		a, err := strconv.ParseUint(b, 16, 64)
		if !ok || err != nil || a == 0 || a > v || v-a > 64<<20 || a < best {
			continue
		}
		best, name = a, strings.ToLower(p[strings.LastIndexAny(p, `\/`)+1:])
	}
	return name
}
