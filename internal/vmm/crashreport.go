package vmm

// crash_report: turns a crash event into what an agent (or a human) needs
// to act on it: the report text, a stable title/signature to tell crashes
// apart, and the stack resolved to source lines.
//
// Linux: the report is read from the serial console at the event's cursor;
// each "func+0xoff/0xlen [module]" frame is resolved with addr2line against
// the kernel build's vmlinux or the module build's .ko. Windows: the
// bugcheck code and parameters come from the event (pvpanic/Hyper-V crash
// MSRs or kd); when a kd session is open, !analyze -v adds the failure
// bucket and the stack.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"qfa/internal/events"
	"qfa/internal/serial"
)

// CrashReportOptions selects the crash and the symbols.
type CrashReportOptions struct {
	Seq          int64    // crash event; 0 = the first of the latest crash burst
	ModuleBuilds []string // module builds with the .ko files; default: all built for the VM's kernel
	MaxBytes     int      // cap on the report text
}

// CrashFrame is one stack frame, resolved when symbols allow.
type CrashFrame struct {
	Function   string   `json:"function"`
	Offset     string   `json:"offset,omitempty"` // +0x15/0xd1
	Module     string   `json:"module,omitempty"`
	Unreliable bool     `json:"unreliable,omitempty"` // "?" frames: stale stack data
	Location   string   `json:"location,omitempty"`   // file:line
	Inlined    []string `json:"inlined_by,omitempty"` // callers it was inlined into: "func at file:line"
}

// CrashReport is a decoded crash.
type CrashReport struct {
	Event     events.Event `json:"event"`
	OS        string       `json:"os"`
	Title     string       `json:"title"`
	Signature string       `json:"signature"` // stable across runs: title without addresses
	Culprit   *CrashFrame  `json:"culprit,omitempty"`
	Source    string       `json:"source,omitempty"` // a few lines around the culprit
	Stack     []CrashFrame `json:"stack,omitempty"`
	// Other stacks of the report (KASAN's "Allocated by task", "Freed by
	// task"), by label, unresolved.
	OtherStacks map[string][]CrashFrame `json:"other_stacks,omitempty"`
	Bugcheck    *Bugcheck               `json:"bugcheck,omitempty"`
	Report      string                  `json:"report,omitempty"`
	Truncated   bool                    `json:"report_truncated,omitempty"`
	Seen        *SignatureSeen          `json:"seen,omitempty"`
	Notes       []string                `json:"notes,omitempty"`
}

// Bugcheck is a Windows stop code.
type Bugcheck struct {
	Code       string   `json:"code"`
	Name       string   `json:"name,omitempty"`
	Parameters []string `json:"parameters,omitempty"`
	Bucket     string   `json:"failure_bucket,omitempty"`
	Module     string   `json:"module,omitempty"`
	Symbol     string   `json:"symbol,omitempty"`
	// Description and Args come from the debugger's own documentation of
	// the stop code (!analyze -show CODE P1..P4).
	Description string        `json:"description,omitempty"`
	Args        []BugcheckArg `json:"args,omitempty"`
}

// BugcheckArg is one bugcheck parameter with its documented meaning.
type BugcheckArg struct {
	Value   string `json:"value"`
	Meaning string `json:"meaning"`
	// Decoded is the matching entry when the meaning is a list of values
	// (e.g. 0x109's Arg4: "1: Modification of a function or .pdata").
	Decoded string `json:"decoded,omitempty"`
}

// SignatureSeen counts the crash_reports with a signature since the server
// started, so an agent can tell a new crash from one it already knows.
type SignatureSeen struct {
	Count     int       `json:"count"`
	FirstVM   string    `json:"first_vm"`
	FirstSeen time.Time `json:"first_seen"`
	VMs       []string  `json:"vms"`
}

type sigBook struct {
	mu   sync.Mutex
	seen map[string]*SignatureSeen
	// counted: (vm, event seq) already counted, so asking twice about one
	// crash does not inflate the count.
	counted map[string]bool
}

func (b *sigBook) note(sig, vm string, seq int64) *SignatureSeen {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seen == nil {
		b.seen, b.counted = map[string]*SignatureSeen{}, map[string]bool{}
	}
	s := b.seen[sig]
	if s == nil {
		s = &SignatureSeen{FirstVM: vm, FirstSeen: time.Now().UTC()}
		b.seen[sig] = s
	}
	key := fmt.Sprintf("%s/%d", vm, seq)
	if !b.counted[key] {
		b.counted[key] = true
		s.Count++
		found := false
		for _, v := range s.VMs {
			found = found || v == vm
		}
		if !found && len(s.VMs) < 32 {
			s.VMs = append(s.VMs, vm)
		}
	}
	c := *s
	c.VMs = append([]string(nil), s.VMs...)
	return &c
}

// CrashReport decodes a crash event of VM id.
func (m *Manager) CrashReport(ctx context.Context, id string, o CrashReportOptions) (*CrashReport, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	// Lifecycle and snapshot events end a burst: a restore between two
	// crashes makes them separate crashes.
	ev, err := pickCrash(vm.Events.Since(0, []string{events.ClassCrash, events.ClassLifecycle, events.ClassSnapshot}), o.Seq)
	if err != nil {
		return nil, err
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 16 << 10
	}
	r := &CrashReport{Event: ev, OS: vm.OS}
	if vm.OS == "windows" {
		m.windowsCrash(ctx, vm, ev, r)
	} else {
		if err := m.linuxCrash(ctx, vm, ev, o, r); err != nil {
			return nil, err
		}
	}
	r.Seen = m.sigs.note(r.Signature, vm.ID, ev.Seq)
	return r, nil
}

// pickCrash returns the crash with seq, or the first crash of the latest
// burst: an oops followed by "Kernel panic" (panic_on_oops) is one crash,
// reported where it started.
func pickCrash(evs []events.Event, seq int64) (events.Event, error) {
	if seq > 0 {
		for _, e := range evs {
			if e.Seq == seq {
				if e.Class != events.ClassCrash {
					return e, fmt.Errorf("event %d is a %s event, not a crash", seq, e.Type)
				}
				return e, nil
			}
		}
		return events.Event{}, fmt.Errorf("no event %d (the log keeps the latest events only)", seq)
	}
	last := -1
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Class == events.ClassCrash {
			last = i
			break
		}
	}
	if last < 0 {
		return events.Event{}, errors.New("no crash event for this VM (events_wait types [\"crash\"] waits for one)")
	}
	first := last
	for i := last - 1; i >= 0; i-- {
		e := evs[i]
		if e.Class != events.ClassCrash || evs[first].Time.Sub(e.Time) > 10*time.Second {
			break
		}
		// A crash that only follows the report up (the panic after an oops,
		// pvpanic's guest_panicked) belongs to it.
		first = i
	}
	return evs[first], nil
}

// ------------------------------------------------------------------ Linux

var (
	tsPrefix  = regexp.MustCompile(`^\[?\s*\d+\.\d+\]\s?`)
	frameRe   = regexp.MustCompile(`^\s*(\? )?([A-Za-z0-9_.$]+)\+(0x[0-9a-f]+)/(0x[0-9a-f]+)(?: \[([A-Za-z0-9_]+)\])?\s*$`)
	ripRe     = regexp.MustCompile(`^RIP: [0-9a-f]{4}:([A-Za-z0-9_.$]+)\+(0x[0-9a-f]+)/(0x[0-9a-f]+)(?: \[([A-Za-z0-9_]+)\])?`)
	warnAtRe  = regexp.MustCompile(`^WARNING: CPU: \d+ PID: \d+ at (\S+) ([A-Za-z0-9_.$]+)\+(0x[0-9a-f]+)/(0x[0-9a-f]+)(?: \[([A-Za-z0-9_]+)\])?`)
	kasanRe   = regexp.MustCompile(`^BUG: (KASAN|KFENCE|KMSAN): ([a-z0-9-]+(?: [a-z0-9-]+)*?) in ([A-Za-z0-9_.$]+)`)
	ubsanRe   = regexp.MustCompile(`^UBSAN: ([a-z0-9-]+(?: [a-z0-9-]+)*) in (\S+?):\d+`)
	kbugRe    = regexp.MustCompile(`^kernel BUG at (\S+?):\d+!`)
	endRe     = regexp.MustCompile(`---\[ end (trace|Kernel panic)|^={20,}$`)
	stackHead = regexp.MustCompile(`^(Call Trace|Allocated by task \d+|Freed by task \d+|Last potentially related work creation|Second to last potentially related work creation|stack backtrace):?`)
	// Volatile parts of a title: addresses, numbers that differ per run.
	volatileRe = regexp.MustCompile(`0x[0-9a-f]+|\b[0-9a-f]{8,}\b|\b(PID|CPU|pid|cpu): ?\d+|\btask [^ /]+/\d+|\bfor \d+ seconds`)
)

// Frames that only report, trap or check: the culprit is below them.
var reportingFrame = regexp.MustCompile(`^(dump_stack|dump_stack_lvl|show_stack|show_regs|panic|nmi_panic|__warn|warn_slowpath|report_bug|handle_bug|exc_invalid_op|asm_exc_|asm_sysvec_|do_error_trap|do_trap|die|__die|oops_|page_fault_oops|kernelmode_fixup_or_oops|__bad_area|bad_area|do_user_addr_fault|do_kern_addr_fault|exc_page_fault|fixup_exception|kasan_|__kasan|__asan_|check_region_inline|print_report|print_address_description|ubsan_|__ubsan|kfence_|__kfence|lockdep_|__lock_acquire|lock_acquire|check_noncircular|check_prev_add|validate_chain|debug_check_no_locks|__might_sleep|__might_resched|__might_fault|might_fault|refcount_warn_saturate|__list_add_valid|__list_del_entry_valid|__list_add_valid_or_report|__list_del_entry_valid_or_report|BUG_func|watchdog_timer_fn|__hrtimer_run_queues|hrtimer_interrupt|__sysvec_apic_timer_interrupt|sysvec_apic_timer_interrupt|rcu_|print_cpu_stall|check_cpu_stall|kmem_cache_free|kfree|__kmalloc|slab_free|__slab_free|do_slab_free|__fortify|fortify_panic)`)

type parsedReport struct {
	lines    []string // the report, timestamps stripped
	title    string
	sig      string
	rip      *CrashFrame
	stacks   map[string][]CrashFrame
	order    []string // stack labels in report order
	culprit  *CrashFrame
	warnFile string
}

// parseLinuxReport cuts the report starting at text's first line out of
// the console output and decodes it.
func parseLinuxReport(text string) *parsedReport {
	p := &parsedReport{stacks: map[string][]CrashFrame{}}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	stamped := false
	label := ""
	for n := 0; sc.Scan() && n < 400; n++ {
		raw := strings.TrimRight(serial.Clean(sc.Text()), "\r")
		line := tsPrefix.ReplaceAllString(raw, "")
		if n == 0 {
			stamped = line != raw
		} else if stamped && line == raw && strings.TrimSpace(raw) != "" {
			break // no timestamp: not kernel output any more (a shell, a program)
		}
		p.lines = append(p.lines, line)
		if n > 0 && endRe.MatchString(strings.TrimSpace(line)) {
			break
		}
		t := strings.TrimSpace(line)
		if m := stackHead.FindStringSubmatch(t); m != nil {
			label = m[1]
			if strings.HasPrefix(label, "Allocated") {
				label = "allocated"
			} else if strings.HasPrefix(label, "Freed") {
				label = "freed"
			} else if label == "Call Trace" || label == "stack backtrace" {
				label = "call_trace"
			}
			if _, ok := p.stacks[label]; !ok {
				p.order = append(p.order, label)
				p.stacks[label] = nil
			}
			continue
		}
		if m := ripRe.FindStringSubmatch(t); m != nil && p.rip == nil {
			p.rip = &CrashFrame{Function: m[1], Offset: "+" + m[2] + "/" + m[3], Module: m[4]}
			continue
		}
		if label != "" {
			if m := frameRe.FindStringSubmatch(line); m != nil {
				if len(p.stacks[label]) < 64 {
					p.stacks[label] = append(p.stacks[label], CrashFrame{Function: m[2], Offset: "+" + m[3] + "/" + m[4], Module: m[5], Unreliable: m[1] != ""})
				}
				continue
			}
			if t != "<TASK>" && t != "</TASK>" && t != "<IRQ>" && t != "</IRQ>" && !strings.HasPrefix(t, "? ") {
				label = "" // the stack ended
			}
		}
	}
	p.title, p.culprit, p.warnFile = linuxTitle(p)
	p.sig = strings.Join(strings.Fields(volatileRe.ReplaceAllString(p.title, "")), " ")
	return p
}

// culpritOf is the first frame that is not unreliable and not part of the
// reporting or trapping machinery.
func culpritOf(p *parsedReport) *CrashFrame {
	if p.rip != nil && !reportingFrame.MatchString(p.rip.Function) {
		f := *p.rip
		return &f
	}
	for _, f := range p.stacks["call_trace"] {
		if !f.Unreliable && !reportingFrame.MatchString(f.Function) {
			f := f
			return &f
		}
	}
	return nil
}

func linuxTitle(p *parsedReport) (string, *CrashFrame, string) {
	if len(p.lines) == 0 {
		return "unknown crash", nil, ""
	}
	first := strings.TrimSpace(p.lines[0])
	culprit := culpritOf(p)
	in := ""
	if culprit != nil {
		in = " in " + culprit.Function
		if culprit.Module != "" {
			in += " [" + culprit.Module + "]"
		}
	}
	switch {
	case kasanRe.MatchString(first):
		m := kasanRe.FindStringSubmatch(first)
		// The access is reported in the function that made it; KASAN's own
		// frames are skipped by culpritOf, which may disagree with inlined
		// accessors, so trust the report line.
		f := culprit
		if f == nil || f.Function != m[3] {
			for _, fr := range p.stacks["call_trace"] {
				if fr.Function == m[3] {
					fr := fr
					f = &fr
					break
				}
			}
		}
		t := m[1] + ": " + m[2] + " in " + m[3]
		if f != nil && f.Module != "" {
			t += " [" + f.Module + "]"
		}
		return t, f, ""
	case warnAtRe.MatchString(first):
		m := warnAtRe.FindStringSubmatch(first)
		f := &CrashFrame{Function: m[2], Offset: "+" + m[3] + "/" + m[4], Module: m[5]}
		t := "WARNING in " + m[2]
		if m[5] != "" {
			t += " [" + m[5] + "]"
		}
		return t, f, m[1]
	case ubsanRe.MatchString(first):
		m := ubsanRe.FindStringSubmatch(first)
		return "UBSAN: " + m[1] + in, culprit, m[2]
	case kbugRe.MatchString(first):
		return "kernel BUG" + in, culprit, kbugRe.FindStringSubmatch(first)[1]
	}
	t := first
	// "Oops: general protection fault, probably for non-canonical address
	// 0x...: 0000 [#1] PREEMPT SMP KASAN" -> "general protection fault";
	// "BUG: kernel NULL pointer dereference, address: 0000..." -> up to the
	// comma; "BUG: unable to handle page fault for address: ..." -> up to
	// " for address".
	for strings.HasPrefix(t, "Oops: ") {
		t = strings.TrimPrefix(t, "Oops: ")
	}
	for _, cut := range []string{",", " for address", " [#"} {
		if j := strings.Index(t, cut); j > 0 {
			t = t[:j]
		}
	}
	if strings.HasPrefix(t, "Kernel panic - not syncing: ") {
		t = "Kernel panic: " + strings.TrimPrefix(t, "Kernel panic - not syncing: ")
	}
	if i := strings.Index(t, " in "); i < 0 {
		t += in
	}
	return t, culprit, ""
}

func (m *Manager) linuxCrash(ctx context.Context, vm *VM, ev events.Event, o CrashReportOptions, r *CrashReport) error {
	cur, ok := asInt64(ev.Data["serial_cursor"])
	var text string
	if ok {
		con, err := vm.Console()
		if err != nil {
			return fmt.Errorf("serial console: %w", err)
		}
		// The event fires on the report's first line: let the rest of it
		// arrive (its end marker, or the console going quiet).
		settle(ctx, con, cur)
		// Start at the beginning of the event's line.
		from := max(0, cur-512)
		data, next, dropped, _ := con.Read(from, 256<<10+512)
		if dropped {
			r.Notes = append(r.Notes, "the start of the report is no longer in the serial buffer")
		}
		at := int(cur - (next - int64(len(data))))
		if at > 0 && at <= len(data) {
			if nl := bytes.LastIndexByte(data[:at], '\n'); nl >= 0 {
				data = data[nl+1:]
			}
		}
		text = string(data)
	} else {
		text = ev.Detail
		r.Notes = append(r.Notes, "the event has no serial position (it did not come from the console): only its line is decoded")
	}
	p := parseLinuxReport(text)
	r.Title, r.Signature = p.title, p.sig
	rep := strings.Join(p.lines, "\n")
	if len(rep) > o.MaxBytes {
		rep, r.Truncated = rep[:o.MaxBytes], true
	}
	r.Report = rep

	stack := p.stacks["call_trace"]
	for _, l := range p.order {
		if l != "call_trace" && len(p.stacks[l]) > 0 {
			if r.OtherStacks == nil {
				r.OtherStacks = map[string][]CrashFrame{}
			}
			r.OtherStacks[l] = p.stacks[l]
		}
	}
	kernel, err := m.kernelFor(ctx, vm, "", false)
	if err != nil {
		r.Notes = append(r.Notes, "frames are not resolved to source lines: "+err.Error())
		r.Stack, r.Culprit = stack, p.culprit
		return nil
	}
	sym := &symbolizer{m: m, kernel: kernel.ID, modBuilds: o.ModuleBuilds}
	actx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	all := append([]CrashFrame(nil), stack...)
	if p.culprit != nil {
		all = append(all, *p.culprit)
	}
	// Return addresses point after the call: resolve address-1 for the
	// call's own line, except for the faulting RIP.
	isRIP := make([]bool, len(all))
	if p.culprit != nil {
		isRIP[len(all)-1] = p.rip != nil && p.culprit.Function == p.rip.Function && p.culprit.Offset == p.rip.Offset || p.warnFile != ""
	}
	sym.resolve(actx, all, isRIP)
	r.Notes = append(r.Notes, sym.notes...)
	r.Stack = all[:len(stack)]
	if p.culprit != nil {
		c := all[len(all)-1]
		r.Culprit = &c
		r.Source = sourceContext(c.Location, 3)
	}
	return nil
}

// settle waits until the console output after cur holds an end-of-report
// marker, or has been quiet for a second, at most 15 seconds.
func settle(ctx context.Context, con *serial.Console, cur int64) {
	deadline := time.Now().Add(15 * time.Second)
	last := int64(-1)
	quiet := time.Now()
	for time.Now().Before(deadline) && ctx.Err() == nil {
		data, next, _, _ := con.Read(cur, 256<<10)
		if endMarker.Match(data) {
			return
		}
		if next != last {
			last, quiet = next, time.Now()
		} else if time.Since(quiet) > time.Second {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}

var endMarker = regexp.MustCompile(`---\[ end (trace|Kernel panic)|\n[^\n]*={20,}\s*\n[\s\S]*\n[^\n]*={20,}`)

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

// symbolizer resolves frames with addr2line against vmlinux and .ko files.
type symbolizer struct {
	m         *Manager
	kernel    string
	modBuilds []string
	notes     []string

	sysmap map[string]uint64
	kos    map[string]string // module name -> .ko
	srcOf  map[string]string // .ko -> its module build's source dir (built under /work)
}

func (s *symbolizer) kdir() string {
	return s.m.kernelDir(s.kernel)
}

func (s *symbolizer) loadSysmap() {
	if s.sysmap != nil {
		return
	}
	s.sysmap = map[string]uint64{}
	b, err := os.ReadFile(filepath.Join(s.kdir(), "System.map"))
	if err != nil {
		s.notes = append(s.notes, "kernel build "+s.kernel+" has no System.map")
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || !strings.ContainsAny(f[1], "tTwW") {
			continue
		}
		if _, dup := s.sysmap[f[2]]; dup {
			continue // static functions sharing a name: the first one
		}
		if a, err := strconv.ParseUint(f[0], 16, 64); err == nil {
			s.sysmap[f[2]] = a
		}
	}
}

// findKOs maps module names to .ko files of module builds: the given ones,
// or every successful build for this kernel, newest first.
func (s *symbolizer) findKOs() {
	if s.kos != nil {
		return
	}
	s.kos, s.srcOf = map[string]string{}, map[string]string{}
	base := filepath.Join(s.m.cfg.Root, "artifacts", "modules")
	dirs := s.modBuilds
	explicit := len(dirs) > 0
	if !explicit {
		ents, _ := os.ReadDir(base)
		type d struct {
			name string
			t    time.Time
		}
		var ds []d
		for _, e := range ents {
			var st struct {
				Kernel string    `json:"kernel_build"`
				State  string    `json:"state"`
				At     time.Time `json:"finished_at"`
			}
			b, err := os.ReadFile(filepath.Join(base, e.Name(), "status.json"))
			if err != nil || json.Unmarshal(b, &st) != nil || st.Kernel != s.kernel || st.State != "succeeded" {
				continue
			}
			ds = append(ds, d{e.Name(), st.At})
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i].t.After(ds[j].t) })
		for _, x := range ds {
			dirs = append(dirs, x.name)
		}
	}
	for _, d := range dirs {
		kos, _ := filepath.Glob(filepath.Join(base, filepath.Base(d), "*.ko"))
		var st struct {
			Src string `json:"src"`
		}
		if b, err := os.ReadFile(filepath.Join(base, filepath.Base(d), "status.json")); err == nil {
			_ = json.Unmarshal(b, &st)
		}
		for _, ko := range kos {
			s.srcOf[ko] = st.Src
			name := strings.ReplaceAll(strings.TrimSuffix(filepath.Base(ko), ".ko"), "-", "_")
			if _, ok := s.kos[name]; !ok {
				s.kos[name] = ko
			}
		}
	}
	if !explicit && len(s.kos) > 0 {
		s.notes = append(s.notes, "module frames resolved with the newest module build for this kernel; pass module_builds if another build was loaded")
	}
}

// koSymbols reads a .ko's function symbols: name -> section and value.
func koSymbols(ctx context.Context, ko string) (map[string][2]string, error) {
	out, err := exec.CommandContext(ctx, "objdump", "-t", ko).Output()
	if err != nil {
		return nil, err
	}
	syms := map[string][2]string{}
	for _, l := range strings.Split(string(out), "\n") {
		// 0000000000000010 l     F .init.text	00000000000000d1 qfa_hello_init
		f := strings.Fields(l)
		if len(f) < 6 || f[len(f)-4] != "F" {
			continue
		}
		syms[f[len(f)-1]] = [2]string{f[len(f)-3], f[0]}
	}
	return syms, nil
}

func (s *symbolizer) resolve(ctx context.Context, frames []CrashFrame, isRIP []bool) {
	type req struct {
		obj, sec string
		addr     uint64
		idx      int
	}
	var reqs []req
	koSyms := map[string]map[string][2]string{}
	missing := map[string]bool{}
	for i, f := range frames {
		off, err := strconv.ParseUint(strings.TrimPrefix(strings.SplitN(f.Offset, "/", 2)[0], "+0x"), 16, 64)
		if err != nil {
			continue
		}
		if !isRIP[i] && off > 0 {
			off--
		}
		if f.Module == "" {
			s.loadSysmap()
			if a, ok := s.sysmap[f.Function]; ok {
				reqs = append(reqs, req{filepath.Join(s.kdir(), "vmlinux"), "", a + off, i})
			}
			continue
		}
		s.findKOs()
		ko, ok := s.kos[f.Module]
		if !ok {
			missing[f.Module] = true
			continue
		}
		syms, ok := koSyms[ko]
		if !ok {
			syms, _ = koSymbols(ctx, ko)
			koSyms[ko] = syms
		}
		sv, ok := syms[f.Function]
		if !ok {
			continue
		}
		base, _ := strconv.ParseUint(sv[1], 16, 64)
		reqs = append(reqs, req{ko, sv[0], base + off, i})
	}
	for mod := range missing {
		s.notes = append(s.notes, "no build of module "+mod+" for this kernel: its frames are not resolved")
	}
	// One addr2line run per object and section.
	groups := map[[2]string][]req{}
	for _, r := range reqs {
		k := [2]string{r.obj, r.sec}
		groups[k] = append(groups[k], r)
	}
	for k, rs := range groups {
		addrs := make([]uint64, len(rs))
		for i, r := range rs {
			addrs[i] = r.addr
		}
		res, err := s.m.addr2lineInline(ctx, k[0], k[1], addrs)
		if err != nil {
			s.notes = append(s.notes, "addr2line "+filepath.Base(k[0])+": "+err.Error())
			continue
		}
		src := s.srcOf[k[0]]
		for i := range res {
			for j := range res[i] {
				if rel, ok := strings.CutPrefix(res[i][j].loc, "/work/"); ok && src != "" {
					res[i][j].loc = filepath.Join(src, rel)
				}
			}
		}
		for i, r := range rs {
			if i < len(res) && len(res[i]) > 0 {
				// The innermost function is where the code is; the frame's
				// own function last.
				frames[r.idx].Location = res[i][0].loc
				for _, c := range res[i][1:] {
					frames[r.idx].Inlined = append(frames[r.idx].Inlined, c.fn+" at "+c.loc)
				}
				if res[i][0].fn != frames[r.idx].Function && res[i][0].fn != "??" {
					frames[r.idx].Inlined = append([]string{"code is in " + res[i][0].fn + " (inlined)"}, frames[r.idx].Inlined...)
				}
			}
		}
	}
}

type fnLoc struct{ fn, loc string }

// addr2lineInline resolves addresses with their inline chains: for each
// address, the innermost function first.
func (m *Manager) addr2lineInline(ctx context.Context, obj, section string, addrs []uint64) ([][]fnLoc, error) {
	out, err := m.runAddr2line(ctx, obj, section, addrs, "-a", "-f", "-i", "-p")
	if err != nil {
		return nil, err
	}
	return parseAddr2line(out), nil
}

// parseAddr2line reads "addr2line -a -f -i -p" output:
//
//	0xffffffff810027a0: do_one_initcall at /src/init/main.c:1231
//	 (inlined by) foo at /src/x.c:12
func parseAddr2line(out string) [][]fnLoc {
	var res [][]fnLoc
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		inl := strings.HasPrefix(strings.TrimSpace(l), "(inlined by)")
		if !inl {
			if _, rest, ok := strings.Cut(l, ": "); ok && strings.HasPrefix(l, "0x") {
				l = rest
			} else {
				continue
			}
			res = append(res, nil)
		} else {
			l = strings.TrimPrefix(strings.TrimSpace(l), "(inlined by) ")
		}
		if len(res) == 0 {
			continue
		}
		fn, loc, _ := strings.Cut(l, " at ")
		if i := strings.Index(loc, " (discriminator"); i > 0 {
			loc = loc[:i]
		}
		if loc == "??:0" || loc == "??:?" {
			loc = ""
		}
		res[len(res)-1] = append(res[len(res)-1], fnLoc{strings.TrimSpace(fn), strings.TrimSpace(loc)})
	}
	return res
}

// sourceContext returns the lines around file:line, marking the line, when
// the file is readable (kernel and module sources are in host workspaces;
// module builds compile under /work, which is not resolvable here).
func sourceContext(loc string, around int) string {
	file, ls, ok := strings.Cut(loc, ":")
	if !ok || !filepath.IsAbs(file) {
		return ""
	}
	line, err := strconv.Atoi(ls)
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(file)
	if err != nil || len(b) > 4<<20 {
		return ""
	}
	src := bytes.Split(b, []byte("\n"))
	var out strings.Builder
	for i := max(1, line-around); i <= min(len(src), line+around); i++ {
		mark := "  "
		if i == line {
			mark = "=>"
		}
		fmt.Fprintf(&out, "%s %5d  %s\n", mark, i, src[i-1])
	}
	return out.String()
}

// ---------------------------------------------------------------- Windows

var bugcheckNames = map[uint64]string{
	0x0A: "IRQL_NOT_LESS_OR_EQUAL", 0x1E: "KMODE_EXCEPTION_NOT_HANDLED", 0x3B: "SYSTEM_SERVICE_EXCEPTION",
	0x50: "PAGE_FAULT_IN_NONPAGED_AREA", 0x7E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", 0x7F: "UNEXPECTED_KERNEL_MODE_TRAP",
	0x9F: "DRIVER_POWER_STATE_FAILURE", 0xC1: "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION",
	0xC2: "BAD_POOL_CALLER", 0xC4: "DRIVER_VERIFIER_DETECTED_VIOLATION", 0xC5: "DRIVER_CORRUPTED_EXPOOL",
	0xC9: "DRIVER_VERIFIER_IOMANAGER_VIOLATION", 0xCA: "PNP_DETECTED_FATAL_ERROR", 0xCE: "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
	0xD1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", 0xD5: "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", 0xD6: "DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION",
	0xE2: "MANUALLY_INITIATED_CRASH", 0xEF: "CRITICAL_PROCESS_DIED", 0x101: "CLOCK_WATCHDOG_TIMEOUT",
	0x109: "CRITICAL_STRUCTURE_CORRUPTION", 0x113: "VIDEO_DXGKRNL_FATAL_ERROR", 0x133: "DPC_WATCHDOG_VIOLATION",
	0x139: "KERNEL_SECURITY_CHECK_FAILURE", 0x13A: "KERNEL_MODE_HEAP_CORRUPTION", 0x15F: "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP",
	0x18B: "SECURE_KERNEL_ERROR", 0x1A: "MEMORY_MANAGEMENT", 0x19: "BAD_POOL_HEADER", 0x4E: "PFN_LIST_CORRUPT",
	0xBE: "ATTEMPTED_WRITE_TO_READONLY_MEMORY", 0xFC: "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", 0x1C6: "FAST_ERESOURCE_PRECONDITION_VIOLATION",
	0x24: "NTFS_FILE_SYSTEM", 0x3D: "INTERRUPT_EXCEPTION_NOT_HANDLED", 0x74: "BAD_SYSTEM_CONFIG_INFO", 0x77: "KERNEL_STACK_INPAGE_ERROR",
	0x7A: "KERNEL_DATA_INPAGE_ERROR", 0x7B: "INACCESSIBLE_BOOT_DEVICE", 0xA0: "INTERNAL_POWER_ERROR", 0xC6: "DRIVER_CAUGHT_MODIFYING_FREED_POOL",
	0xCB: "DRIVER_LEFT_LOCKED_PAGES_IN_PROCESS", 0xDE: "POOL_CORRUPTION_IN_FILE_AREA", 0xEA: "THREAD_STUCK_IN_DEVICE_DRIVER", 0xED: "UNMOUNTABLE_BOOT_VOLUME",
	0xF4: "CRITICAL_OBJECT_TERMINATION", 0xF7: "DRIVER_OVERRAN_STACK_BUFFER", 0xFE: "BUGCODE_USB_DRIVER", 0x10D: "WDF_VIOLATION", 0x116: "VIDEO_TDR_FAILURE",
	0x119: "VIDEO_SCHEDULER_INTERNAL_ERROR", 0x124: "WHEA_UNCORRECTABLE_ERROR", 0x154: "UNEXPECTED_STORE_EXCEPTION", 0x20001: "HYPERVISOR_ERROR",
	0xC000021A: "WINLOGON_FATAL_ERROR",
	0x1D5:      "DRIVER_PNP_WATCHDOG", 0xDEADDEAD: "MANUALLY_INITIATED_CRASH1",
}

var (
	analyzeField = regexp.MustCompile(`(?m)^(FAILURE_BUCKET_ID|MODULE_NAME|IMAGE_NAME|SYMBOL_NAME|BUGCHECK_CODE|BUGCHECK_P[1-4]):\s*(\S.*?)\s*$`)
	// Newer debuggers print analysis results as key/value pairs.
	analyzeKV = regexp.MustCompile(`(?m)^\s*Key\s*:\s*(Failure\.Bucket|Bugcheck\.Code\.LegacyAPI)\s*\n\s*Value:\s*(\S+)`)
)

// parseAnalyze reads !analyze -v output into bc, and returns STACK_TEXT.
func parseAnalyze(out string, bc *Bugcheck) string {
	for _, f := range analyzeField.FindAllStringSubmatch(out, -1) {
		switch f[1] {
		case "FAILURE_BUCKET_ID":
			bc.Bucket = f[2]
		case "MODULE_NAME":
			bc.Module = f[2]
		case "SYMBOL_NAME":
			bc.Symbol = f[2]
		case "BUGCHECK_CODE":
			if n, err := strconv.ParseUint(f[2], 16, 64); err == nil && bc.Code == "" {
				bc.Code = fmt.Sprintf("0x%X", n)
			}
		case "BUGCHECK_P1", "BUGCHECK_P2", "BUGCHECK_P3", "BUGCHECK_P4":
			if len(bc.Parameters) < 4 {
				bc.Parameters = append(bc.Parameters, "0x"+strings.TrimLeft(f[2], "0"))
			}
		}
	}
	for _, f := range analyzeKV.FindAllStringSubmatch(out, -1) {
		switch f[1] {
		case "Failure.Bucket":
			if bc.Bucket == "" {
				bc.Bucket = f[2]
			}
		case "Bugcheck.Code.LegacyAPI":
			if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(f[2]), "0x"), 16, 64); err == nil && bc.Code == "" {
				bc.Code = fmt.Sprintf("0x%X", n)
			}
		}
	}
	i := strings.Index(out, "STACK_TEXT:")
	if i < 0 {
		return ""
	}
	st := out[i:]
	if j := strings.Index(st, "\n\n\n"); j > 0 {
		st = st[:j]
	} else if j := strings.Index(st, "\n\n"); j > 0 && j > 12 {
		st = st[:j]
	}
	return st
}

var (
	bcArgRe   = regexp.MustCompile(`^Arg([1-4]):\s*([0-9a-fA-F` + "`" + `]+),?\s*(.*)$`)
	bcEnumRe  = regexp.MustCompile(`^\s*(?:0x)?([0-9a-fA-F]+)\s*:\s*(\S.*)$`)
	bcTitleRe = regexp.MustCompile(`^[A-Z0-9_]+ \(([0-9a-fA-F]+)\)$`)
)

// parseBugcheckDoc reads the stop code documentation that kd prints in
// !analyze -v and !analyze -show: "NAME (code)", a description, then
// "Arguments:" with one "ArgN: value, meaning" each, possibly followed by
// indented lists of values ("1 : Modification of a function").
func parseBugcheckDoc(out string) (desc string, args []BugcheckArg) {
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	start := -1
	for i, l := range lines {
		if bcTitleRe.MatchString(strings.TrimSpace(l)) {
			start = i
			break
		}
	}
	if start < 0 {
		return "", nil
	}
	var d []string
	i := start + 1
	for ; i < len(lines) && strings.TrimSpace(lines[i]) != "Arguments:"; i++ {
		if t := strings.TrimSpace(lines[i]); t != "" {
			d = append(d, t)
		}
		if i-start > 60 {
			return "", nil
		}
	}
	desc = strings.Join(d, " ")
	var cur *BugcheckArg
	var enum []string
	finish := func() {
		if cur == nil {
			return
		}
		if v, err := strconv.ParseUint(strings.TrimPrefix(cur.Value, "0x"), 16, 64); err == nil {
			for _, e := range enum {
				if m := bcEnumRe.FindStringSubmatch(e); m != nil {
					if n, err := strconv.ParseUint(m[1], 16, 64); err == nil && n == v {
						cur.Decoded = fmt.Sprintf("0x%x: %s", n, m[2])
						break
					}
				}
			}
		}
		args = append(args, *cur)
		cur, enum = nil, nil
	}
	for i++; i < len(lines); i++ {
		l := strings.TrimRight(lines[i], " \t")
		t := strings.TrimSpace(l)
		if m := bcArgRe.FindStringSubmatch(t); m != nil {
			finish()
			cur = &BugcheckArg{Value: "0x" + strings.ToLower(strings.ReplaceAll(m[2], "`", "")), Meaning: m[3]}
			continue
		}
		if cur == nil || t == "" || strings.HasSuffix(t, "kd>") || !(strings.HasPrefix(l, "\t") || strings.HasPrefix(l, " ")) {
			break
		}
		if bcEnumRe.MatchString(t) {
			enum = append(enum, t)
		} else if len(enum) == 0 {
			cur.Meaning += " " + t
		}
	}
	finish()
	return desc, args
}

func hexArg(v any) (uint64, bool) {
	switch x := v.(type) {
	case json.Number:
		if n, err := strconv.ParseUint(x.String(), 10, 64); err == nil {
			return n, true
		}
	case float64:
		return uint64(x), true
	case string:
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(x), "0x"), 16, 64)
		return n, err == nil
	}
	return 0, false
}

func (m *Manager) windowsCrash(ctx context.Context, vm *VM, ev events.Event, r *CrashReport) {
	bc := eventBugcheck(ev)
	if bc.Code == "" && vm.kdSession() == nil {
		// Without Hyper-V's enlightenments the event has no code. The guest
		// may still be at it.
		mctx, cancel := context.WithTimeout(ctx, time.Minute)
		if b, err := m.memoryBugcheck(mctx, vm); err == nil && b != nil {
			bc = b
		}
		cancel()
	}
	if vm.kdSession() != nil {
		// kd's state is only read while a command waits: an empty command
		// picks up the prompt the bugcheck left (it may still be arriving).
		if !kdBroken(vm) {
			_, _ = m.KDCommand(ctx, vm.ID, "", 30*time.Second)
		}
		res, err := m.KDCommand(ctx, vm.ID, "!analyze -v", 4*time.Minute)
		if err != nil {
			r.Notes = append(r.Notes, "!analyze -v: "+err.Error())
		} else {
			r.Report = parseAnalyze(res.Output, bc)
			bc.Description, bc.Args = parseBugcheckDoc(res.Output)
		}
		if len(bc.Args) == 0 && bc.Code != "" && kdBroken(vm) {
			cmd := "!analyze -show " + strings.TrimPrefix(bc.Code, "0x")
			for _, p := range bc.Parameters {
				cmd += " " + strings.TrimPrefix(p, "0x")
			}
			if res, err := m.KDCommand(ctx, vm.ID, cmd, time.Minute); err == nil {
				bc.Description, bc.Args = parseBugcheckDoc(res.Output)
			}
		}
	} else {
		r.Notes = append(r.Notes, "no kd session: the bucket and stack need one (kd_dump opens the crash dump; then call crash_report again)")
	}
	if n, ok := hexArg(bc.Code); ok {
		bc.Name = bugcheckNames[n]
		if n == 0x109 && vm.kdSession() != nil {
			r.Notes = append(r.Notes, "0x109 (PatchGuard) with kd attached: software breakpoints ('bp') in kernel code trigger it when kd was not attached at boot; use hardware breakpoints ('ba e1') or a profile that attaches kd at boot before blaming the driver")
		}
	}
	r.Bugcheck = bc
	switch {
	case bc.Bucket != "":
		r.Title = bc.Bucket
	case bc.Code != "":
		r.Title = "BUGCHECK " + bc.Code
		if bc.Name != "" {
			r.Title += " " + bc.Name
		}
	default:
		r.Title = ev.Type + ": " + ev.Detail
	}
	r.Signature = strings.Join(strings.Fields(volatileRe.ReplaceAllString(r.Title, "")), " ")
	if bc.Bucket != "" {
		r.Signature = bc.Bucket
	}
	if bc.Symbol != "" {
		mod, fn, _ := strings.Cut(bc.Symbol, "!")
		r.Culprit = &CrashFrame{Function: fn, Module: mod}
	}
	if n, _ := hexArg(bc.Code); n == 0x109 {
		m.patchGuardRegion(ctx, vm, r)
	}
}

// patchGuardRegion names what PatchGuard found modified. !analyze buckets
// 0x109 by whatever driver was on the stack when the check ran (e.g.
// viogpudo), which is not the culprit; Arg3 is the modified code's address
// when Arg4 is 0x1 (a function was modified). The signature becomes
// that function, so the same corruption deduplicates across runs.
func (m *Manager) patchGuardRegion(ctx context.Context, vm *VM, r *CrashReport) {
	bc := r.Bugcheck
	if len(bc.Parameters) != 4 || len(bc.Args) != 4 || !kdBroken(vm) {
		return
	}
	typ, ok := hexArg(bc.Parameters[3])
	if !ok || typ != 1 { // Arg4 0x1: a function or .pdata was modified
		return
	}
	res, err := m.KDCommand(ctx, vm.ID, "ln "+strings.TrimPrefix(bc.Parameters[2], "0x"), time.Minute)
	if err != nil {
		return
	}
	sym := lnFirst(res.Output)
	if sym == "" {
		return
	}
	bc.Args[2].Decoded = "modified code: " + sym
	r.Signature = fmt.Sprintf("0x109_%x_%s", typ, sym)
	r.Title = fmt.Sprintf("BUGCHECK 0x109 CRITICAL_STRUCTURE_CORRUPTION: %s modified", sym)
	mod, fn, _ := strings.Cut(sym, "!")
	r.Culprit = &CrashFrame{Function: fn, Module: mod}
	r.Notes = append(r.Notes, fmt.Sprintf("PatchGuard found %s modified; a kd 'bp' there (bl lists them) is the usual cause when kd attached after boot", sym))
}

// ln output: "(fffff807`eb4c1234)   nt!VslCreateSecureSection+0x5c   |  (...)"
var kdLnRe = regexp.MustCompile("\\(([0-9a-f]{8}`[0-9a-f]{8})\\)\\s+(\\S+)")

// lnFirst returns the symbol kd's "ln" puts at or before the address.
func lnFirst(out string) string {
	if m := kdLnRe.FindStringSubmatch(out); m != nil {
		return m[2]
	}
	return ""
}
