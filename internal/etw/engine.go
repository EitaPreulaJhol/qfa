package etw

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"qfa/internal/procstack"
)

// Event is one event as Windows hands it over. Data is valid only during the
// call.
type Event struct {
	Provider GUID
	Opcode   uint8
	CPU      int
	PID, TID uint32
	Time     int64
	Data     []byte
	Stack    []uint64
	// Describe names and formats a provider's event.
	Describe func(full bool) (name, text string)
}

const (
	noID       = 0xffffffff
	kernelHalf = 1 << 63
	// A stack comes in an event of its own soon after the one it belongs to.
	stackWindow = 1 << 14
	maxHeld     = 200000
	moduleBase  = 1 << 56 // where no address of a guest is
)

type row struct {
	time      int64
	pid, tid  uint32
	proc      string // now: PIDs come back
	name      string
	text      string
	object    uint64 // a file or key that had no name yet; the text goes on from it
	names     map[uint64]string
	addr      uint64 // the routine it is about, in Modules
	dur       int64  // -1: none
	status    uint32
	hasStatus bool
	open      bool // its end is still to come
	unended   bool
	aged      bool // no stack comes any more
	quiet     bool // for the summary only
	bytes     int64
	stack     []uint64
}

type image struct {
	base, size uint64
	module     int
}

type rowKey struct {
	name string
	addr uint64
}

type stackKey struct {
	time int64
	tid  uint32
}

// Engine makes a report of events, which come in order of time.
type Engine struct {
	spec  ReportSpec
	run   Run
	freq  float64 // ticks per microsecond
	match *regexp.Regexp
	path  func(string) string
	show  map[string]bool

	start   int64
	scope   map[uint32]bool
	procs   map[uint32]string
	threads map[uint32]uint32
	current map[int]uint32
	images  map[uint32][]image // the kernel's are those of 0
	modules []procstack.Module
	modIdx  map[string]int
	files   map[uint64]string
	keys    map[uint64]string
	types   map[uint16]string // of objects
	calls   map[uint32][]*row
	irps    map[uint64]*row

	recent  []*row
	at      int
	byStack map[stackKey]*row

	res     Report
	rows    map[rowKey]*Row
	stacks  map[string]*Stack
	outside map[uint32]int64
	samples int64
	lost    int64 // system calls of no known thread
	live    map[uint64]poolBlock
	tags    map[string]*PoolTag
	lines   []*row
	held    []*row // files and keys opened before the trace get their names at its end
	ending  bool
	size    int
}

type poolBlock struct {
	tag  string
	size int64
}

// NewEngine prepares a report. path makes NT paths readable; freq is the
// trace's clock, in ticks a second.
func NewEngine(spec ReportSpec, run Run, freq int64, path func(string) string) (*Engine, error) {
	e := &Engine{spec: spec, run: run, freq: float64(max(freq, 1)) / 1e6, path: path, show: map[string]bool{},
		scope: map[uint32]bool{}, procs: map[uint32]string{0: "Idle", 4: "System"}, threads: map[uint32]uint32{}, current: map[int]uint32{},
		images: map[uint32][]image{}, modIdx: map[string]int{}, files: map[uint64]string{}, keys: map[uint64]string{},
		calls: map[uint32][]*row{}, irps: map[uint64]*row{}, recent: make([]*row, stackWindow), byStack: map[stackKey]*row{},
		rows: map[rowKey]*Row{}, stacks: map[string]*Stack{}, outside: map[uint32]int64{}, live: map[uint64]poolBlock{}, tags: map[string]*PoolTag{}}
	if spec.Match != "" {
		re, err := regexp.Compile("(?i)" + spec.Match)
		if err != nil {
			return nil, fmt.Errorf("match: %w", err)
		}
		e.match = re
	}
	for _, g := range run.Kernel {
		e.show[g] = true
	}
	for _, p := range append([]uint32{run.PID}, spec.PIDs...) {
		if p != 0 {
			e.scope[p] = true
		}
	}
	return e, nil
}

// payload reads an event's fields in order.
type payload struct {
	b   []byte
	bad bool
}

func (p *payload) take(n int) []byte {
	if len(p.b) < n {
		p.b, p.bad = nil, true
		return make([]byte, n)
	}
	b := p.b[:n]
	p.b = p.b[n:]
	return b
}
func (p *payload) u16() uint16 { return binary.LittleEndian.Uint16(p.take(2)) }
func (p *payload) u32() uint32 { return binary.LittleEndian.Uint32(p.take(4)) }
func (p *payload) u64() uint64 { return binary.LittleEndian.Uint64(p.take(8)) }
func (p *payload) wide() string {
	var u []uint16
	for len(p.b) >= 2 {
		c := p.u16()
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}
func (p *payload) ansi() string {
	i := slices.Index(p.b, 0)
	if i < 0 {
		i = len(p.b)
	}
	s := string(p.b[:i])
	p.b = p.b[min(i+1, len(p.b)):]
	return s
}

func (e *Engine) in(pid uint32) bool {
	if strings.EqualFold(e.procs[pid], "conhost.exe") && !e.named("conhost.exe") {
		return false // the console of the command: always there, never meant
	}
	return e.spec.All || e.scope[pid]
}

func (e *Engine) named(name string) bool {
	return slices.ContainsFunc(e.spec.Names, func(s string) bool {
		return strings.EqualFold(s, name) || strings.EqualFold(s+".exe", name)
	})
}

// Event takes the next event.
func (e *Engine) Event(ev *Event) {
	p := &payload{b: ev.Data}
	if e.start == 0 && e.run.PID == 0 {
		e.start = ev.Time
	}
	switch ev.Provider {
	case guidProcess:
		e.process(ev, p)
	case guidThread:
		e.thread(ev, p)
	case guidImage:
		e.image(ev, p)
	case guidPerf:
		e.perf(ev, p)
	case guidFile:
		e.file(ev, p)
	case guidRegistry:
		e.registry(ev, p)
	case guidTCP, guidUDP:
		e.net(ev, p)
	case guidDisk:
		e.disk(ev, p)
	case guidFault:
		e.fault(ev, p)
	case guidPool:
		e.pool(ev, p)
	case guidObject:
		e.object(ev, p)
	case guidStack:
		if ev.Opcode == 32 {
			t := int64(p.u64())
			p.u32()
			if r := e.byStack[stackKey{t, p.u32()}]; r != nil {
				for len(p.b) >= 8 {
					r.stack = append(r.stack, e.place(r.pid, p.u64()))
				}
			}
		}
	default:
		if ev.Describe == nil {
			return
		}
		if !e.in(ev.PID) {
			e.outside[ev.PID]++
			return
		}
		r := e.add(ev, "", "")
		r.name, r.text = ev.Describe(true)
		for _, a := range ev.Stack {
			r.stack = append(r.stack, e.place(r.pid, a))
		}
	}
}

// add starts a row, which finish ends once nothing more comes for it.
func (e *Engine) add(ev *Event, name, text string) *row {
	r := &row{time: ev.Time, pid: ev.PID, proc: e.procs[ev.PID], tid: ev.TID, name: name, text: text, dur: -1}
	if old := e.recent[e.at]; old != nil {
		delete(e.byStack, stackKey{old.time, old.tid})
		old.aged = true
		e.finish(old)
	}
	e.recent[e.at] = r
	e.at = (e.at + 1) % len(e.recent)
	e.byStack[stackKey{r.time, r.tid}] = r
	return r
}

func (e *Engine) us(ticks int64) float64 { return float64(ticks) / e.freq }

// end is the end of an operation that took time.
func (e *Engine) end(r *row, t int64, status uint32) {
	r.dur, r.status, r.hasStatus, r.open = max(t-r.time, 0), status, true, false
	e.finish(r)
}

func (r *row) failed() bool { return r.hasStatus && r.status>>30 == 3 }

func (e *Engine) line(r *row) string {
	s := fmt.Sprintf("%.3f %s(%d) %d %s", e.us(r.time-e.start)/1000, cmp.Or(r.proc, e.procs[r.pid], "?"), r.pid, r.tid, r.name)
	if r.text != "" {
		s += " " + r.text
	}
	if r.dur >= 0 {
		s += fmt.Sprintf(" %.0fus", e.us(r.dur))
	}
	if r.hasStatus && r.status != 0 {
		s += " = " + statusText(r.status)
	}
	if r.unended {
		s += " (it did not end)"
	}
	return s
}

func (e *Engine) finish(r *row) {
	if r.open || !r.aged {
		return
	}
	if !e.ending && len(e.held) < maxHeld {
		e.held = append(e.held, r)
		return
	}
	if r.object != 0 {
		r.text = cmp.Or(r.names[r.object], fmt.Sprintf("0x%x", r.object)) + r.text
		r.object = 0
	}
	if e.spec.Failed && !r.failed() || e.match != nil && !e.match.MatchString(e.line(r)) {
		return
	}
	e.res.Events++
	k := rowKey{r.name, r.addr}
	sum := e.rows[k]
	if sum == nil {
		sum = &Row{Name: r.name}
		if r.addr != 0 {
			sum.Frame = &procstack.Frame{PC: r.addr, Exact: true}
		}
		e.rows[k] = sum
	}
	sum.Count++
	sum.Bytes += r.bytes
	if r.failed() {
		sum.Failed++
	}
	if r.dur >= 0 {
		sum.TotalUS += e.us(r.dur)
		sum.MaxUS = max(sum.MaxUS, e.us(r.dur))
	}
	if len(r.stack) > 0 {
		key := r.name + fmt.Sprint(r.stack)
		s := e.stacks[key]
		if s == nil {
			s = &Stack{Name: r.name}
			for i, a := range r.stack {
				s.Frames = append(s.Frames, procstack.Frame{PC: a, Exact: i == 0})
			}
			e.stacks[key] = s
		}
		s.Count++
		if r.dur >= 0 {
			s.TotalUS += e.us(r.dur)
		}
	}
	if r.quiet {
		return
	}
	r.stack = nil
	// Rows end about in order: keep more than can be shown, then sort.
	if e.res.Matched++; e.res.Matched > int64(e.spec.Skip) && e.size < 2*e.spec.MaxBytes+1<<16 {
		e.lines = append(e.lines, r)
		e.size += len(r.text) + len(r.name) + 32
	}
}

// place finds the module of an address and returns where that is in Modules.
func (e *Engine) place(pid uint32, a uint64) uint64 {
	if a >= kernelHalf {
		pid = 0
	}
	l := e.images[pid]
	i, ok := slices.BinarySearchFunc(l, a, func(m image, a uint64) int { return cmp.Compare(m.base, a) })
	if !ok {
		i--
	}
	if i < 0 || a >= l[i].base+l[i].size {
		return a
	}
	return e.modules[l[i].module].Base + a - l[i].base
}

func (e *Engine) image(ev *Event, p *payload) {
	base, size, pid := p.u64(), p.u64(), p.u32()
	p.take(36)
	name := e.path(p.wide())
	if p.bad {
		return
	}
	of := pid
	if base >= kernelHalf {
		of = 0
	}
	l := e.images[of]
	i, have := slices.BinarySearchFunc(l, base, func(m image, a uint64) int { return cmp.Compare(m.base, a) })
	switch ev.Opcode {
	case 10, 3, 4: // loaded, there at the start, there at the end
		key := fmt.Sprintf("%s|%d", strings.ToLower(name), size)
		n, ok := e.modIdx[key]
		if !ok {
			n = len(e.modules)
			at := uint64(moduleBase)
			if n > 0 {
				at = (e.modules[n-1].Base + e.modules[n-1].Size + 0x1ffff) &^ 0xffff
			}
			e.modIdx[key] = n
			e.modules = append(e.modules, procstack.Module{Base: at, Size: size, Path: name})
		}
		if have {
			l[i] = image{base, size, n}
		} else {
			e.images[of] = slices.Insert(l, i, image{base, size, n})
		}
	case 2:
		if have {
			e.images[of] = slices.Delete(l, i, i+1)
		}
	}
	if (ev.Opcode == 10 || ev.Opcode == 2) && e.show["image"] && (e.in(pid) || of == 0) {
		ev.PID = pid
		n := "Image/Load"
		if ev.Opcode == 2 {
			n = "Image/Unload"
		}
		e.add(ev, n, fmt.Sprintf("%s at 0x%x", name, base))
	}
}

func (e *Engine) process(ev *Event, p *payload) {
	p.u64()
	pid, parent := p.u32(), p.u32()
	p.u32()
	exit := p.u32()
	p.u64()
	name, cmd := processNames(p.b)
	switch ev.Opcode {
	case 1, 3: // started, there at the start
		e.procs[pid] = name
		if ev.Opcode == 1 {
			delete(e.images, pid)
			// A PID can come back.
			if pid != e.run.PID || e.start != 0 {
				delete(e.scope, pid)
			}
			if e.scope[parent] {
				e.scope[pid] = true
			}
			if pid == e.run.PID && e.start == 0 {
				e.start = ev.Time
			}
		}
		if e.named(name) || slices.Contains(e.spec.PIDs, pid) {
			e.scope[pid] = true
		}
		if ev.Opcode == 1 && e.show["process"] && e.in(pid) {
			ev.PID = parent
			e.add(ev, "Process/Start", fmt.Sprintf("%s(%d) %s", name, pid, cmd))
		}
	case 2:
		if e.show["process"] && e.in(pid) {
			ev.PID = pid
			e.add(ev, "Process/End", fmt.Sprintf("exit code %s", exitText(exit)))
		}
	}
}

func exitText(c uint32) string {
	if c>>30 == 3 {
		return statusText(c)
	}
	return fmt.Sprint(int32(c))
}

// processNames finds the image and the command line after the flags, which
// older versions lack, and the user's SID.
func processNames(b []byte) (name, cmd string) {
	for _, skip := range []int{4, 0} {
		p := &payload{b: b}
		p.take(skip)
		if len(p.b) < 8 {
			continue
		}
		if binary.LittleEndian.Uint32(p.b) == 0 {
			p.u32()
		} else { // TOKEN_USER, then the SID: revision 1, and its length
			p.take(16)
			sid := p.take(8)
			if sid[0] != 1 || sid[1] > 15 {
				continue
			}
			p.take(4 * int(sid[1]))
		}
		n := p.ansi()
		if p.bad || n == "" || strings.ContainsFunc(n, func(r rune) bool { return r < ' ' }) {
			continue
		}
		return n, strings.TrimSpace(p.wide())
	}
	return "?", ""
}

func (e *Engine) thread(ev *Event, p *payload) {
	switch ev.Opcode {
	case 36: // a switch
		e.current[ev.CPU] = p.u32()
	case 1, 2, 3, 4:
		pid, tid := p.u32(), p.u32()
		if p.bad {
			return
		}
		if ev.Opcode != 2 {
			e.threads[tid] = pid
		}
		if ev.Opcode <= 2 && e.show["thread"] && e.in(pid) {
			ev.PID = pid
			e.add(ev, []string{"", "Thread/Start", "Thread/End"}[ev.Opcode], fmt.Sprintf("thread %d", tid))
		}
	}
}

// who gives an event without a thread the one its processor runs.
func (e *Engine) who(ev *Event) bool {
	if ev.TID == noID || ev.TID == 0 && ev.PID == 0 {
		tid, ok := e.current[ev.CPU]
		if !ok {
			return false
		}
		ev.TID = tid
	}
	pid, ok := e.threads[ev.TID]
	if ok {
		ev.PID = pid
	}
	return ok || ev.PID != noID
}

func (e *Engine) perf(ev *Event, p *payload) {
	switch ev.Opcode {
	case 51: // SysClEnter
		if !e.show["syscall"] {
			return
		}
		if !e.who(ev) {
			e.lost++
			return
		}
		if !e.in(ev.PID) {
			return
		}
		a := p.u64()
		name := e.spec.Syscalls[fmt.Sprintf("%x", a)]
		r := e.add(ev, "Syscall", "")
		if name != "" {
			r.name = "Syscall/" + name
		} else {
			r.addr = e.place(0, a)
		}
		r.open = true
		e.calls[ev.TID] = append(e.calls[ev.TID], r)
	case 52: // SysClExit
		if !e.show["syscall"] || !e.who(ev) {
			return
		}
		if l := e.calls[ev.TID]; len(l) > 0 {
			e.calls[ev.TID] = l[:len(l)-1]
			r := l[len(l)-1]
			e.end(r, ev.Time, p.u32())
			// Those of windows and graphics return other things.
			if strings.HasPrefix(r.name, "Syscall/NtUser") || strings.HasPrefix(r.name, "Syscall/NtGdi") {
				r.hasStatus = false
			}
		}
	case 46: // SampledProfile
		if !e.show["profile"] {
			return
		}
		e.samples++
		ip := p.u64()
		ev.TID = p.u32()
		ev.PID = e.threads[ev.TID]
		if ev.TID == 0 || !e.in(ev.PID) {
			return
		}
		r := e.add(ev, "Profile", "")
		r.addr, r.quiet = e.place(ev.PID, ip), true
	case 66, 67, 68, 69: // threaded DPC, interrupt, DPC, timer DPC
		if !e.show["dpc"] {
			return
		}
		begin, routine := int64(p.u64()), p.u64()
		// They interrupt whatever runs: they belong to no process.
		ev.PID, ev.TID = 0, 0
		r := e.add(ev, map[uint8]string{66: "DPC/Threaded", 67: "Interrupt", 68: "DPC", 69: "DPC/Timer"}[ev.Opcode], fmt.Sprintf("cpu %d", ev.CPU))
		r.dur, r.addr = max(ev.Time-begin, 0), e.place(0, routine)
	}
}

var fileOps = map[uint8]string{64: "File/Create", 65: "File/Cleanup", 66: "File/Close", 67: "File/Read", 68: "File/Write", 69: "File/SetInfo", 70: "File/Delete", 71: "File/Rename", 72: "File/List", 73: "File/Flush", 74: "File/QueryInfo", 75: "File/FSControl", 77: "File/Notify"}

var dispositions = []string{"supersede", "open", "create", "open or create", "overwrite", "overwrite or create"}

func (e *Engine) file(ev *Event, p *payload) {
	switch ev.Opcode {
	case 0, 32, 35, 36:
		k := p.u64()
		if n := p.wide(); n != "" {
			e.files[k] = e.path(n)
		}
		return
	case 76: // the end of an operation
		irp := p.u64()
		info := p.u64()
		if r := e.irps[irp]; r != nil {
			delete(e.irps, irp)
			if r.name == "File/Read" || r.name == "File/Write" {
				r.bytes = int64(info)
			}
			e.end(r, ev.Time, p.u32())
		}
		return
	}
	op := fileOps[ev.Opcode]
	if op == "" {
		return
	}
	var irp, obj, key uint64
	var text string
	switch ev.Opcode {
	case 64:
		irp, obj = p.u64(), p.u64()
		p.u32()
		opts := p.u32()
		p.take(8)
		e.files[obj] = e.path(p.wide())
		if d := opts >> 24; int(d) < len(dispositions) {
			text = ", " + dispositions[d]
		}
	case 67, 68:
		off := p.u64()
		irp, obj, key = p.u64(), p.u64(), p.u64()
		p.u32()
		text = fmt.Sprintf(", offset %d, %d bytes", off, p.u32())
	case 69, 70, 71, 74, 75:
		irp, obj, key = p.u64(), p.u64(), p.u64()
		p.take(12)
		c := p.u32()
		text = fmt.Sprintf(", class %d", c)
		if ev.Opcode == 75 {
			text = fmt.Sprintf(", 0x%x", c)
		}
	case 72, 77:
		irp, obj, key = p.u64(), p.u64(), p.u64()
		p.take(16)
		if n := p.wide(); n != "" {
			text = ", " + n
		}
	default:
		irp, obj, key = p.u64(), p.u64(), p.u64()
	}
	if p.bad || !e.show["file"] {
		return
	}
	if ev.PID == noID {
		e.who(ev)
	}
	if !e.in(ev.PID) {
		return
	}
	name := cmp.Or(e.files[obj], e.files[key])
	r := e.add(ev, op, name+text)
	if name == "" {
		r.object, r.names = key, e.files
	}
	if old := e.irps[irp]; old != nil { // reused, so it did end
		old.open = false
		e.finish(old)
	}
	r.open = true
	e.irps[irp] = r
}

var registryOps = map[uint8]string{10: "CreateKey", 11: "OpenKey", 12: "DeleteKey", 13: "QueryKey", 14: "SetValue", 15: "DeleteValue", 16: "QueryValue", 17: "EnumKey", 18: "EnumValue", 19: "QueryValues", 20: "SetKeyInfo", 21: "Flush", 27: "CloseKey", 28: "SetSecurity", 29: "QuerySecurity"}

func (e *Engine) registry(ev *Event, p *payload) {
	begin, status, index, kcb := int64(p.u64()), p.u32(), p.u32(), p.u64()
	name := p.wide()
	if p.bad {
		return
	}
	switch ev.Opcode {
	case 22, 24, 25: // a key, now or at either end of the trace
		e.keys[kcb] = keyPath(name)
		return
	case 23:
		delete(e.keys, kcb)
		return
	}
	op := registryOps[ev.Opcode]
	if op == "" || !e.show["registry"] || !e.in(ev.PID) {
		return
	}
	text := keyPath(name)
	var later uint64
	if base := e.keys[kcb]; kcb != 0 && !strings.HasPrefix(name, `\`) {
		if base == "" {
			later = kcb
		}
		if text = base; name != "" {
			text += `\` + name
		}
	}
	if ev.Opcode == 17 || ev.Opcode == 18 {
		text += fmt.Sprintf(", index %d", index)
	}
	r := e.add(ev, "Registry/"+op, text)
	r.status, r.hasStatus, r.object, r.names = status, true, later, e.keys
	if begin > 0 && begin <= ev.Time {
		r.dur = ev.Time - begin
	}
}

func keyPath(s string) string {
	for _, x := range [][2]string{{`\REGISTRY\MACHINE`, "HKLM"}, {`\REGISTRY\USER`, "HKU"}} {
		if len(s) >= len(x[0]) && strings.EqualFold(s[:len(x[0])], x[0]) {
			return x[1] + s[len(x[0]):]
		}
	}
	return s
}

var netOps = map[uint8]string{10: "Send", 11: "Receive", 12: "Connect", 13: "Disconnect", 14: "Retransmit", 15: "Accept", 16: "Reconnect"}

func (e *Engine) net(ev *Event, p *payload) {
	op, v6 := ev.Opcode, false
	if op >= 26 {
		op, v6 = op-16, true
	}
	name := netOps[op]
	if name == "" || !e.show["network"] {
		return
	}
	ev.PID = p.u32()
	size := p.u32()
	n := 4
	if v6 {
		n = 16
	}
	to, _ := netip.AddrFromSlice(p.take(n))
	from, _ := netip.AddrFromSlice(p.take(n))
	port := func() uint16 { return binary.BigEndian.Uint16(p.take(2)) }
	there, here := netip.AddrPortFrom(to, port()), netip.AddrPortFrom(from, port())
	if p.bad || !e.in(ev.PID) {
		return
	}
	proto := "TCP/"
	if ev.Provider == guidUDP {
		proto = "UDP/"
	}
	text := fmt.Sprintf("%s -> %s", here, there)
	if op == 11 || op == 15 {
		text = fmt.Sprintf("%s <- %s", here, there)
	}
	if size > 0 {
		text += fmt.Sprintf(", %d bytes", size)
	}
	if ev.TID == noID {
		ev.TID = 0
	}
	r := e.add(ev, proto+name, text)
	r.bytes = int64(size)
}

func (e *Engine) disk(ev *Event, p *payload) {
	op := map[uint8]string{10: "Disk/Read", 11: "Disk/Write"}[ev.Opcode]
	if op == "" || !e.show["disk"] {
		return
	}
	n := p.u32()
	p.u32()
	size := p.u32()
	p.u32()
	off, key := p.u64(), p.u64()
	p.u64()
	took := p.u64()
	ev.TID = p.u32()
	if p.bad {
		return
	}
	ev.PID = e.threads[ev.TID]
	if !e.in(ev.PID) {
		return
	}
	r := e.add(ev, op, fmt.Sprintf("disk %d, offset %d, %d bytes %s", n, off, size, e.files[key]))
	r.dur, r.bytes = int64(took), int64(size)
}

func (e *Engine) fault(ev *Event, p *payload) {
	if !e.show["memory"] {
		return
	}
	switch ev.Opcode {
	case 98, 99:
		base, size, pid, flags := p.u64(), p.u64(), p.u32(), p.u32()
		if p.bad || !e.in(pid) {
			return
		}
		ev.PID = pid
		name := "Memory/Alloc"
		if ev.Opcode == 99 {
			name = "Memory/Free"
		}
		var what []string
		for _, f := range []struct {
			bit  uint32
			name string
		}{{0x1000, "commit"}, {0x2000, "reserve"}, {0x4000, "decommit"}, {0x8000, "release"}} {
			if flags&f.bit != 0 {
				what = append(what, f.name)
			}
		}
		r := e.add(ev, name, fmt.Sprintf("0x%x, %d bytes, %s", base, size, strings.Join(what, " ")))
		r.bytes = int64(size)
	case 32: // a hard fault
		begin, off, va, key := int64(p.u64()), p.u64(), p.u64(), p.u64()
		ev.TID = p.u32()
		n := p.u32()
		ev.PID = e.threads[ev.TID]
		if p.bad || !e.in(ev.PID) {
			return
		}
		r := e.add(ev, "Memory/HardFault", fmt.Sprintf("0x%x, %d bytes at %d of %s", va, n, off, e.files[key]))
		r.dur, r.bytes = max(ev.Time-begin, 0), int64(n)
	}
}

func (e *Engine) pool(ev *Event, p *payload) {
	op := map[uint8]string{32: "Pool/Alloc", 33: "Pool/Alloc", 34: "Pool/Free", 35: "Pool/Free"}[ev.Opcode]
	if op == "" || !e.show["pool"] {
		return
	}
	p.u32()
	raw := p.take(4)
	size, at := int64(p.u64()), p.u64()
	if p.bad {
		return
	}
	tag := []byte{raw[0], raw[1], raw[2], raw[3] & 0x7f} // the top bit: protected
	for i, c := range tag {
		if c < ' ' || c > '~' {
			tag[i] = '.'
		}
	}
	if !e.who(ev) {
		e.lost++
	}
	alloc := op == "Pool/Alloc"
	if !alloc { // whoever frees it
		if b, ok := e.live[at]; ok {
			delete(e.live, at)
			t := e.tags[b.tag]
			t.Left--
			t.Bytes -= b.size
		}
	}
	if !e.in(ev.PID) {
		return
	}
	line := fmt.Sprintf("%s, %d bytes at 0x%x", tag, size, at)
	if alloc && (e.match == nil || e.match.MatchString(op+" "+line)) {
		t := e.tags[string(tag)]
		if t == nil {
			t = &PoolTag{Tag: string(tag)}
			e.tags[string(tag)] = t
		}
		t.Allocs++
		t.Left++
		t.Bytes += size
		e.live[at] = poolBlock{string(tag), size}
	}
	r := e.add(ev, op, line)
	r.bytes = size
}

func (e *Engine) object(ev *Event, p *payload) {
	op := map[uint8]string{32: "Handle/Create", 33: "Handle/Close", 34: "Handle/Duplicate"}[ev.Opcode]
	if op == "" || !e.show["handle"] || !e.who(ev) || !e.in(ev.PID) {
		return
	}
	obj := p.u64()
	h := p.u32()
	if ev.Opcode == 34 {
		to, pid := p.u32(), p.u32()
		typ := p.u16()
		e.add(ev, op, fmt.Sprintf("0x%x to 0x%x in %s(%d), %s 0x%x", h, to, e.procs[pid], pid, e.typeName(typ), obj))
		return
	}
	typ := p.u16()
	text := fmt.Sprintf("0x%x, %s 0x%x", h, e.typeName(typ), obj)
	if n := p.wide(); n != "" {
		text += " " + keyPath(n)
	}
	e.add(ev, op, text)
}

// ObjectTypes names the kernel's object types, which a trace has only numbers
// of.
func (e *Engine) ObjectTypes(names map[uint16]string) { e.types = names }

func (e *Engine) typeName(t uint16) string { return cmp.Or(e.types[t], fmt.Sprintf("type %d", t)) }

// Finish ends the report.
func (e *Engine) Finish() *Report {
	e.ending = true
	for _, r := range e.held {
		e.finish(r)
	}
	for i := range e.recent {
		if r := e.recent[(e.at+i)%len(e.recent)]; r != nil {
			r.aged = true
			e.finish(r)
		}
	}
	// What is left waits for an end that did not come.
	var rest []*row
	for _, l := range e.calls {
		rest = append(rest, l...)
	}
	for _, r := range e.irps {
		rest = append(rest, r)
	}
	slices.SortFunc(rest, func(a, b *row) int { return cmp.Compare(a.time, b.time) })
	for _, r := range rest {
		if r.open {
			r.open, r.unended = false, true
			e.finish(r)
		}
	}
	res := &e.res
	res.Run, res.Modules = e.run, e.modules
	res.Rows, res.Lines = []Row{}, []Line{}
	for _, r := range e.rows {
		res.Rows = append(res.Rows, *r)
	}
	slices.SortFunc(res.Rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(b.TotalUS, a.TotalUS), cmp.Compare(a.Name, b.Name))
	})
	const most = 2000 // by routine; qfa-server puts those of one function together
	if len(res.Rows) > most {
		res.Other, res.Rows = len(res.Rows)-most, res.Rows[:most]
	}
	slices.SortStableFunc(e.lines, func(a, b *row) int { return cmp.Compare(a.time, b.time) })
	left := e.spec.MaxBytes
	for _, r := range e.lines {
		l := Line{Text: e.line(r)}
		if left -= len(l.Text) + 1; left < 0 {
			break
		}
		if r.addr != 0 {
			l.Frame = &procstack.Frame{PC: r.addr, Exact: true}
		}
		res.Lines = append(res.Lines, l)
	}
	for _, s := range e.stacks {
		res.Stacks = append(res.Stacks, *s)
	}
	slices.SortFunc(res.Stacks, func(a, b Stack) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(b.TotalUS, a.TotalUS), cmp.Compare(a.Name, b.Name), cmp.Compare(len(a.Frames), len(b.Frames)))
	})
	res.Stacks = res.Stacks[:min(len(res.Stacks), e.spec.Top)]
	for p, n := range e.outside {
		res.Outside = append(res.Outside, Outside{fmt.Sprintf("%s(%d)", cmp.Or(e.procs[p], "?"), p), n})
	}
	slices.SortFunc(res.Outside, func(a, b Outside) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Process, b.Process))
	})
	res.Outside = res.Outside[:min(len(res.Outside), 8)]
	for _, t := range e.tags {
		if t.Left > 0 {
			res.Pool = append(res.Pool, *t)
		}
	}
	slices.SortFunc(res.Pool, func(a, b PoolTag) int { return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Tag, b.Tag)) })
	res.Pool = res.Pool[:min(len(res.Pool), 20)]
	if e.lost > 0 && e.spec.All {
		res.Notes = append(res.Notes, fmt.Sprintf("%d events of unknown threads were left out", e.lost))
	}
	if e.show["profile"] && e.samples == 0 {
		res.Notes = append(res.Notes, "no profile: Windows samples by the processor's performance counters, and this VM's has none (TCG, HVF)")
	}
	return res
}
