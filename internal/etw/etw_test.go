package etw

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestGUID(t *testing.T) {
	const s = "{edd08927-9cc4-4e65-b970-c2560fb5c289}"
	g, ok := ParseGUID(strings.Trim(s, "{}"))
	if !ok || g.String() != s || g[0] != 0x27 {
		t.Errorf("%v %v", g, ok)
	}
	if _, ok := ParseGUID("edd08927-9cc4"); ok {
		t.Error("half a GUID")
	}
	// What .NET's EventSource says of a source of that name.
	if g := NameGUID("Qfa.Test.Prov"); g.String() != "{5583e305-56e6-508e-e079-a59e7948aa9b}" || g != NameGUID("QFA.test.prov") {
		t.Error(g)
	}
}

func TestProvider(t *testing.T) {
	for s, want := range map[string]Provider{
		"A-B":        {"A-B", 5, ^uint64(0)},
		"*x.y:4":     {"*x.y", 4, ^uint64(0)},
		"{g}:2:0x10": {"{g}", 2, 16},
		"A::1":       {"A", 5, 1},
	} {
		if p, err := ParseProvider(s); err != nil || p != want {
			t.Errorf("%s: %+v %v", s, p, err)
		}
	}
	for _, s := range []string{"", "*", "a:x", "a:1:z", "a:1:2:3", "a:256"} {
		if _, err := ParseProvider(s); err == nil {
			t.Errorf("%q passed", s)
		}
	}
}

// data packs an event's fields.
func data(v ...any) (b []byte) {
	for _, x := range v {
		switch x := x.(type) {
		case uint16:
			b = binary.LittleEndian.AppendUint16(b, x)
		case uint32:
			b = binary.LittleEndian.AppendUint32(b, x)
		case uint64:
			b = binary.LittleEndian.AppendUint64(b, x)
		case []byte:
			b = append(b, x...)
		case string:
			for _, c := range utf16.Encode([]rune(x + "\x00")) {
				b = binary.LittleEndian.AppendUint16(b, c)
			}
		}
	}
	return b
}

func start(pid, parent uint32, name, cmd string) []byte {
	sid := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	return data(uint64(1), pid, parent, uint32(0), uint32(259), uint64(2), uint32(0), uint64(9), uint64(0), sid, []byte(name+"\x00"), cmd)
}

type feed struct {
	*Engine
	now int64
}

func (f *feed) ev(g GUID, op uint8, pid, tid uint32, b []byte) int64 {
	f.now += 10
	f.Event(&Event{Provider: g, Opcode: op, PID: pid, TID: tid, Time: f.now, Data: b})
	return f.now
}

func newFeed(t *testing.T, s ReportSpec, kernel ...string) *feed {
	t.Helper()
	if s.MaxBytes == 0 {
		s.MaxBytes = 1 << 16
	}
	s.Top = 10
	e, err := NewEngine(s, Run{PID: 100, Kernel: kernel}, 1e6, func(p string) string { return p })
	if err != nil {
		t.Fatal(err)
	}
	f := &feed{Engine: e}
	f.ev(guidProcess, 3, 4, 8, start(50, 4, "svc.exe", "svc"))
	f.ev(guidProcess, 1, 50, 51, start(100, 50, "cmd.exe", "cmd /c x"))
	f.ev(guidThread, 1, 50, 51, data(uint32(100), uint32(101)))
	f.ev(guidProcess, 1, 100, 101, start(200, 100, "x.exe", "x"))
	f.ev(guidThread, 1, 100, 101, data(uint32(200), uint32(201)))
	return f
}

func text(r *Report) string {
	var l []string
	for _, x := range r.Lines {
		l = append(l, x.Text)
	}
	return strings.Join(l, "\n")
}

func has(t *testing.T, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("no %q in:\n%s", w, s)
		}
	}
}

func TestScope(t *testing.T) {
	f := newFeed(t, ReportSpec{}, "process", "registry")
	reg := func(pid uint32, key string) {
		f.ev(guidRegistry, 11, pid, pid+1, data(uint64(f.now), uint32(0), uint32(0), uint64(0), key))
	}
	reg(50, "Elsewhere")
	reg(200, "Child")
	f.ev(guidProcess, 2, 200, 201, start(200, 100, "x.exe", ""))
	f.ev(guidProcess, 2, 100, 101, start(100, 50, "cmd.exe", ""))
	f.ev(guidProcess, 1, 50, 51, start(100, 50, "other.exe", "")) // the PIDs again
	f.ev(guidProcess, 1, 50, 51, start(200, 50, "other.exe", ""))
	reg(100, "Later")
	reg(200, "Later")
	s := text(f.Finish())
	has(t, s, "cmd.exe(100) 101 Process/Start x.exe(200) x", "x.exe(200) 201 Registry/OpenKey Child 10us")
	if strings.Contains(s, "Elsewhere") || strings.Contains(s, "Later") || strings.Contains(s, "other.exe") {
		t.Error(s)
	}
}

func TestFiles(t *testing.T) {
	f := newFeed(t, ReportSpec{}, "file", "registry")
	create := func(irp, obj uint64, name string) {
		f.ev(guidFile, 64, 200, 201, data(irp, obj, uint32(201), uint32(1<<24), uint32(0), uint32(0), name))
	}
	end := func(irp, info uint64, st uint32) { f.ev(guidFile, 76, 200, 201, data(irp, info, st)) }
	create(1, 11, `C:\a`)
	end(1, 1, 0)
	create(1, 12, `C:\none`)
	end(1, 0, 0xc0000034)
	f.ev(guidFile, 67, 200, 201, data(uint64(512), uint64(1), uint64(11), uint64(21), uint32(201), uint32(100), uint32(0)))
	end(1, 60, 0)
	// Opened before the trace: its name comes at the end. This one hangs.
	f.ev(guidFile, 67, 200, 201, data(uint64(0), uint64(2), uint64(13), uint64(23), uint32(201), uint32(8), uint32(0)))
	f.ev(guidRegistry, 16, 200, 201, data(uint64(f.now), uint32(0xc0000034), uint32(0), uint64(77), "Value"))
	f.ev(guidFile, 36, 4, 8, data(uint64(23), `C:\old`))
	f.ev(guidRegistry, 25, 4, 8, data(uint64(0), uint32(0), uint32(0), uint64(77), `\REGISTRY\MACHINE\Soft`))
	r := f.Finish()
	has(t, text(r), `File/Create C:\a, open 10us`, `File/Create C:\none, open 10us = OBJECT_NAME_NOT_FOUND`, `File/Read C:\a, offset 512, 100 bytes 10us`,
		`File/Read C:\old, offset 0, 8 bytes (it did not end)`, `Registry/QueryValue HKLM\Soft\Value 10us = OBJECT_NAME_NOT_FOUND`)
	for _, x := range r.Rows {
		if x.Name == "File/Create" && (x.Count != 2 || x.Failed != 1 || x.TotalUS != 20) || x.Name == "File/Read" && x.Bytes != 60 {
			t.Errorf("%+v", x)
		}
	}
}

func TestSyscallsAndStacks(t *testing.T) {
	const nt, user = uint64(0xfffff80000000000), uint64(0x7ff000000000)
	f := newFeed(t, ReportSpec{Syscalls: map[string]string{"fffff80000001000": "NtFoo"}}, "syscall")
	img := func(base uint64, pid uint32, name string) {
		f.ev(guidImage, 10, pid, 1, data(base, uint64(0x10000), pid, make([]byte, 36), name))
	}
	img(nt, 0, "nt")
	img(user, 200, "x.exe")
	on := func(tid uint32) { f.ev(guidThread, 36, noID, noID, data(tid, uint32(0))) }
	call := func(at uint64) int64 { return f.ev(guidPerf, 51, noID, noID, data(at)) }
	ret := func(st uint32) { f.ev(guidPerf, 52, noID, noID, data(st)) }
	call(nt + 0x1000) // of whom?
	for range 2 {
		on(201)
		at := call(nt + 0x1000)
		f.ev(guidStack, 32, noID, noID, data(uint64(at), uint32(200), uint32(201), nt+0x2000))
		f.ev(guidStack, 32, noID, noID, data(uint64(at), uint32(200), uint32(201), user+0x10, uint64(0x99)))
		on(51) // another process's thread, in between
		call(nt + 0x1000)
		ret(0)
		on(201)
		ret(0xc0000022)
	}
	call(nt + 0x3000)
	r := f.Finish()
	has(t, text(r), "x.exe(200) 201 Syscall/NtFoo 70us = ACCESS_DENIED", "Syscall (it did not end)")
	if len(r.Rows) != 2 || r.Rows[0].Count != 2 || r.Rows[0].Failed != 2 || r.Rows[1].Frame == nil {
		t.Fatalf("%+v", r.Rows)
	}
	if len(r.Stacks) != 1 || r.Stacks[0].Count != 2 || len(r.Stacks[0].Frames) != 3 || len(r.Modules) != 2 {
		t.Fatalf("%+v %+v", r.Stacks, r.Modules)
	}
	fr := r.Stacks[0].Frames
	if fr[0].PC != r.Modules[0].Base+0x2000 || fr[1].PC != r.Modules[1].Base+0x10 || fr[2].PC != 0x99 || r.Rows[1].Frame.PC != r.Modules[0].Base+0x3000 {
		t.Errorf("%+v in %+v", fr, r.Modules)
	}
	if a, b := r.Modules[0], r.Modules[1]; a.Base+a.Size > b.Base {
		t.Error("the modules overlap")
	}
}

func TestPool(t *testing.T) {
	f := newFeed(t, ReportSpec{}, "pool")
	do := func(op uint8, tag string, size, at uint64) {
		f.ev(guidPool, op, 200, 201, data(uint32(0), []byte(tag), size, at))
	}
	do(32, "Leak", 64, 1)
	do(32, "Leak", 32, 2)
	do(34, "Leak", 64, 1)
	do(32, "Good", 8, 3)
	do(34, "Good", 8, 3)
	r := f.Finish()
	if len(r.Pool) != 1 || r.Pool[0] != (PoolTag{"Leak", 2, 1, 32}) {
		t.Errorf("%+v", r.Pool)
	}
	has(t, text(r), "Pool/Alloc Leak, 64 bytes at 0x1")
}

func TestFilters(t *testing.T) {
	g := GUID{1}
	give := func(f *feed) *Report {
		for i, pid := range []uint32{100, 200, 50, 200} {
			f.Event(&Event{Provider: g, PID: pid, TID: pid + 1, Time: f.now + int64(i), Describe: func(bool) (string, string) { return "P/E", strings.Repeat("v", i+1) }})
		}
		return f.Finish()
	}
	r := give(newFeed(t, ReportSpec{}))
	if r.Events != 3 || len(r.Outside) != 1 || r.Outside[0] != (Outside{"svc.exe(50)", 1}) {
		t.Errorf("%+v", r)
	}
	if r = give(newFeed(t, ReportSpec{Names: []string{"svc"}})); r.Events != 4 {
		t.Errorf("names: %d", r.Events)
	}
	if r = give(newFeed(t, ReportSpec{All: true, Match: "X.EXE.*vv$"})); r.Events != 2 {
		t.Errorf("match: %d %s", r.Events, text(r))
	}
	if r = give(newFeed(t, ReportSpec{Skip: 1, MaxBytes: 40})); len(r.Lines) != 1 || r.Matched != 3 || !strings.HasSuffix(r.Lines[0].Text, " vv") {
		t.Errorf("skip: %d of %d\n%s", len(r.Lines), r.Matched, text(r))
	}
	if r = give(newFeed(t, ReportSpec{Failed: true})); r.Events != 0 {
		t.Errorf("failed: %d", r.Events)
	}
	if _, err := NewEngine(ReportSpec{Match: "("}, Run{}, 1, nil); err == nil {
		t.Error("a bad regexp passed")
	}
}

// Whatever the bytes are, it must not crash.
func TestShort(t *testing.T) {
	var all []string
	for _, g := range Groups {
		all = append(all, g.Name)
	}
	f := newFeed(t, ReportSpec{All: true}, all...)
	for _, g := range kernelGUIDs {
		for op := range 100 {
			for n := range 70 {
				b := make([]byte, n)
				for i := range b {
					b[i] = byte(i*7 + op)
				}
				f.ev(g, uint8(op), 200, 201, b)
			}
		}
	}
	f.Finish()
}
