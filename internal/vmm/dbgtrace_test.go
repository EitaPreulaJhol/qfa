package vmm

import (
	"context"
	"testing"
	"time"
)

func TestKallsyms(t *testing.T) {
	s := parseKallsyms([]byte("0000000000000000 A fixed_percpu_data\nffffffff81000100 T two\nffffffff81000000 T one\nffffffffc0000000 t probe\t[mydrv]\nbad\n"))
	if len(s) != 3 {
		t.Fatalf("%+v", s)
	}
	for v, want := range map[uint64]string{
		0xffffffff81000000: "one+0x0", 0xffffffff810000ff: "one+0xff", 0xffffffff81000104: "two+0x4",
		0xffffffffc0000010: "probe+0x10 [mydrv]", 0xffffffff80ffffff: "", 0xffffffffd0000000: "",
	} {
		if got := kallsymAt(s, v); got != want {
			t.Errorf("0x%x: %q, want %q", v, got, want)
		}
	}
}

func TestTraceValues(t *testing.T) {
	for v, want := range map[string]string{"-1": "0xffffffffffffffff", "18446744073709551615": "0xffffffffffffffff", "16": "0x10", "[ ZF ]": "[ ZF ]"} {
		if got := hexValue(v); got != want {
			t.Errorf("%s: %s", v, got)
		}
	}
	if s := showMemory([]byte("ab\x00c"), "str"); s != "ab" {
		t.Errorf("str %q", s)
	}
	if s := showMemory([]byte("a\x00\xe9\x00\x00\x00x\x00"), "wstr"); s != "aé" {
		t.Errorf("wstr %q", s)
	}
	if s := showMemory([]byte{1, 0xff}, ""); s != "01ff" {
		t.Errorf("hex %q", s)
	}
}

func TestModuleOf(t *testing.T) {
	list := "fffff80000000000\t\\SystemRoot\\system32\\ntoskrnl.exe\r\nfffff80010000000\t\\??\\C:\\x\\My.sys\r\n0\thidden.sys\r\n"
	for v, want := range map[uint64]string{0xfffff80000001000: "ntoskrnl.exe", 0xfffff80010000010: "my.sys", 0xfffff80050000000: "", 5: ""} {
		if got := moduleOf(list, v); got != want {
			t.Errorf("0x%x: %q, want %q", v, got, want)
		}
	}
}

func TestTraceRefuses(t *testing.T) {
	m, vm, _ := collectVM(t)
	five := make([]TracePoint, 5)
	for i := range five {
		five[i].Location = string(rune('a' + i))
	}
	for name, c := range map[string]struct {
		os, accel string
		points    []TracePoint
	}{
		"hvf":        {"linux", "hvf", five[:1]},
		"none":       {"linux", "tcg", nil},
		"twice":      {"linux", "tcg", []TracePoint{{Location: "a"}, {Location: "a"}}},
		"line":       {"linux", "tcg", []TracePoint{{Location: "a\nshell id"}}},
		"memory":     {"linux", "tcg", []TracePoint{{Location: "a", Memory: []TraceMem{{Addr: "$rdi", Len: 1 << 20}}}}},
		"patchguard": {"windows", "kvm", five},
	} {
		vm.OS, vm.Accel = c.os, c.accel
		if _, err := m.DebugTrace(context.Background(), vm.ID, DebugTraceOptions{Points: c.points, Duration: time.Second, MaxHits: 1}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
