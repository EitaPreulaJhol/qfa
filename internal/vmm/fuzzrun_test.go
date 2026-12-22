package vmm

import (
	"context"
	"reflect"
	"testing"

	"qfa/internal/fuzz"
)

func TestPageRuns(t *testing.T) {
	pages := []uint64{0x10000, 0x11000, 0x50000}
	got := pageRuns(pages, 100, 3*4096-200)
	if want := []pageRun{{0x10064, 2*4096 - 100}, {0x50000, 4096 - 100}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	if got := pageRuns(pages, 4096, 0); got != nil {
		t.Fatalf("%+v", got)
	}
}

func TestFuzzRefuses(t *testing.T) {
	m, vm, _ := collectVM(t)
	for name, c := range map[string]fuzz.Config{
		"nothing":  {MaxLen: 1},
		"both":     {MaxLen: 1, Device: "/dev/x", Command: []string{"x"}},
		"relative": {MaxLen: 1, Device: "x"},
		"ioctls":   {MaxLen: 1, Command: []string{"x"}, Ioctls: []uint32{1}},
		"length":   {MaxLen: 1 << 20, Device: "/dev/x"},
	} {
		if _, err := m.Fuzz(context.Background(), vm.ID, FuzzOptions{Config: c}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	vm.OS = "windows"
	if _, err := m.Fuzz(context.Background(), vm.ID, FuzzOptions{Config: fuzz.Config{MaxLen: 1, Device: "/dev/x"}}); err == nil {
		t.Error("windows: no error")
	}
}
