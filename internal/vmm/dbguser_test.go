package vmm

import (
	"context"
	"testing"
)

func TestUserTarget(t *testing.T) {
	two := parseUserTarget("server /usr/bin/gdbserver\npid 12 my daemon\npid 90 sh\nagent 400\n")
	if two.server != "/usr/bin/gdbserver" || two.agent != 400 || len(two.found) != 2 || two.found[0] != (DebuggedProcess{PID: 12, Name: "my daemon"}) {
		t.Fatalf("got %+v", two)
	}
	for name, c := range map[string]struct {
		out string
		o   UserDebugOptions
		pid int
	}{
		"one":     {"pid 12 x\nagent 4\n", UserDebugOptions{PID: 12}, 12},
		"none":    {"agent 4\n", UserDebugOptions{Name: "x"}, 0},
		"several": {"pid 1 x\npid 2 x\nagent 4\n", UserDebugOptions{Name: "x"}, 0},
		"agent":   {"pid 4 qemu-ga\nagent 4\n", UserDebugOptions{Name: "qemu-ga"}, 0},
	} {
		p, err := parseUserTarget(c.out).pick(c.o)
		if (err != nil) != (c.pid == 0) || (p != nil && p.PID != c.pid) {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
	if p, err := two.pick(UserDebugOptions{Command: []string{"/bin/true"}}); err != nil || !p.Started || p.Name != "/bin/true" {
		t.Errorf("command: %+v %v", p, err)
	}
	if n := inferiorPID("  Num  Description       Connection  Executable\n* 1    process 733       1 (remote | x)  target:/usr/bin/sleep\n"); n != 733 {
		t.Errorf("inferior %d", n)
	}
}

func TestDebugUserRefuses(t *testing.T) {
	m, vm, _ := collectVM(t)
	for name, c := range map[string]struct {
		os string
		o  UserDebugOptions
	}{
		"windows": {"windows", UserDebugOptions{PID: 4}},
		"nothing": {"linux", UserDebugOptions{}},
		"both":    {"linux", UserDebugOptions{PID: 4, Name: "x"}},
		"empty":   {"linux", UserDebugOptions{Command: []string{""}}},
	} {
		vm.OS = c.os
		if _, err := m.DebugUser(context.Background(), vm.ID, c.o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
