package vmm

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseRAM(t *testing.T) {
	for in, want := range map[string]int64{"4G": 4096, "512M": 512, "2048": 2048, "1.5G": 1536, "8GiB": 8192, "1T": 1 << 20} {
		if got, err := ParseRAM(in); err != nil || got != want {
			t.Errorf("ParseRAM(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "lots", "-1G"} {
		if _, err := ParseRAM(in); err == nil {
			t.Errorf("ParseRAM(%q) accepted", in)
		}
	}
}

func TestAdmit(t *testing.T) {
	m, err := New(Config{Root: t.TempDir(), Limits: Limits{MaxVMs: 3, MaxRAMMiB: 8192, MaxCPUs: 6}})
	if err != nil {
		t.Fatal(err)
	}
	r1, err := m.admit("a", "4G", 2, true)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := m.admit("b", "4G", 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.admit("c", "1G", 1, true); !errors.Is(err, ErrQuota) || !strings.Contains(err.Error(), "QFA_MAX_RAM_MIB") {
		t.Fatalf("RAM over the limit: %v", err)
	}
	if err := m.precheck("2G", 1, 2); err == nil {
		t.Fatal("precheck of 2 clones passed with no RAM left")
	}
	r1()
	if err := m.precheck("2G", 1, 2); err != nil {
		t.Fatalf("precheck: %v", err)
	}
	if _, err := m.admit("c", "1G", 5, true); err == nil || !strings.Contains(err.Error(), "QFA_MAX_CPUS") {
		t.Fatalf("CPUs over the limit: %v", err)
	}
	r3, err := m.admit("c", "1G", 1, true)
	if err != nil {
		t.Fatal(err)
	}
	r4, err := m.admit("d", "1G", 1, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.admit("e", "1G", 1, true); err == nil || !strings.Contains(err.Error(), "QFA_MAX_VMS") {
		t.Fatalf("VMs over the limit: %v", err)
	}
	// Restarting a VM takes no new slot.
	if r, err := m.admit("e", "1G", 1, false); err != nil {
		t.Fatalf("start: %v", err)
	} else {
		r()
	}
	r2()
	r3()
	r4()
	if u := m.Usage(); u.RAMMiB != 0 || u.CPUs != 0 || u.VMs != 0 {
		t.Fatalf("usage after release = %+v", u)
	}
}

func TestDiskFloor(t *testing.T) {
	m, err := New(Config{Root: t.TempDir(), Limits: Limits{MinFreeGiB: 1 << 30}}) // more than any disk
	if err != nil {
		t.Fatal(err)
	}
	if err := m.checkDisk(1<<30, "a test"); !errors.Is(err, ErrQuota) {
		t.Fatalf("checkDisk = %v", err)
	}
	m.cfg.Limits.MinFreeGiB = 0
	if err := m.checkDisk(1<<30, "a test"); err != nil {
		t.Fatal(err)
	}
}

func TestReapNoExpiry(t *testing.T) {
	m, err := New(Config{Root: t.TempDir(), Limits: Limits{TTLGrace: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	m.reap(t.Context(), time.Now()) // no VMs: nothing to do, no panic
}

func TestIsolatedScript(t *testing.T) {
	s := netScript(true)
	for _, want := range []string{"192.168.0.0/16", "172.16.0.0/12", "fc00::/7", "--dport 53", "-j REJECT --reject-with", "icmp-admin-prohibited", "exec /run/entry.sh", "set -eu"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if !strings.Contains(netScript(false), "QFA_FW_IN") || strings.Contains(netScript(false), "QFA_ISOLATE") {
		t.Error("plain network script")
	}
	if e := netEntrypoint(true); e[0] != "/usr/bin/tini" || e[len(e)-1] != s {
		t.Errorf("entrypoint = %v", e[:4])
	}
}
