package vmm

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitCrashOutput(t *testing.T) {
	cmds := []string{"mod -s a /x/a.ko", "mod -s b /x/b.ko", "sys", "bt"}
	text := strings.Join([]string{
		"crash 9.0.3 banner", "please wait...",
		crashMarker + " 0", "     MODULE   NAME   ...", "ffff  a  /x/a.ko",
		crashMarker + " 1", "mod: cannot find or load object file for b module",
		crashMarker + " 2", "      KERNEL: vmlinux", "    PANIC: \"Oops\"",
		crashMarker + " 3", "PID: 222  TASK: ffff  COMMAND: \"insmod\"", "",
		crashMarker + " 4", "",
	}, "\n")
	got := splitCrashOutput(text, cmds, 2, 1<<10)
	want := []CrashOutput{
		{Command: "mod -s b /x/b.ko", Output: "mod: cannot find or load object file for b module"},
		{Command: "sys", Output: "KERNEL: vmlinux\n    PANIC: \"Oops\""},
		{Command: "bt", Output: "PID: 222  TASK: ffff  COMMAND: \"insmod\""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	if splitCrashOutput("crash: cannot open dump", cmds, 2, 100) != nil {
		t.Fatal("expected nil without markers")
	}
}

func TestModuleName(t *testing.T) {
	if got := moduleName("/a/b/my-drv.ko"); got != "my_drv" {
		t.Fatal(got)
	}
}

func TestParseVerifierSettings(t *testing.T) {
	out := "Verifier Flags: 0x000209bb\n\n  Standard Flags:\n\n    [X] 0x00000001 Special pool.\n\n  Verified Drivers:\n\n    qfa_hello_win.sys\n    Beep.SYS\n"
	flags, drivers := parseVerifierSettings(out)
	if flags != 0x209bb || !reflect.DeepEqual(drivers, []string{"qfa_hello_win.sys", "beep.sys"}) {
		t.Fatalf("got %x %v", flags, drivers)
	}
	flags, drivers = parseVerifierSettings("Verifier Flags: 0x00000000\n  Verified Drivers:\n\n    None\n")
	if flags != 0 || len(drivers) != 0 {
		t.Fatalf("got %x %v", flags, drivers)
	}
	for in, want := range map[string]uint32{"standard": 0x209bb, "off": 0, "0x1": 1, "9": 9} {
		if got, err := verifierFlags(in); err != nil || got != want {
			t.Fatalf("%s: %x %v", in, got, err)
		}
	}
	if _, err := verifierFlags("bogus"); err == nil {
		t.Fatal("expected error")
	}
}

func TestBugcheckCPU(t *testing.T) {
	out := `System Processors:  (000000000000000f)
       Prcbs             Current         (pri) Next            (pri) Idle
  2    ffffb1815928a180  ffff8d8f6dda4080 ( 8)                       ffff8d8f63746280  ................
 # Child-SP          RetAddr               Call Site
00 ffffb181` + "`" + `59317b88 fffff801` + "`" + `ce772891     nt!KiCheckStall+0x88
01 ffffb181` + "`" + `59317d10 fffff801` + "`" + `ce86a42e     nt!KxNmiInterrupt+0x82
  3    ffffb18159376180  ffff8d8f686770c0 (13)                       ffff8d8f63757280  ................
 # Child-SP          RetAddr               Call Site
00 fffff589` + "`" + `06532b18 fffff801` + "`" + `5f6334e0     kdcom!READ_PORT_UCHAR+0x7
0a fffff589` + "`" + `06533570 fffff801` + "`" + `ced31e5f     nt!KeBugCheckEx+0x107
0d fffff589` + "`" + `06533710 fffff801` + "`" + `ceafaff8     qfa_hello_win!DriverEntry+0xfb
`
	if got := bugcheckCPU(out); got != 3 {
		t.Fatalf("got %d", got)
	}
	if got := bugcheckCPU("nothing"); got != -1 {
		t.Fatalf("got %d", got)
	}
}

func TestVerifierQueryAndFlags(t *testing.T) {
	out := "12/4/2026\nLevel: 000209BF\nRaiseIrqls: 3\nAllocationsFailedDeliberately: 7\n\nVerified drivers:\n\nName: qfa_hello_win.sys, loads: 2, unloads: 1\nCurrentPagedPoolAllocations: 0\nPeakNonPagedPoolUsageInBytes: 4096\n"
	stats, drv := parseVerifierQuery(out)
	if stats["AllocationsFailedDeliberately"] != 7 || stats["RaiseIrqls"] != 3 || len(drv) != 1 || drv[0]["name"] != "qfa_hello_win.sys" || drv[0]["loads"] != 2 || drv[0]["PeakNonPagedPoolUsageInBytes"] != int64(4096) {
		t.Errorf("%v %v", stats, drv)
	}
	win11 := "\r\nVerifier Flags: 0x000209bf\r\n\r\n    [X] 0x00000001 Special pool.\r\n\r\n  Verifier Statistics Summary\r\n\r\n    Raise IRQLs:                                     2\r\n    Pool Allocations Attempted:                      5\r\n    Pool Allocations Failed Deliberately:            1\r\n\r\n  Driver Verification List\r\n\r\n    MODULE: qfa_hello_win.sys (load: 1 / unload: 0)\r\n\r\n      Pool Allocation Statistics: ( NonPaged / Paged )\r\n\r\n        Current Pool Allocations:  (        3 /        0 )\r\n        Peak Pool Bytes:           (       64 /       16 )\r\n        Contiguous Memory Bytes:              0\r\n"
	stats, drv = parseVerifierQuery(win11)
	if stats["RaiseIRQLs"] != 2 || stats["PoolAllocationsFailedDeliberately"] != 1 || len(drv) != 1 || drv[0]["name"] != "qfa_hello_win.sys" || drv[0]["loads"] != 1 ||
		drv[0]["CurrentPoolAllocationsNonPaged"] != int64(3) || drv[0]["PeakPoolBytesPaged"] != int64(16) || drv[0]["ContiguousMemoryBytes"] != int64(0) {
		t.Errorf("win11: %v %v", stats, drv)
	}
	if f, err := parseVerifierFlagList("standard, low_resources"); err != nil || f != 0x209BF {
		t.Errorf("flags %x %v", f, err)
	}
	if _, err := parseVerifierFlagList("bogus"); err == nil {
		t.Errorf("bogus flag accepted")
	}
	if n := verifierFlagList(0x5); len(n) != 2 || n[0] != "low_resources" || n[1] != "special_pool" {
		t.Errorf("names %v", n)
	}
}
