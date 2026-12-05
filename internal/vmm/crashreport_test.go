package vmm

import (
	"strings"
	"testing"
	"time"

	"qfa/internal/events"
)

const nullDeref = `[   61.290874] BUG: kernel NULL pointer dereference, address: 0000000000000000
[   61.291437] #PF: supervisor write access in kernel mode
[   61.291817] #PF: error_code(0x0002) - not-present page
[   61.292201] PGD 0 P4D 0
[   61.292407] Oops: Oops: 0002 [#1] PREEMPT SMP NOPTI
[   61.292776] CPU: 1 UID: 0 PID: 391 Comm: insmod Tainted: G           O       6.12.120 #1
[   61.293468] RIP: 0010:qfa_hello_init+0x15/0xff0 [qfa_hello]
[   61.293912] Code: Unable to access opcode bytes at 0xffffffffc0204feb.
[   61.294421] RSP: 0018:ffffc90000a8bd68 EFLAGS: 00010246
[   61.295000] Call Trace:
[   61.295200]  <TASK>
[   61.295300]  ? __die+0x23/0x70
[   61.295400]  ? page_fault_oops+0x170/0x4c0
[   61.295500]  ? qfa_hello_init+0x15/0xff0 [qfa_hello]
[   61.295600]  ? exc_page_fault+0x7f/0x180
[   61.295700]  ? asm_exc_page_fault+0x26/0x30
[   61.295800]  ? __pfx_qfa_hello_init+0x10/0x10 [qfa_hello]
[   61.295900]  do_one_initcall+0x58/0x300
[   61.296000]  do_init_module+0x60/0x230
[   61.296100]  __do_sys_finit_module+0x26b/0x350
[   61.296200]  do_syscall_64+0x82/0x190
[   61.296300]  entry_SYSCALL_64_after_hwframe+0x76/0x7e
[   61.296400]  </TASK>
[   61.296500] Modules linked in: qfa_hello(O+)
[   61.296600] CR2: 0000000000000000
[   61.296700] ---[ end trace 0000000000000000 ]---
[   61.296800] Kernel panic - not syncing: Fatal exception
root@debian:~# `

func TestParseLinuxReport(t *testing.T) {
	p := parseLinuxReport(nullDeref)
	if p.title != "BUG: kernel NULL pointer dereference in qfa_hello_init [qfa_hello]" {
		t.Errorf("title %q", p.title)
	}
	if p.culprit == nil || p.culprit.Function != "qfa_hello_init" || p.culprit.Offset != "+0x15/0xff0" {
		t.Errorf("culprit %+v", p.culprit)
	}
	st := p.stacks["call_trace"]
	if len(st) != 11 || !st[0].Unreliable || st[6].Function != "do_one_initcall" || st[6].Unreliable {
		t.Errorf("stack %+v", st)
	}
	if last := p.lines[len(p.lines)-1]; !strings.Contains(last, "end trace") {
		t.Errorf("report should end at the end marker, ends with %q", last)
	}

	kasan := `[   10.1] ==================================================================
[   10.1] BUG: KASAN: slab-out-of-bounds in foo_write+0x4a/0x90 [foo]
[   10.1] Write of size 4 at addr ffff888003a1b3a8 by task sh/233
[   10.1] Call Trace:
[   10.1]  <TASK>
[   10.1]  dump_stack_lvl+0x5d/0x80
[   10.1]  print_report+0xcf/0x630
[   10.1]  kasan_report+0xc8/0x100
[   10.1]  foo_write+0x4a/0x90 [foo]
[   10.1]  vfs_write+0x1b2/0x6f0
[   10.1]  </TASK>
[   10.1] Allocated by task 233:
[   10.1]  kasan_save_stack+0x30/0x50
[   10.1]  foo_open+0x20/0x40 [foo]
[   10.1] Freed by task 230:
[   10.1]  kfree+0x10/0x40
[   10.1] ==================================================================
[   10.2] next`
	// The event's cursor points at the BUG line.
	p = parseLinuxReport(kasan[strings.Index(kasan, "[   10.1] BUG"):])
	if p.title != "KASAN: slab-out-of-bounds in foo_write [foo]" || p.culprit == nil || p.culprit.Function != "foo_write" {
		t.Errorf("kasan title %q culprit %+v", p.title, p.culprit)
	}
	if len(p.stacks["allocated"]) != 2 || len(p.stacks["freed"]) != 1 {
		t.Errorf("kasan stacks %+v", p.stacks)
	}

	gpf := "   14.4] Oops: general protection fault, probably for non-canonical address 0xdffffc0000000000: 0000 [#1] PREEMPT SMP KASAN PTI\n[   14.4] RIP: 0010:qfa_hello_init+0x76/0xff0 [qfa_hello]\n"
	if p := parseLinuxReport(gpf); p.title != "general protection fault in qfa_hello_init [qfa_hello]" {
		t.Errorf("gpf %q", p.title)
	}

	warn := "[    5.0] WARNING: CPU: 0 PID: 12 at drivers/foo/bar.c:42 bar_probe+0x33/0x80 [bar]\n[    5.0] Modules linked in: bar\n"
	p = parseLinuxReport(warn)
	if p.title != "WARNING in bar_probe [bar]" || p.warnFile != "drivers/foo/bar.c:42" {
		t.Errorf("warn %q %q", p.title, p.warnFile)
	}
	// Signatures do not depend on addresses or task ids.
	a := parseLinuxReport("[ 1.0] BUG: unable to handle page fault for address: ffffc90000a8bd68\n[ 1.0] RIP: 0010:baz+0x1/0x2\n").sig
	b := parseLinuxReport("[ 9.0] BUG: unable to handle page fault for address: ffff888003a1b3a8\n[ 9.0] RIP: 0010:baz+0x9/0x2\n").sig
	if a != b || a != "BUG: unable to handle page fault in baz" {
		t.Errorf("signatures %q %q", a, b)
	}
}

func TestPickCrash(t *testing.T) {
	t0 := time.Now()
	evs := []events.Event{
		{Seq: 1, Class: events.ClassCrash, Type: "oops", Time: t0},
		{Seq: 2, Class: events.ClassLifecycle, Type: "reset", Time: t0.Add(time.Second)},
		{Seq: 3, Class: events.ClassCrash, Type: "oops", Time: t0.Add(2 * time.Second)},
		{Seq: 4, Class: events.ClassCrash, Type: "kernel_panic", Time: t0.Add(2 * time.Second)},
	}
	if e, err := pickCrash(evs, 0); err != nil || e.Seq != 3 {
		t.Errorf("latest burst starts at 3, got %d %v", e.Seq, err)
	}
	if e, err := pickCrash(evs, 1); err != nil || e.Seq != 1 {
		t.Errorf("seq 1: %d %v", e.Seq, err)
	}
	if _, err := pickCrash(evs, 2); err == nil {
		t.Errorf("seq 2 is not a crash")
	}
}

func TestParseAddr2line(t *testing.T) {
	out := "0xffffffff810027a0: do_one_initcall at /src/init/main.c:1231\n0x25: inner at /w/a.c:10 (discriminator 2)\n (inlined by) outer at /w/a.c:30\n0x40: ?? ??:0\n"
	r := parseAddr2line(out)
	if len(r) != 3 || r[1][0].loc != "/w/a.c:10" || r[1][1].fn != "outer" || r[2][0].loc != "" {
		t.Errorf("%+v", r)
	}
}

func TestSigBook(t *testing.T) {
	var b sigBook
	b.note("x", "vm1", 3)
	b.note("x", "vm1", 3) // the same crash asked again
	s := b.note("x", "vm2", 1)
	if s.Count != 2 || s.FirstVM != "vm1" || len(s.VMs) != 2 {
		t.Errorf("%+v", s)
	}
}

func TestParseAnalyze(t *testing.T) {
	out := `BUGCHECK_CODE:  d1

BUGCHECK_P1: 0

KEY_VALUES_STRING: 1

    Key  : Bugcheck.Code.LegacyAPI
    Value: 0xd1

    Key  : Failure.Bucket
    Value: AV_qfa_hello_win!DriverEntry

STACK_TEXT:
ffff 0000 : nt!KeBugCheckEx
ffff 0000 : qfa_hello_win!DriverEntry+0x1f

SYMBOL_NAME:  qfa_hello_win!DriverEntry+1f

MODULE_NAME: qfa_hello_win
`
	var bc Bugcheck
	st := parseAnalyze(out, &bc)
	if bc.Bucket != "AV_qfa_hello_win!DriverEntry" || bc.Code != "0xD1" || bc.Module != "qfa_hello_win" || bc.Symbol != "qfa_hello_win!DriverEntry+1f" {
		t.Errorf("%+v", bc)
	}
	if !strings.Contains(st, "DriverEntry+0x1f") || strings.Contains(st, "SYMBOL_NAME") {
		t.Errorf("stack %q", st)
	}
}

func TestTraceValidation(t *testing.T) {
	for _, p := range []string{"p:open do_sys_openat2 dfd=%di", "r:open_ret do_sys_openat2 ret=$retval", "p do_sys_open"} {
		if !probeRe.MatchString(p) {
			t.Errorf("probe %q refused", p)
		}
	}
	for _, p := range []string{"p:x foo; rm -rf /", "p:x foo `id`", "p:x foo\nbar"} {
		if probeRe.MatchString(p) {
			t.Errorf("probe %q accepted", p)
		}
	}
	if m := probeNameRe.FindStringSubmatch("p:open do_sys_openat2 dfd=%di "); m == nil || m[2] != "open" {
		t.Errorf("probe name %v", m)
	}
	if !traceFilterRe.MatchString(":mod:qfa_hello") || traceFilterRe.MatchString("a b") || !traceEventRe.MatchString("sched:sched_switch") || traceEventRe.MatchString("a;b") {
		t.Errorf("filters")
	}
}

func TestDiffBytes(t *testing.T) {
	a := make([]byte, 64)
	b := make([]byte, 64)
	copy(b, a)
	b[3], b[5] = 1, 2 // one run (gap < 8)
	b[40] = 9         // another
	n, runs, qw := diffBytes(0x1000, a, b)
	if n != 3 || len(runs) != 2 || runs[0].Offset != 3 || runs[0].Len != 3 || runs[1].Addr != "0x1028" || len(qw) != 2 || qw[0].New != "0x0000020001000000" {
		t.Errorf("%d %+v %+v", n, runs, qw)
	}
}

func TestParseBugcheckDoc(t *testing.T) {
	out := "Loading unloaded module list\r\n...\r\nCRITICAL_STRUCTURE_CORRUPTION (109)\r\nThis BugCheck is generated when the kernel detects that critical kernel code or\r\ndata have been corrupted.\r\nArguments:\r\nArg1: a3a01f5893d0d2b9, Reserved\r\nArg2: b3b72bdee6bd3c7c, Reserved\r\nArg3: 0000000000000000, Failure type dependent information\r\nArg4: 0000000000000001, Type of corrupted region, can be\r\n\t0   : A generic data region\r\n\t1   : Modification of a function or .pdata\r\n\t1c  : Driver object corruption\r\n\r\n1: kd> "
	desc, args := parseBugcheckDoc(out)
	if !strings.HasPrefix(desc, "This BugCheck is generated") || !strings.HasSuffix(desc, "corrupted.") {
		t.Fatalf("desc %q", desc)
	}
	if len(args) != 4 || args[0].Value != "0xa3a01f5893d0d2b9" || args[2].Meaning != "Failure type dependent information" {
		t.Fatalf("args %+v", args)
	}
	if args[3].Decoded != "0x1: Modification of a function or .pdata" || args[3].Meaning != "Type of corrupted region, can be" {
		t.Fatalf("arg4 %+v", args[3])
	}
	// A wrapped meaning without a list of values.
	_, args = parseBugcheckDoc("DRIVER_IRQL_NOT_LESS_OR_EQUAL (d1)\nAn attempt was made.\nArguments:\nArg1: fffff80012345678, memory referenced\nArg2: 0000000000000002, IRQL\nArg3: 0000000000000000, value 0 = read operation, 1 = write operation\nArg4: fffff80012345678, address which referenced memory\n\nDebugging Details:\n")
	if len(args) != 4 || args[3].Meaning != "address which referenced memory" || args[1].Decoded != "" {
		t.Fatalf("d1 args %+v", args)
	}
	if d, a := parseBugcheckDoc("no documentation here"); d != "" || a != nil {
		t.Fatal("parsed garbage")
	}
}

func TestLnFirst(t *testing.T) {
	out := "Browse module\nSet bu breakpoint\n\n(fffff806`dce53900)   nt!NtShutdownSystem   |  (fffff806`dce53980)   nt!HdlspUTF8Encode\nExact matches:\n"
	if got := lnFirst(out); got != "nt!NtShutdownSystem" {
		t.Fatalf("got %q", got)
	}
	if got := lnFirst("no symbols\n"); got != "" {
		t.Fatalf("got %q", got)
	}
}
