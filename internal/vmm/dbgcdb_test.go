package vmm

import (
	"reflect"
	"testing"
)

func TestCDBOutput(t *testing.T) {
	out := "Breakpoint 0 hit\nKERNELBASE!CreateFileW:\n00007ffb`1a2b3c40 488bc4          mov     rax,rsp"
	st := cdbStop(out)
	if st.Reason != "breakpoint-hit" || st.Bkpt != "0" || st.Frame == nil || st.Frame.Func != "KERNELBASE!CreateFileW" || st.Frame.Addr != "0x7ffb1a2b3c40" {
		t.Errorf("%+v %+v", st, st.Frame)
	}
	st = cdbStop("(1a2c.b40): Access violation - code c0000005 (first chance)\nFirst chance exceptions are reported before any exception handling.\napp!crash+0x12 [C:\\src\\app.c @ 7]:\n00007ff6`00001012 c70000000000    mov     dword ptr [rax],0")
	if st.Reason != "exception" || st.Signal != "Access violation (c0000005)" || st.Frame.File != `C:\src\app.c` || st.Frame.Line != "7" {
		t.Errorf("%+v %+v", st, st.Frame)
	}
	fr := cdbFrames("rip=00007ffb1cbad3f4\n # Child-SP          RetAddr               Call Site\n00 000000d9`e8d8f6c8 00007ffb`1a24305e     ntdll!NtWaitForSingleObject+0x14\n01 000000d9`e8d8f6d0 00007ff6`fc4d1a4c     KERNELBASE!WaitForSingleObjectEx+0x8e [d:\\x y\\a.c @ 12]\n")
	want := []Frame{{Level: "0", Addr: "0x7ffb1cbad3f4", Func: "ntdll!NtWaitForSingleObject+0x14"},
		{Level: "1", Addr: "0x7ffb1a24305e", Func: "KERNELBASE!WaitForSingleObjectEx+0x8e", File: `d:\x y\a.c`, Line: "12"}}
	if !reflect.DeepEqual(fr, want) {
		t.Errorf("%+v", fr)
	}
	before := "     0 e Disable Clear  00007ffb`1a2b3c40     0001 (0001)  0:**** KERNELBASE!CreateFileW\n"
	b := cdbNewBreak(before, before+"     1 e Disable Clear  00007ffb`1a2b4000     0001 (0001)  0:**** KERNELBASE!ReadFile")
	if b == nil || b.Number != "1" || b.Addr != "0x7ffb1a2b4000" || b.Pending != "" {
		t.Errorf("%+v", b)
	}
	if b := cdbNewBreak("", "     0 eu             0001 (0001) (later!Go)"); b == nil || b.Pending == "" {
		t.Errorf("%+v", b)
	}
	for cmd, want := range map[string]bool{"g": true, "gu": true, "p": true, "~0 t": true, "r": false, "u rip": false, "k": false, "tct": true} {
		if cdbResumeRe.MatchString(cmd) != want {
			t.Errorf("%q resumes: %v", cmd, !want)
		}
	}
	if !cdbPromptRe.MatchString("ntdll!x\n0:000> ") || cdbPromptRe.MatchString("0:000> r") {
		t.Error("prompt")
	}
}

func TestParsePS(t *testing.T) {
	out := "0 [System Process]\r\n0 notepad.exe\r\n4 System\r\n2020 qemu-ga.exe\r\n512 notepad.exe\r\n"
	p, err := parsePS(out, UserDebugOptions{Name: "Notepad"}).pick(UserDebugOptions{Name: "Notepad"})
	if err != nil || p.PID != 512 {
		t.Errorf("%+v %v", p, err)
	}
	if _, err := parsePS(out, UserDebugOptions{PID: 2020}).pick(UserDebugOptions{PID: 2020}); err == nil {
		t.Error("the agent was accepted")
	}
}
