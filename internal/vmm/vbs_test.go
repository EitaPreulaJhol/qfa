package vmm

import (
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseSKLine(t *testing.T) {
	sk, ok := parseSKLine("SecureKernel virtual image base = 0xFFFFF8062E429000 Image size = 0x175000 Entry point = 0xFFFFF8062E4B03C8\r")
	if !ok || sk.Base != "0xfffff8062e429000" || sk.Size != "0x175000" || sk.Entry != "0xfffff8062e4b03c8" {
		t.Fatalf("got %+v %v", sk, ok)
	}
	if _, ok := parseSKLine("Rebase Hv by: 2000000"); ok {
		t.Fatal("matched an unrelated line")
	}
}

func TestParseVBSStatus(t *testing.T) {
	st, _, err := parseVBSStatus("\r\n{\"status\":2,\"available\":[1,5],\"required\":[1],\"services\":[1],\"hypervisor\":true,\"launch\":\"Auto\",\"bootdebug\":true,\"hvci\":false}\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.StatusText != "running" || !hasInt(st.Available, 1) || st.Launch != "Auto" || !st.BootDebug || !st.Hypervisor {
		t.Fatalf("got %+v", st)
	}
	st, note, err := parseVBSStatus(`{"status":0,"available":null,"required":[],"services":[0],"hypervisor":false,"note":"no WMI"}`)
	if err != nil || st.StatusText != "off" || st.Available == nil || note != "no WMI" {
		t.Fatalf("got %+v %v", st, err)
	}
	if _, _, err := parseVBSStatus("Get-CimInstance : Invalid namespace"); err == nil {
		t.Fatal("no error for non-JSON output")
	}
}

func TestKDSymbols(t *testing.T) {
	out := "fffff806`2e43c7f0 securekernel!IumInvokeSecureService (IumInvokeSecureService)\r\nfffff806`2e50dfe0 securekernel!SkCallNormalMode (SkCallNormalMode)\r\n1: kd> "
	mm := kdSymRe.FindAllStringSubmatch(out, -1)
	if len(mm) != 2 || mm[0][2] != "IumInvokeSecureService" || mm[1][1] != "fffff806`2e50dfe0" {
		t.Fatalf("got %q", mm)
	}
}

func TestWalk(t *testing.T) {
	// cr3 -> PML4 at 0x1000, PDPT at 0x2000, PD at 0x3000 (2M page), PT at 0x4000.
	mem := map[uint64]uint64{}
	va := uint64(0xfffff8062e43c7f0)
	i4, i3, i2, i1 := (va>>39)&0x1ff, (va>>30)&0x1ff, (va>>21)&0x1ff, (va>>12)&0x1ff
	mem[0x1000+i4*8] = 0x2000 | 0x3
	mem[0x2000+i3*8] = 0x3000 | 0x3
	mem[0x3000+i2*8] = 0x4000 | 0x3
	mem[0x4000+i1*8] = 0x8000000000777000 | 0x1 // read-only, NX
	read := func(pa uint64) (uint64, error) { return mem[pa], nil }
	w, err := walk(0x1002, va, 4, read) // PCID bits in CR3 are ignored
	if err != nil || w.PA != "0x7777f0" || w.PageSize != "4K" || w.Writable || !w.NX || len(w.Steps) != 4 {
		t.Fatalf("4K: %+v %v", w, err)
	}
	mem[0x9000+(va>>48&0x1ff)*8] = 0x1000 | 0x3
	if w, err := walk(0x9000, va, 5, read); err != nil || w.PA != "0x7777f0" || len(w.Steps) != 5 || w.Steps[0].Level != "PML5E" {
		t.Fatalf("5 levels: %+v %v", w, err)
	}
	mem[0x3000+i2*8] = 0x40000000 | 0x83 // 2M page
	if w, _ := walk(0x1000, va, 4, read); w.PA != fmt.Sprintf("0x%x", 0x40000000|va&0x1fffff) || w.PageSize != "2M" || !w.Writable {
		t.Fatalf("2M: %+v", w)
	}
	delete(mem, 0x2000+i3*8)
	if w, _ := walk(0x1000, va, 4, read); w.PA != "" || w.Fault != "PDPTE not present" {
		t.Fatalf("fault: %+v", w)
	}
}

func TestSplitKDID(t *testing.T) {
	if id, hv := splitKDID("abcd1234"); id != "abcd1234" || hv {
		t.Fatal(id, hv)
	}
	if id, hv := splitKDID("abcd1234" + HypervisorSuffix); id != "abcd1234" || !hv {
		t.Fatal(id, hv)
	}
}

func TestHMPCR3(t *testing.T) {
	out := "CPU#0\nRAX=0 RBX=0\nCR0=80010031 CR2=000002f648912030 CR3=0000000100fc5000 CR4=000422e0\n" +
		"CPU#1\nCR0=80010031 CR2=000001d2048b4000 CR3=0000000114736000 CR4=000422e0\n"
	all := hmpCR3Re.FindAllStringSubmatch(out, -1)
	if depthOf(out) != 4 || depthOf("CR3=0000000114736000 CR4=00771ef0") != 5 {
		t.Error("the page tables' depth")
	}
	if len(all) != 2 || all[0][1] != "0000000100fc5000" || all[1][1] != "0000000114736000" {
		t.Fatalf("got %v", all)
	}
}

func TestKDComFramer(t *testing.T) {
	var out [][]byte
	f := &kdcomFramer{w: writerFunc(func(p []byte) (int, error) {
		out = append(out, append([]byte(nil), p...))
		return len(p), nil
	})}
	ctrl := append([]byte("iiii"), 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	data := append([]byte("0000"), 2, 0, 3, 0, 1, 0, 0x80, 0x80, 6, 0, 0, 0, 1, 2, 3, 0xaa)
	stream := append(append([]byte{'b'}, ctrl...), data...)
	for _, c := range stream { // byte by byte, as from a UART
		if _, err := f.Write([]byte{c}); err != nil {
			t.Fatal(err)
		}
	}
	if len(out) != 3 || string(out[0]) != "b" || len(out[1]) != 16 || len(out[2]) != len(data) {
		t.Fatalf("got %d writes: %q", len(out), out)
	}
	if kdcomFrameLen([]byte("00i")) != 1 || kdcomFrameLen([]byte("000")) != 0 {
		t.Fatal("leader handling")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestStateChangeTap(t *testing.T) {
	var seen atomic.Bool
	tap := &stateChangeTap{w: io.Discard, seen: &seen}
	hdr := func(state byte) []byte {
		return append(append([]byte("0000"), 7, 0, 0xf0, 0, 0, 8, 0x80, 0x80, 1, 2, 0, 0), state, 0x30, 0, 0)
	}
	feed := func(b []byte) {
		for _, c := range b { // split across writes, as from a socket
			_, _ = tap.Write([]byte{c})
		}
	}
	feed(append([]byte("noise"), hdr(0x31)...)) // load symbols: not a stop
	if seen.Load() {
		t.Fatal("load-symbols state change taken for a stop")
	}
	feed(hdr(0x30))
	if !seen.Load() {
		t.Fatal("exception state change not seen")
	}
}

func TestVBSScript(t *testing.T) {
	on := vbsScript(true, true)
	for _, s := range []string{"EnableVirtualizationBasedSecurity /t REG_DWORD /d 1", "reg delete", "Integrity /v Enabled /t REG_DWORD /d 1", "hypervisorlaunchtype auto"} {
		if !strings.Contains(on, s) {
			t.Errorf("no %q in %s", s, on)
		}
	}
	off := vbsScript(false, false)
	if strings.Contains(off, "/d 1") || !strings.Contains(off, "hypervisorlaunchtype off") || strings.Contains(on+off, `"`) {
		t.Errorf("off: %s", off)
	}
}
