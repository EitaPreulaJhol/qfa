package vmm

import "testing"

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
	st, err := parseVBSStatus("\r\n{\"status\":2,\"available\":[1,5],\"required\":[1],\"services\":[1],\"hypervisor\":true,\"launch\":\"Auto\",\"bootdebug\":true,\"hvci\":false}\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.StatusText != "running" || !hasInt(st.Available, 1) || st.Launch != "Auto" || !st.BootDebug || !st.Hypervisor {
		t.Fatalf("got %+v", st)
	}
	st, err = parseVBSStatus(`{"status":0,"available":null,"required":[],"services":[0],"hypervisor":false}`)
	if err != nil || st.StatusText != "off" || st.Available == nil {
		t.Fatalf("got %+v %v", st, err)
	}
	if _, err := parseVBSStatus("Get-CimInstance : Invalid namespace"); err == nil {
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
