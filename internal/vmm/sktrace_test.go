package vmm

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSecureCalls(t *testing.T) {
	file := filepath.Join(t.TempDir(), "trace.jsonl")
	if err := os.WriteFile(file, []byte(`{"t":0.1,"point":"nt!VslpEnterIumSecureMode","values":{"$rdx":"0xf1"},"stack":[{"level":"1","addr":"0xfffff80000000010","func":"nt!VslA+0x10"}]}
{"t":0.2,"point":"nt!VslpEnterIumSecureMode","values":{"$rdx":"0x20"},"stack":[{"level":"1","addr":"0xfffff80000000020","func":"nt!VslB+0x20"}]}
{"t":0.3,"point":"nt!VslpEnterIumSecureMode","values":{"$rdx":"0xffff8000000000f1"},"stack":[{"level":"1","addr":"0xfffff80000000030"}]}
{"t":0.4,"point":"nt!VslpEnterIumSecureMode","values":{"$rdx":"0xf1"},"stack":[{"level":"1","addr":"0xfffff80000000030"}]}
{"t":0.5,"point":"nt!VslpEnterIumSecureMode","values":{"$rdx":"error: gone"}}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := skResult(&DebugTraceResult{Hits: 5, Artifacts: []Artifact{{Path: file}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []SKCallStat{
		{SSCN: 0xf1, Count: 3, Callers: []SKCaller{{Addr: "0xfffff80000000030", Count: 2}, {Addr: "0xfffff80000000010", Function: "nt!VslA+0x10", Count: 1}}},
		{SSCN: 0x20, Count: 1, Callers: []SKCaller{{Addr: "0xfffff80000000020", Function: "nt!VslB+0x20", Count: 1}}},
	}
	if !reflect.DeepEqual(r.Calls, want) || r.Hits != 5 || !strings.Contains(r.Message, "1 calls not counted") {
		t.Fatalf("got %+v", r)
	}
	if r, err = skResult(&DebugTraceResult{}); err != nil || r.Calls == nil || !strings.Contains(r.Message, "VBS") {
		t.Fatalf("no hits: %+v %v", r, err)
	}
}

func TestSKTraceRefuses(t *testing.T) {
	m, vm, _ := collectVM(t)
	for name, c := range map[string][2]string{"linux": {"linux", "kvm"}, "hvf": {"windows", "hvf"}} {
		vm.OS, vm.Accel = c[0], c[1]
		if _, err := m.WinSKTrace(context.Background(), vm.ID, SKTraceOptions{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
