package vmm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseGuestKernel(t *testing.T) {
	g := parseGuestKernel("release=6.12.1+deb13-amd64\ndistro=debian\nnotes=0400000004000000030000 00\npackage=6.12.1-1\n")
	if g.Release != "6.12.1+deb13-amd64" || g.Distro != "debian" || g.Version != "6.12.1-1" || g.BuildID != "" {
		t.Errorf("%+v", g)
	}
	if g := parseGuestKernel("notes=040000000400000003000000474e5500deadbeef\n"); g.BuildID != "deadbeef" {
		t.Errorf("%+v", g)
	}
}

func TestSplitCPUs(t *testing.T) {
	l := splitCPUs("\r\nCPU#0\r\nIDT=     fffffe0000000000 00000fff\r\nCR0=80050033 CR2=0 CR3=0000000001234000 CR4=1\r\n\r\nCPU#1\r\nIDT=     0000000000000000 0000ffff\r\n")
	if len(l) != 2 || hexMatch(hmpIDTRe, l[0]) != 0xfffffe0000000000 || hexMatch(hmpCR3Re, l[0]) != 0x1234000 || hexMatch(hmpIDTRe, l[1]) != 0 || hexMatch(hmpCR3Re, l[1]) != 0 {
		t.Errorf("%q", l)
	}
}

func TestKernelSymbolsStore(t *testing.T) {
	root := t.TempDir()
	m := &Manager{cfg: Config{Root: root}}
	dir := filepath.Join(root, "debuginfo", "0263aaaa")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for n, c := range map[string]string{"vmlinux": "x", "info.json": `{"build_id":"0263aaaabb","release":"6","fetched":"2026-01-02T00:00:00Z"}`} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l := m.KernelSymbolsList()
	if len(l) != 1 || l[0].ID != "0263aaaa" || l[0].BuildID != "0263aaaabb" || time.Since(l[0].Used) > time.Hour {
		t.Fatalf("%+v", l)
	}
	k, err := m.kernelFor(context.Background(), &VM{}, "0263aaaa", false)
	if err != nil || !k.Distro || k.Dir != dir {
		t.Errorf("%+v %v", k, err)
	}
	if _, err := m.kernelFor(context.Background(), &VM{}, "11111111", false); err == nil {
		t.Error("an unknown build")
	}
	built := filepath.Join(root, "artifacts", "kernels", "22222222")
	_ = os.MkdirAll(built, 0o755)
	_ = os.WriteFile(filepath.Join(built, "vmlinux"), nil, 0o644)
	vm := &VM{}
	vm.Kernel = "22222222"
	if k, err := m.kernelFor(context.Background(), vm, "", true); err != nil || k.Distro || k.Dir != built {
		t.Errorf("%+v %v", k, err)
	}
	for _, id := range []string{"../x", "11111111", ""} {
		if m.RemoveKernelSymbols(id) == nil {
			t.Errorf("removed %q", id)
		}
	}
	if err := m.RemoveKernelSymbols("0263aaaa"); err != nil || len(m.KernelSymbolsList()) != 0 {
		t.Error(err)
	}
}
