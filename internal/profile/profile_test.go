package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltins(t *testing.T) {
	ps, errs := Store{Dir: t.TempDir()}.List()
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	want := []string{"bisect", "linux-fault", "linux-module", "linux-net", "securekernel", "windows-driver", "windows-kernel-debug"}
	if len(ps) != len(want) {
		t.Fatalf("got %d profiles, want %d", len(ps), len(want))
	}
	for i, p := range ps {
		if p.Name != want[i] {
			t.Errorf("profile %d = %s, want %s", i, p.Name, want[i])
		}
		if err := p.Validate(); err != nil {
			t.Errorf("builtin %s: %v", p.Name, err)
		}
		if len(p.Next) == 0 || p.Description == "" || p.Source != "builtin" {
			t.Errorf("builtin %s lacks a playbook, description or source", p.Name)
		}
	}
}

func TestOverride(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("linux-module.json", `{"name":"linux-module","os":"linux","image":"my-image","kernel_preset":"lockdep","next":["x"]}`)
	write("team-net.json", `{"os":"linux","image":"debian12-dbg","network":"isolated"}`)
	write("broken.json", `{"os":"windows","image":"w","kernel_preset":"kasan"}`)
	write("bad.json", `{`)
	s := Store{Dir: dir}
	p, err := s.Get("linux-module")
	if err != nil || p.Image != "my-image" || p.KernelPreset != "lockdep" || !strings.HasSuffix(p.Source, "linux-module.json") {
		t.Fatalf("override: %+v %v", p, err)
	}
	if p, err := s.Get("team-net"); err != nil || p.Network != "isolated" || p.Next == nil {
		t.Fatalf("name from file: %+v %v", p, err)
	}
	_, errs := s.List()
	if len(errs) != 2 {
		t.Fatalf("want 2 load errors, got %v", errs)
	}
	if _, err := s.Get("nope"); err == nil || !strings.Contains(err.Error(), "linux-module") || !strings.Contains(err.Error(), "failed to load") {
		t.Fatalf("unknown profile error: %v", err)
	}
}

func TestValidate(t *testing.T) {
	bad := []Profile{
		{Name: "Bad Name", OS: "linux", Image: "x"},
		{Name: "x", OS: "linux"},
		{Name: "x", OS: "plan9", Image: "x"},
		{Name: "x", OS: "linux", Image: "x", VBS: true},
		{Name: "x", OS: "windows", Image: "x", SecureKernel: true, VBS: true},
		{Name: "x", OS: "windows", Image: "x", Debugger: &Debugger{Image: "w", Transport: "net"}},
		{Name: "x", OS: "linux", Image: "x", WaitFor: "("},
	}
	for i, p := range bad {
		if p.Validate() == nil {
			t.Errorf("case %d: %+v validated", i, p)
		}
	}
}
