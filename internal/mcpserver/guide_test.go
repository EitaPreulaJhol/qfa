package mcpserver

import (
	"strings"
	"testing"

	"qfa/internal/profile"
)

func TestGuide(t *testing.T) {
	ps, errs := profile.Store{Dir: t.TempDir()}.List()
	g := renderGuide(ps, errs)
	for _, want := range []string{"## Conventions", "### securekernel", "vm_create profile=windows-driver", "kernel_bisect profile=bisect", "debugger VM windows-11-dbg over net", `snapshot "clean"`} {
		if !strings.Contains(g, want) {
			t.Errorf("guide lacks %q", want)
		}
	}
	var sk profile.Profile
	for _, p := range ps {
		if p.Name == "securekernel" {
			sk = p
		}
	}
	pb := playbook(sk, "find the IUM call path")
	if !strings.HasPrefix(pb, "Task: find the IUM call path") || !strings.Contains(pb, "vm_create profile=securekernel") || !strings.Contains(pb, "hardware=true") {
		t.Errorf("playbook:\n%s", pb)
	}
}

func TestApplyProfile(t *testing.T) {
	in := createIn{RAM: "8G"}
	applyProfile(&in, profile.Profile{Name: "p", Image: "img", RAM: "4G", CPUs: 2, Network: "none", VBS: true})
	if in.Image != "img" || in.Name != "p" || in.RAM != "8G" || in.CPUs != 2 || !in.VBS || in.Network != "none" {
		t.Fatalf("got %+v", in)
	}
}

func TestKDID(t *testing.T) {
	for in, want := range map[string]string{"": "v", "kernel": "v", "hypervisor": "v/hv"} {
		if got, err := kdID("v", in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := kdID("v", "vtl1"); err == nil {
		t.Error("accepted vtl1")
	}
}
