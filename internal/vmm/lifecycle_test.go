package vmm

import (
	"testing"

	"qfa/internal/dockerapi"
)

func TestLeftovers(t *testing.T) {
	containers := []dockerapi.Summary{
		{ID: "c1", Names: []string{"/qfa-vm-aaaaaaaa"}, State: "running", Labels: map[string]string{labelVM: "aaaaaaaa"}}, // known VM
		{ID: "c2", Names: []string{"/qfa-vm-bbbbbbbb"}, State: "exited", Labels: map[string]string{labelVM: "bbbbbbbb"}},  // no metadata
	}
	dirs := []string{"aaaaaaaa", "bbbbbbbb", "cccccccc", "dddddddd", "lost+found"}
	known := map[string]bool{"aaaaaaaa": true, "dddddddd": true} // dddddddd: being created
	got := leftovers(containers, dirs, known)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if c := got[0]; c.Kind != "container" || c.ID != "bbbbbbbb" || c.Container != "qfa-vm-bbbbbbbb" || c.State != "exited" {
		t.Errorf("container leftover: %+v", c)
	}
	// bbbbbbbb's directory goes with its container; cccccccc has neither VM nor container.
	if d := got[1]; d.Kind != "disk" || d.ID != "cccccccc" {
		t.Errorf("disk leftover: %+v", d)
	}
}
