package activity

import (
	"errors"
	"testing"
)

func TestStartFinishSubscribe(t *testing.T) {
	l := New(2)
	ch, cancel := l.Subscribe()
	defer cancel()
	a := l.Start("vm_list", "s1", "", "", nil)
	l.Finish(a, `{"vms":[]}`, nil)
	b := l.Start("guest_exec", "s1", "", "abc", map[string]any{"vm_id": "abc"})
	l.Finish(b, "", errors.New("boom"))
	l.Start("vm_status", "s1", "", "abc", nil)

	var states []string
	for range 5 {
		c := <-ch
		states = append(states, c.Tool+":"+c.State)
	}
	want := []string{"vm_list:running", "vm_list:ok", "guest_exec:running", "guest_exec:error", "vm_status:running"}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("published %v, want %v", states, want)
		}
	}
	r := l.Recent(10)
	if len(r) != 2 || r[0].Tool != "guest_exec" || r[0].Error != "boom" || r[1].Tool != "vm_status" {
		t.Fatalf("recent: %+v", r)
	}
}
