package vmm

import (
	"reflect"
	"testing"

	"qfa/internal/procstack"
)

func TestGroupStacks(t *testing.T) {
	th := func(tid, owner int, runs uint64, fn string) procstack.Thread {
		return procstack.Thread{TID: tid, Name: "w", State: "sleeping", Owner: owner, Runs: runs, After: runs,
			User: []procstack.Frame{{PC: 1, Func: fn, Offset: "+0x1", Module: "libc.so.6"}}}
	}
	before := &procstack.Sample{Threads: []procstack.Thread{th(1, 0, 5, "poll"), th(2, 0, 5, "poll"), th(3, 0, 5, "poll")}}
	s := &procstack.Sample{PID: 1, Threads: []procstack.Thread{
		th(1, 0, 5, "poll"), th(2, 0, 5, "poll"), th(3, 0, 6, "poll"),
		th(4, 5, 1, "lock"), th(5, 6, 1, "lock"), th(6, 4, 1, "lock"), th(7, 2, 1, "lock"), th(8, 8, 1, "lock"), th(9, 1, 1, "lock"),
	}}
	r := groupStacks(s, before)
	if want := [][]int{{4, 5, 6}, {8}}; !reflect.DeepEqual(r.Deadlocks, want) {
		t.Errorf("deadlocks %v, want %v", r.Deadlocks, want)
	}
	last := r.Stacks[len(r.Stacks)-1]
	if r.Threads != 9 || !reflect.DeepEqual(last.Threads, []int{1, 2}) || *last.Ran || last.User[0] != "poll+0x1 (libc.so.6)" {
		t.Errorf("%+v", r)
	}
	if g := groupStacks(s, nil); g.Stacks[len(g.Stacks)-1].Ran != nil || len(g.Stacks[len(g.Stacks)-1].Threads) != 3 {
		t.Errorf("one sample: %+v", g.Stacks)
	}
}

func TestUndecorate(t *testing.T) {
	for in, want := range map[string]string{
		"?ScSvcctrlThreadW@@YAKPEAU_THREAD_STARTUP_PARMSW@@@Z": "ScSvcctrlThreadW",
		"?Send@CALL@rpc@@QEAAXXZ":                              "rpc::CALL::Send",
		"??0CALL@@QEAA@XZ":                                     "??0CALL@@QEAA@XZ",
		"NtClose":                                              "NtClose",
	} {
		if got := undecorate(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
