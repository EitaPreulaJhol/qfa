package main

import (
	"bufio"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qfa/internal/procstack"
)

func TestStacks(t *testing.T) {
	t.Run("amd64", func(t *testing.T) { testStacks(t) })
	t.Run("i386", func(t *testing.T) { testStacks(t, "-m32") }) // skipped without gcc-multilib
}

func testStacks(t *testing.T, flags ...string) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("no gcc")
	}
	bin := filepath.Join(t.TempDir(), "stacks")
	args := append(flags, "-O2", "-g", "-fomit-frame-pointer", "-pthread", "-o", bin, "testdata/stacks.c")
	if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		if len(flags) > 0 {
			t.Skipf("no 32-bit compiler: %s", out)
		}
		t.Fatalf("%v: %s", err, out)
	}
	cmd := exec.Command(bin)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	_, _ = bufio.NewReader(out).ReadString('\n')
	time.Sleep(200 * time.Millisecond)

	after := map[int]uint64{}
	for range 2 { // it goes on after the first
		s, err := stacks(cmd.Process.Pid, 64)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Notes) > 0 && strings.Contains(s.Notes[len(s.Notes)-1], "cannot be stopped") {
			t.Skip(s.Notes)
		}
		by := map[string]procstack.Thread{}
		for _, th := range s.Threads {
			if a, ok := after[th.TID]; ok && a != th.Runs {
				t.Errorf("thread %d ran: %d, then %d context switches", th.TID, a, th.Runs)
			}
			after[th.TID] = th.After
			var fns []string
			for _, f := range th.User {
				if f.Guess {
					t.Errorf("guessed: %+v", f)
				}
				fns = append(fns, f.Func)
				if f.Module == "stacks" && !strings.Contains(f.Line, "stacks.c:") && f.Func != "_start" {
					t.Errorf("no line: %+v", f)
				}
			}
			if th.Note != "" {
				t.Errorf("%v: %s", fns, th.Note)
			}
			l := strings.Join(fns, " ")
			for _, k := range []string{"left", "right", "signalled", "sorting", "main"} {
				if strings.Contains(" "+l+" ", " "+k+" ") {
					by[k] = th
				}
			}
			t.Log(th.State, th.Wait, th.Owner, l)
		}
		if len(by) != 5 {
			t.Fatalf("threads: %+v", s.Threads)
		}
		if by["left"].Owner != by["right"].TID || by["right"].Owner != by["left"].TID {
			t.Errorf("owners: left %+v, right %+v", by["left"], by["right"])
		}
		has := func(k string, want ...string) {
			i := 0
			for _, f := range by[k].User {
				if i < len(want) && f.Func == want[i] {
					i++
				}
			}
			if i < len(want) {
				t.Errorf("%s: no %s in %+v", k, want[i], by[k].User)
			}
		}
		has("left", "lock_second", "left")
		has("signalled", "handler", "signalled")
		has("sorting", "compare", "sorting")
		if !strings.HasPrefix(by["signalled"].Wait, "read(fd ") || !strings.Contains(by["signalled"].Wait, "pipe:") {
			t.Errorf("wait: %q", by["signalled"].Wait)
		}
	}
}
