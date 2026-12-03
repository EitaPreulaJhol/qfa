package vmm

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRRCommand(t *testing.T) {
	rec := rrCommand("record", CreateOptions{RAM: "2G"})
	if len(rec) != 3 || rec[0] != "/bin/sh" {
		t.Fatalf("record command: %q", rec)
	}
	script := rec[2]
	for _, want := range []string{`printf 'savevm init\nquit\n' | 'qemu-system-x86_64'`, `'-loadvm' 'init'`, `rr=record,rrfile=/run/qfa/replay.bin'`, `'chardev=serial4`, `mkfifo /run/qfa/qga.in /run/qfa/qga.out`, `'pipe:/run/qfa/qga'`} {
		if !strings.Contains(script, want) && !strings.Contains(script, strings.TrimPrefix(want, "'")) {
			t.Errorf("record script lacks %q:\n%s", want, script)
		}
	}
	if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Errorf("record script does not parse: %v %s", err, out)
	}
	play := strings.Join(rrCommand("replay", CreateOptions{RAM: "2G"}), " ")
	for _, want := range []string{"rr=replay,rrfile=/run/qfa/replay.bin,rrsnapshot=init", " -S", "file:/run/qfa/qga-replay.out"} {
		if !strings.Contains(play, want) {
			t.Errorf("replay command lacks %q: %s", want, play)
		}
	}
}
