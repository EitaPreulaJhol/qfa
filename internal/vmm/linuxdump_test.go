package vmm

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitCrashOutput(t *testing.T) {
	cmds := []string{"mod -s a /x/a.ko", "mod -s b /x/b.ko", "sys", "bt"}
	text := strings.Join([]string{
		"crash 9.0.3 banner", "please wait...",
		crashMarker + " 0", "     MODULE   NAME   ...", "ffff  a  /x/a.ko",
		crashMarker + " 1", "mod: cannot find or load object file for b module",
		crashMarker + " 2", "      KERNEL: vmlinux", "    PANIC: \"Oops\"",
		crashMarker + " 3", "PID: 222  TASK: ffff  COMMAND: \"insmod\"", "",
		crashMarker + " 4", "",
	}, "\n")
	got := splitCrashOutput(text, cmds, 2, 1<<10)
	want := []CrashOutput{
		{Command: "mod -s b /x/b.ko", Output: "mod: cannot find or load object file for b module"},
		{Command: "sys", Output: "KERNEL: vmlinux\n    PANIC: \"Oops\""},
		{Command: "bt", Output: "PID: 222  TASK: ffff  COMMAND: \"insmod\""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	if splitCrashOutput("crash: cannot open dump", cmds, 2, 100) != nil {
		t.Fatal("expected nil without markers")
	}
}

func TestModuleName(t *testing.T) {
	if got := moduleName("/a/b/my-drv.ko"); got != "my_drv" {
		t.Fatal(got)
	}
}
