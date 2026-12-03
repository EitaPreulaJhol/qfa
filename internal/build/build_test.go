package build

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigLineValidation(t *testing.T) {
	good := []string{"CONFIG_KASAN=y", "CONFIG_X=n", "CONFIG_X=m", "CONFIG_LOG_BUF_SHIFT=18",
		"CONFIG_ADDR=0xffff", `CONFIG_CMDLINE="console=ttyS0 nokaslr"`}
	bad := []string{"KASAN=y", "CONFIG_x=y", "CONFIG_X=yes", `CONFIG_X="a"b"`, "CONFIG_X=$(id)",
		"CONFIG_X=\"`id`\"", "CONFIG_X=y\nCONFIG_Y=y", `CONFIG_X="$HOME"`}
	for _, l := range good {
		if !cfgLineRe.MatchString(l) {
			t.Errorf("rejected %q", l)
		}
	}
	for _, l := range bad {
		if cfgLineRe.MatchString(l) {
			t.Errorf("accepted %q", l)
		}
	}
}

func TestWorkspaceCheck(t *testing.T) {
	b := &Builder{cfg: Config{Workspaces: []string{"/srv/src"}}}
	for _, ok := range []string{"/srv/src", "/srv/src/linux", "/srv/src/a/../linux"} {
		if _, err := b.checkSrc(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"/srv/srcx", "/srv/src/../etc", "relative/path", "/etc"} {
		if _, err := b.checkSrc(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestTailFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "build.log")
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, "line")
	}
	lines[3] = "foo.c:1: error: bad"
	_ = os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	if got := tailFile(p, 5, false); strings.Contains(got, "error") || strings.Count(got, "\n") != 4 {
		t.Fatalf("succeeded tail = %q", got)
	}
	if got := tailFile(p, 5, true); !strings.HasPrefix(got, "[earlier error lines]\nfoo.c:1: error: bad") {
		t.Fatalf("failed tail = %q", got)
	}
}
