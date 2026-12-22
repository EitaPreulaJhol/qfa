package build

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWinDriverToolchain(t *testing.T) {
	c, cxx := filepath.Join(t.TempDir(), "drv"), filepath.Join(t.TempDir(), "drv")
	for d, f := range map[string]string{c: "a.c", cxx: "a.cpp"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b := &Builder{cfg: Config{Root: t.TempDir(), Workspaces: []string{os.TempDir()}}}
	for _, x := range []struct {
		o    WinDriverOptions
		want string
	}{
		{WinDriverOptions{Src: cxx, Toolchain: "mingw"}, "C++ sources need"},
		{WinDriverOptions{Src: c, Toolchain: "msvc"}, "toolchain"},
		{WinDriverOptions{Src: c, KMDF: "1.35"}, "unsupported KMDF"},
		{WinDriverOptions{Src: c, Libs: []string{"spb/1.1/spbcxstubs"}}, "invalid library"},
		{WinDriverOptions{Src: cxx, Libs: []string{"../x"}}, "invalid library"},
		{WinDriverOptions{Src: cxx, Libs: []string{"a b"}}, "invalid library"},
	} {
		if _, err := b.StartWinDriver(context.Background(), x.o); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%+v: %v", x.o, err)
		}
	}
}

func TestWinDriverScripts(t *testing.T) {
	for _, s := range []string{winDriverMingw, winDriverWDK} {
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(winDriverStart + s + winDriverSign)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v: %s", err, out)
		}
	}
}
