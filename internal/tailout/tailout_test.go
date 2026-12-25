package tailout

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTail(t *testing.T) {
	var all bytes.Buffer
	x := &tail{to: &all}
	for i := range 3000 {
		if _, err := x.Write([]byte(strings.Repeat("é", i%7))); err != nil {
			t.Fatal(err)
		}
	}
	got, n := x.text()
	if n != int64(all.Len()) || !strings.HasSuffix(all.String(), got) || len(got) < kept-4 || strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("%d of %d, %d kept", n, all.Len(), len(got))
	}
	x = &tail{to: io.Discard}
	_, _ = x.Write([]byte("ab\xc3")) // half a character
	if got, _ := x.text(); got != "ab" {
		t.Errorf("%q", got)
	}
	_, _ = x.Write(append(bytes.Repeat([]byte("x"), 3*kept), "end\xff!"...))
	if got, n := x.text(); !strings.HasSuffix(got, "xend\uFFFD!") || n != 3*kept+8 {
		t.Errorf("%q %d", got[len(got)-8:], n)
	}
}

func TestRun(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	file := filepath.Join(t.TempDir(), "out")
	done := make(chan error, 1)
	go func() { done <- Run(exec.Command(sh, "-c", "echo one; echo two >&2; sleep 3; exit 3"), file) }()
	var o Output
	for range 25 {
		time.Sleep(100 * time.Millisecond)
		if b, err := os.ReadFile(file); err == nil && json.Unmarshal(b, &o) == nil {
			break
		}
	}
	if o.Stdout != "one\n" || o.Stderr != "two\n" || o.StdoutBytes != 4 {
		t.Errorf("%+v", o)
	}
	ee, ok := (<-done).(*exec.ExitError)
	if !ok || ee.ExitCode() != 3 {
		t.Error("the exit code")
	}
	if l, _ := filepath.Glob(file + "*"); len(l) != 0 {
		t.Error("left behind:", l)
	}
	if Run(exec.Command("/no/such"), file) == nil {
		t.Error("ran nothing")
	}
}
