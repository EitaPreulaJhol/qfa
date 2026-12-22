package vmm

import (
	"strings"
	"testing"

	"qfa/internal/devio"
)

func TestIoctlCalls(t *testing.T) {
	calls := []devio.Call{{Op: devio.Ioctl, Code: 0x7102}, {Op: devio.Write, In: []byte{1}}, {Op: devio.Read, Out: 4}}
	outcomes := func(res []devio.CallResult, last int, how string, answered bool) string {
		var s []string
		for _, c := range ioctlCalls(calls, res, last, how, answered, false) {
			s = append(s, c.Outcome)
		}
		return strings.Join(s, ",")
	}
	ok, bad := devio.CallResult{OK: true}, devio.CallResult{Status: "EINVAL"}
	for _, c := range []struct {
		res      []devio.CallResult
		last     int
		how      string
		answered bool
		want     string
	}{
		{[]devio.CallResult{ok, bad, ok}, 3, "", true, "ok,error,ok"},
		{[]devio.CallResult{ok}, 1, "hang", true, "ok,hang,not run"},
		{[]devio.CallResult{ok}, 1, "crash", true, "ok,crash,not run"},
		{nil, 1, "crash", false, "returned,crash,not run"},
		{nil, -1, "crash", false, "unknown,unknown,unknown"},
	} {
		if got := outcomes(c.res, c.last, c.how, c.answered); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
	got := ioctlCalls(calls[:1], []devio.CallResult{{OK: true, Out: []byte("AB"), OutLen: 3, Past: 2, Pointers: []devio.PtrResult{{At: 8, Len: 1, Data: []byte{7}}}}}, 1, "", true, false)[0]
	if got.Decoded != "_IO('q', 2)" || !got.Truncated || !strings.Contains(got.Out, "41 42") || got.PastEnd != 2 || len(got.Pointers) != 1 {
		t.Errorf("%+v", got)
	}
}
