package devio

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestDescribe(t *testing.T) {
	for _, c := range []struct {
		code uint32
		win  bool
		want string
	}{
		{0x40407101, false, "_IOW('q', 1, 64 bytes)"},
		{0x7102, false, "_IO('q', 2)"},
		{0x80086301, false, "_IOR('c', 1, 8 bytes)"},
		{0xc0105801, false, "_IOWR('X', 1, 16 bytes)"},
		{0x5401, false, "_IO('T', 1)"},
		{0x226000, true, "device type 0x22, function 0x800, METHOD_BUFFERED, read access"},
		{0x22e007, true, "device type 0x22, function 0x801, METHOD_NEITHER, read and write access"},
	} {
		if got := Describe(c.code, c.win); got != c.want {
			t.Errorf("0x%x: %q, want %q", c.code, got, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	n := uint64(5)
	one := func(c Call) Spec { return Spec{Device: "/dev/x", Calls: []Call{c}} }
	ioctl8 := Call{Op: Ioctl, Code: 0x40087101}
	withPtr := func(p Pointer) Spec { c := ioctl8; c.Pointers = []Pointer{p}; return one(c) }
	for name, c := range map[string]struct {
		s   Spec
		win bool
		ok  bool
	}{
		"plain":               {s: one(ioctl8), ok: true},
		"arg":                 {s: one(Call{Op: Ioctl, Code: 1, Arg: &n}), ok: true},
		"arg and data":        {s: one(Call{Op: Ioctl, Code: 1, Arg: &n, In: []byte{1}})},
		"arg windows":         {s: one(Call{Op: Ioctl, Code: 1, Arg: &n}), win: true},
		"pointer":             {s: withPtr(Pointer{At: 0, Len: 9}), ok: true},
		"pointer outside":     {s: withPtr(Pointer{At: 1, Len: 9})},
		"pointer, no input":   {s: withPtr(Pointer{At: 0, Len: 9}), win: true},
		"pointer empty":       {s: withPtr(Pointer{At: 0})},
		"read":                {s: one(Call{Op: Read, Out: 9}), ok: true},
		"read nothing":        {s: one(Call{Op: Read})},
		"write":               {s: one(Call{Op: Write, In: []byte{1}}), ok: true},
		"write nothing":       {s: one(Call{Op: Write})},
		"too big":             {s: one(Call{Op: Read, Out: MaxBuf + 1})},
		"no calls":            {s: Spec{Device: "x"}},
		"uid windows":         {s: Spec{Device: "x", UID: 1, Calls: []Call{ioctl8}}, win: true},
		"access":              {s: Spec{Device: "x", Access: "x", Calls: []Call{ioctl8}}},
		"access none windows": {s: Spec{Device: "x", Access: "none", Calls: []Call{ioctl8}}, win: true, ok: true},
	} {
		if err := c.s.Check(c.win); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBuffer(t *testing.T) {
	b := NewBuffer(24, []byte{1, 2}, []Pointer{{At: 8, Data: []byte("hi"), Len: 4}, {At: 16, Len: 3}})
	if b.Changed() != 0 || b.Past() != 0 || len(b.Pointed(10)) != 0 {
		t.Fatal("changed before anybody wrote")
	}
	at := binary.LittleEndian.Uint64(b.Bytes()[8:])
	if at != uint64(b.ptrs[0].Addr()) {
		t.Fatalf("address 0x%x", at)
	}
	// As a driver would, past the end too.
	copy(unsafe.Slice(&b.ptrs[0].b[0], 7), "written")
	b.Bytes()[4] = 9
	p := b.Pointed(10)
	if b.Changed() != 5 || len(p) != 1 || p[0].At != 8 || string(p[0].Data) != "writ" || p[0].Past != 3 {
		t.Errorf("changed %d, %+v", b.Changed(), p)
	}
	b.Keep()
}

func TestMark(t *testing.T) {
	mark := []byte("0123456789abcdef")
	mem := make([]byte, 5*4096)
	copy(mem[4096:], mark) // the request itself is no mark
	if _, ok := FindMark(mem, mark); ok {
		t.Fatal("found where none is")
	}
	m := NewMark(mem[2*4096:3*4096], mark)
	if i, ok := FindMark(mem, mark); !ok || i != -1 {
		t.Fatal(i, ok)
	}
	m.Set(7)
	if i, ok := FindMark(mem, mark); !ok || i != 7 {
		t.Fatal(i, ok)
	}
	if NewMark(mem, nil) != nil {
		t.Error("a mark of nothing")
	}
	(*Mark)(nil).Set(1)
}

// TestChild is the process that Supervise watches, not a test.
func TestChild(t *testing.T) {
	how := os.Getenv("DEVIO_CHILD")
	if how == "" {
		t.Skip()
	}
	var s Spec
	if err := json.NewDecoder(os.Stdin).Decode(&s); err != nil {
		os.Exit(9)
	}
	Say(os.Stdout, Msg{TID: 42})
	if how == "error" {
		Say(os.Stdout, Msg{Error: "no such device", Done: true})
		os.Exit(0)
	}
	if how == "open" {
		time.Sleep(time.Minute)
	}
	Say(os.Stdout, Msg{Path: s.Device, Access: "rw"})
	Say(os.Stdout, Msg{Call: &CallResult{OK: true, Out: bytes.Repeat([]byte{1}, 100000)}})
	switch how {
	case "hang", "oops":
		time.Sleep(time.Minute)
	case "die":
		os.Stderr.WriteString("ouch")
		os.Exit(3)
	}
	Say(os.Stdout, Msg{Call: &CallResult{}})
	Say(os.Stdout, Msg{PCs: []uint64{1}, Done: true})
	os.Exit(0)
}

func TestSupervise(t *testing.T) {
	openTimeout = 3 * time.Second
	run := func(how string) *Result {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestChild$")
		cmd.Env = append(os.Environ(), "DEVIO_CHILD="+how)
		r, err := Supervise(cmd, &Spec{Device: "dev", TimeoutMS: 1500}, 0, func(_, tid int) (string, bool) {
			return "stack", tid == 42 && how != "oops"
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run("ok"); len(r.Calls) != 2 || r.Path != "dev" || len(r.PCs) != 1 || r.Hung || r.Died != "" || len(r.Calls[0].Out) != 100000 {
		t.Errorf("ok: %d calls, %+v", len(r.Calls), r.Died)
	}
	if r := run("error"); r.Error != "no such device" || r.Died != "" {
		t.Errorf("error: %+v", r)
	}
	if r := run("hang"); !r.Hung || r.Stack != "stack" || len(r.Calls) != 1 || r.Stuck {
		t.Errorf("hang: hung %v, stack %q", r.Hung, r.Stack)
	}
	if r := run("open"); !strings.Contains(r.Error, "opening dev did not return within 3s") || r.Stack != "stack" {
		t.Errorf("open: %+v", r)
	}
	if r := run("oops"); r.Hung || r.Died == "" || len(r.Calls) != 1 {
		t.Errorf("oops: %+v", r)
	}
	if r := run("die"); len(r.Calls) != 1 || !strings.Contains(r.Died, "ouch") || !strings.Contains(r.Died, "3") {
		t.Errorf("die: %q", r.Died)
	}
}
