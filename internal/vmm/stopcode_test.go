package vmm

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"testing"

	"qfa/internal/events"
)

func TestFlat(t *testing.T) {
	pic := func(at func(x, y int) color.Color) []byte {
		img := image.NewRGBA(image.Rect(0, 0, 320, 200))
		for y := range 200 {
			for x := range 320 {
				img.Set(x, y, at(x, y))
			}
		}
		var b bytes.Buffer
		if err := png.Encode(&b, img); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	blue := color.RGBA{0, 0x78, 0xd7, 255}
	if m, dark := flat(pic(func(x, y int) color.Color {
		if y > 60 && y < 120 && x%3 == 0 {
			return color.White
		}
		return blue
	})); !m || dark {
		t.Error("a blue screen")
	}
	if m, dark := flat(pic(func(x, y int) color.Color { return color.Black })); !m || !dark {
		t.Error("a black one")
	}
	if m, _ := flat([]byte("x")); m {
		t.Error("no picture")
	}
	if m, _ := flat(pic(func(x, y int) color.Color { return color.RGBA{uint8(x), uint8(y), 9, 255} })); m {
		t.Error("a desktop")
	}
}

func TestEventBugcheck(t *testing.T) {
	var ev events.Event
	d := json.NewDecoder(bytes.NewReader([]byte(`{"info":{"type":"hyper-v","arg1":209,"arg2":18446735277616529408,"arg3":2,"arg4":0,"arg5":1}}`)))
	d.UseNumber()
	if err := d.Decode(&ev.Data); err != nil {
		t.Fatal(err)
	}
	bc := eventBugcheck(ev)
	bc.name()
	bc.Module = "x.sys"
	if s := bc.String(); s != "0xD1 DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xfffff80000000000, 0x2, 0x0, 0x1) in x.sys" {
		t.Error(s)
	}
	if eventBugcheck(events.Event{}).Code != "" {
		t.Error("none")
	}
}

func TestHaltedBy(t *testing.T) {
	gdb := func(target, state string) *Status {
		return &Status{Debugger: &DebuggerStatus{Debugger: "gdb", Target: target, State: state}}
	}
	kd := func(transport, state string) *Status {
		return &Status{KD: &KDStatus{Attached: true, Transport: transport, State: state}}
	}
	for i, c := range []struct {
		st   *Status
		want bool
	}{{&Status{}, false}, {gdb("guest", "stopped"), true}, {gdb("guest", "running"), false}, {gdb("process", "stopped"), false},
		{kd("com", "broken"), true}, {kd("com", "running"), false}, {kd("dump", "broken"), false}} {
		if got := c.st.haltedBy(); (got != "") != c.want {
			t.Error(i, got)
		}
	}
}
