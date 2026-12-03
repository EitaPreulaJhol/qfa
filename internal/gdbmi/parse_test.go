package gdbmi

import (
	"reflect"
	"testing"
)

func TestParseStopped(t *testing.T) {
	line := `*stopped,reason="breakpoint-hit",disp="keep",bkptno="1",frame={addr="0xffffffffa0000010",func="qfa_hello_init",args=[],file="/work/qfa_hello.c",fullname="/work/qfa_hello.c",line="12",arch="i386:x86-64"},thread-id="1",stopped-threads="all",core="0"`
	r, ok := Parse(line)
	if !ok || r.Kind != '*' || r.Class != "stopped" || r.Token != -1 {
		t.Fatalf("r = %+v ok=%v", r, ok)
	}
	f := r.Data["frame"].(map[string]any)
	if f["func"] != "qfa_hello_init" || f["line"] != "12" || !reflect.DeepEqual(f["args"], []any{}) {
		t.Fatalf("frame = %+v", f)
	}
}

func TestParseResultListOfResults(t *testing.T) {
	r, ok := Parse(`12^done,stack=[frame={level="0",func="a"},frame={level="1",func="b"}]`)
	if !ok || r.Token != 12 || r.Class != "done" {
		t.Fatalf("r = %+v", r)
	}
	st := r.Data["stack"].([]any)
	if len(st) != 2 || st[1].(map[string]any)["func"] != "b" {
		t.Fatalf("stack = %+v", st)
	}
}

func TestParseStreamsAndEscapes(t *testing.T) {
	r, ok := Parse(`~"rip  0x1\t<f+15>\n\"q\" \\ \101"`)
	if !ok || r.Kind != '~' || r.Text != "rip  0x1\t<f+15>\n\"q\" \\ A" {
		t.Fatalf("r = %+v", r)
	}
	if _, ok := Parse("(gdb) "); ok {
		t.Fatal("prompt parsed")
	}
	r, ok = Parse(`5^error,msg="No symbol \"foo\" in current context."`)
	if !ok || r.Class != "error" || r.Data["msg"] != `No symbol "foo" in current context.` {
		t.Fatalf("r = %+v", r)
	}
	r, ok = Parse(`^done,register-values=[{number="0",value="0x0"},{number="16",value="0xffffffff81f8bc0f"}]`)
	if !ok || len(r.Data["register-values"].([]any)) != 2 {
		t.Fatalf("r = %+v", r)
	}
}

func TestQuote(t *testing.T) {
	if got := Quote(`p "a"\n`); got != `"p \"a\"\\n"` {
		t.Fatalf("Quote = %s", got)
	}
}
