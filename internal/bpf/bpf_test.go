package bpf

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func read(r *Reader, lines ...string) *Result {
	for _, l := range lines {
		r.Line([]byte(l))
	}
	return r.Finish()
}

func TestReader(t *testing.T) {
	r := read(&Reader{Top: 2, MaxBytes: 1000},
		`{"type": "attached_probes", "data": {"probes": 3}}`,
		`{"type": "printf", "data": "open ls 1\n"}`, ``,
		`{"type": "value", "data": [1,2]}`,
		`{"type": "map", "data": {"@n": {"a": 1, "b": 5, "c": 18446744073709551615}}}`,
		`{"type": "map", "data": {"@n": {"z": 7}}}`,
		`{"type": "map", "data": {"@n": {}}}`,
		`{"type": "map", "data": {"@one": 9007199254740993}}`,
		`{"type": "map", "data": {"@tuple": [1,"x"]}}`,
		`{"type": "hist", "data": {"@h": [{"max": -1, "count": 1}, {"min": 0, "max": 0, "count": 0}, {"min": 8, "max": 15, "count": 14}]}}`,
		`{"type": "hist", "data": {"@hk": {"ls": [{"min": 1, "max": 1, "count": 2}], "cat": [{"min": 1, "max": 1, "count": 3}]}}}`,
		`{"type": "stats", "data": {"@s": {"count": 2, "average": 3, "total": 6}}}`,
		`{"type": "stats", "data": {"@sk": {"a": {"count": 1, "average": 1, "total": 1}, "b": {"count": 1, "average": 9, "total": 9}}}}`,
		`{"type": "map", "data": {"@k": {"cat,\n        vfs_read+5\n        ksys_read+109\n": 1}}}`,
		`{"type": "lost_events", "data": {"events": 4}}`,
		`not JSON`)
	b, _ := json.Marshal(r)
	got := string(b)
	for _, want := range []string{
		`"probes":3`, `"output":"open ls 1\n[1,2]\nnot JSON"`, `"lost_events":4`,
		`{"name":"@n","entries":[{"key":"z","value":7}]}`,
		`"earlier":[{"name":"@n","entries":[{"key":"c","value":18446744073709551615},{"key":"b","value":5}],"more_entries":1}]`,
		`{"name":"@one","value":9007199254740993}`, `{"name":"@tuple","value":[1,"x"]}`,
		`{"name":"@h","buckets":[{"max":-1,"count":1},{"min":8,"max":15,"count":14}]}`,
		`{"name":"@hk","entries":[{"key":"cat","buckets":[{"min":1,"max":1,"count":3}]},{"key":"ls"`,
		`{"name":"@s","value":{"average":3,"count":2,"total":6}}`, `{"name":"@sk","entries":[{"key":"b"`,
		`{"key":"cat","stack":["vfs_read+5","ksys_read+109"],"value":1}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in\n%s", want, got)
		}
	}
}

func TestLimits(t *testing.T) {
	r := read(&Reader{Top: 2, MaxBytes: 10}, `{"type":"printf","data":"1234567"}`, `{"type":"printf","data":"89abc"}`, `{"type":"printf","data":"x"}`,
		`{"type":"map","data":{"@a":{"some":1}}}`, `{"type":"map","data":{"@a":{"some":2}}}`)
	if r.Output != "123456789a" || !r.Truncated || len(r.Earlier) != 0 || len(r.Notes) != 1 || len(r.Maps) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestTraced(t *testing.T) {
	if s, ok := Traced("k:f /TRACED && comm != \"UNTRACED\"/ {}", 77); !ok || s != "k:f /(cgroup == 77) && comm != \"UNTRACED\"/ {}" {
		t.Error(s)
	}
	if s, ok := Traced("k:f {}", 77); ok || s != "k:f {}" {
		t.Error(s)
	}
}

func TestSplitKey(t *testing.T) {
	k, s := splitKey("sh,\n        a+1\n        b+2\n,\n        0x1\n        0\n,5")
	if k != "sh,5" || !reflect.DeepEqual(s, []string{"a+1", "b+2", "--", "0x1"}) {
		t.Errorf("%q %q", k, s)
	}
	if k, s := splitKey(`cat,\n        a+1\n        b+2\n`); k != "cat" || len(s) != 2 {
		t.Errorf("%q %q", k, s)
	}
	if k, s := splitKey("a\nb"); k != "a\nb" || s != nil {
		t.Errorf("%q %q", k, s)
	}
}
