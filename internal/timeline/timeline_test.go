package timeline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qfa/internal/events"
	"qfa/internal/vmm"
)

func TestBuild(t *testing.T) {
	created := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	lines := []string{
		`{"time":"2026-12-04T09:59:50Z","tool":"vm_create","session":"s1","args":{"name":"web","image":"debian12-dbg"},"ok":true,"duration_ms":12000}`,
		`{"time":"2026-12-04T09:59:55Z","tool":"vm_create","args":{"name":"other"},"ok":true,"duration_ms":1000}`,
		`{"time":"2026-12-04T10:01:00Z","tool":"guest_exec","session":"s1","args":{"vm_id":"abc12345","path":"/bin/sh","args":["-c","insmod x.ko | tee"]},"ok":true,"duration_ms":300}`,
		`{"time":"2026-12-04T10:02:00Z","tool":"snapshot_load","args":{"vm_id":"zzz"},"ok":true}`,
		`{"time":"2026-12-04T10:03:00Z","tool":"crash_report","args":{"vm_id":"abc12345"},"ok":false,"error":"no crash <yet>"}`,
	}
	if err := os.WriteFile(audit, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	meta := vmm.Meta{ID: "abc12345", Name: "web", Image: "debian12-dbg", CreatedAt: created}
	evs := []events.Event{{Time: created.Add(90 * time.Second), Type: "kernel_oops", Class: events.ClassCrash, Detail: "BUG: <oops>"}}
	tl, err := Build([]string{audit}, meta, evs)
	if err != nil {
		t.Fatal(err)
	}
	if tl.Calls != 3 || tl.Errors != 1 || tl.Crashes != 1 || len(tl.Items) != 4 || tl.Items[0].Name != "vm_create" || tl.Items[2].Kind != "event" {
		t.Fatalf("%+v", tl)
	}
	var md, h bytes.Buffer
	tl.Markdown(&md)
	tl.HTML(&h)
	if !strings.Contains(md.String(), `insmod x.ko \| tee`) || !strings.Contains(md.String(), "**CRASH**") {
		t.Errorf("markdown:\n%s", md.String())
	}
	if strings.Contains(h.String(), "<oops>") || !strings.Contains(h.String(), "&lt;oops&gt;") || !strings.Contains(h.String(), `class="crash"`) {
		t.Errorf("html not escaped")
	}
}
