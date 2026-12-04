package gc

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"qfa/internal/bisect"
	"qfa/internal/build"
	"qfa/internal/vmm"
)

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollect(t *testing.T) {
	root := t.TempDir()
	old := time.Now().Add(-30 * 24 * time.Hour)
	at := func(d time.Duration) *time.Time { x := old.Add(d); return &x }
	objX := filepath.Join(root, "build", "aaaaaaaa")
	objY := filepath.Join(root, "build", "bbbbbbbb") // no build uses it
	for _, d := range []string{objX, objY, filepath.Join(root, "build", "windows-11-dbg")} {
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "f"), make([]byte, 4096), 0o644)
		_ = os.Chtimes(d, old, old)
	}
	kb := func(id, state string, fin *time.Time, kind, src, obj, kernel string) {
		dir := filepath.Join(root, "artifacts", kind+"s", id)
		if kind == "qemu" {
			dir = filepath.Join(root, "artifacts", "qemu", id)
		}
		writeJSON(t, filepath.Join(dir, "status.json"), build.Status{ID: id, Kind: kind, State: state, Src: src, ObjDir: obj,
			Kernel: kernel, StartedAt: fin.Add(-time.Minute), FinishedAt: fin, ArtifactDir: dir})
	}
	kb("10000001", "succeeded", at(0), "kernel", "/ws/linux", objX, "")         // superseded by 10000002
	kb("10000002", "succeeded", at(time.Hour), "kernel", "/ws/linux", objX, "") // latest of objX: kept
	kb("10000003", "failed", at(0), "kernel", "/ws/linux", objX, "")
	kb("10000004", "succeeded", at(0), "kernel", "/ws/other", "", "")               // latest of its tree: kept
	kb("20000001", "succeeded", at(0), "module", "/ws/mod", "", "10000001")         // superseded by 20000002
	kb("20000002", "succeeded", at(time.Hour), "module", "/ws/mod", "", "10000004") // keeps kernel 10000004
	kb("10000005", "succeeded", &[]time.Time{time.Now()}[0], "kernel", "/ws/new", "", "")
	writeJSON(t, filepath.Join(root, "bisect", "30000001", "status.json"), bisect.Status{ID: "30000001", State: "found", StartedAt: old, FinishedAt: at(0)})
	_ = os.MkdirAll(filepath.Join(root, "vms", "40000001"), 0o755)

	bld := build.New(build.Config{Root: root})
	mgr, err := vmm.New(vmm.Config{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	c := &Collector{Root: root, Bld: bld, Bis: bisect.New(root, bld, mgr, nil), Mgr: mgr}
	ids := func(r *Report) []string {
		var out []string
		for _, it := range r.Removed {
			out = append(out, it.ID)
		}
		sort.Strings(out)
		return out
	}
	want := `["10000001","10000003","20000001","30000001","bbbbbbbb"]`
	dry, err := c.Run(context.Background(), Options{OlderThan: 7 * 24 * time.Hour, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(ids(dry)); string(got) != want {
		t.Fatalf("dry run removes %s, want %s (kept %v)", got, want, dry.Kept)
	}
	if _, err := os.Stat(objY); err != nil {
		t.Fatal("dry run removed something")
	}
	if len(dry.Orphans) != 1 || dry.Orphans[0].ID != "40000001" {
		t.Fatalf("orphans = %+v", dry.Orphans)
	}
	r, err := c.Run(context.Background(), Options{OlderThan: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(ids(r)); string(got) != want || len(r.Errors) > 0 {
		t.Fatalf("removed %s (errors %v), want %s", got, r.Errors, want)
	}
	for _, p := range []string{objY, filepath.Join(root, "artifacts", "kernels", "10000001"), filepath.Join(root, "bisect", "30000001")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s still exists", p)
		}
	}
	for _, p := range []string{objX, filepath.Join(root, "build", "windows-11-dbg"), filepath.Join(root, "vms", "40000001"),
		filepath.Join(root, "artifacts", "kernels", "10000004")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
	if _, err := bld.Get("10000001"); err == nil {
		t.Error("removed build still listed")
	}
	// Nothing left to collect.
	if again, _ := c.Run(context.Background(), Options{OlderThan: 7 * 24 * time.Hour}); len(again.Removed) != 0 {
		t.Errorf("second run removed %v", ids(again))
	}
}
