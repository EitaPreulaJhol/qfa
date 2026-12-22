package symcache

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestFilesAreReadable(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "PDB") }))
	defer up.Close()
	dir := t.TempDir()
	old := filepath.Join(dir, "old.pdb")
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(dir, up.URL)
	_, _, body := c.Get(context.Background(), "a.pdb/1/a.pdb")
	body.Close()
	for _, f := range []string{old, filepath.Join(dir, "a.pdb/1/a.pdb")} {
		if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v %v", f, st.Mode(), err)
		}
	}
}

func TestCache(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/ntkrnlmp.pdb/ABC1/ntkrnlmp.pdb" {
			io.WriteString(w, "PDBDATA")
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	c := New(t.TempDir(), up.URL)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		st, size, body := c.Get(ctx, "ntkrnlmp.pdb/ABC1/ntkrnlmp.pdb")
		if st != 200 || size != 7 {
			t.Fatalf("get %d: %d %d", i, st, size)
		}
		b, _ := io.ReadAll(body)
		body.Close()
		if string(b) != "PDBDATA" {
			t.Fatalf("body %q", b)
		}
	}
	// Case-insensitive cache hit.
	if st, _, body := c.Get(ctx, "NTKRNLMP.PDB/abc1/NTKRNLMP.PDB"); st != 200 {
		t.Fatal("case-insensitive hit failed")
	} else {
		body.Close()
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls.Load())
	}
	// Misses are remembered for a while.
	for i := 0; i < 2; i++ {
		if st, _, _ := c.Get(ctx, "x.pdb/1/x.pd_"); st != 404 {
			t.Fatalf("miss status %d", st)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2", calls.Load())
	}
	for _, bad := range []string{"../etc/passwd", "a/b", "a/../b/c", "index2.txt"} {
		if st, _, _ := c.Get(ctx, bad); st != 404 {
			t.Fatalf("%q: %d", bad, st)
		}
	}
	if s := c.Stats(); s.Files != 1 || s.Bytes != 7 || s.Fetches != 1 {
		t.Fatalf("stats %+v", s)
	}
}
