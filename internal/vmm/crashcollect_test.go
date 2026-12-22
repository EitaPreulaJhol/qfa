package vmm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qfa/internal/events"
	"qfa/internal/symcache"
)

// What cannot be had is listed, and does not fail the rest; secrets of the
// VM's settings stay out.
func TestCrashCollect(t *testing.T) {
	m, vm, _ := collectVM(t)
	ctx := context.Background()
	if _, err := m.CrashCollect(ctx, vm.ID, CrashCollectOptions{}); err == nil {
		t.Fatal("no crash: want an error")
	}
	vm.CloudInit = &CloudInit{User: "secret-user"}
	ev := vm.Events.Publish(events.Event{Class: events.ClassCrash, Type: "kernel_panic", Source: "serial", Detail: "Kernel panic - not syncing: test"})
	task, err := m.CrashCollect(ctx, vm.ID, CrashCollectOptions{Note: "n"})
	r := waitDone(t, m, task, err)
	if r.State != "done" {
		t.Fatalf("%+v", r)
	}
	a := r.Result.(*PullResult).Artifacts[0]
	if a.Kind != "crash" || a.Name != "crash-t-1.tar.gz" || a.CrashSeq != ev.Seq || len(a.SHA256) != 64 {
		t.Fatalf("%+v", a)
	}
	files := map[string][]byte{}
	f, err := os.Open(a.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if files[h.Name], err = io.ReadAll(tr); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(files[h.Name], []byte("secret-user")) {
			t.Errorf("%s has the cloud-init user", h.Name)
		}
	}
	var mf crashManifest
	if err := json.Unmarshal(files["manifest.json"], &mf); err != nil {
		t.Fatal(err)
	}
	if len(mf.Missing) == 0 || files["events.json"] == nil || files["report.json"] == nil {
		t.Fatalf("manifest %+v", mf)
	}
}

func TestSymLookup(t *testing.T) {
	m, vm, _ := collectVM(t)
	m.cfg.SymCache = symcache.New(t.TempDir(), "off")
	const dir = "../pdb/testdata/"
	if _, err := m.SymLookup(context.Background(), SymLookupOptions{Image: dir + "drv.dll", Queries: []string{"entry"}}); err == nil {
		t.Fatal("no PDB in the cache: want an error")
	}
	if _, err := m.cfg.SymCache.AddPE(dir+"drv.dll", dir+"drv.pdb"); err != nil {
		t.Fatal(err)
	}
	r, err := m.SymLookup(context.Background(), SymLookupOptions{Image: dir + "drv.dll", Base: 0xfffff80000000000,
		Queries: []string{"drv!entry", "0xfffff80000001004", "0x1004", "nosuch", "0xffffffffffffffff", "e*"}})
	if err != nil {
		t.Fatal(err)
	}
	got := r.Matches
	if len(got) < 6 || got[0].VA != "0xfffff80000001000" || !strings.HasSuffix(got[0].Line, "drv.c:6") ||
		got[1].Name != "entry" || got[1].Offset != "0x4" || got[2].VA != got[1].VA || got[3].Error == "" || got[4].Error == "" || got[5].Name != "entry" {
		t.Fatalf("%+v", got)
	}

	// The guest's copy is read in blocks: the same keys as from the file.
	path, _ := filepath.Abs(dir + "drv.dll")
	want, _ := symcache.Keys(path)
	k, err := symcache.KeysFrom(&guestFile{ctx: context.Background(), vm: vm, path: path}, "drv.dll")
	if err != nil || k != want || k.PDB == "" {
		t.Fatalf("%+v, want %+v: %v", k, want, err)
	}
}

func TestFindModule(t *testing.T) {
	list := "fffff80312000000\t\\SystemRoot\\system32\\ntoskrnl.exe\r\nfffff80313000000\t\\??\\C:\\drv\\My.sys\r\n0\t\\Windows\\x.sys\r\n"
	for name, want := range map[string]struct {
		base uint64
		file string
	}{
		"ntoskrnl.exe": {0xfffff80312000000, `C:\Windows\system32\ntoskrnl.exe`},
		"my.sys":       {0xfffff80313000000, `C:\drv\My.sys`},
		"x.sys":        {0, `C:\Windows\x.sys`},
		"none.sys":     {0, ""},
	} {
		if b, f := findModule(list, name); b != want.base || f != want.file {
			t.Errorf("%s: %x %q", name, b, f)
		}
	}
}
