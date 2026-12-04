package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.MaxBytes, l.Keep = 300, 2
	for i := 0; i < 30; i++ {
		l.Write(Entry{Time: time.Unix(int64(i), 0), Tool: "vm_list", OK: true})
	}
	files := Files(path)
	if len(files) != 3 || files[0] != path+".2" || files[2] != path {
		t.Fatalf("files = %v", files)
	}
	for _, f := range files {
		if st, _ := os.Stat(f); st.Size() > 300 {
			t.Fatalf("%s is %d bytes", f, st.Size())
		}
	}
}
