package mcpserver

import (
	"os"
	"path/filepath"
	"testing"

	"qfa/internal/auth"
	"qfa/internal/vmm"
)

// A collected file of a destroyed VM is its last owner's and shares'.
func TestArtifactAccess(t *testing.T) {
	root := t.TempDir()
	m, err := vmm.New(vmm.Config{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "collected", "0123abcd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "89abcdef.json"),
		[]byte(`{"id":"89abcdef","vm":"0123abcd","name":"x","owner":"alice","shares":{"vic":"viewer"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &Server{mgr: m}
	args := map[string]any{"artifact_id": "89abcdef"}
	for _, c := range []struct {
		user         string
		role         auth.Role
		read, change bool
	}{
		{"alice", auth.Operator, true, true},
		{"vic", auth.Operator, true, false},
		{"bob", auth.Operator, false, false},
		{"root", auth.Admin, true, true},
	} {
		id := &auth.Identity{User: c.user, Role: c.role}
		if err := s.checkVMs(id, "artifact_list", true, args); (err == nil) != c.read {
			t.Errorf("%s reads: %v", c.user, err)
		}
		if err := s.checkVMs(id, "artifact_delete", false, args); (err == nil) != c.change {
			t.Errorf("%s deletes: %v", c.user, err)
		}
	}
	if err := s.checkVMs(&auth.Identity{User: "bob", Role: auth.Operator}, "artifact_delete", false, map[string]any{"artifact_id": "../x"}); err == nil {
		t.Error("a bad id must be refused")
	}
}
