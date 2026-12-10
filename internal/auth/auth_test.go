package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUsersAndSessions(t *testing.T) {
	root := t.TempDir()
	s, err := Open(root, true, "master-tok", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "auth", InitialPwdFile))
	if err != nil {
		t.Fatal(err)
	}
	pw := strings.TrimSpace(string(b))
	if _, _, err := s.Login("admin", "nope-nope", "1.2.3.4"); err == nil {
		t.Fatal("wrong password accepted")
	}
	sid, id, err := s.Login("Admin", pw, "1.2.3.4")
	if err != nil || id.Role != Admin {
		t.Fatalf("login: %v %+v", err, id)
	}
	if s.Session(sid) == nil || s.Session("x") != nil {
		t.Fatal("session lookup")
	}
	raw, _ := os.ReadFile(filepath.Join(root, "auth", "users.json"))
	if strings.Contains(string(raw), pw) {
		t.Fatal("password stored in the clear")
	}
	if err := s.AddUser("bob", Viewer, "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := s.AddUser("bob", Viewer, "bobs-password"); err != nil {
		t.Fatal(err)
	}
	if err := s.Update("admin", ptr(Operator), nil, nil); err == nil {
		t.Fatal("last admin demoted")
	}
	if err := s.DeleteUser("admin"); err == nil {
		t.Fatal("last admin deleted")
	}
	// Tokens: at most the user's role; revoked at once.
	if _, _, err := s.CreateToken("bob", "ci", Operator, 0); err == nil {
		t.Fatal("token above the user's role")
	}
	sec, ti, err := s.CreateToken("bob", "ci", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if id := s.Verify(sec); id == nil || id.User != "bob" || id.Role != Viewer || id.Token != ti.ID {
		t.Fatalf("verify: %+v", id)
	}
	if s.Verify(sec+"x") != nil || s.Verify("qfa_zz_zz") != nil {
		t.Fatal("bad token accepted")
	}
	if id := s.Verify("master-tok"); id == nil || id.Role != Admin {
		t.Fatal("master token")
	}
	// A disabled user's sessions and tokens stop working.
	bsid, _, _ := s.Login("bob", "bobs-password", "5.6.7.8")
	if err := s.Update("bob", nil, nil, ptr(true)); err != nil {
		t.Fatal(err)
	}
	if s.Session(bsid) != nil || s.Verify(sec) != nil {
		t.Fatal("disabled user still in")
	}
	// Reload from disk: the users, and the admin's session.
	s2, err := Open(root, true, "", "", nil)
	if err == nil && s2.Session(sid) == nil {
		t.Fatal("session lost on restart")
	}
	if err != nil || len(s2.Users()) != 2 {
		t.Fatalf("reload: %v %d", err, len(s2.Users()))
	}
	if err := s2.DeleteToken("bob", ti.ID); err != nil {
		t.Fatal(err)
	}
}

func TestLockout(t *testing.T) {
	s, _ := Open(t.TempDir(), true, "", "the-admin-pw", nil)
	for range 5 {
		s.Login("admin", "wrong-pass", "9.9.9.9")
	}
	if _, _, err := s.Login("admin", "the-admin-pw", "9.9.9.9"); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("not locked out: %v", err)
	}
}

func TestAllowed(t *testing.T) {
	for _, c := range []struct {
		r    Role
		tool string
		ro   bool
		want bool
	}{
		{Admin, "user_manage", false, true},
		{Operator, "user_manage", false, false},
		{Operator, "vm_destroy", false, true},
		{Viewer, "vm_destroy", false, false},
		{Viewer, "vm_list", true, true},
		{Viewer, "account", false, true},
		{"", "vm_list", true, false},
	} {
		if got := Allowed(c.r, c.tool, c.ro); got != c.want {
			t.Errorf("%s %s: %v", c.r, c.tool, got)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestVMRole(t *testing.T) {
	op := &Identity{User: "ops", Role: Operator}
	vw := &Identity{User: "vic", Role: Viewer}
	shares := map[string]string{"vic": "operator", "ops": "viewer"}
	for _, c := range []struct {
		id    *Identity
		owner string
		want  Role
	}{
		{nil, "x", Admin},
		{&Identity{User: "root", Role: Admin}, "x", Admin},
		{op, "ops", Operator},
		{op, "x", Viewer}, // shared as viewer
		{vw, "x", Viewer}, // shared as operator, but a viewer
		{&Identity{User: "z", Role: Operator}, "x", ""},
		{&Identity{User: "z", Role: Operator, AllVMs: true}, "x", Operator},
	} {
		if got := c.id.VMRole(c.owner, shares); got != c.want {
			t.Errorf("%+v on %s: %q, want %q", c.id, c.owner, got, c.want)
		}
	}
}
