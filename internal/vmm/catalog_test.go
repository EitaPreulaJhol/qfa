package vmm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"qfa/internal/native"
)

func nativeManager(t *testing.T, accel string) *Manager {
	t.Helper()
	root := t.TempDir()
	rt, err := native.New(root)
	if err != nil {
		t.Fatal(err)
	}
	vars := filepath.Join(root, "vars.fd")
	if err := os.WriteFile(vars, []byte("vars"), 0o444); err != nil {
		t.Fatal(err)
	}
	m, err := New(Config{Root: root, Runtime: rt, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Native: &native.QEMU{Bin: "/bin/false", Accel: accel, FirmwareCode: "/fw/code.fd", FirmwareVars: vars}})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFindSum(t *testing.T) {
	a, b := strings.Repeat("a1", 32), strings.Repeat("b2", 64)
	sums := []byte("# x.img: 12 bytes\n" + a + " *x.img\n" + b + "  y.qcow2\nSHA256 (z.qcow2) = " + strings.ToUpper(a) + "\nabcd  short.img\n")
	for name, want := range map[string]string{"x.img": a, "y.qcow2": b, "z.qcow2": a, "short.img": "", "img": "", "none": ""} {
		if got := findSum(sums, name); got != want {
			t.Errorf("findSum(%s) = %q, want %q", name, got, want)
		}
	}
}

func TestLoginRe(t *testing.T) {
	for s, want := range map[string]bool{
		"Debian GNU/Linux 13 web ttyS0\n\nweb login: ":             true,
		"web login: [   86.907369] cloud-init[451]: Get:7\nmore\n": true,
		"last login: never\n":                                      false,
	} {
		if loginRe.MatchString(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

// A download that does not match its checksum must not become an image.
func TestImportChecksum(t *testing.T) {
	m := nativeManager(t, "tcg")
	sum := sha256.Sum256([]byte("another file"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/SUMS" {
			io.WriteString(w, hex.EncodeToString(sum[:])+"  d.qcow2\n")
			return
		}
		io.WriteString(w, "tampered")
	}))
	defer srv.Close()
	for sums, want := range map[string]string{"/SUMS": "does not match its checksum", "/": "no checksum"} {
		_, err := m.importImage(context.Background(), &TaskRun{}, ImportOptions{URL: srv.URL + "/d.qcow2", Name: "d", OS: "linux", Sums: srv.URL + sums})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", sums, err, want)
		}
	}
	if _, err := os.Stat(m.imagePath("d", ".qcow2")); !os.IsNotExist(err) {
		t.Errorf("the image was kept: %v", err)
	}
}

func TestQuickCreateRefuses(t *testing.T) {
	m := nativeManager(t, "hvf")
	for _, c := range []struct {
		o    QuickOptions
		want string
	}{
		{QuickOptions{}, "one of them"},
		{QuickOptions{OS: "debian-13", Image: "x"}, "one of them"},
		{QuickOptions{OS: "beos"}, "debian-13"},
		{QuickOptions{OS: "debian-13", Size: "huge"}, "small, medium or large"},
		{QuickOptions{OS: "debian-13", Network: "isolated"}, "use nat"},
		{QuickOptions{OS: "debian-13", Network: "none", Packages: []string{"git"}}, "need a network"},
	} {
		if _, err := m.QuickCreate(context.Background(), c.o); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.o, err, c.want)
		}
	}
	if len(m.List()) != 0 {
		t.Error("a refused VM exists")
	}
}

func TestNativeCheck(t *testing.T) {
	m := nativeManager(t, "hvf")
	linux := &Image{Name: "l", OS: "linux"}
	for name, c := range map[string]struct {
		img *Image
		o   CreateOptions
	}{
		"windows":  {&Image{Name: "w", OS: "windows"}, CreateOptions{Accel: "tcg"}},
		"vbs hvf":  {&Image{Name: "w", OS: "windows", BootMode: "uefi"}, CreateOptions{VBS: true, CPUs: 1}},
		"stealth":  {linux, CreateOptions{Stealth: true}},
		"cpu":      {linux, CreateOptions{CPU: "x"}},
		"firewall": {linux, CreateOptions{Network: "nat", Firewall: &Firewall{Enabled: true}}},
		"qemu":     {linux, CreateOptions{QemuBuild: "q"}},
		"vbs smp":  {&Image{Name: "w", OS: "windows", BootMode: "uefi"}, CreateOptions{Accel: "tcg", VBS: true, CPUs: 2}},
		"accel":    {linux, CreateOptions{Accel: "kvm"}},
	} {
		if err := m.nativeCheck(c.img, &c.o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := m.nativeCheck(linux, &CreateOptions{Network: "nat", Accel: "tcg"}); err != nil {
		t.Error(err)
	}
	for _, accel := range []string{"", "tcg"} {
		if err := m.nativeCheck(&Image{Name: "w", OS: "windows", BootMode: "uefi"}, &CreateOptions{Network: "nat", Accel: accel}); err != nil {
			t.Errorf("windows, accel %q: %v", accel, err)
		}
	}
}

func TestNativeSpec(t *testing.T) {
	m := nativeManager(t, "hvf")
	dir := filepath.Join(m.cfg.Root, "vms", "abc")
	if err := os.MkdirAll(filepath.Join(dir, "disk"), 0o755); err != nil {
		t.Fatal(err)
	}
	o := CreateOptions{CPUs: 2, RAM: "2G", Network: "nat", Ports: []PortMap{{HostPort: 2222, GuestPort: 22, Bind: "127.0.0.1", Proto: "tcp"}}}
	spec, _, err := m.nativeSpec(context.Background(), "abc", dir, &Image{Name: "l", OS: "linux"}, o)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(spec.Entrypoint, " ")
	for _, want := range []string{"-accel hvf", "-cpu host,-invtsc", "hostfwd=tcp:127.0.0.1:2222-:22", "org.qemu.guest_agent.0", "file=" + dir + "/disk/uefi.vars"} {
		if !strings.Contains(args, want) {
			t.Errorf("no %q in %s", want, args)
		}
	}
	if spec, _, err = m.nativeSpec(context.Background(), "abc", dir, &Image{Name: "w", OS: "windows", BootMode: "uefi"}, o); err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(spec.Entrypoint, " "); !strings.Contains(args, "-cpu "+hvfWindowsCPU+" ") {
		t.Error("windows on hvf: ", args)
	}
	// The variables are the VM's own: written once, kept after.
	if err := os.WriteFile(filepath.Join(dir, "disk", "uefi.vars"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	o.Network, o.Accel = "none", "tcg"
	if spec, _, err = m.nativeSpec(context.Background(), "abc", dir, &Image{Name: "l", OS: "linux"}, o); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "disk", "uefi.vars")); string(b) != "mine" {
		t.Errorf("firmware variables overwritten: %q", b)
	}
	if args := strings.Join(spec.Entrypoint, " "); !strings.Contains(args, "-cpu max,-invtsc -") {
		t.Error("tcg: ", args)
	}
	o.VBS = true
	if spec, _, err = m.nativeSpec(context.Background(), "abc", dir, &Image{Name: "w", OS: "windows", BootMode: "uefi"}, o); err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(spec.Entrypoint, " "); !strings.Contains(args, "-cpu "+tcgVBSCPU+" ") {
		t.Error("vbs: ", args)
	}
	if slices.Contains(spec.Entrypoint, "-netdev") || !slices.Contains(spec.Entrypoint, "tcg") {
		t.Errorf("network none, accel tcg: %v", spec.Entrypoint)
	}
}

func TestBreakpointsRefusedOnHVF(t *testing.T) {
	for cli, want := range map[string]bool{"si": true, "break do_exit": true, "  hbreak *0x1": true, "info breakpoints": false, "x/4i $rip": false, "bt": false, "p $rip": false} {
		if noBreakpointsRe.MatchString(cli) != want {
			t.Errorf("%q: %v", cli, !want)
		}
	}
	if (&VM{Meta: Meta{Accel: "hvf"}}).breakpoints() == nil || (&VM{Meta: Meta{Accel: "tcg"}}).breakpoints() != nil {
		t.Error("breakpoints: want refused on hvf only")
	}
}
