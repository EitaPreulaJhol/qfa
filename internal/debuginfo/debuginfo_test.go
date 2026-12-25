package debuginfo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func note(name string, typ uint32, desc []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(name)+1))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(desc)))
	b = binary.LittleEndian.AppendUint32(b, typ)
	pad := func(x []byte) []byte { return append(x, make([]byte, (4-len(x)%4)%4)...) }
	return append(append(b, pad([]byte(name+"\x00"))...), pad(desc)...)
}

func TestNoteBuildID(t *testing.T) {
	id := bytes.Repeat([]byte{0xab}, 20)
	b := append(note("Linux", 0x100, []byte("6.12-x")), note("Xen", 3, []byte{1})...)
	if got := NoteBuildID(append(b, note("GNU", 3, id)...)); got != strings.Repeat("ab", 20) {
		t.Errorf("%q", got)
	}
	for _, bad := range [][]byte{nil, b, note("GNU", 3, id)[:20], bytes.Repeat([]byte{0xff}, 40)} {
		if got := NoteBuildID(bad); got != "" {
			t.Errorf("%x: %q", bad, got)
		}
	}
}

func TestOffset(t *testing.T) {
	gate := []byte{0x30, 0x10, 0x10, 0, 0, 0x8e, 0x00, 0x83, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}
	h, err := IDTHandler(gate)
	if err != nil || h != 0xffffffff83001030 {
		t.Fatalf("%x %v", h, err)
	}
	k := &Kernel{DivideAddr: 0xffffffff81e01030}
	if off, ok := k.Offset(h); !ok || off != 0x1200000 {
		t.Errorf("%x %v", off, ok)
	}
	for _, a := range []uint64{0xffffffff81e01040, 0xffffffff84001030, 0x1030} {
		if off, ok := (&Kernel{DivideAddr: a}).Offset(h); ok {
			t.Errorf("%x fits: %x", a, off)
		}
	}
	if _, err := IDTHandler(make([]byte, 16)); err == nil {
		t.Error("an empty gate")
	}
}

func TestSources(t *testing.T) {
	urls := func(g Guest, u ...string) (out []string) {
		for _, s := range Sources(g, u) {
			out = append(out, s.URL+s.Lookup)
		}
		return out
	}
	got := strings.Join(urls(Guest{BuildID: "ab", Release: "6.12.1+deb13-amd64", Distro: "debian", Version: "1:6.12.1-1~x"}), "\n")
	for _, w := range []string{"https://debuginfod.debian.net/buildid/ab/debuginfo\nhttps://debuginfod.elfutils.org/buildid/ab/debuginfo\nhttps://deb.debian.org/debian/pool/main/l/linux/linux-image-6.12.1%2Bdeb13-amd64-dbg_6.12.1-1~x_amd64.deb\n",
		"security.debian.org", "/mr/binary/linux-image-6.12.1%2Bdeb13-amd64-dbg/1:6.12.1-1~x/binfiles"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %s in\n%s", w, got)
		}
	}
	got = strings.Join(urls(Guest{BuildID: "ab", Release: "6.8.0-1-aws/../x", Distro: "ubuntu", Version: "6.8.0-1.1"}, "http://my/"), "\n")
	if !strings.HasPrefix(got, "http://my/buildid/ab/debuginfo\nhttps://launchpad.net/ubuntu/+archive/primary/+files/linux-image-unsigned-6.8.0-1-aws..x-dbgsym_6.8.0-1.1_amd64.ddeb\n") {
		t.Error(got)
	}
	if n := len(urls(Guest{BuildID: "ab"})); n != 1+len(servers) {
		t.Error(n)
	}
}

func deb(t *testing.T, files map[string]string) []byte {
	var z bytes.Buffer
	g := gzip.NewWriter(&z)
	w := tar.NewWriter(g)
	for n, c := range files {
		if err := w.WriteHeader(&tar.Header{Name: n, Size: int64(len(c)), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(c))
	}
	w.Close()
	g.Close()
	b := []byte("!<arch>\n")
	for _, m := range []struct{ n, c string }{{"debian-binary", "2.0"}, {"data.tar.gz", z.String()}} {
		b = append(b, fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.n, 0, 0, 0, "100644", len(m.c))...)
		b = append(b, m.c...)
		if len(m.c)%2 == 1 {
			b = append(b, '\n')
		}
	}
	return b
}

func TestFetch(t *testing.T) {
	hash := strings.Repeat("1f", 20)
	pkg := deb(t, map[string]string{"./usr/share/doc/x": "doc", "./usr/lib/debug/boot/vmlinux-6": "KERNEL"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain":
			_, _ = w.Write([]byte("PLAIN"))
		case "/x.deb", "/file/" + hash:
			_, _ = w.Write(pkg)
		case "/empty.deb":
			_, _ = w.Write(deb(t, map[string]string{"a": "b"}))
		case "/cut.deb":
			_, _ = w.Write(pkg[:len(pkg)-60])
		case "/mr":
			fmt.Fprintf(w, `{"result":[{"architecture":"i386","hash":"00"},{"architecture":"amd64","hash":%q}]}`, hash)
		case "/broken":
			w.WriteHeader(500)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "vmlinux")
	for _, c := range []struct {
		s         Source
		want, err string
	}{
		{Source{URL: "/plain"}, "PLAIN", ""},
		{Source{URL: "/x.deb", Package: true}, "KERNEL", ""},
		{Source{URL: "/file/", Package: true, Lookup: srv.URL + "/mr"}, "KERNEL", ""},
		{Source{URL: "/empty.deb", Package: true}, "", "no vmlinux"},
		{Source{URL: "/cut.deb", Package: true}, "", "unpacking"},
		{Source{URL: "/plain", Package: true}, "", "not a Debian package"},
		{Source{URL: "/broken"}, "", "500"},
		{Source{URL: "/none"}, "", ErrNotFound.Error()},
	} {
		c.s.URL = srv.URL + c.s.URL
		err := Fetch(context.Background(), c.s, file, nil)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v", c.s.URL, err)
			}
			continue
		}
		if b, _ := os.ReadFile(file); err != nil || string(b) != c.want {
			t.Errorf("%s: %q %v", c.s.URL, b, err)
		}
		if _, err := os.Stat(file + ".deb"); !errors.Is(err, os.ErrNotExist) {
			t.Error("the package was left behind")
		}
	}
}

func TestInspectRefuses(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if k, err := Inspect(self, nil); err == nil {
		t.Errorf("a test binary as a kernel: %+v", k)
	}
}
