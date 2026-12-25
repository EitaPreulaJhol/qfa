package debuginfo

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Guest is what is known of the kernel a guest runs.
type Guest struct {
	BuildID string `json:"build_id"`
	Release string `json:"release"` // uname -r
	Distro  string `json:"distro"`  // ID of /etc/os-release

	// Of the package with the kernel (Debian, Ubuntu).
	Version string `json:"version,omitempty"`
}

// The servers of the distributions; the last one asks others in turn.
var servers = map[string]string{
	"debian": "https://debuginfod.debian.net",
	"ubuntu": "https://debuginfod.ubuntu.com",
	"fedora": "https://debuginfod.fedoraproject.org",
	"centos": "https://debuginfod.centos.org",
	"arch":   "https://debuginfod.archlinux.org",
}

const elfutilsServer = "https://debuginfod.elfutils.org"

// Source is where a kernel's vmlinux may be.
type Source struct {
	URL     string
	Package bool   // a .deb that contains it
	Lookup  string // of snapshot.debian.org: tells the file that URL needs
}

var pkgPartRe = strings.NewReplacer("/", "", "\\", "", "?", "", "#", "", "\n", "")

// Sources lists the places to try, in order. urls replaces the debuginfod
// servers that are known.
func Sources(g Guest, urls []string) []Source {
	if len(urls) == 0 {
		if s := servers[g.Distro]; s != "" {
			urls = append(urls, s)
		} else if g.Distro == "" {
			urls = slices.Sorted(maps.Values(servers))
		}
		urls = append(urls, elfutilsServer)
	}
	var out []Source
	for _, u := range urls {
		out = append(out, Source{URL: strings.TrimRight(u, "/") + "/buildid/" + g.BuildID + "/debuginfo"})
	}
	if g.Release == "" || g.Version == "" {
		return out
	}
	rel, ver := pkgPartRe.Replace(g.Release), pkgPartRe.Replace(g.Version)
	file := ver
	if _, v, ok := strings.Cut(ver, ":"); ok { // the epoch
		file = v
	}
	esc := func(s string) string { return strings.ReplaceAll(url.PathEscape(s), "+", "%2B") }
	switch g.Distro {
	case "debian":
		pkg := "linux-image-" + rel + "-dbg"
		deb := esc(pkg + "_" + file + "_amd64.deb")
		out = append(out,
			Source{URL: "https://deb.debian.org/debian/pool/main/l/linux/" + deb, Package: true},
			Source{URL: "https://security.debian.org/debian-security/pool/updates/main/l/linux/" + deb, Package: true},
			// Everything Debian ever published, but slower.
			Source{URL: "https://snapshot.debian.org/file/", Package: true,
				Lookup: "https://snapshot.debian.org/mr/binary/" + esc(pkg) + "/" + esc(ver) + "/binfiles"})
	case "ubuntu":
		// Launchpad has them all; ddebs.ubuntu.com lags behind.
		for _, p := range []string{"linux-image-unsigned-", "linux-image-"} {
			out = append(out, Source{URL: "https://launchpad.net/ubuntu/+archive/primary/+files/" + esc(p+rel+"-dbgsym_"+file+"_amd64.ddeb"), Package: true})
		}
	}
	return out
}

// ErrNotFound is what Fetch returns for a source without the file.
var ErrNotFound = errors.New("not there")

// Client is what Fetch uses. A debuginfod server may take minutes to answer:
// it unpacks the file first.
var Client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 30 * time.Second}}

func get(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, ErrNotFound
		}
		return nil, errors.New(resp.Status)
	}
	return resp, nil
}

// Fetch downloads a source's vmlinux to file. progress gets the bytes so far
// and in all (0: unknown).
func Fetch(ctx context.Context, s Source, file string, progress func(done, total int64)) error {
	u := s.URL
	if s.Lookup != "" {
		h, err := snapshotHash(ctx, s.Lookup)
		if err != nil {
			return err
		}
		u += h
	}
	resp, err := get(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	total := max(resp.ContentLength, 0)
	if n, err := strconv.ParseInt(resp.Header.Get("X-Debuginfod-Size"), 10, 64); err == nil && total == 0 {
		total = n
	}
	to := file
	if s.Package {
		to = file + ".deb"
		defer os.Remove(to)
	}
	f, err := create(to)
	if err != nil {
		return err
	}
	defer f.Close()
	if n, err := io.Copy(f, &counter{r: resp.Body, total: total, fn: progress}); err != nil {
		return fmt.Errorf("after %d bytes: %w", n, err)
	}
	if err := f.Close(); err != nil || !s.Package {
		return err
	}
	return UnpackDeb(ctx, to, file)
}

type counter struct {
	r           io.Reader
	done, total int64
	last        time.Time
	fn          func(done, total int64)
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.done += int64(n)
	if c.fn != nil && time.Since(c.last) > 500*time.Millisecond {
		c.last = time.Now()
		c.fn(c.done, c.total)
	}
	return n, err
}

func snapshotHash(ctx context.Context, u string) (string, error) {
	resp, err := get(ctx, u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var l struct {
		Result []struct {
			Architecture, Hash string
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&l); err != nil {
		return "", err
	}
	for _, r := range l.Result {
		if r.Architecture == "amd64" && BuildIDRe.MatchString(r.Hash) {
			return r.Hash, nil
		}
	}
	return "", ErrNotFound
}

// UnpackDeb takes the vmlinux out of a .deb.
func UnpackDeb(ctx context.Context, deb, file string) error {
	f, err := os.Open(deb)
	if err != nil {
		return err
	}
	defer f.Close()
	name, data, err := arMember(f, "data.tar")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, wait, err := decompress(ctx, path.Ext(name), data)
	if err != nil {
		return err
	}
	for t := tar.NewReader(r); ; {
		h, err := t.Next()
		if err != nil {
			cancel()
			if werr := wait(); werr != nil && errors.Is(err, io.ErrUnexpectedEOF) {
				err = werr
			}
			if err == io.EOF {
				return errors.New("the package has no vmlinux")
			}
			return fmt.Errorf("unpacking %s: %w", name, err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasPrefix(path.Base(h.Name), "vmlinux") || strings.Contains(path.Base(h.Name), ".h") {
			continue
		}
		out, err := create(file)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, t)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		cancel() // modules follow, which are not needed
		_ = wait()
		return err
	}
}

// arMember finds a member of an ar archive by the start of its name.
func arMember(f io.ReadSeeker, prefix string) (string, io.Reader, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(f, b); err != nil || string(b) != "!<arch>\n" {
		return "", nil, errors.New("not a Debian package")
	}
	h := make([]byte, 60)
	for {
		if _, err := io.ReadFull(f, h); err != nil {
			return "", nil, fmt.Errorf("the package has no %s", prefix)
		}
		name := strings.TrimRight(string(h[:16]), " /")
		size, err := strconv.ParseInt(strings.TrimSpace(string(h[48:58])), 10, 64)
		if err != nil || size < 0 {
			return "", nil, errors.New("a damaged Debian package")
		}
		if strings.HasPrefix(name, prefix) {
			return name, io.LimitReader(f, size), nil
		}
		if _, err := f.Seek(size+size&1, io.SeekCurrent); err != nil {
			return "", nil, err
		}
	}
}

// decompress undoes a tar's compression, with the host's tools for what Go
// does not have; macOS has none but its tar, which knows them all.
func decompress(ctx context.Context, ext string, r io.Reader) (io.Reader, func() error, error) {
	none := func() error { return nil }
	var tool string
	switch ext {
	case ".tar":
		return r, none, nil
	case ".gz":
		z, err := gzip.NewReader(r)
		return z, none, err
	case ".xz":
		tool = "xz"
	case ".zst":
		tool = "zstd"
	default:
		return nil, nil, fmt.Errorf("unknown compression %s", ext)
	}
	args := []string{"-dc"}
	if _, err := exec.LookPath(tool); err != nil {
		if _, berr := exec.LookPath("bsdtar"); berr != nil {
			return nil, nil, fmt.Errorf("%s is not installed on this host", tool)
		}
		tool, args = "bsdtar", []string{"-cf", "-", "--format=pax", "@-"}
	}
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdin = r
	var msg strings.Builder
	cmd.Stderr = &msg
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, func() error {
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(msg.String()))
		}
		return nil
	}, nil
}
