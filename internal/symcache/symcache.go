// Package symcache is qfa-server's persistent symbol store: a caching proxy
// in front of a symbol server (Microsoft's by default). Debugger VMs reach it
// through qfa-winhelper.exe (internal/winfiles), so symbols survive the VMs
// and the VMs need no network of their own.
package symcache

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultUpstream is Microsoft's public symbol server.
const DefaultUpstream = "https://msdl.microsoft.com/download/symbols"

// A symbol server path: <file>/<index>/<file>, where the last element may
// also be file.ptr or the compressed form (file.pd_).
var pathRe = regexp.MustCompile(`^[A-Za-z0-9._$~+-]{1,200}/[A-Za-z0-9]{1,80}/[A-Za-z0-9._$~+-]{1,200}$`)

// Cache stores files fetched from Upstream under Dir, in the symbol server
// layout (lower-cased, since symbol servers are case-insensitive).
type Cache struct {
	Dir      string
	Upstream string // "" or "off": serve only what is cached
	Client   *http.Client

	mu      sync.Mutex
	misses  map[string]time.Time // recent upstream 404s
	pending map[string]*sync.Mutex
	Hits    int64
	Fetches int64
}

func New(dir, upstream string) *Cache {
	readable(dir)
	return &Cache{Dir: dir, Upstream: strings.TrimRight(upstream, "/"),
		Client:  &http.Client{Timeout: 10 * time.Minute},
		misses:  map[string]time.Time{},
		pending: map[string]*sync.Mutex{},
	}
}

// readable opens files that earlier versions left as os.CreateTemp makes
// them (0600) to other users: the symbols are public, and people use them
// with their own tools.
func readable(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".fetch-") {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().Perm()&0o044 != 0o044 {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
}

// Get returns a symbol file, from the cache or fetched from upstream and
// cached. status is 200, 404 or 502 (upstream failure).
func (c *Cache) Get(ctx context.Context, p string) (status int, size int64, body io.ReadCloser) {
	if !pathRe.MatchString(p) || strings.Contains(p, "..") {
		return 404, 0, nil
	}
	key := strings.ToLower(p)
	file := filepath.Join(c.Dir, filepath.FromSlash(key))
	if st, f, ok := open(file); ok {
		c.mu.Lock()
		c.Hits++
		c.mu.Unlock()
		return 200, st, f
	}
	if c.Upstream == "" || c.Upstream == "off" {
		return 404, 0, nil
	}
	// One fetch per file at a time.
	c.mu.Lock()
	if t, ok := c.misses[key]; ok && time.Since(t) < 10*time.Minute {
		c.mu.Unlock()
		return 404, 0, nil
	}
	l := c.pending[key]
	if l == nil {
		l = &sync.Mutex{}
		c.pending[key] = l
	}
	c.mu.Unlock()
	l.Lock()
	defer l.Unlock()
	if st, f, ok := open(file); ok {
		return 200, st, f
	}
	status, err := c.fetch(ctx, p, file)
	c.mu.Lock()
	delete(c.pending, key)
	switch {
	case status == 404:
		c.misses[key] = time.Now()
	case err == nil:
		c.Fetches++
	}
	c.mu.Unlock()
	if err != nil {
		return status, 0, nil
	}
	if st, f, ok := open(file); ok {
		return 200, st, f
	}
	return 502, 0, nil
}

func open(file string) (int64, *os.File, bool) {
	f, err := os.Open(file)
	if err != nil {
		return 0, nil, false
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return 0, nil, false
	}
	return st.Size(), f, true
}

func (c *Cache) fetch(ctx context.Context, p, file string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Upstream+"/"+p, nil)
	if err != nil {
		return 502, err
	}
	req.Header.Set("User-Agent", "Microsoft-Symbol-Server/10.0.0.0")
	resp, err := c.Client.Do(req)
	if err != nil {
		return 502, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 || resp.StatusCode == 403 {
		return 404, fmt.Errorf("not found")
	}
	if resp.StatusCode != 200 {
		return 502, fmt.Errorf("upstream: %s", resp.Status)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return 502, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".fetch-*")
	if err != nil {
		return 502, err
	}
	_, err = io.Copy(tmp, resp.Body)
	if cerr := tmp.Chmod(0o644); err == nil {
		err = cerr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), file)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return 502, err
	}
	return 200, nil
}

// Stats summarizes the cache.
type Stats struct {
	Dir      string `json:"dir"`
	Upstream string `json:"upstream"`
	Files    int    `json:"files"`
	Bytes    int64  `json:"bytes"`
	Hits     int64  `json:"hits_since_start"`
	Fetches  int64  `json:"fetches_since_start"`
}

func (c *Cache) Stats() Stats {
	s := Stats{Dir: c.Dir, Upstream: c.Upstream}
	_ = filepath.WalkDir(c.Dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && !strings.HasPrefix(d.Name(), ".fetch-") {
			if info, err := d.Info(); err == nil {
				s.Files++
				s.Bytes += info.Size()
			}
		}
		return nil
	})
	c.mu.Lock()
	s.Hits, s.Fetches = c.Hits, c.Fetches
	c.mu.Unlock()
	return s
}
