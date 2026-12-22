// Package webui serves qfa's web interface: the VMs with their display
// (noVNC over QEMU's VNC WebSocket), serial console, events and resource
// use, and a live feed of the tool calls agents make.
package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"qfa/internal/auth"
	"qfa/internal/hostinfo"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"qfa/internal/activity"
	"qfa/internal/audit"
	"qfa/internal/build"
	"qfa/internal/dockerapi"
	"qfa/internal/gc"
	"qfa/internal/serial"
	"qfa/internal/timeline"
	"qfa/internal/unixsock"
	"qfa/internal/vmm"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

//go:embed static
var static embed.FS

// Config wires the UI to the rest of the server.
type Config struct {
	Manager  *vmm.Manager
	Builder  *build.Builder
	Activity *activity.Log
	// Runtime runs the VMs (their state and use).
	Runtime vmm.Runtime
	Root    string // QFA_ROOT, for disk usage
	NoVNC   string // directory holding noVNC (core/rfb.js), "" if absent
	Token   string // QFA_TOKEN: required as a cookie or bearer token when set
	// Auth: users and roles (QFA_AUTH=users): sign-in with a user name and
	// password instead of the token, and what each role may do.
	Auth *auth.Store
	// Hosts are extra Host header names accepted besides loopback ones
	// (QFA_UI_HOSTS), for reaching the UI through a proxy or tunnel.
	Hosts []string
	Log   *slog.Logger
	// GC runs cleanups from the UI (GCAge: their default age); System
	// reports limits and usage (mcpserver's system_status).
	GC     *gc.Collector
	GCAge  time.Duration
	System func() any
	// Tools, if set, runs the MCP tools from the UI (mcpserver's UITools).
	Tools Tools
	// Access, if set, decides who uses which VM (mcpserver's per-VM access).
	Access Access
}

// Access is per-VM access control (the identity is in ctx).
type Access interface {
	MayUse(ctx context.Context, vmID string, need auth.Role) error
	TaskVisible(ctx context.Context, t *vmm.Task) bool
	MayUseArtifact(ctx context.Context, a *vmm.Artifact, need auth.Role) error
}

// mayUse checks the signed-in user may look at the VM (GET) or act on it
// (anything else, and the VNC display, which takes the keyboard).
func (u *ui) mayUse(w http.ResponseWriter, r *http.Request, id string) bool {
	if u.cfg.Access == nil {
		return true
	}
	need := auth.Viewer
	if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" {
		need = auth.Operator
	}
	if err := u.cfg.Access.MayUse(r.Context(), id, need); err != nil {
		code := http.StatusForbidden
		if !errors.Is(err, auth.ErrDenied) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
		return false
	}
	return true
}

// admin refuses host-wide cleanups to all but admins (access control on).
func (u *ui) admin(w http.ResponseWriter, r *http.Request, what string) bool {
	if id := auth.From(r.Context()); id != nil && id.Role != auth.Admin {
		http.Error(w, "permission denied: only admins "+what, http.StatusForbidden)
		return false
	}
	return true
}

// mine reports whether an activity entry is the signed-in user's: its own
// call, or one on a VM it owns. Admins and all_vms users see all.
func (u *ui) mine(ctx context.Context, c activity.Call) bool {
	id := auth.From(ctx)
	if id == nil || id.Everything() || c.User == id.User {
		return true
	}
	if c.VMID == "" {
		return false
	}
	vm, err := u.cfg.Manager.Get(c.VMID)
	if err != nil {
		return false
	}
	owner, _ := vm.Access()
	return owner == id.User
}

// Tools lists and calls the MCP tools in process.
type Tools interface {
	List(ctx context.Context) ([]*mcp.Tool, error)
	Call(ctx context.Context, name string, args json.RawMessage) (*mcp.CallToolResult, error)
}

type ui struct {
	cfg   Config
	stats statsCache
}

// Handler returns the UI, to be mounted at /ui/.
func Handler(cfg Config) http.Handler {
	u := &ui{cfg: cfg}
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	files := http.FileServerFS(sub)
	mux.HandleFunc("GET /ui/{$}", u.index)
	mux.Handle("GET /ui/", http.StripPrefix("/ui/", noCache(files)))
	if cfg.NoVNC != "" {
		mux.Handle("GET /ui/novnc/", http.StripPrefix("/ui/novnc/", http.FileServer(http.Dir(cfg.NoVNC))))
	}
	mux.HandleFunc("GET /ui/api/overview", u.overview)
	mux.HandleFunc("GET /ui/api/activity", u.activityStream)
	mux.HandleFunc("GET /ui/api/vms/{id}/screen", u.screen)
	mux.HandleFunc("GET /ui/api/vms/{id}/serial", u.serialStream)
	mux.HandleFunc("POST /ui/api/vms/{id}/serial", u.serialSend)
	mux.HandleFunc("GET /ui/api/vms/{id}/events", u.eventStream)
	mux.HandleFunc("GET /ui/api/vms/{id}/timeline", u.timeline)
	mux.HandleFunc("POST /ui/api/vms/{id}/action", u.action)
	mux.HandleFunc("GET /ui/api/artifacts/{id}", u.artifact)
	mux.HandleFunc("GET /ui/api/leftovers", u.leftovers)
	mux.HandleFunc("GET /ui/api/gc", u.gcRun)
	mux.HandleFunc("POST /ui/api/gc", u.gcRun)
	mux.HandleFunc("POST /ui/api/leftovers/{kind}/{id}/remove", u.removeLeftover)
	mux.HandleFunc("GET /ui/api/tools", u.toolList)
	mux.HandleFunc("POST /ui/api/tools/{name}", u.toolCall)
	mux.HandleFunc("PUT /ui/api/isos/{name}", u.isoUpload)
	mux.HandleFunc("GET /ui/vnc/{id}", u.vnc)
	mux.HandleFunc("GET /ui/login", u.loginForm)
	mux.HandleFunc("POST /ui/login", u.login)
	mux.HandleFunc("POST /ui/logout", u.logout)
	mux.HandleFunc("GET /ui/api/me", u.me)
	return u.guard(mux)
}

// index serves the page with a fresh CSP nonce on its one script tag. The
// template is static: the nonce replaces a fixed placeholder and nothing
// else is interpolated.
func (u *ui) index(w http.ResponseWriter, _ *http.Request) {
	page, err := static.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nonce := base64.StdEncoding.EncodeToString(b)
	w.Header().Set("Content-Security-Policy", csp(nonce))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(bytes.ReplaceAll(page, []byte("{{CSP_NONCE}}"), []byte(nonce)))
}

// csp is the Content-Security-Policy of the UI's documents. Scripts run only
// with the nonce, and what they load ('strict-dynamic': the app's modules,
// noVNC); HTML sinks need Trusted Types, which the UI never uses (it writes
// text nodes only).
func csp(nonce string) string {
	script := "script-src 'none'"
	if nonce != "" {
		script = "script-src 'nonce-" + nonce + "' 'strict-dynamic'"
	}
	return script + "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; " +
		"require-trusted-types-for 'script'"
}

func noCache(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		h.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- access

const tokenCookie = "qfa_token"

// guard admits requests addressed to a known host (a page on another site
// resolving its name to 127.0.0.1 sends its own name: DNS rebinding), with a
// same-origin Origin on anything that acts or upgrades (cross-site
// requests), and with the token when one is configured.
func (u *ui) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")
		if !u.hostAllowed(r.Host) {
			http.Error(w, "qfa web UI: host "+r.Host+" not allowed (use localhost, or add it to QFA_UI_HOSTS)", http.StatusForbidden)
			return
		}
		// Fetch Metadata: another site may link to the UI (a top-level GET
		// navigation) but not fetch, embed or post to it. Checked before
		// the token, so a refusal says nothing about the session.
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			nav := r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Method == http.MethodGet &&
				r.Header.Get("Sec-Fetch-Dest") != "object" && r.Header.Get("Sec-Fetch-Dest") != "embed"
			if !nav {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
		}
		acts := r.Method != http.MethodGet || r.Header.Get("Upgrade") != ""
		if o := r.Header.Get("Origin"); acts && o != "" {
			ou, err := url.Parse(o)
			if err != nil || ou.Host != r.Host {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		if !strings.HasPrefix(r.URL.Path, "/ui/login") {
			ok := true
			if u.cfg.Auth.Enabled() {
				id := u.identity(r)
				ok = id != nil
				if ok {
					// A viewer only looks: no VM actions, console, uploads
					// or cleanups (tool calls are checked by the tool).
					if acts && id.Role == auth.Viewer && !strings.HasPrefix(r.URL.Path, "/ui/api/tools/") && r.URL.Path != "/ui/logout" {
						http.Error(w, "permission denied: "+id.User+" is a viewer", http.StatusForbidden)
						return
					}
					r = r.WithContext(auth.With(r.Context(), id))
				}
			} else if u.cfg.Token != "" {
				ok = u.authorized(r)
			}
			if !ok {
				if r.Method == http.MethodGet && (r.URL.Path == "/ui/" || r.URL.Path == "/ui/index.html") {
					http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
					return
				}
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer a form posts Origin: null.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=()")
		if h.Get("Content-Security-Policy") == "" {
			h.Set("Content-Security-Policy", csp("")) // all but the page: no scripts of their own
		}
		next.ServeHTTP(w, r)
	})
}

func (u *ui) hostAllowed(host string) bool {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, a := range u.cfg.Hosts {
		if strings.EqualFold(a, h) || strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

func (u *ui) authorized(r *http.Request) bool {
	want := []byte(u.cfg.Token)
	if c, err := r.Cookie(tokenCookie); err == nil && subtle.ConstantTimeCompare([]byte(c.Value), want) == 1 {
		return true
	}
	got := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	return subtle.ConstantTimeCompare([]byte(got), want) == 1
}

// identity: the session cookie's user, or a bearer token's (an API token
// or QFA_TOKEN).
func (u *ui) identity(r *http.Request) *auth.Identity {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if id := u.cfg.Auth.Session(c.Value); id != nil {
			return id
		}
	}
	if h := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(h, "Bearer ") {
		return u.cfg.Auth.Verify(strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")))
	}
	return nil
}

const sessionCookie = "qfa_session"

// remoteAddr is the client's address, for locking out repeated failures.
func remoteAddr(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// me: who is signed in (access control on), for the UI to show and adapt.
func (u *ui) me(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"access_control": u.cfg.Auth.Enabled()}
	if id := auth.From(r.Context()); id != nil {
		out["user"], out["role"], out["via"], out["all_vms"] = id.User, id.Role, id.Via, id.AllVMs
	}
	writeJSON(w, out)
}

func (u *ui) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && u.cfg.Auth.Enabled() {
		u.cfg.Auth.Logout(c.Value)
	}
	for _, n := range []string{sessionCookie, tokenCookie} {
		http.SetCookie(w, &http.Cookie{Name: n, Value: "", Path: "/ui", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
}

const loginStyle = `<style>body{font:15px system-ui;display:grid;place-items:center;min-height:100vh;margin:0;background:Canvas}
form{display:grid;gap:.5rem;min-inline-size:18rem}h1{margin:0 0 .5rem;font-size:1.4rem}input,button{font:inherit;padding:.35rem .5rem}
button{margin-block-start:.5rem}.err{color:#c00;margin:0}@media (prefers-color-scheme:dark){.err{color:#f77}}</style>`

func (u *ui) loginForm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if u.cfg.Auth.Enabled() {
		msg := ""
		if e := r.URL.Query().Get("error"); e != "" {
			msg = `<p class="err" role="alert">` + html.EscapeString(e) + `</p>`
		}
		fmt.Fprint(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark"><title>qfa — sign in</title>`+loginStyle+`
<form method="post" action="/ui/login"><h1>QEMU for Agents</h1>`+msg+`<label for="u">User name</label>
<input id="u" name="user" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button>Sign in</button></form></html>`)
		return
	}
	fmt.Fprint(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta name="color-scheme" content="light dark"><title>qfa — sign in</title>
<style>body{font:16px system-ui;display:grid;place-items:center;min-height:100vh;margin:0}form{display:grid;gap:.6rem;min-width:18rem}</style>
<form method="post" action="/ui/login"><h1>qfa</h1><label for="t">QFA_TOKEN</label>
<input id="t" name="token" type="password" autocomplete="current-password" required autofocus><button>Sign in</button></form></html>`)
}

func (u *ui) login(w http.ResponseWriter, r *http.Request) {
	if u.cfg.Auth.Enabled() {
		sid, _, err := u.cfg.Auth.Login(r.PostFormValue("user"), r.PostFormValue("password"), remoteAddr(r))
		if err != nil {
			u.cfg.Log.Warn("ui sign-in refused", "user", r.PostFormValue("user"), "addr", remoteAddr(r), "err", err)
			http.Redirect(w, r, "/ui/login?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: sid, Path: "/ui", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
		return
	}
	tok := r.PostFormValue("token")
	if u.cfg.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(u.cfg.Token)) != 1 {
		http.Error(w, "wrong token", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: tokenCookie, Value: tok, Path: "/ui", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

// ---------------------------------------------------------------- overview

type vmView struct {
	vmm.Meta
	Container string `json:"container_state"`
	QEMU      string `json:"qemu_state,omitempty"`
	Display   bool   `json:"display"`
	Debugging bool   `json:"debugging,omitempty"`
	KD        bool   `json:"kd,omitempty"`
	// KDState and HVKDState: broken or running while a kd session (the
	// kernel's, the hypervisor's) is attached.
	KDState    string           `json:"kd_state,omitempty"`
	HVKDState  string           `json:"hv_kd_state,omitempty"`
	Stats      *dockerapi.Stats `json:"stats,omitempty"`
	LastEvent  int64            `json:"last_event_seq"`
	SerialSize int64            `json:"serial_bytes"`
}

type hostView struct {
	CPUs      int     `json:"cpus"`
	Load1     float64 `json:"load1"`
	MemTotal  uint64  `json:"mem_total"`
	MemAvail  uint64  `json:"mem_available"`
	DiskTotal uint64  `json:"disk_total"`
	DiskFree  uint64  `json:"disk_free"`
}

type overviewOut struct {
	Time   time.Time      `json:"time"`
	Host   hostView       `json:"host"`
	System any            `json:"system,omitempty"`
	VMs    []vmView       `json:"vms"`
	Builds []build.Status `json:"builds"`
	// Tasks: the unfinished tasks, then the latest finished ones.
	Tasks []vmm.Task `json:"tasks"`
}

func (u *ui) overview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	vms := u.cfg.Manager.List()
	if u.cfg.Access != nil {
		vms = slices.DeleteFunc(vms, func(vm *vmm.VM) bool { return u.cfg.Access.MayUse(r.Context(), vm.ID, auth.Viewer) != nil })
	}
	out := overviewOut{Time: time.Now().UTC(), Host: hostInfo(u.cfg.Root), VMs: make([]vmView, len(vms))}
	if u.cfg.System != nil {
		out.System = u.cfg.System()
	}
	var wg sync.WaitGroup
	for i, vm := range vms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out.VMs[i] = u.vmView(ctx, vm)
		}()
	}
	wg.Wait()
	sort.Slice(out.VMs, func(i, j int) bool { return out.VMs[i].CreatedAt.After(out.VMs[j].CreatedAt) })
	builds := u.cfg.Builder.List()
	sort.Slice(builds, func(i, j int) bool { return builds[i].StartedAt.After(builds[j].StartedAt) })
	for i := range builds {
		builds[i].LogTail = ""
	}
	out.Builds = builds[:min(len(builds), 15)]
	out.Tasks = u.cfg.Manager.Tasks("", false, 0)
	if u.cfg.Access != nil {
		out.Tasks = slices.DeleteFunc(out.Tasks, func(t vmm.Task) bool { return !u.cfg.Access.TaskVisible(r.Context(), &t) })
	}
	out.Tasks = out.Tasks[:min(len(out.Tasks), 12)]
	writeJSON(w, out)
}

func (u *ui) vmView(ctx context.Context, vm *vmm.VM) vmView {
	v := vmView{Meta: vm.Meta, Display: vm.VNCSocket() != "", Debugging: vm.Debugging(),
		LastEvent: vm.Events.Last()}
	if k := vm.KDStatus(); k.Attached {
		v.KD, v.KDState = true, k.State
	}
	if k := vm.KDStatusOf(true); k.Attached {
		v.HVKDState = k.State
	}
	if c, err := vm.Console(); err == nil {
		v.SerialSize = c.End()
	}
	if cs, err := u.cfg.Runtime.Inspect(ctx, vm.ContainerID); err == nil {
		v.Container = cs.Status
	} else {
		v.Container = "unknown"
	}
	if q, err := vm.QMP(); err == nil {
		var s struct {
			Status string `json:"status"`
		}
		qctx, cancel := context.WithTimeout(ctx, time.Second)
		if q.Execute(qctx, "query-status", nil, &s) == nil {
			v.QEMU = s.Status
		}
		cancel()
	}
	if v.Container == "running" {
		v.Stats = u.stats.get(ctx, u.cfg.Runtime, vm.ContainerID)
	}
	return v
}

// statsCache keeps the last stats of each container: Docker takes about a
// second per sample, so a page refresh shows the previous sample while a
// new one is fetched.
type statsCache struct {
	mu   sync.Mutex
	last map[string]*dockerapi.Stats
	busy map[string]bool
}

func (c *statsCache) get(ctx context.Context, d vmm.Runtime, id string) *dockerapi.Stats {
	c.mu.Lock()
	if c.last == nil {
		c.last, c.busy = map[string]*dockerapi.Stats{}, map[string]bool{}
	}
	prev, busy := c.last[id], c.busy[id]
	if !busy {
		c.busy[id] = true
	}
	c.mu.Unlock()
	if busy {
		return prev
	}
	fetch := func() *dockerapi.Stats {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		st, _ := d.Stats(sctx, id)
		c.mu.Lock()
		if st != nil {
			c.last[id] = st
		}
		c.busy[id] = false
		c.mu.Unlock()
		return st
	}
	if prev != nil {
		go fetch()
		return prev
	}
	return fetch()
}

func hostInfo(root string) hostView {
	mem := hostinfo.Mem()
	h := hostView{CPUs: hostinfo.CPUs(), Load1: hostinfo.Load1(), MemTotal: mem.Total, MemAvail: mem.Available}
	var st syscall.Statfs_t
	if syscall.Statfs(root, &st) == nil {
		h.DiskTotal = st.Blocks * uint64(st.Bsize)
		h.DiskFree = st.Bavail * uint64(st.Bsize)
	}
	return h
}

// ---------------------------------------------------------------- streams

// sse prepares a Server-Sent Events response.
func sse(w http.ResponseWriter) (func(event string, data any) error, bool) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return nil, false
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	return func(event string, data any) error {
		b, err := json.Marshal(data)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return err
		}
		fl.Flush()
		return nil
	}, true
}

// keepalive is how often idle streams send a comment, so proxies keep them.
const keepalive = 20 * time.Second

func (u *ui) activityStream(w http.ResponseWriter, r *http.Request) {
	if u.cfg.Activity == nil {
		http.Error(w, "no activity log", http.StatusNotFound)
		return
	}
	ch, cancel := u.cfg.Activity.Subscribe()
	defer cancel()
	send, ok := sse(w)
	if !ok {
		return
	}
	ctx := r.Context()
	backlog := slices.DeleteFunc(u.cfg.Activity.Recent(200), func(c activity.Call) bool { return !u.mine(ctx, c) })
	if send("backlog", backlog) != nil {
		return
	}
	tick := time.NewTicker(keepalive)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case c := <-ch:
			if !u.mine(ctx, c) {
				continue
			}
			if send("call", c) != nil {
				return
			}
		case <-tick.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}
}

// timeline exports the VM's session (tool calls and events) as a
// download: ?format=html (default), md or json.
func (u *ui) timeline(w http.ResponseWriter, r *http.Request) {
	vm := u.getVM(w, r)
	if vm == nil {
		return
	}
	tl, err := timeline.Build(audit.Files(filepath.Join(u.cfg.Root, "audit.jsonl")), vm.Meta, vm.Events.Since(0, nil))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	name := "qfa-timeline-" + vm.ID
	switch r.URL.Query().Get("format") {
	case "", "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The page is self-contained and has no scripts.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		w.Header().Set("Content-Disposition", `inline; filename="`+name+`.html"`)
		tl.HTML(w)
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.md"`)
		tl.Markdown(w)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
		_ = json.NewEncoder(w).Encode(tl)
	default:
		http.Error(w, "format must be html, md or json", http.StatusBadRequest)
	}
}

// artifact downloads a file collected from a VM. Its content is the
// guest's: always a download, never shown as a page of this origin.
func (u *ui) artifact(w http.ResponseWriter, r *http.Request) {
	a, err := u.cfg.Manager.Artifact(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if u.cfg.Access != nil {
		if err := u.cfg.Access.MayUseArtifact(r.Context(), a, auth.Viewer); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	f, err := os.Open(a.Path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+a.Name+`"`)
	http.ServeContent(w, r, a.Name, a.Created, f)
}

func (u *ui) getVM(w http.ResponseWriter, r *http.Request) *vmm.VM {
	if !u.mayUse(w, r, r.PathValue("id")) {
		return nil
	}
	vm, err := u.cfg.Manager.Get(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return nil
	}
	return vm
}

// serialStream sends the console's output, cleaned of terminal escapes:
// the last 64 KiB first, then as it arrives.
func (u *ui) serialStream(w http.ResponseWriter, r *http.Request) {
	vm := u.getVM(w, r)
	if vm == nil {
		return
	}
	con, err := vm.Console()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	send, ok := sse(w)
	if !ok {
		return
	}
	cursor := int64(-1)
	if c, err := strconv.ParseInt(r.URL.Query().Get("cursor"), 10, 64); err == nil {
		cursor = c
	}
	var clean serial.Cleaner // escapes split across reads stay out of the text
	for {
		data, next, _, more := con.Read(cursor, 64<<10)
		if cursor < 0 || len(data) > 0 {
			if send("output", map[string]any{"text": clean.Clean(string(data)), "cursor": next}) != nil {
				return
			}
		}
		cursor = next
		if more {
			continue
		}
		wctx, cancel := context.WithTimeout(r.Context(), keepalive)
		err := con.Wait(wctx, cursor)
		cancel()
		if r.Context().Err() != nil {
			return
		}
		if errors.Is(err, net.ErrClosed) {
			_ = send("closed", map[string]any{})
			return
		}
		if err != nil { // keepalive
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}
}

func (u *ui) serialSend(w http.ResponseWriter, r *http.Request) {
	vm := u.getVM(w, r)
	if vm == nil {
		return
	}
	var in struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	con, err := vm.Console()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	err = con.Write([]byte(in.Text))
	u.record(r.Context(), "serial_send", vm.ID, map[string]any{"text": in.Text}, err)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (u *ui) eventStream(w http.ResponseWriter, r *http.Request) {
	vm := u.getVM(w, r)
	if vm == nil {
		return
	}
	send, ok := sse(w)
	if !ok {
		return
	}
	after := vm.Events.Last() - 100
	for {
		wctx, cancel := context.WithTimeout(r.Context(), keepalive)
		evs := vm.Events.Wait(wctx, after, nil)
		cancel()
		if r.Context().Err() != nil {
			return
		}
		if len(evs) == 0 {
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			continue
		}
		if send("events", evs) != nil {
			return
		}
		after = evs[len(evs)-1].Seq
	}
}

// ---------------------------------------------------------------- actions

func (u *ui) screen(w http.ResponseWriter, r *http.Request) {
	if !u.mayUse(w, r, r.PathValue("id")) {
		return
	}
	png, err := u.cfg.Manager.Screenshot(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

// record puts something a person did in the UI into the activity feed,
// next to the agents' tool calls (session "web-ui").
func (u *ui) record(ctx context.Context, what, vmID string, args any, err error) {
	if u.cfg.Activity == nil {
		return
	}
	user := ""
	if who := auth.From(ctx); who != nil {
		user = who.User
	}
	id := u.cfg.Activity.Start("ui:"+what, "web-ui", user, vmID, args)
	u.cfg.Activity.Finish(id, "", err)
}

func (u *ui) action(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !u.mayUse(w, r, id) {
		return
	}
	var in struct {
		Action string `json:"action"`
		TTL    string `json:"ttl,omitempty"` // action "ttl": e.g. 24h, 3d, none
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var err error
	defer func() { u.record(r.Context(), in.Action, id, nil, err) }()
	switch in.Action {
	case "pin", "unpin", "ttl":
		var ttl *time.Duration
		var pin *bool
		if in.Action == "ttl" {
			var d time.Duration
			if strings.EqualFold(in.TTL, "none") {
				d = -1
			} else if d, err = vmm.ParseDuration(in.TTL); err != nil || d < time.Minute {
				if err == nil {
					err = errors.New("ttl must be at least a minute")
				}
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ttl = &d
		} else {
			p := in.Action == "pin"
			pin = &p
		}
		var meta vmm.Meta
		if meta, err = u.cfg.Manager.SetLease(id, ttl, pin); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, meta)
		return
	}
	// Lifecycle actions finish even if the browser goes away: an interrupted
	// start would leave a running container qfa is not attached to.
	lctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 6*time.Minute)
	defer cancel()
	switch in.Action {
	case "destroy":
		err = u.cfg.Manager.Destroy(lctx, id)
	case "start":
		err = u.cfg.Manager.Start(lctx, id)
	case "stop", "kill":
		err = u.cfg.Manager.Stop(lctx, id, in.Action == "kill")
	}
	switch in.Action {
	case "destroy", "start", "stop", "kill":
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		u.cfg.Log.Info("web UI lifecycle action", "vm", id, "action", in.Action)
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	cmd, ok := map[string]string{"pause": "stop", "resume": "cont", "reset": "system_reset"}[in.Action]
	if !ok {
		err = errors.New("unknown action")
		http.Error(w, "unknown action "+in.Action, http.StatusBadRequest)
		return
	}
	vm, err := u.cfg.Manager.Get(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	q, err := vm.QMP()
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err = q.Execute(r.Context(), cmd, nil, nil); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	u.cfg.Log.Info("web UI action", "vm", id, "action", in.Action)
	writeJSON(w, map[string]bool{"ok": true})
}

// gcRun previews (GET) or runs (POST) a cleanup of old builds and
// bisections; ?older_than= overrides the server's age.
func (u *ui) gcRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && !u.admin(w, r, "clean up") {
		return
	}
	if u.cfg.GC == nil {
		http.Error(w, "gc is not configured", http.StatusNotFound)
		return
	}
	age := u.cfg.GCAge
	if s := r.URL.Query().Get("older_than"); s != "" {
		d, err := vmm.ParseDuration(s)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		age = d
	}
	if age <= 0 {
		age = 7 * 24 * time.Hour
	}
	dry := r.Method != http.MethodPost
	rep, err := u.cfg.GC.Run(r.Context(), gc.Options{OlderThan: age, DryRun: dry})
	if !dry {
		u.record(r.Context(), "gc", "", map[string]any{"older_than": age.String()}, err)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

// leftovers lists VM containers and disks no VM owns, for pruning.
func (u *ui) leftovers(w http.ResponseWriter, r *http.Request) {
	list, err := u.cfg.Manager.Leftovers(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []vmm.Leftover{}
	}
	writeJSON(w, list)
}

func (u *ui) removeLeftover(w http.ResponseWriter, r *http.Request) {
	if !u.admin(w, r, "remove leftovers") {
		return
	}
	kind, id := r.PathValue("kind"), r.PathValue("id")
	err := u.cfg.Manager.RemoveLeftover(r.Context(), kind, id)
	u.record(r.Context(), "prune-"+kind, id, nil, err)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	u.cfg.Log.Info("web UI: leftover removed", "kind", kind, "id", id)
	writeJSON(w, map[string]bool{"ok": true})
}

// vnc proxies a WebSocket to QEMU's VNC WebSocket, which speaks RFB over
// binary frames itself: noVNC connects to it directly.
func (u *ui) vnc(w http.ResponseWriter, r *http.Request) {
	vm := u.getVM(w, r)
	if vm == nil {
		return
	}
	sock := vm.VNCSocket()
	if sock == "" {
		http.Error(w, "this VM has no VNC WebSocket (created before the web UI, or a record/replay VM)", http.StatusNotFound)
		return
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.URL.Path, pr.Out.URL.RawQuery = "http", "qemu", "/", ""
			pr.Out.Host = "qemu"
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Del("Authorization")
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return unixsock.Dial(ctx, sock)
			},
			DisableKeepAlives: true,
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, "vnc: "+err.Error(), http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// ---------------------------------------------------------------- MCP tools

// toolView is a tool as the UI's forms need it.
type toolView struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description"`
	InputSchema any    `json:"input_schema"`
	ReadOnly    bool   `json:"read_only,omitempty"`
	Destructive bool   `json:"destructive,omitempty"`
}

func (u *ui) toolList(w http.ResponseWriter, r *http.Request) {
	if u.cfg.Tools == nil {
		http.Error(w, "tools are not available in this server", http.StatusNotFound)
		return
	}
	list, err := u.cfg.Tools.List(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]toolView, 0, len(list))
	id := auth.From(r.Context())
	for _, t := range list {
		if id != nil && !auth.Allowed(id.Role, t.Name, t.Annotations != nil && t.Annotations.ReadOnlyHint) {
			continue
		}
		v := toolView{Name: t.Name, Title: t.Title, Description: t.Description, InputSchema: t.InputSchema}
		if a := t.Annotations; a != nil {
			v.ReadOnly = a.ReadOnlyHint
			v.Destructive = a.DestructiveHint != nil && *a.DestructiveHint
			if v.Title == "" {
				v.Title = a.Title
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, out)
}

// toolResult is a tool call's outcome: the structured result when the tool
// has one, its text, and any images (screen_capture).
type toolResult struct {
	IsError    bool        `json:"is_error,omitempty"`
	Structured any         `json:"structured,omitempty"`
	Text       string      `json:"text,omitempty"`
	Images     []toolImage `json:"images,omitempty"`
}

type toolImage struct {
	MIME string `json:"mime"`
	Data []byte `json:"data"` // base64 in JSON
}

// toolCall runs a tool. Like the lifecycle actions it finishes even if the
// browser goes away (a half-run kd_attach or vm_create would leave state
// behind); the activity feed shows it either way, under session web-ui.
func (u *ui) toolCall(w http.ResponseWriter, r *http.Request) {
	if u.cfg.Tools == nil {
		http.Error(w, "tools are not available in this server", http.StatusNotFound)
		return
	}
	args, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if len(bytes.TrimSpace(args)) > 0 && !json.Valid(args) {
		http.Error(w, "arguments are not valid JSON", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Hour)
	defer cancel()
	res, err := u.cfg.Tools.Call(ctx, r.PathValue("name"), args)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	out := toolResult{IsError: res.IsError, Structured: res.StructuredContent}
	var text []string
	for _, c := range res.Content {
		switch c := c.(type) {
		case *mcp.TextContent:
			text = append(text, c.Text)
		case *mcp.ImageContent:
			out.Images = append(out.Images, toolImage{MIME: c.MIMEType, Data: c.Data})
		}
	}
	out.Text = strings.Join(text, "\n")
	writeJSON(w, out)
}

// isoUpload stores an installation ISO sent as the request body (the
// browser's File, streamed: no size limit but the disk's).
func (u *ui) isoUpload(w http.ResponseWriter, r *http.Request) {
	iso, err := u.cfg.Manager.SaveISO(r.Context(), r.PathValue("name"), r.Body, r.ContentLength)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, vmm.ErrQuota) {
			status = http.StatusInsufficientStorage
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, iso)
}
