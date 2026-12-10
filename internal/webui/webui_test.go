package webui

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"qfa/internal/auth"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func do(h http.Handler, method, target, host string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = host
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGuard(t *testing.T) {
	h := Handler(Config{Log: slog.Default()})
	for _, tc := range []struct {
		name, method, host string
		hdr                map[string]string
		want               int
	}{
		{"loopback", "GET", "127.0.0.1:7700", nil, 200},
		{"localhost", "GET", "localhost:7700", nil, 200},
		{"ipv6 loopback", "GET", "[::1]:7700", nil, 200},
		{"rebinding", "GET", "evil.example:7700", nil, 403},
		{"cross-origin action", "POST", "127.0.0.1:7700", map[string]string{"Origin": "http://evil.example"}, 403},
		{"cross-origin websocket", "GET", "127.0.0.1:7700", map[string]string{"Origin": "http://evil.example", "Upgrade": "websocket"}, 403},
	} {
		w := do(h, tc.method, "/ui/", tc.host, tc.hdr, "")
		if tc.method == "POST" && w.Code == 405 {
			continue // passed the guard
		}
		if w.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, w.Code, tc.want)
		}
	}
	if w := do(h, "GET", "/ui/", "127.0.0.1:7700", nil, ""); !strings.Contains(w.Body.String(), "app.js") {
		t.Errorf("index not served: %q", w.Body.String())
	}

	h = Handler(Config{Log: slog.Default(), Hosts: []string{"qfa.lan"}})
	if w := do(h, "GET", "/ui/", "qfa.lan:7700", nil, ""); w.Code != 200 {
		t.Errorf("QFA_UI_HOSTS host: %d", w.Code)
	}
}

func TestToken(t *testing.T) {
	h := Handler(Config{Log: slog.Default(), Token: "s3cret"})
	host := "127.0.0.1:7700"
	if w := do(h, "GET", "/ui/", host, nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/login" {
		t.Fatalf("no token: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(h, "GET", "/ui/api/overview", host, nil, ""); w.Code != 401 {
		t.Fatalf("api without token: %d", w.Code)
	}
	form := url.Values{"token": {"wrong"}}.Encode()
	ct := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if w := do(h, "POST", "/ui/login", host, ct, form); w.Code != 401 {
		t.Fatalf("wrong token accepted: %d", w.Code)
	}
	w := do(h, "POST", "/ui/login", host, ct, url.Values{"token": {"s3cret"}}.Encode())
	c := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(c) != 1 || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("login: %d %+v", w.Code, c)
	}
	if w := do(h, "GET", "/ui/", host, map[string]string{"Cookie": c[0].Name + "=" + c[0].Value}, ""); w.Code != 200 {
		t.Fatalf("with cookie: %d", w.Code)
	}
	if w := do(h, "GET", "/ui/", host, map[string]string{"Authorization": "Bearer s3cret"}, ""); w.Code != 200 {
		t.Fatalf("with bearer: %d", w.Code)
	}
}

func TestFetchMetadataAndCSP(t *testing.T) {
	h := Handler(Config{Log: slog.Default()})
	host := "127.0.0.1:7700"
	cross := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
	if w := do(h, "GET", "/ui/api/overview", host, cross, ""); w.Code != 403 {
		t.Errorf("cross-site fetch: %d", w.Code)
	}
	nav := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	if w := do(h, "GET", "/ui/", host, nav, ""); w.Code != 200 {
		t.Errorf("cross-site link navigation: %d", w.Code)
	}
	embed := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "embed"}
	if w := do(h, "GET", "/ui/", host, embed, ""); w.Code != 403 {
		t.Errorf("cross-site embed: %d", w.Code)
	}

	nonces := map[string]bool{}
	for range 2 {
		w := do(h, "GET", "/ui/", host, map[string]string{"Sec-Fetch-Site": "same-origin"}, "")
		policy := w.Header().Get("Content-Security-Policy")
		m := regexp.MustCompile(`'nonce-([^']+)' 'strict-dynamic'`).FindStringSubmatch(policy)
		if m == nil || !strings.Contains(policy, "require-trusted-types-for 'script'") {
			t.Fatalf("CSP: %q", policy)
		}
		if !strings.Contains(w.Body.String(), `nonce="`+m[1]+`" src="app.js"`) {
			t.Fatalf("page script lacks the nonce %s", m[1])
		}
		nonces[m[1]] = true
	}
	if len(nonces) != 2 {
		t.Error("the nonce must change per request")
	}
	if w := do(h, "GET", "/ui/app.js", host, nil, ""); !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none'") {
		t.Errorf("static files: CSP %q", w.Header().Get("Content-Security-Policy"))
	}
}

type fakeTools struct{ got string }

func (f *fakeTools) List(context.Context) ([]*mcp.Tool, error) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	return []*mcp.Tool{{Name: "vm_list", Description: "List VMs.", Annotations: ro, InputSchema: map[string]any{"type": "object"}}}, nil
}

func (f *fakeTools) Call(_ context.Context, name string, args json.RawMessage) (*mcp.CallToolResult, error) {
	f.got = name + " " + string(args)
	return &mcp.CallToolResult{StructuredContent: map[string]any{"output": "kd> "}, Content: []mcp.Content{&mcp.TextContent{Text: "t"}}}, nil
}

func TestToolEndpoints(t *testing.T) {
	ft := &fakeTools{}
	h := Handler(Config{Log: slog.Default(), Tools: ft})
	host := "127.0.0.1:7700"
	w := do(h, "GET", "/ui/api/tools", host, nil, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"read_only":true`) || !strings.Contains(w.Body.String(), `"input_schema"`) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	w = do(h, "POST", "/ui/api/tools/kd_command", host, map[string]string{"Content-Type": "application/json"}, `{"vm_id":"x","command":"k"}`)
	if w.Code != 200 || ft.got != `kd_command {"vm_id":"x","command":"k"}` || !strings.Contains(w.Body.String(), `"structured":{"output":"kd\u003e "}`) {
		t.Fatalf("call: %d %s (got %q)", w.Code, w.Body.String(), ft.got)
	}
	if w = do(h, "POST", "/ui/api/tools/kd_command", host, nil, `{bad`); w.Code != 400 {
		t.Errorf("invalid JSON: %d", w.Code)
	}
	if w = do(h, "POST", "/ui/api/tools/kd_command", host, map[string]string{"Origin": "http://evil.example"}, `{}`); w.Code != 403 {
		t.Errorf("cross-origin call: %d", w.Code)
	}
	if w = do(Handler(Config{Log: slog.Default()}), "GET", "/ui/api/tools", host, nil, ""); w.Code != 404 {
		t.Errorf("no tools configured: %d", w.Code)
	}
}

func TestUsers(t *testing.T) {
	st, err := auth.Open(t.TempDir(), true, "", "admin-password", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	_ = st.AddUser("vic", auth.Viewer, "viewer-password")
	h := Handler(Config{Log: slog.Default(), Auth: st})
	host := "127.0.0.1:7700"
	ct := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if w := do(h, "GET", "/ui/", host, nil, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("signed out: %d", w.Code)
	}
	if w := do(h, "POST", "/ui/login", host, ct, url.Values{"user": {"vic"}, "password": {"nope"}}.Encode()); !strings.Contains(w.Header().Get("Location"), "error=") {
		t.Fatalf("wrong password: %q", w.Header().Get("Location"))
	}
	w := do(h, "POST", "/ui/login", host, ct, url.Values{"user": {"vic"}, "password": {"viewer-password"}}.Encode())
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Name != sessionCookie {
		t.Fatalf("login: %d %+v", w.Code, c)
	}
	ck := map[string]string{"Cookie": c[0].Name + "=" + c[0].Value}
	if w := do(h, "GET", "/ui/api/me", host, ck, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"role":"viewer"`) {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/ui/api/vms/x/action", host, ck, `{}`); w.Code != 403 {
		t.Fatalf("viewer acted: %d", w.Code)
	}
	if w := do(h, "POST", "/ui/logout", host, ck, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("logout: %d", w.Code)
	}
	if w := do(h, "GET", "/ui/api/me", host, ck, ""); w.Code != 401 {
		t.Fatalf("after logout: %d", w.Code)
	}
}
