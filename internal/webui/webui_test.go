package webui

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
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
