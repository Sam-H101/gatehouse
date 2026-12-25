package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAllowFormTarget(t *testing.T) {
	for in, want := range map[string]string{
		"https://client.example.com/callback?x=1":  "https://client.example.com",
		"https://client.example.com:8443/callback": "https://client.example.com:8443",
		"https://CLIENT.Example.com/":              "https://client.example.com",
		"http://127.0.0.1:33418/":                  "http://127.0.0.1:33418",
		"http://localhost:5000/callback":           "http://localhost:5000",
		"http://[::1]:5000/callback":               "http:",
		"https://[2001:db8::1]/callback":           "https:",
		"com.example.app:/callback":                "com.example.app:",
		"cursor://anysphere/callback":              "cursor:",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if err := AllowFormTarget(w, u); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if csp := w.Header().Get("Content-Security-Policy"); !strings.HasSuffix(csp, "; form-action 'self' "+want) || !strings.HasPrefix(csp, "default-src 'none'; ") {
			t.Errorf("%s: %s", in, csp)
		}
	}
	for _, u := range []*url.URL{
		nil,
		{},
		{Path: "/callback"},
		{Scheme: "javascript", Opaque: "alert(1)"},
		{Scheme: "data", Opaque: "text/html,x"},
		{Scheme: "blob", Opaque: "x"},
		{Scheme: "file", Path: "/x"},
		{Scheme: "https"},
		{Scheme: "https", Host: "*"},
		{Scheme: "https", Host: "*.example.com"},
		{Scheme: "https", Host: "a.example.com; script-src *"},
		{Scheme: "https", Host: "a.example.com, b"},
		{Scheme: "https", Host: "a.example.com 'unsafe-inline'"},
		{Scheme: "https", Host: "a.example.com:1 *"},
		{Scheme: "https", Host: "b\u00fccher.example.com"},
		{Scheme: "https", Host: ".example.com"},
		{Scheme: "x; script-src *", Opaque: "y"},
		{Scheme: "'self'", Opaque: "y"},
	} {
		w := httptest.NewRecorder()
		if err := AllowFormTarget(w, u); err == nil {
			t.Errorf("%v: accepted as %s", u, w.Header())
		}
		if len(w.Header()) != 0 {
			t.Errorf("%v: refused, but the policy changed", u)
		}
	}
}

func FuzzFormSource(f *testing.F) {
	f.Add("https://client.example.com:8443/callback")
	f.Add("com.example.app:/x")
	f.Add("http://[::1%25a;b]:1/")
	f.Fuzz(func(t *testing.T, s string) {
		u, err := url.Parse(s)
		if err != nil {
			return
		}
		src, err := formSource(u)
		if err == nil && (src == "" || strings.ContainsAny(src, " ;,'\"*\t\r\n") || strings.HasPrefix(src, "javascript")) {
			t.Errorf("%q becomes %q", s, src)
		}
	})
}

func TestAllowHosts(t *testing.T) {
	for _, bad := range [][]string{nil, {}, {""}, {"*"}, {"*.example.com"}, {"https://a.example.com"}, {"a.example.com/x"}, {"a b"}, {"a.example.com", ""}, {"u@a.example.com"}} {
		if _, err := AllowHosts(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	mw, err := AllowHosts([]string{"Gatehouse.example.com", "dev.localhost:8080", "[2001:db8::1]"})
	if err != nil {
		t.Fatal(err)
	}
	h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for host, ok := range map[string]bool{
		"gatehouse.example.com": true, "GATEHOUSE.example.com": true, "gatehouse.example.com:443": true, "gatehouse.example.com:80": true,
		"dev.localhost:8080": true, "[2001:db8::1]": true, "[2001:db8::1]:443": true,
		"gatehouse.example.com:8080": false, "gatehouse.example.com.": false, "dev.localhost": false, "evil.example.net": false, "": false,
		"gatehouse.example.com.evil.example.net": false, "evil.example.net:443": false, "gatehouse.example.com, evil.example.net": false, "127.0.0.1": false,
		"gatehouse.example.com:443:443": false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if (w.Code == 200) != ok || !ok && w.Code != 403 {
			t.Errorf("%q: %d", host, w.Code)
		}
	}
}

func TestOrigins(t *testing.T) {
	served := 0
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ })
	handler := func(o Origins) http.Handler {
		h, err := o.Handler(next)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	mcp := handler(MCPOrigins([]string{"https://App.example.com:443", "http://localhost:6274/"}))
	closed := handler(MCPOrigins(nil))
	open := handler(Origins{Any: true, Methods: []string{"GET"}})
	do := func(h http.Handler, method string, origin []string, head ...string) *httptest.ResponseRecorder {
		served = 0
		r := httptest.NewRequest(method, "/mcp", nil)
		r.Header["Origin"] = origin
		for i := 0; i+1 < len(head); i += 2 {
			r.Header.Add(head[i], head[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, c := range []struct {
		name    string
		h       http.Handler
		origin  []string
		status  int
		allowed string
	}{
		{"no browser", mcp, nil, 200, ""},
		{"no browser, empty list", closed, nil, 200, ""},
		{"listed", mcp, []string{"https://app.example.com"}, 200, "https://app.example.com"},
		{"listed with a port", mcp, []string{"http://localhost:6274"}, 200, "http://localhost:6274"},
		{"empty list", closed, []string{"https://app.example.com"}, 403, ""},
		{"foreign", mcp, []string{"https://evil.example.net"}, 403, ""},
		{"other scheme", mcp, []string{"http://app.example.com"}, 403, ""},
		{"other port", mcp, []string{"https://app.example.com:8443"}, 403, ""},
		{"suffix", mcp, []string{"https://app.example.com.evil.example.net"}, 403, ""},
		{"null", mcp, []string{"null"}, 403, ""},
		{"empty value", mcp, []string{""}, 403, ""},
		{"twice", mcp, []string{"https://app.example.com", "https://evil.example.net"}, 403, ""},
		{"list in one line", mcp, []string{"https://app.example.com, https://evil.example.net"}, 403, ""},
		{"public", open, []string{"https://evil.example.net"}, 200, "*"},
		{"public, null", open, []string{"null"}, 200, "*"},
	} {
		w := do(c.h, http.MethodPost, c.origin)
		if w.Code != c.status || w.Header().Get("Access-Control-Allow-Origin") != c.allowed || (served == 1) != (c.status == 200) {
			t.Errorf("%s: %d %v, served %d", c.name, w.Code, w.Header(), served)
		}
		if w.Header().Get("Vary") != "Origin" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %v", c.name, w.Header())
		}
	}

	w := do(mcp, http.MethodOptions, []string{"https://app.example.com"}, "Access-Control-Request-Method", "POST",
		"Access-Control-Request-Headers", "authorization,content-type, MCP-Protocol-Version,x-evil,mcp-param-region,mcp-param-a b,cookie")
	if w.Code != 204 || served != 0 || w.Header().Get("Access-Control-Allow-Headers") != "authorization, content-type, mcp-protocol-version, mcp-param-region" ||
		w.Header().Get("Access-Control-Allow-Methods") != "POST" || !strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Errorf("preflight: %d %v", w.Code, w.Header())
	}
	if w := do(mcp, http.MethodOptions, []string{"https://evil.example.net"}, "Access-Control-Request-Method", "POST"); w.Code != 403 || w.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Errorf("foreign preflight: %d %v", w.Code, w.Header())
	}
	for _, bad := range []string{"*", "null", "", "app.example.com", "https://app.example.com/x", "https://app.example.com:443/x", "https://a.example.com?x", "ftp://a.example.com", "https://u@a.example.com"} {
		if _, err := MCPOrigins([]string{bad}).Handler(next); err == nil {
			t.Errorf("origin %q: accepted", bad)
		}
	}
}
