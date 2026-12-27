package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestClientAddr(t *testing.T) {
	trusted := prefixes("10.0.0.0/8", "fd00::/8")
	for _, c := range []struct {
		name, peer string
		forwarded  []string
		want       string
	}{
		{"direct", "198.51.100.7:1234", nil, "198.51.100.7"},
		{"direct, and lies", "198.51.100.7:1234", []string{"203.0.113.9"}, "198.51.100.7"},
		{"one proxy", "10.0.0.1:1234", []string{"198.51.100.7"}, "198.51.100.7"},
		{"one proxy, client lies", "10.0.0.1:1234", []string{"203.0.113.9, 198.51.100.7"}, "198.51.100.7"},
		{"client names a trusted proxy", "10.0.0.1:1234", []string{"203.0.113.9, 10.0.0.5, 198.51.100.7"}, "198.51.100.7"},
		{"two proxies", "10.0.0.1:1234", []string{"203.0.113.9, 198.51.100.7, 10.0.0.2"}, "198.51.100.7"},
		{"two header lines", "10.0.0.1:1234", []string{"203.0.113.9, 198.51.100.7", "10.0.0.2"}, "198.51.100.7"},
		{"second line only from the client", "10.0.0.1:1234", []string{"203.0.113.9", "198.51.100.7"}, "198.51.100.7"},
		{"inside caller", "10.0.0.1:1234", []string{"10.0.0.9"}, "10.0.0.9"},
		{"no header", "10.0.0.1:1234", nil, "10.0.0.1"},
		{"nonsense", "10.0.0.1:1234", []string{"198.51.100.7, unknown"}, "10.0.0.1"},
		{"nonsense before a proxy", "10.0.0.1:1234", []string{"198.51.100.7, x, 10.0.0.2"}, "10.0.0.2"},
		{"empty", "10.0.0.1:1234", []string{""}, "10.0.0.1"},
		{"trailing comma", "10.0.0.1:1234", []string{"198.51.100.7,"}, "10.0.0.1"},
		{"with ports", "10.0.0.1:1234", []string{"198.51.100.7:555, 10.0.0.2:80"}, "198.51.100.7"},
		{"IPv6", "[fd00::1]:1234", []string{"[2001:db8::7]:555"}, "2001:db8::7"},
		{"IPv6 in brackets", "[fd00::1]:1234", []string{"[2001:db8::7]"}, "2001:db8::7"},
		{"mapped peer", "[::ffff:10.0.0.1]:1234", []string{"::ffff:198.51.100.7"}, "198.51.100.7"},
		{"zone", "[fd00::1%eth0]:1234", []string{"2001:db8::7%x"}, "2001:db8::7"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.peer
		r.Header["X-Forwarded-For"] = c.forwarded
		if got := clientAddr(r, trusted); got.String() != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if got := clientAddr(r, nil); got != mustHop(c.peer) {
			t.Errorf("%s: without trusted proxies %s", c.name, got)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "@" // a Unix socket
	if got := clientAddr(r, trusted); got.IsValid() {
		t.Error(got)
	}
}

func mustHop(s string) netip.Addr {
	a, ok := parseHop(s)
	if !ok {
		panic(s)
	}
	return a
}

func FuzzClientAddr(f *testing.F) {
	f.Add("198.51.100.7, 10.0.0.2", "10.0.0.1:1")
	f.Add(",,,,", "[fd00::1]:2")
	f.Add("[::1", "10.0.0.1:1")
	trusted := prefixes("10.0.0.0/8", "fd00::/8")
	f.Fuzz(func(t *testing.T, header, peer string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = peer
		r.Header["X-Forwarded-For"] = []string{header}
		direct, ok := parseHop(peer)
		got := clientAddr(r, trusted)
		if got.IsValid() != ok || got.Zone() != "" || got.Is4In6() {
			t.Fatalf("%q from %q: %v", header, peer, got)
		}
		if ok && !isTrusted(direct, trusted) && got != direct {
			t.Fatalf("%q was believed from %s", header, peer)
		}
		// What the client puts in front never matters once its own address is known.
		if ok && !isTrusted(got, trusted) {
			r.Header["X-Forwarded-For"] = []string{"203.0.113.250, " + header}
			if again := clientAddr(r, trusted); again != got {
				t.Fatalf("a longer header changes %s to %s", got, again)
			}
		}
	})
}

func jsonLog(b io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func problemOf(t testing.TB, b []byte) Problem {
	t.Helper()
	var p Problem
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return p
}

func TestFront(t *testing.T) {
	var out logBuffer
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		if ClientAddr(r.Context()).String() != "198.51.100.7" || RequestID(r.Context()) == (uuid.UUID{}) {
			t.Error("the handler does not know who asks")
		}
		Logger(r.Context()).Info("inside")
		w.WriteHeader(http.StatusTeapot)
		fmt.Fprint(w, "short and stout")
	})
	mux.HandleFunc("GET /files/{path...}", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /panic", func(http.ResponseWriter, *http.Request) { panic("the password is hunter2") })
	mux.HandleFunc("GET /index", func(http.ResponseWriter, *http.Request) { _ = []int{}[len(t.Name())] })
	copying := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // as authentication does
		Routes(mux).ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), "k", "v"))) //nolint:revive,staticcheck // a test
	})
	var answered []string
	h := Front(FrontOptions{Log: jsonLog(&out), TrustedProxies: prefixes("10.0.0.0/8"), Answered: func(route string, status int) {
		answered = append(answered, fmt.Sprint(route, " ", status))
	}})(copying)
	do := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, strings.NewReader("a body"))
		r.RemoteAddr = "10.0.0.1:99"
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		r.Header.Set("X-Request-Id", "chosen-by-the-client")
		r.Header.Set("Authorization", "Bearer s3cret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do("/items/7?token=s3cret")
	id := w.Header().Get("X-Request-Id")
	if _, err := uuid.Parse(id); err != nil || w.Code != http.StatusTeapot {
		t.Errorf("id %q, status %d", id, w.Code)
	}
	log := out.String()
	for _, want := range []string{`"path":"/items/7"`, `"route":"GET /items/{id}"`, `"status":418`, `"bytes":15`, `"client":"198.51.100.7"`, `"aborted":false`, `"msg":"inside","request_id":"` + id} {
		if !strings.Contains(log, want) {
			t.Errorf("no %s in %s", want, log)
		}
	}
	do("/files/private/salaries.txt")
	do("/nothing?key=s3cret")
	for _, p := range []string{"/panic", "/index"} {
		w := do(p)
		if pr := problemOf(t, w.Body.Bytes()); w.Code != 500 || pr.Kind != core.Internal || pr.Detail != "internal error" || pr.RequestID == "" {
			t.Errorf("%s: %d %+v", p, w.Code, pr)
		}
	}
	log = out.String()
	for _, secret := range []string{"s3cret", "hunter2", "salaries", "a body", "chosen-by"} {
		if strings.Contains(log, secret) {
			t.Errorf("the log contains %q: %s", secret, log)
		}
	}
	for _, want := range []string{"index out of range", "front_test.go", `"panic":"string"`} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q in the log", want)
		}
	}
	// The metrics hear of each request once and never of what a client chose, or anybody could make new lines in them.
	want := []string{"GET /items/{id} 418", "GET /files/{path...} 200", " 404", "GET /panic 500", "GET /index 500"}
	if !slices.Equal(answered, want) {
		t.Errorf("answered %q, want %q", answered, want)
	}
}

// After the first byte there is no way to say "error" but to break the connection.
func TestPanicInTheMiddle(t *testing.T) {
	var out logBuffer
	for name, f := range map[string]http.HandlerFunc{
		"panic": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, "half")
			_ = http.NewResponseController(w).Flush()
			panic("x")
		},
		"abort": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		s := httptest.NewUnstartedServer(Front(FrontOptions{Log: jsonLog(&out)})(f))
		s.Config.ErrorLog = quiet
		s.Start()
		resp, err := http.Get(s.URL)
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if err == nil {
			t.Errorf("%s: a cut answer looks complete", name)
		}
		s.Close()
	}
	if n := strings.Count(out.String(), `"aborted":true`); n != 2 {
		t.Errorf("%d aborted requests in the log", n)
	}
}

func TestWriteError(t *testing.T) {
	pending := &core.Pending{ID: "d1", Mode: core.ConfirmUser, URL: "https://gatehouse.example.com/confirm/d1"}
	for _, c := range []struct {
		err    error
		status int
		header map[string]string
		check  func(Problem) bool
	}{
		{&core.Error{Kind: core.Invalid, Message: "bad path", Field: "path"}, 400, nil, func(p Problem) bool { return p.Field == "path" && p.Detail == "bad path" }},
		{core.Errorf(core.Unauthenticated, "sign in"), 401, map[string]string{"WWW-Authenticate": "Bearer"}, nil},
		{core.Errorf(core.Forbidden, "no"), 403, nil, nil},
		{
			&core.Error{Kind: core.MissingScope, Message: "scope", Scopes: []string{"files:read", "mcp"}}, 403,
			map[string]string{"WWW-Authenticate": `Bearer error="insufficient_scope", scope="files:read mcp"`},
			func(p Problem) bool { return len(p.Scopes) == 2 },
		},
		{
			&core.Error{Kind: core.MissingScope, Message: "scope", Scopes: []string{core.ScopeAdmin}}, 403,
			map[string]string{"WWW-Authenticate": `Bearer error="insufficient_scope"`}, // no client can get it, so none is told to ask for it
			func(p Problem) bool { return len(p.Scopes) == 1 },
		},
		{core.Errorf(core.NeedsSignIn, "sign in again"), 403, nil, func(p Problem) bool { return p.SignIn == "/auth/login?again=1&return=%2F" && p.Kind == "needs_sign_in" }},
		{core.Missing("workspace"), 404, nil, nil},
		{core.Errorf(core.Conflict, "changed"), 409, nil, nil},
		{&core.Error{Kind: core.NeedsDecision, Message: "confirm", Decision: pending}, 403, nil, func(p Problem) bool { return p.Decision != nil && p.Decision.URL == pending.URL }},
		{&core.Error{Kind: core.Limited, Message: "slow down", RetryAfter: 1001 * time.Millisecond}, 429, map[string]string{"Retry-After": "2"}, nil},
		{core.Errorf(core.Limited, "slow down"), 429, map[string]string{"Retry-After": "1"}, nil},
		{core.Errorf(core.TooLarge, "large"), 413, nil, nil},
		{core.Errorf(core.Timeout, "late"), 504, nil, nil},
		{&core.Error{Kind: core.Unavailable, Message: "down", RetryAfter: time.Second}, 503, map[string]string{"Retry-After": "1"}, nil},
		{core.Errorf(core.Upstream, "the API failed").Because(errors.New("dial 10.0.0.1")), 502, nil, nil},
		{errors.New("password=hunter2"), 500, nil, func(p Problem) bool { return p.Detail == "internal error" }},
		{fmt.Errorf("wrapped: %w", core.Errorf(core.Conflict, "taken")), 409, nil, func(p Problem) bool { return p.Detail == "taken" }},
		{core.Errorf("something new", "x"), 500, nil, nil},
		{core.Errorf(core.Invalid, "broken \xff text"), 400, nil, func(p Problem) bool { return p.Detail == "broken \uFFFD text" }},
	} {
		w := httptest.NewRecorder()
		WriteError(w, httptest.NewRequest(http.MethodGet, "/", nil), c.err)
		p := problemOf(t, w.Body.Bytes())
		if w.Code != c.status || p.Status != c.status || w.Header().Get("Content-Type") != "application/problem+json" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%v: %d %v", c.err, w.Code, w.Header())
		}
		for k, v := range c.header {
			if w.Header().Get(k) != v {
				t.Errorf("%v: %s is %q", c.err, k, w.Header().Get(k))
			}
		}
		if c.check != nil && !c.check(p) {
			t.Errorf("%v: %+v", c.err, p)
		}
		if strings.Contains(w.Body.String(), "hunter2") || strings.Contains(w.Body.String(), "10.0.0.1") {
			t.Errorf("a cause reached the client: %s", w.Body)
		}
	}

	w := httptest.NewRecorder()
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://x"`)
	WriteError(w, httptest.NewRequest(http.MethodGet, "/", nil), core.Errorf(core.Unauthenticated, "sign in"))
	if got := w.Header().Values("WWW-Authenticate"); len(got) != 1 || !strings.Contains(got[0], "resource_metadata") {
		t.Errorf("the challenge of the caller was replaced: %v", got)
	}

	w = httptest.NewRecorder()
	WriteJSON(w, httptest.NewRequest(http.MethodGet, "/", nil), 201, map[string]int{"a": 1})
	if w.Code != 201 || w.Body.String() != `{"a":1}` || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	WriteJSON(w, httptest.NewRequest(http.MethodGet, "/", nil), 200, func() {})
	if w.Code != 500 {
		t.Errorf("a value that cannot be written: %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	for _, https := range []bool{true, false} {
		w := httptest.NewRecorder()
		SecurityHeaders(https)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Cache-Control", "max-age=60") })).
			ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		h := w.Header()
		csp := h.Get("Content-Security-Policy")
		for _, d := range []string{
			"default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'", "connect-src 'self'", "font-src 'self'", "form-action 'self'",
			"base-uri 'none'", "frame-ancestors 'none'",
		} {
			if !strings.Contains("; "+csp+";", "; "+d+";") {
				t.Errorf("no %s in %s", d, csp)
			}
		}
		if strings.Contains(csp, "unsafe") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "max-age=60" {
			t.Errorf("%v", h)
		}
		if (h.Get("Strict-Transport-Security") != "") != https {
			t.Errorf("https=%v: %v", https, h)
		}
	}
}
