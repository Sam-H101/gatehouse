package authn

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

func TestSessionExpiry(t *testing.T) {
	g, _ := fakeGateway(t, func(c *config.Config) { c.Auth.SessionIdle, c.Auth.SessionMax = time.Hour, 3*time.Hour })
	b := g.browser()
	b.get("/auth/login")
	seen := func() string { return g.one(`SELECT seen_at::text FROM iam.sessions`) }

	first := seen()
	g.clock.add(59 * time.Second)
	if b.whoami() != "Alice" || seen() != first {
		t.Error("seen_at was written within the first minute")
	}
	g.clock.add(2 * time.Second)
	if b.whoami() != "Alice" || seen() == first {
		t.Error("seen_at was not written after a minute")
	}
	g.clock.add(59 * time.Minute)
	if b.whoami() != "Alice" {
		t.Error("ended before the idle time")
	}
	g.clock.add(time.Hour)
	if b.whoami() != "" {
		t.Error("still there after the idle time")
	}

	// Somebody who never stops still has to sign in again.
	b.get("/auth/login")
	for i := range 5 {
		if g.clock.add(30 * time.Minute); b.whoami() != "Alice" {
			t.Fatalf("ended after %d half hours", i+1)
		}
	}
	if g.clock.add(30 * time.Minute); b.whoami() != "" {
		t.Error("lives longer than session_max")
	}
}

func TestSessionsOfOnePerson(t *testing.T) {
	g, op := fakeGateway(t, nil)
	signIn := func(sub string) *browser {
		op.next(map[string]any{"sub": sub, "name": sub})
		b := g.browser()
		b.get("/auth/login")
		g.clock.add(time.Minute)
		return b
	}
	one, two, three, bob := signIn("alice"), signIn("alice"), signIn("alice"), signIn("bob")
	alice := g.userID("alice")
	list, err := g.sessions.List(t.Context(), alice)
	if err != nil || len(list) != 3 {
		t.Fatalf("%d sessions, %v", len(list), err)
	}
	if s := list[0]; s.Issuer != op.URL || s.SourceIP != caller || !strings.HasPrefix(s.UserAgent, "Go-http-client") || !s.CreatedAt.After(list[1].CreatedAt) {
		t.Errorf("newest: %+v", s)
	}
	// One's own only: with somebody else's id it is as if it did not exist.
	if err := g.sessions.End(t.Context(), g.userID("bob"), list[2].ID); !core.Is(err, core.NotFound) || one.whoami() != "alice" {
		t.Errorf("ending the session of somebody else: %v", err)
	}
	if err := g.sessions.End(t.Context(), alice, list[2].ID); err != nil || one.whoami() != "" || two.whoami() != "alice" {
		t.Errorf("ending one: %v", err)
	}
	if n, err := EndAll(t.Context(), g.db.Pool, alice, list[0].ID); n != 1 || err != nil || two.whoami() != "" || three.whoami() != "alice" {
		t.Errorf("ending the others: %d, %v", n, err)
	}
	if n, err := EndAll(t.Context(), g.db.Pool, alice, uuid.UUID{}); n != 1 || err != nil || three.whoami() != "" || bob.whoami() != "bob" {
		t.Errorf("ending all: %d, %v", n, err)
	}
}

func TestMiddleware(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	var got *core.Principal
	h := g.sessions.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = core.PrincipalFrom(r.Context()) }))
	do := func(cookie string) *httptest.ResponseRecorder {
		got = nil
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	good := b.cookie(SessionCookie)
	do(SessionCookie + "=" + good)
	if got == nil || got.UserID != g.userID("alice") || got.UserName != "Alice" || got.Credential != core.Session || got.CredentialID == (uuid.UUID{}) ||
		got.HasAgent() || got.Limited() || got.SourceIP != caller || !got.ExpiresAt.After(g.clock.now()) {
		t.Errorf("principal: %+v", got)
	}
	for _, c := range []string{"", "gatehouse=" + good, SessionCookie + "=", SessionCookie + "=" + good[1:], SessionCookie + "=" + strings.Repeat("x", 5000), SessionCookie + "=' OR 1=1 -- aaaaaaaaaaaa"} {
		if w := do(c); got != nil || w.Code != http.StatusOK {
			t.Errorf("cookie %.60q: %+v, %d", c, got, w.Code)
		}
	}
	g.db.Pool.Close()
	if w := do(SessionCookie + "=" + good); got != nil || w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Errorf("without a database: %d", w.Code)
	}
}

func TestRequire(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	h := g.sessions.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	do := func(method, target, accept string, p *core.Principal) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		r.Header.Set("Accept", accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
		return w
	}
	if w := do(http.MethodPost, "/x", "", &core.Principal{}); w.Code != http.StatusTeapot {
		t.Errorf("signed in: %d", w.Code)
	}
	w := do(http.MethodGet, "/agents?q=a&b=c", "text/html,*/*", nil)
	if loc, _ := url.Parse(w.Header().Get("Location")); w.Code != http.StatusSeeOther || loc.Path != "/signin" || loc.Query().Get("return") != "/agents?q=a&b=c" {
		t.Errorf("a page: %d, %s", w.Code, w.Header().Get("Location"))
	}
	w = do(http.MethodGet, "//evil.example/x", "text/html", nil)
	if loc, _ := url.Parse(w.Header().Get("Location")); loc.Query().Get("return") != "/" {
		t.Errorf("a path like an address: %s", w.Header().Get("Location"))
	}
	for _, c := range [][3]string{{http.MethodPost, "/x", "text/html"}, {http.MethodGet, "/x", "application/json"}, {http.MethodGet, "/signin", "text/html"}} {
		if w := do(c[0], c[1], c[2], nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%v: %d", c, w.Code)
		}
	}
}
