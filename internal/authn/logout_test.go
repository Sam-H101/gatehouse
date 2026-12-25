package authn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/httpx"
)

func TestSignOut(t *testing.T) {
	g, op := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	idToken := op.lastID
	if got := b.get("/target").body; got != op.URL+"/end?x=1" {
		t.Errorf("target of the sign-out form: %s", got)
	}
	if got := g.browser().get("/target").body; got != "none" {
		t.Errorf("target without a session: %s", got)
	}

	for name, f := range map[string]func() page{
		"without the form token": func() page { return b.post("/auth/logout", nil) },
		"wrong form token": func() page {
			return b.post("/auth/logout", url.Values{httpx.FormTokenField: {httpx.FormToken("another session")}})
		},
		"from another site": func() page {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, g.base+"/auth/logout", strings.NewReader(b.form().Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			return b.read(b.Do(req))
		},
		"from another origin": func() page {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, g.base+"/auth/logout", strings.NewReader(b.form().Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "https://evil.example")
			return b.read(b.Do(req))
		},
	} {
		if p := f(); p.status != http.StatusForbidden || b.whoami() != "Alice" {
			t.Errorf("%s: %d", name, p.status)
		}
	}
	if p := b.get("/auth/logout"); p.status != http.StatusMethodNotAllowed || b.whoami() != "Alice" {
		t.Errorf("GET: %d", p.status)
	}

	cookie := b.cookie(SessionCookie)
	p := b.post("/auth/logout", b.form())
	if p.body != "home" || p.url.String() != g.base+"/" {
		t.Errorf("landed on %s: %d %s", p.url, p.status, p.body)
	}
	if e := op.lastEnd; e.Get("id_token_hint") != idToken || e.Get("client_id") != "gatehouse" || e.Get("post_logout_redirect_uri") != g.base+"/" || e.Get("x") != "1" {
		t.Errorf("sign-out at the provider: %v", e)
	}
	if b.cookie(SessionCookie) != "" {
		t.Error("the cookie is still there")
	}
	u, _ := url.Parse(g.base)
	b.Jar.SetCookies(u, []*http.Cookie{newCookie(SessionCookie, cookie, 0)})
	if b.whoami() != "" {
		t.Error("the session still works")
	}
	if e := g.audit.of("session.end"); len(e) != 1 || e[0].User != g.userID("alice") || e[0].SourceIP != caller || e[0].RequestID != requestID {
		t.Errorf("audit: %+v", e)
	}

	// Without a session there is nothing to protect and nothing to end.
	op.lastEnd = nil
	if p := g.browser().post("/auth/logout", nil); p.body != "home" || op.lastEnd != nil {
		t.Errorf("without a session: %d", p.status)
	}
}

// Even when the event cannot be stored or the token cannot be opened, somebody who signs out is signed out.
func TestSignOutAlwaysEnds(t *testing.T) {
	g, op := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	g.audit.setFail(errors.New("the queue is full"))
	g.box.fail = errors.New("no master key")
	if p := b.post("/auth/logout", b.form()); p.body != "home" || op.lastEnd == nil || op.lastEnd.Has("id_token_hint") {
		t.Errorf("%d %v", p.status, op.lastEnd)
	}
	if n := g.one(`SELECT count(*)::text FROM iam.sessions`); n != "0" {
		t.Error("the session is still there")
	}
}

func TestSignOutWithoutProviderSupport(t *testing.T) {
	op := newFakeOP(t)
	op.endSession.Store(false)
	g := newGateway(t, "https://gatehouse.example.com", []config.Issuer{op.config()}, from(op.keys), nil)
	g.waitReady()
	b := g.browser()
	b.get("/auth/login")
	if got := b.get("/target").body; got != "none" {
		t.Errorf("target of the sign-out form: %s", got)
	}
	if p := b.post("/auth/logout", b.form()); p.body != "home" || op.lastEnd != nil || b.whoami() != "" {
		t.Errorf("%d %s", p.status, p.body)
	}
}

var logoutEvent = map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}

func (g *gateway) backChannel(token string) int {
	g.t.Helper()
	// Like a provider: no cookies, and from another site.
	return g.browser().post("/auth/backchannel", url.Values{"logout_token": {token}}).status
}

func TestBackChannelLogout(t *testing.T) {
	g, op := fakeGateway(t, nil)
	signIn := func(claims map[string]any) *browser {
		t.Helper()
		op.next(claims)
		b := g.browser()
		if p := b.get("/auth/login?return=/whoami"); p.status != http.StatusOK {
			t.Fatalf("%d %s", p.status, p.body)
		}
		return b
	}
	n := 0
	token := func(change map[string]any) string {
		n++
		now := g.clock.now().Unix()
		return sign(t, jose.ES256, op.key, map[string]any{"kid": "k1", "typ": "logout+jwt"},
			merge(map[string]any{"iss": op.URL, "aud": "gatehouse", "jti": fmt.Sprint(n), "iat": now, "exp": now + 120, "events": logoutEvent}, change))
	}
	one := signIn(map[string]any{"sub": "alice", "name": "Alice", "sid": "s1"})
	two := signIn(map[string]any{"sub": "alice", "name": "Alice", "sid": "s2"})
	bob := signIn(map[string]any{"sub": "bob", "name": "Bob", "sid": "s3"})

	if st := g.backChannel(token(map[string]any{"sub": "alice", "sid": "s1"})); st != http.StatusOK {
		t.Fatalf("status %d", st)
	}
	if one.whoami() != "" || two.whoami() != "Alice" || bob.whoami() != "Bob" {
		t.Error("not exactly the session with the sid ended")
	}
	if e := g.audit.of("session.end"); len(e) != 1 || e[0].User != g.userID("alice") || !strings.Contains(string(e[0].Detail), "provider") {
		t.Errorf("audit: %+v", e)
	}

	// Without a sid it means every session of the person, and a repeated token means nothing.
	all := token(map[string]any{"sub": "alice"})
	if st := g.backChannel(all); st != http.StatusOK || two.whoami() != "" || bob.whoami() != "Bob" {
		t.Errorf("by subject: %d", st)
	}
	again := signIn(map[string]any{"sub": "alice", "name": "Alice", "sid": "s4"})
	if st := g.backChannel(all); st != http.StatusOK || again.whoami() != "Alice" {
		t.Errorf("a copy of an old logout token signed somebody out again (%d)", st)
	}

	// The provider names a sid now but had not told us one at sign-in: it may be this session.
	quietly := signIn(map[string]any{"sub": "alice", "name": "Alice"})
	if g.backChannel(token(map[string]any{"sub": "alice", "sid": "s99"})); quietly.whoami() != "" || again.whoami() != "Alice" {
		t.Error("a session without a known sid")
	}
	if g.backChannel(token(map[string]any{"sid": "s4"})); again.whoami() != "" {
		t.Error("by sid only")
	}

	// When it cannot be recorded it does not happen, and the provider can send the same token again.
	last := token(map[string]any{"sub": "bob"})
	g.audit.setFail(errors.New("the queue is full"))
	if st := g.backChannel(last); st != http.StatusBadRequest || bob.whoami() != "Bob" {
		t.Errorf("without audit: %d", st)
	}
	g.audit.setFail(nil)
	if st := g.backChannel(last); st != http.StatusOK || bob.whoami() != "" {
		t.Errorf("second try: %d", st)
	}
}

// A provider with a single key need not give it an id. Signing in works with such a provider, so signing out must work as well.
func TestProviderWithOneUnnamedKey(t *testing.T) {
	op := newFakeOP(t)
	op.unnamed.Store(true)
	g := newGateway(t, "https://gatehouse.example.com", []config.Issuer{op.config()}, cachedKeys, nil)
	op.now = g.clock.now
	g.waitReady()
	op.next(map[string]any{"sub": "alice", "name": "Alice", "sid": "s1"})
	b := g.browser()
	if p := b.get("/auth/login?return=/whoami"); p.body != "Alice" {
		t.Fatalf("sign-in: %d %s", p.status, p.body)
	}
	now := g.clock.now().Unix()
	claims := map[string]any{"iss": op.URL, "aud": "gatehouse", "sub": "alice", "sid": "s1", "jti": "1", "iat": now, "exp": now + 60, "events": logoutEvent}
	for name, token := range map[string]string{
		"signed by a stranger":    sign(t, jose.ES256, newECKey(t), nil, claims),
		"a key that is not there": sign(t, jose.ES256, op.key, map[string]any{"kid": "k1"}, claims),
	} {
		if st := g.backChannel(token); st != http.StatusBadRequest || b.whoami() != "Alice" {
			t.Errorf("%s: %d", name, st)
		}
	}
	if st := g.backChannel(sign(t, jose.ES256, op.key, nil, claims)); st != http.StatusOK || b.whoami() != "" {
		t.Errorf("back-channel logout: %d", st)
	}
}

func TestBackChannelRefusals(t *testing.T) {
	g, op := fakeGateway(t, nil)
	op.next(map[string]any{"sub": "alice", "name": "Alice", "sid": "s1"})
	b := g.browser()
	b.get("/auth/login")
	now := g.clock.now().Unix()
	good := map[string]any{"iss": op.URL, "aud": "gatehouse", "sub": "alice", "jti": "1", "iat": now, "exp": now + 120, "events": logoutEvent}
	header := map[string]any{"kid": "k1", "typ": "logout+jwt"}
	with := func(change map[string]any) string { return sign(t, jose.ES256, op.key, header, merge(good, change)) }
	for name, token := range map[string]string{
		"nothing":              "",
		"junk":                 "a.b.c",
		"an ID token":          op.lastID,
		"no event":             with(map[string]any{"events": nil}),
		"another event":        with(map[string]any{"events": map[string]any{"https://example.com/other": map[string]any{}}}),
		"a nonce":              with(map[string]any{"nonce": "x"}),
		"other audience":       with(map[string]any{"aud": "other"}),
		"other issuer":         with(map[string]any{"iss": "https://idp.example.com"}),
		"no issuer":            with(map[string]any{"iss": nil}),
		"no jti":               with(map[string]any{"jti": nil}),
		"no expiry":            with(map[string]any{"exp": nil}),
		"expired":              with(map[string]any{"exp": now - 10}),
		"no time":              with(map[string]any{"iat": nil}),
		"old":                  with(map[string]any{"iat": now - 3600}),
		"from the future":      with(map[string]any{"iat": now + 3600, "exp": now + 7200}),
		"nobody":               with(map[string]any{"sub": nil}),
		"a zero byte":          with(map[string]any{"jti": "a\x00"}),
		"too long":             with(map[string]any{"x": strings.Repeat("x", maxLogoutToken)}),
		"signed by a stranger": sign(t, jose.ES256, newECKey(t), header, good),
		"unknown key":          sign(t, jose.ES256, op.key, map[string]any{"kid": "k2"}, good),
		"no key id":            sign(t, jose.ES256, op.key, nil, good),
		"symmetric":            sign(t, jose.HS256, []byte("test-secret-test-secret-test-secret"), header, good),
		"not signed":           unsigned(map[string]any{"alg": "none", "kid": "k1"}, good),
	} {
		if st := g.backChannel(token); st != http.StatusBadRequest || b.whoami() != "Alice" {
			t.Errorf("%s: %d", name, st)
		}
	}
	if st := g.backChannel(with(nil)); st != http.StatusOK || b.whoami() != "" {
		t.Errorf("control: %d", st)
	}
}

// The route is open to everybody. Forged tokens go through the key source, which limits the requests to the provider, and
// never through the library's own key set, which asks the provider for each of them. They also leave nothing in the database.
func TestLogoutFlood(t *testing.T) {
	g, op := fakeGateway(t, nil)
	stranger := newECKey(t)
	now := g.clock.now().Unix()
	before := op.jwksHits.Load()
	for i := range 50 {
		tok := sign(t, jose.ES256, stranger, map[string]any{"kid": fmt.Sprint("made-up-", i)},
			map[string]any{"iss": op.URL, "aud": "gatehouse", "sub": "alice", "jti": fmt.Sprint(i), "iat": now, "exp": now + 60, "events": logoutEvent})
		if st := g.backChannel(tok); st != http.StatusBadRequest {
			t.Fatalf("status %d", st)
		}
	}
	if n := op.jwksHits.Load() - before; n != 0 {
		t.Errorf("50 forged tokens made %d requests to the provider", n)
	}
	if n := op.keys.asked.Load(); n != 50 {
		t.Errorf("the key source was asked %d times", n)
	}
	if n := g.one(`SELECT count(*)::text FROM iam.logout_tokens`); n != "0" {
		t.Errorf("%s stored token ids", n)
	}
	big := g.browser().post("/auth/backchannel", url.Values{"logout_token": {strings.Repeat("x", 128<<10)}})
	if big.status != http.StatusRequestEntityTooLarge {
		t.Errorf("a huge body: %d", big.status)
	}
}

func TestCleanUp(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) { c.Auth.SessionIdle, c.Auth.SessionMax = time.Hour, 10*time.Hour })
	b := g.browser()
	b.stopAt("/auth/callback", func() { b.get("/auth/login") }) // never comes back
	b.get("/auth/login")
	now := g.clock.now().Unix()
	g.backChannel(sign(t, jose.ES256, op.key, map[string]any{"kid": "k1"},
		map[string]any{"iss": op.URL, "aud": "gatehouse", "sub": "nobody", "jti": "1", "iat": now, "exp": now + 1e6, "events": logoutEvent}))
	count := func() string {
		return g.one(`SELECT concat_ws(' ', (SELECT count(*) FROM iam.sign_ins), (SELECT count(*) FROM iam.logout_tokens), (SELECT count(*) FROM iam.sessions))`)
	}
	clean := func(d time.Duration) string {
		g.clock.add(d)
		if err := g.sessions.cleanUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		return count()
	}
	if got := clean(0); got != "1 1 1" {
		t.Errorf("at first: %s", got)
	}
	if got := clean(11 * time.Minute); got != "0 0 1" {
		t.Errorf("after 11 minutes: %s", got)
	}
	if got := clean(time.Hour); got != "0 0 0" {
		t.Errorf("after an hour: %s", got)
	}
	// Run does it, and ends with its context.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- g.sessions.Run(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
