package authn

import (
	"bytes"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

func TestProvenAt(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) float64 { return float64(now.Add(d).Unix()) }
	for name, c := range map[string]struct {
		claim  any
		issued time.Time
		want   time.Duration // before now
		ok     bool
	}{
		"a moment ago":                       {at(-3 * time.Second), now, 3 * time.Second, true},
		"yesterday":                          {at(-20 * time.Hour), now, 20 * time.Hour, true},
		"a provider that is 4 minutes ahead": {at(4*time.Minute - 10*time.Second), now.Add(4 * time.Minute), 10 * time.Second, true},
		"one that is 4 minutes behind":       {at(-4 * time.Minute), now.Add(-4 * time.Minute), 0, true},
		// It says that the token is as old as the proof. The proof does not become fresh by that.
		"a token with an old date": {at(-20 * time.Hour), now.Add(-20 * time.Hour), 20 * time.Hour, true},
		"a token without a date":   {at(-time.Hour), time.Time{}, time.Hour, true},
		"never in our future":      {at(3 * time.Minute), now, 0, true},
		"far in the future":        {at(10 * time.Minute), now, 0, false},
		"no claim":                 {nil, now, 0, false},
		"a text":                   {"1893499200", now, 0, false},
		"zero":                     {0.0, now, 0, false},
		"negative":                 {-5.0, now, 0, false},
		"milliseconds":             {at(0) * 1000, now, 0, false},
		"huge":                     {1e300, now, 0, false},
		"a list":                   {[]any{at(0)}, now, 0, false},
	} {
		got, ok := provenAt(c.claim, c.issued, now)
		if ok != c.ok || ok && now.Sub(got) != c.want {
			t.Errorf("%s: %s before now, %v", name, now.Sub(got), ok)
		}
	}
}

func FuzzProvenAt(f *testing.F) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	f.Add(float64(now.Unix()), now.Unix())
	f.Add(-1.0, int64(0))
	f.Fuzz(func(t *testing.T, claim float64, issued int64) {
		if at, ok := provenAt(claim, time.Unix(issued%(1<<40), 0), now); ok && at.After(now) {
			t.Fatalf("%v, %d: in the future", claim, issued)
		}
	})
}

// who is the person behind a browser, as a handler sees them.
func (g *gateway) who(b *browser) *core.Principal {
	g.t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: b.cookie(SessionCookie)})
	p, err := g.sessions.Authenticate(r)
	if err != nil {
		g.t.Fatal(err)
	}
	return p
}

func (g *gateway) lastStart() (audit.Event, map[string]string) {
	g.t.Helper()
	all := g.audit.of("session.start")
	if len(all) == 0 {
		g.t.Fatal("no event")
	}
	detail := map[string]string{}
	if err := json.Unmarshal(all[len(all)-1].Detail, &detail); err != nil {
		g.t.Fatal(err)
	}
	return all[len(all)-1], detail
}

func alicePlus(claims map[string]any) map[string]any {
	return merge(map[string]any{"sub": "alice", "name": "Alice"}, claims)
}

// What counts is when the provider saw a proof, and not when the browser came back from it.
func TestSignedInAt(t *testing.T) {
	g, op := fakeGateway(t, nil)
	var log bytes.Buffer
	g.signIn.providers[0].log = slog.New(slog.NewTextHandler(&log, nil))
	now := g.clock.now()
	for name, c := range map[string]struct {
		claim any
		age   time.Duration
		event string
	}{
		"just now":        {now.Unix(), 0, now.UTC().Format(time.RFC3339)},
		"single sign-on":  {now.Add(-7 * time.Hour).Unix(), 7 * time.Hour, now.Add(-7 * time.Hour).UTC().Format(time.RFC3339)},
		"does not say":    {nil, 0, "missing"},
		"makes no sense":  {"yesterday", 0, "missing"},
		"from the future": {now.Add(time.Hour).Unix(), 0, "missing"},
	} {
		op.next(alicePlus(map[string]any{"auth_time": c.claim}))
		b := g.browser()
		if p := b.get("/auth/login?return=/whoami"); p.body != "Alice" {
			t.Fatalf("%s: %d %s", name, p.status, p.body)
		}
		p := g.who(b)
		if age := now.Sub(p.SignedInAt); age < c.age-time.Second || age > c.age+time.Second {
			t.Errorf("%s: %s ago, want %s", name, age, c.age)
		}
		// The life of the session itself begins now.
		if left := p.ExpiresAt.Sub(now); left < g.cfg.Auth.SessionMax-time.Second || left > g.cfg.Auth.SessionMax+time.Second {
			t.Errorf("%s: the session lives for %s", name, left)
		}
		if _, detail := g.lastStart(); detail["auth_time"] != c.event || detail["again"] != "" {
			t.Errorf("%s: audit %v", name, detail)
		}
	}
	if n := strings.Count(log.String(), "auth_time"); n != 1 {
		t.Errorf("%d warnings about the provider: %s", n, &log)
	}
}

func TestRequireAuthTime(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) { c.Auth.Issuers[0].RequireAuthTime = true })
	for name, claim := range map[string]any{"missing": nil, "a text": "now", "in the future": g.clock.now().Add(time.Hour).Unix()} {
		op.next(alicePlus(map[string]any{"auth_time": claim}))
		if p := g.browser().get("/auth/login"); p.status != http.StatusBadRequest || !strings.Contains(p.body, msgFailed) {
			t.Errorf("%s: %d %s", name, p.status, p.body)
		}
	}
	op.next(alicePlus(map[string]any{"auth_time": g.clock.now().Add(-time.Hour).Unix()}))
	if p := g.browser().get("/auth/login?return=/whoami"); p.body != "Alice" {
		t.Errorf("an old one is an answer: %d %s", p.status, p.body)
	}
}

// link is where a page sends somebody whose sign-in is too old.
func link(page string) string {
	r := httptest.NewRequest(http.MethodGet, page, nil)
	r.Header.Set("Accept", "text/html")
	return httpx.SignInAgain(r)
}

func TestSignInAgain(t *testing.T) {
	g, op := fakeGateway(t, nil)
	proof := func(ago time.Duration) {
		op.next(alicePlus(map[string]any{"auth_time": g.clock.now().Add(-ago).Unix()}))
	}
	b := g.browser()
	proof(5 * time.Hour)
	b.get("/auth/login")
	if op.lastAuth.Get("max_age") != anyAge || op.lastAuth.Has("prompt") {
		t.Errorf("the first request: %v", op.lastAuth)
	}
	first := b.cookie(SessionCookie)

	g.clock.add(time.Hour)
	proof(0)
	p := b.get(link("/whoami?x=1&y=/z"))
	if p.status != http.StatusOK || p.body != "Alice" || p.url.RequestURI() != "/whoami?x=1&y=/z" {
		t.Fatalf("%d %s at %s", p.status, p.body, p.url)
	}
	if op.lastAuth.Get("prompt") != "login" || op.lastAuth.Get("max_age") != "0" {
		t.Errorf("the request does not demand a new proof: %v", op.lastAuth)
	}
	if age := g.clock.now().Sub(g.who(b).SignedInAt); age > time.Second {
		t.Errorf("still %s old", age)
	}
	second := b.cookie(SessionCookie)
	if second == first {
		t.Error("the session kept its id")
	}
	if n := g.one(`SELECT count(*)::text FROM iam.sessions`); n != "1" {
		t.Errorf("%s sessions", n)
	}
	if e, detail := g.lastStart(); e.Status != audit.OK || detail["again"] != g.userID("alice").String() {
		t.Errorf("audit: %+v %v", e, detail)
	}

	// The person thought about it for some minutes before they typed the password: the proof is newer than the request.
	g.clock.add(time.Hour)
	back := b.stopAt("/auth/callback", func() { b.get(link("/whoami")) })
	g.clock.add(8 * time.Minute)
	proof(time.Minute)
	if p := b.get(back.String()); p.body != "Alice" || b.cookie(SessionCookie) == second {
		t.Errorf("after eight minutes: %d %s", p.status, p.body)
	}

	// A provider that names no time is believed, with a mark in the log. See auth.issuers[].require_auth_time.
	op.next(alicePlus(nil))
	if p := b.get(link("/whoami")); p.body != "Alice" {
		t.Errorf("without a time: %d %s", p.status, p.body)
	}
	if e, detail := g.lastStart(); e.Status != audit.OK || detail["auth_time"] != "missing" {
		t.Errorf("audit: %+v %v", e, detail)
	}
}

// Whatever is wrong, the session that the browser had goes on, and it is no fresher than before.
func TestSignInAgainRefusals(t *testing.T) {
	g, op := fakeGateway(t, nil)
	op.next(map[string]any{"sub": "bob", "name": "Bob"})
	g.browser().get("/auth/login")
	bob := g.userID("bob")

	now := g.clock.now()
	op.next(alicePlus(map[string]any{"auth_time": now.Add(-5 * time.Hour).Unix()}))
	b := g.browser()
	b.get("/auth/login")
	before, cookie := g.who(b), b.cookie(SessionCookie)
	for name, c := range map[string]struct {
		claims  map[string]any
		message string
		reason  string
		user    uuid.UUID
	}{
		"the provider ignores the request": {alicePlus(map[string]any{"auth_time": now.Add(-5 * time.Hour).Unix()}), msgNotAsked, "no_new_proof", g.userID("alice")},
		"a proof from two minutes ago":     {alicePlus(map[string]any{"auth_time": now.Add(-2 * time.Minute).Unix()}), msgNotAsked, "no_new_proof", g.userID("alice")},
		"another person":                   {map[string]any{"sub": "bob", "name": "Bob", "auth_time": now.Unix()}, msgOtherPerson, "another_person", bob},
		"another person without a time":    {map[string]any{"sub": "bob", "name": "Bob"}, msgOtherPerson, "another_person", bob},
		"somebody new":                     {map[string]any{"sub": "carol", "name": "Carol", "auth_time": now.Unix()}, msgOtherPerson, "another_person", uuid.UUID{}},
	} {
		op.next(c.claims)
		if p := b.get(link("/whoami")); p.status != http.StatusForbidden || !strings.Contains(p.body, c.message) {
			t.Errorf("%s: %d %s", name, p.status, p.body)
		}
		if after := g.who(b); b.cookie(SessionCookie) != cookie || after.CredentialID != before.CredentialID || !after.SignedInAt.Equal(before.SignedInAt) {
			t.Errorf("%s: the session changed: %+v", name, after)
		}
		if e, detail := g.lastStart(); e.Status != audit.Refused || e.Decision != audit.Deny || e.Reason != c.reason || e.User != c.user || e.Token != (uuid.UUID{}) ||
			detail["again"] != g.userID("alice").String() {
			t.Errorf("%s: audit %+v %v", name, e, detail)
		}
	}
	if n := g.one(`SELECT count(*)::text FROM iam.users`); n != "2" {
		t.Errorf("%s users: a refused person was stored", n)
	}
	// An ordinary sign-in replaces the person, with a proof as well, or the provider would send Alice straight back.
	op.next(map[string]any{"sub": "bob", "name": "Bob", "auth_time": now.Unix()})
	if p := b.get("/auth/login?return=/whoami"); p.body != "Bob" || op.lastAuth.Get("prompt") != "login" {
		t.Errorf("%d %s, %v", p.status, p.body, op.lastAuth)
	}
	if n := g.one(`SELECT count(*)::text FROM iam.sessions s JOIN iam.users u ON u.id = s.user_id WHERE u.display_name = 'Alice'`); n != "0" {
		t.Error("the session of the person before is still there")
	}
}

// The session can end while the person is at the provider. Coming back as somebody else must not work then either.
func TestSignInAgainAfterTheEnd(t *testing.T) {
	g, op := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	back := b.stopAt("/auth/callback", func() { b.get(link("/whoami")) })
	g.exec(`DELETE FROM iam.sessions`)
	op.next(map[string]any{"sub": "bob", "name": "Bob", "auth_time": g.clock.now().Unix()})
	if p := b.get(back.String()); p.status != http.StatusForbidden || b.whoami() != "" {
		t.Errorf("%d %s", p.status, p.body)
	}
	// Without a session the link is an ordinary sign-in.
	op.next(alicePlus(nil))
	if p := b.get(link("/whoami")); p.body != "Alice" || op.lastAuth.Has("prompt") {
		t.Errorf("%d %s, %v", p.status, p.body, op.lastAuth)
	}
	if _, detail := g.lastStart(); detail["again"] != "" {
		t.Errorf("audit: %v", detail)
	}
}

func TestSignInAgainAtTheSameProvider(t *testing.T) {
	one, two := newFakeOP(t), newFakeOP(t)
	second := two.config()
	second.Name = "Second"
	keys := map[string]KeySource{one.URL + "/jwks": one.keys, two.URL + "/jwks": two.keys}
	g := newGateway(t, "https://gatehouse.example.com", []config.Issuer{one.config(), second},
		func(_ *http.Client, address string) (KeySource, error) { return keys[address], nil }, nil)
	one.now, two.now = g.clock.now, g.clock.now
	g.waitReady()
	b := g.browser()
	b.get("/auth/login?issuer=" + url.QueryEscape(two.URL))
	// Also when the address asks for the other one, where somebody else may be signed in under the same account.
	for _, to := range []string{link("/whoami"), link("/whoami") + "&issuer=" + url.QueryEscape(one.URL)} {
		two.lastAuth = nil
		if p := b.get(to); p.body != "Alice" || two.lastAuth.Get("prompt") != "login" || one.lastAuth != nil {
			t.Errorf("%s: %d %s", to, p.status, p.body)
		}
	}
	// The provider can be gone from the configuration by now.
	g.exec(`UPDATE iam.sessions SET issuer = 'https://gone.example.com'`)
	if p := b.get(link("/whoami")); p.status != http.StatusBadRequest || b.whoami() != "Alice" {
		t.Errorf("a provider that is gone: %d %s", p.status, p.body)
	}
}

func TestRequireFresh(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		fresh, age time.Duration
		method     string
		credential core.Credential
		ask        bool
	}{
		{15 * time.Minute, 12 * time.Minute, http.MethodGet, core.Session, false},
		{15 * time.Minute, 14 * time.Minute, http.MethodGet, core.Session, true}, // too little time for the form
		{15 * time.Minute, time.Hour, http.MethodGet, core.Session, true},
		{15 * time.Minute, time.Hour, http.MethodPost, core.Session, false}, // the service layer answers, and the form is not lost
		{15 * time.Minute, time.Hour, http.MethodGet, core.APIToken, false},
		{time.Minute, 20 * time.Second, http.MethodGet, core.Session, false}, // never a circle
		{time.Minute, 40 * time.Second, http.MethodGet, core.Session, true},
	} {
		s := &Sessions{o: SessionOptions{Auth: config.Auth{FreshSignIn: c.fresh}, Now: func() time.Time { return now }}}
		h := s.RequireFresh(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
		r := httptest.NewRequest(c.method, "/roles/1?tab=a", nil)
		r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), &core.Principal{UserID: alice, Credential: c.credential, SignedInAt: now.Add(-c.age)})))
		if asked := w.Code == http.StatusSeeOther && w.Header().Get("Location") == link("/roles/1?tab=a"); asked != c.ask || !asked && w.Code != http.StatusTeapot {
			t.Errorf("%+v: %d %s", c, w.Code, w.Header().Get("Location"))
		}
	}
}
