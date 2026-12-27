package authn

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
)

func TestSignIn(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) {})
	op.next(map[string]any{"sub": "alice", "name": "Alice", "email": "alice@example.com", "groups": []string{"support", "engineering", "support"}, "sid": "s-1"})
	b := g.browser()
	var set *http.Response
	b.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.Response != nil && req.Response.Request.URL.Path == "/auth/callback" {
			set = req.Response
		}
		return nil
	}
	p := b.get("/auth/login?return=" + url.QueryEscape("/whoami?a=1&b=2"))
	if p.status != http.StatusOK || p.body != "Alice" || p.url.RequestURI() != "/whoami?a=1&b=2" {
		t.Fatalf("landed on %s: %d %q", p.url, p.status, p.body)
	}

	var cookie *http.Cookie
	for _, c := range set.Cookies() {
		if c.Name == SessionCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("session cookie: %v", cookie)
	}
	if got := set.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}

	// Only the hash of the cookie is stored, and the ID token is sealed for this very session.
	hash := sha256.Sum256([]byte(cookie.Value))
	var id, sid string
	var sealed []byte
	err := g.db.Pool.QueryRow(t.Context(), `SELECT id::text, provider_sid, sealed_id_token FROM iam.sessions WHERE id_hash = $1`, hash[:]).Scan(&id, &sid, &sealed)
	if err != nil || sid != "s-1" {
		t.Fatalf("session row: sid %q, %v", sid, err)
	}
	if raw, err := g.box.Open(t.Context(), "iam.sessions/"+id, sealed); err != nil || string(raw) != op.lastID {
		t.Errorf("stored ID token: %v", err)
	}
	if dump := g.one(`SELECT string_agg(s::text, ' ') FROM iam.sessions s`); strings.Contains(dump, cookie.Value) || strings.Contains(dump, op.lastID) {
		t.Error("the session row holds a usable credential")
	}

	if got := g.groupsOf("alice"); got != "engineering,support" {
		t.Errorf("groups: %s", got)
	}
	if got := g.rolesOf("alice"); got != "member" {
		t.Errorf("roles: %s", got)
	}
	started := g.audit.of("session.start")
	if len(started) != 1 || started[0].User != g.userID("alice") || started[0].Token.String() != id || started[0].SourceIP != caller || started[0].RequestID != requestID || started[0].Status != audit.OK {
		t.Errorf("audit: %+v", started)
	}
	if created := g.audit.of("iam.user.create"); len(created) != 1 || created[0].User != g.userID("alice") {
		t.Errorf("audit: %+v", created)
	}
	if n := g.one(`SELECT count(*)::text FROM iam.sign_ins`); n != "0" {
		t.Errorf("%s sign-in records are left", n)
	}
}

// The policy of the replica hears of somebody before their browser goes on. Otherwise the first page says that they have no rights.
func TestSignInWaitsForThePolicy(t *testing.T) {
	g, op := fakeGateway(t, func(*config.Config) {})
	var known []string
	var answer error
	g.signIn.o.CatchUp = func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("nothing ends the wait")
		}
		known = append(known, g.one(`SELECT coalesce(string_agg(display_name, ' ' ORDER BY id), '') FROM iam.users`))
		return answer
	}
	for i, name := range []string{"Alice", "Bob"} {
		op.next(map[string]any{"sub": name, "name": name, "sid": "s-" + name})
		if p := g.browser().get("/auth/login?return=/whoami"); p.body != name || len(known) != i+1 {
			t.Errorf("%s: %d %q, asked %q", name, p.status, p.body, known)
		}
		answer = errors.New("the database went away") // whoever has signed in is signed in
	}
	if !slices.Equal(known, []string{"Alice", "Alice Bob"}) {
		t.Errorf("the policy was asked for when these people were there: %q", known)
	}
	op.setIDToken(func(map[string]any) string { return "a.b.c" })
	if g.browser().get("/auth/login"); len(known) != 2 {
		t.Error("a sign-in that failed waits as well")
	}
}

// Every token that is not exactly what we asked for is refused, and nobody is created.
func TestSignInRefusals(t *testing.T) {
	g, op := fakeGateway(t, nil)
	other := newECKey(t)
	now := time.Now().Unix()
	many := make([]string, maxGroups+1)
	for i := range many {
		many[i] = fmt.Sprint("group ", i)
	}
	with := func(change map[string]any) func(map[string]any) string {
		return func(c map[string]any) string { return op.sign(t, merge(c, change)) }
	}
	header := map[string]any{"kid": "k1", "typ": "JWT"}
	for name, token := range map[string]func(map[string]any) string{
		"other nonce":                 with(map[string]any{"nonce": "x"}),
		"no nonce":                    with(map[string]any{"nonce": nil}),
		"other audience":              with(map[string]any{"aud": "other"}),
		"other issuer":                with(map[string]any{"iss": "https://idp.example.com"}),
		"expired":                     with(map[string]any{"exp": now - 60}),
		"no expiry":                   with(map[string]any{"exp": nil}),
		"made for another client":     with(map[string]any{"azp": "other"}),
		"azp is no text":              with(map[string]any{"azp": []string{"gatehouse"}}),
		"two audiences and no azp":    with(map[string]any{"aud": []string{"gatehouse", "other"}}),
		"access token does not match": with(map[string]any{"at_hash": "AAAAAAAAAAAAAAAAAAAAAA"}),
		"no subject":                  with(map[string]any{"sub": nil}),
		"subject too long":            with(map[string]any{"sub": strings.Repeat("x", 256)}),
		"subject with a zero byte":    with(map[string]any{"sub": "a\x00b"}),
		"groups are no list":          with(map[string]any{"groups": map[string]any{"a": 1}}),
		"groups are not texts":        with(map[string]any{"groups": []any{"a", 1}}),
		"groups are somewhere else":   with(map[string]any{"_claim_names": map[string]any{"groups": "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://idp.example.com/groups"}}}),
		"too many groups":             with(map[string]any{"groups": many}),
		"signed with another key":     func(c map[string]any) string { return sign(t, jose.ES256, other, header, c) },
		"signed with the secret": func(c map[string]any) string {
			return sign(t, jose.HS256, []byte("test-secret-test-secret-test-secret"), header, c)
		},
		"not signed":                   func(c map[string]any) string { return unsigned(map[string]any{"alg": "none", "kid": "k1"}, c) },
		"an algorithm not on the list": func(c map[string]any) string { return sign(t, jose.RS512, newRSAKey(t), header, c) },
		"junk":                         func(map[string]any) string { return "a.b.c" },
		"no ID token":                  func(map[string]any) string { return "" },
	} {
		op.setIDToken(token)
		b := g.browser()
		if p := b.get("/auth/login"); p.status != http.StatusBadRequest || !strings.Contains(p.body, msgFailed) || p.url.Path != "/auth/callback" {
			t.Errorf("%s: %d %q", name, p.status, p.body)
		}
		if b.cookie(SessionCookie) != "" {
			t.Errorf("%s: got a session", name)
		}
	}
	if n := g.one(`SELECT (SELECT count(*) FROM iam.users)::text || '/' || (SELECT count(*) FROM iam.sessions)::text`); n != "0/0" {
		t.Errorf("users/sessions: %s", n)
	}
	// Control: the same provider, with several audiences and a correct azp.
	op.setIDToken(with(map[string]any{"aud": []string{"gatehouse", "other"}, "azp": "gatehouse"}))
	if p := g.browser().get("/auth/login?return=/whoami"); p.body != "Alice" {
		t.Errorf("control: %d %s", p.status, p.body)
	}
}

func change(u *url.URL, f func(url.Values)) string {
	c, q := *u, u.Query()
	f(q)
	c.RawQuery = q.Encode()
	return c.String()
}

func TestCallbackAttacks(t *testing.T) {
	g, op := fakeGateway(t, nil)
	stop := func(b *browser) *url.URL {
		return b.stopAt("/auth/callback", func() { b.get("/auth/login?return=/whoami") })
	}
	refused := func(name string, b *browser, u string) {
		t.Helper()
		if p := b.get(u); p.status != http.StatusBadRequest || b.cookie(SessionCookie) != "" {
			t.Errorf("%s: %d %s", name, p.status, p.body)
		}
	}
	for name, f := range map[string]func(url.Values){
		"wrong state":         func(q url.Values) { q.Set("state", "x") },
		"no state":            func(q url.Values) { q.Del("state") },
		"state twice":         func(q url.Values) { q["state"] = append(q["state"], "x") },
		"wrong issuer":        func(q url.Values) { q.Set("iss", "https://idp.example.com") },
		"empty issuer":        func(q url.Values) { q.Set("iss", "") },
		"wrong code":          func(q url.Values) { q.Set("code", "x") },
		"no code":             func(q url.Values) { q.Del("code") },
		"error from provider": func(q url.Values) { q.Set("error", "access_denied") },
	} {
		b := g.browser()
		refused(name, b, change(stop(b), f))
	}

	op.issParam.Store(true) // the provider now promises to name itself
	g2 := newGateway(t, "https://gatehouse.example.com", []config.Issuer{op.config()}, from(op.keys), nil)
	g2.waitReady()
	b := g2.browser()
	refused("no issuer though promised", b, change(b.stopAt("/auth/callback", func() { b.get("/auth/login") }), func(q url.Values) { q.Del("iss") }))
	if b = g2.browser(); b.get("/auth/login?return=/whoami").body != "Alice" {
		t.Error("control: the provider named itself correctly")
	}
	op.issParam.Store(false)

	// Login CSRF: the attacker's answer in the victim's browser, which has a sign-in of its own open.
	victim, attacker := g.browser(), g.browser()
	theirs := stop(attacker)
	stop(victim)
	refused("the callback of another browser", victim, theirs.String())
	refused("a browser without a cookie", g.browser(), theirs.String())

	b = g.browser()
	u := stop(b)
	if p := b.get(u.String()); p.body != "Alice" {
		t.Fatalf("control: %d %s", p.status, p.body)
	}
	if p := b.get(u.String()); p.status != http.StatusBadRequest {
		t.Errorf("the same callback twice: %d", p.status)
	}

	b = g.browser()
	u = stop(b)
	g.clock.add(signInTime + time.Second)
	refused("too late", b, u.String())
}

// An answer of one provider must not complete a sign-in that was started at another.
func TestTwoProviders(t *testing.T) {
	a, b := newFakeOP(t), newFakeOP(t)
	a.issParam.Store(true)
	b.next(map[string]any{"sub": "alice", "name": "Other Alice"})
	sources := func(_ *http.Client, u string) (KeySource, error) {
		if strings.HasPrefix(u, a.URL) {
			return a.keys, nil
		}
		return b.keys, nil
	}
	first, second := a.config(), b.config()
	first.Name, second.Name = "First", "Second"
	g := newGateway(t, "https://gatehouse.example.com", []config.Issuer{first, second}, sources, nil)
	g.waitReady()

	choices := g.signIn.Choices("/whoami")
	if len(choices) != 2 || choices[0].Name != "First" || choices[1].Name != "Second" {
		t.Fatalf("choices: %+v", choices)
	}
	// The same subject at two providers is two people.
	for i, want := range []string{"Alice", "Other Alice"} {
		if p := g.browser().get(choices[i].URL); p.body != want {
			t.Errorf("%s: %d %q", choices[i].Name, p.status, p.body)
		}
	}
	if n := g.one(`SELECT count(*)::text FROM iam.users`); n != "2" {
		t.Errorf("%s users", n)
	}

	br := g.browser()
	u := br.stopAt("/auth/callback", func() { br.get(choices[1].URL) })
	if p := br.get(change(u, func(q url.Values) { q.Set("iss", a.URL) })); p.status != http.StatusBadRequest {
		t.Errorf("mix-up: %d", p.status)
	}

	// Without a choice the person gets the page that asks for one.
	br = g.browser()
	page := br.stopAt("/signin", func() { br.get("/auth/login?return=/whoami") })
	if page.Query().Get("return") != "/whoami" {
		t.Errorf("sent to %s", page)
	}
	if p := br.get("/auth/login?issuer=https://idp.example.com"); p.status != http.StatusBadRequest {
		t.Errorf("unknown provider: %d", p.status)
	}
}

func TestSeveralTabs(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	b := g.browser()
	one := b.stopAt("/auth/callback", func() { b.get("/auth/login?return=/whoami?1") })
	two := b.stopAt("/auth/callback", func() { b.get("/auth/login?return=/whoami?2") })
	if p := b.get(one.String()); p.body != "Alice" || p.url.RawQuery != "1" {
		t.Errorf("first tab: %d %s", p.status, p.url)
	}
	if p := b.get(two.String()); p.body != "Alice" || p.url.RawQuery != "2" {
		t.Errorf("second tab: %d %s", p.status, p.url)
	}
	if n := g.one(`SELECT count(*)::text FROM iam.sessions`); n != "1" {
		t.Errorf("%s sessions for one browser", n)
	}
}

func TestNewSessionAtSignIn(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	b := g.browser()
	// A session id that somebody else put into the browser is not used.
	planted := strings.Repeat("A", 26)
	u, _ := url.Parse(g.base)
	b.Jar.SetCookies(u, []*http.Cookie{newCookie(SessionCookie, planted, 0)})
	b.get("/auth/login")
	first := b.cookie(SessionCookie)
	b.get("/auth/login")
	second := b.cookie(SessionCookie)
	if first == planted || first == second || len(second) < 26 {
		t.Fatalf("session ids %q, %q", first, second)
	}
	b.Jar.SetCookies(u, []*http.Cookie{newCookie(SessionCookie, first, 0)})
	if b.whoami() != "" {
		t.Error("the session from before the sign-in still works")
	}
}

func TestProviderDownAtStart(t *testing.T) {
	op := newFakeOP(t)
	op.down.Store(true)
	g := newGateway(t, "https://gatehouse.example.com", []config.Issuer{op.config()}, from(op.keys), nil)
	b := g.browser()
	if p := b.get("/auth/login"); p.status != http.StatusServiceUnavailable || p.header.Get("Retry-After") == "" {
		t.Errorf("while the provider is down: %d", p.status)
	}
	if g.signIn.Choices("/")[0].Ready {
		t.Error("shown as ready")
	}
	op.down.Store(false)
	g.waitReady()
	if p := b.get("/auth/login?return=/whoami"); p.body != "Alice" {
		t.Errorf("after it came back: %d %s", p.status, p.body)
	}
	if op.keys.runs.Load() != 1 {
		t.Errorf("%d key refreshers", op.keys.runs.Load())
	}
}

func TestDisabledPerson(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	g.exec(`UPDATE iam.users SET status = 'disabled'`)
	if b.whoami() != "" {
		t.Error("the session of a disabled person works")
	}
	p := b.get("/auth/login")
	if p.status != http.StatusForbidden || !strings.Contains(p.body, msgDisabled) {
		t.Errorf("sign-in: %d %s", p.status, p.body)
	}
	events := g.audit.of("session.start")
	if last := events[len(events)-1]; last.Decision != audit.Deny || last.Status != audit.Refused || last.Reason != "user_disabled" || last.User != g.userID("alice") {
		t.Errorf("audit: %+v", last)
	}
}

// Nobody signs in without a trace.
func TestNoSessionWithoutAudit(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	g.audit.setFail(errors.New("the queue is full"))
	b := g.browser()
	if p := b.get("/auth/login"); p.status != http.StatusServiceUnavailable || b.cookie(SessionCookie) != "" {
		t.Errorf("%d %s", p.status, p.body)
	}
	if n := g.one(`SELECT (SELECT count(*) FROM iam.users)::text || '/' || (SELECT count(*) FROM iam.sessions)::text`); n != "0/0" {
		t.Errorf("users/sessions: %s", n)
	}
}

func TestSignInLimit(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) { c.Limits.SignInsPerMinute = 3 })
	for i := range 3 {
		if p := g.browser().get("/auth/login?return=/whoami"); p.body != "Alice" {
			t.Fatalf("sign-in %d: %d", i, p.status)
		}
	}
	p := g.browser().get("/auth/login")
	if p.status != http.StatusTooManyRequests || p.header.Get("Retry-After") != "7" {
		t.Errorf("one too many: %d, Retry-After %q", p.status, p.header.Get("Retry-After"))
	}
	if n := g.one(`SELECT count(*)::text FROM iam.sign_ins`); n != "0" {
		t.Errorf("a refused request left %s records", n)
	}
	// Callbacks have the same limit, before the database or the provider is asked.
	before := op.jwksHits.Load()
	if p := g.browser().get("/auth/callback?state=x&code=y"); p.status != http.StatusTooManyRequests || op.jwksHits.Load() != before {
		t.Errorf("callback: %d", p.status)
	}
	g.limits.fail = errors.New("broken")
	if p := g.browser().get("/auth/login"); p.status != http.StatusServiceUnavailable {
		t.Errorf("without a working limiter: %d", p.status)
	}
}

func TestGroupsFollowTheClaim(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) { c.Auth.Issuers[0].GroupsClaim = "teams" })
	signIn := func(claims map[string]any) {
		t.Helper()
		op.next(merge(map[string]any{"sub": "alice", "name": "Alice", "email": "alice@example.com"}, claims))
		if p := g.browser().get("/auth/login?return=/whoami"); p.status != http.StatusOK {
			t.Fatalf("%d %s", p.status, p.body)
		}
	}
	// Whoever controls the groups at the provider controls who has which role here, so each step of it has to be in the audit log.
	recorded := func(want ...string) {
		t.Helper()
		var got []string
		for _, e := range g.audit.take() {
			way, ok := map[string]string{"iam.membership.create": "+", "iam.membership.delete": "-"}[e.Action]
			if !ok {
				continue
			}
			id, _ := strings.CutPrefix(e.Resource, "groups/")
			got = append(got, way+g.one(`SELECT name FROM iam.groups WHERE id = $1`, id))
			if want := `{"asked":{"user":"` + g.userID("alice").String() + `"},"by":"sign-in"}`; string(e.Detail) != want || e.User != g.userID("alice") || e.Status != audit.OK || e.Decision != audit.Allow {
				t.Errorf("%+v, detail %s", e, e.Detail)
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("recorded: %q, want %q", got, want)
		}
	}
	signIn(map[string]any{"teams": []string{"a", "b"}, "groups": []string{"not this claim"}})
	if got := g.groupsOf("alice"); got != "a,b" {
		t.Fatalf("groups: %s", got)
	}
	recorded("+a", "+b")
	// A group that is kept here by hand is none of the provider's business.
	g.exec(`INSERT INTO iam.groups (name) VALUES ('local')`)
	g.exec(`INSERT INTO iam.memberships (group_id, user_id) SELECT g.id, u.id FROM iam.groups g, iam.users u WHERE g.name = 'local'`)

	before := g.version()
	signIn(map[string]any{"teams": []string{"b", "a", "a"}})
	if after := g.version(); after != before {
		t.Errorf("a sign-in that changed nothing made policy version %s out of %s", after, before)
	}
	recorded()
	signIn(map[string]any{"teams": []string{"b", "c"}})
	if got := g.groupsOf("alice"); got != "b,c,local" {
		t.Errorf("groups: %s", got)
	}
	if g.version() == before {
		t.Error("a change of the groups made no new policy version")
	}
	recorded("+c", "-a")
	signIn(map[string]any{"teams": "b"}) // some providers send a single group as a text
	if got := g.groupsOf("alice"); got != "b,local" {
		t.Errorf("groups: %s", got)
	}
	recorded("-c")
	signIn(nil) // no claim: in no group
	if got := g.groupsOf("alice"); got != "local" {
		t.Errorf("groups: %s", got)
	}
	recorded("-b")

	before = g.version()
	signIn(map[string]any{"name": "Alice Example", "email": nil})
	if got := g.one(`SELECT display_name || '/' || coalesce(email, 'none') FROM iam.users`); got != "Alice Example/none" || g.version() == before {
		t.Errorf("name and address: %s", got)
	}
	before = g.version()
	signIn(map[string]any{"name": "Alice Example", "email": nil})
	if g.version() != before {
		t.Error("the same name made a new policy version")
	}
}

// A role can refuse something. Nobody may lock out the last administrator by naming a group at the provider, and the sign-in must say so instead
// of failing. Who that is, access.Join decides.
func TestGroupIsLeftOut(t *testing.T) {
	g, op := fakeGateway(t, nil)
	signIn := func(subject string, groups ...string) {
		t.Helper()
		g.audit.mu.Lock()
		g.audit.events = nil
		g.audit.mu.Unlock()
		op.next(map[string]any{"sub": subject, "name": subject, "groups": groups})
		if p := g.browser().get("/auth/login?return=/whoami"); p.body != subject {
			t.Fatalf("%s did not get in: %d %s", subject, p.status, p.body)
		}
	}
	signIn("bob", "restricted", "plain", "trusted")
	g.exec(`INSERT INTO policy.roles (name, grants) VALUES ('nothing', '[{"action":"*","resource":"**","effect":"deny"}]'), ('something', '[]')`)
	g.exec(`INSERT INTO policy.bindings (role_id, group_id) SELECT r.id, g.id FROM policy.roles r, iam.groups g WHERE (r.name, g.name) IN (('nothing', 'restricted'), ('something', 'trusted'))`)

	var asked int
	refuse := true
	g.signIn.o.Join = func(ctx context.Context, tx pgx.Tx, user uuid.UUID, groups []uuid.UUID, now time.Time) (left []uuid.UUID, err error) {
		asked++
		if !now.Equal(g.clock.now()) {
			t.Errorf("at %s, and it is %s", now, g.clock.now())
		}
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted
			AND (classid::bigint << 32) | objid::bigint = hashtextextended('gatehouse.policy', 0))`).Scan(&locked); err != nil {
			return nil, err
		}
		if !locked {
			t.Error("a change by an administrator can happen between the question and the answer")
		}
		for _, id := range groups {
			var name string
			if err := tx.QueryRow(ctx, `SELECT name FROM iam.groups WHERE id = $1`, id).Scan(&name); err != nil {
				return nil, err
			}
			table := "iam.memberships"
			if name == "restricted" && refuse {
				table, left = "iam.left_out", append(left, id)
			} else if name == "plain" {
				t.Error("a group without a role was asked about")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO `+table+` (group_id, user_id) VALUES ($1, $2)`, id, user); err != nil {
				return nil, err
			}
		}
		return left, nil
	}
	signIn("alice", "restricted", "plain", "trusted")
	if got := g.groupsOf("alice"); got != "plain,trusted" || asked != 1 {
		t.Errorf("groups: %s; asked %d times", got, asked)
	}
	events := slices.DeleteFunc(g.audit.of("iam.membership.create"), func(e audit.Event) bool { return e.Status == audit.OK })
	if len(events) != 1 || len(g.audit.of("iam.membership.create")) != 3 { // the other two are "plain" and "trusted"
		t.Fatalf("%d events about a membership that was refused", len(events))
	}
	if e := events[0]; e.Status != audit.Refused || e.Decision != audit.Deny || e.Reason != "last_administrator" || e.User != g.userID("alice") ||
		e.Resource != "groups/"+g.one(`SELECT id::text FROM iam.groups WHERE name = 'restricted'`) {
		t.Errorf("%+v", e)
	}
	if !regexp.MustCompile(`level=WARN .*left out of a group`).MatchString(g.log.String()) {
		t.Errorf("the log says %s", g.log)
	}

	// The next sign-in tries again, and so does the one after the provider has stopped naming the group: nothing is left of the note then.
	refuse = false
	signIn("alice", "restricted", "plain", "trusted")
	if got := g.groupsOf("alice"); got != "plain,restricted,trusted" || asked != 2 {
		t.Errorf("groups: %s; asked %d times", got, asked)
	}
	refuse = true
	g.exec(`DELETE FROM iam.memberships WHERE user_id = $1`, g.userID("alice"))
	signIn("alice", "restricted")
	if n := g.one(`SELECT count(*)::text FROM iam.left_out`); n != "1" {
		t.Errorf("%s notes", n)
	}
	signIn("alice", "plain")
	if n := g.one(`SELECT count(*)::text FROM iam.left_out`); n != "0" || g.groupsOf("alice") != "plain" {
		t.Errorf("%s notes are left, groups: %s", n, g.groupsOf("alice"))
	}
	before := asked
	signIn("alice", "plain")
	if asked != before {
		t.Error("asked about nothing")
	}
}

// Sessions are deleted when they end. When somebody was here last must not go with them.
func TestLastSignInIsKept(t *testing.T) {
	g, op := fakeGateway(t, nil)
	last := func() string {
		t.Helper()
		return g.one(`SELECT coalesce(string_agg(at::text, ','), 'never') FROM iam.last_sign_ins WHERE user_id = $1`, g.userID("alice"))
	}
	signIn := func() string {
		t.Helper()
		op.next(map[string]any{"sub": "alice", "name": "Alice"})
		if p := g.browser().get("/auth/login?return=/whoami"); p.body != "Alice" {
			t.Fatalf("%d %s", p.status, p.body)
		}
		return g.one(`SELECT max(created_at)::text FROM iam.sessions`)
	}
	first := signIn()
	version := g.version()
	if last() != first {
		t.Errorf("last sign-in: %s, want %s", last(), first)
	}
	g.clock.add(time.Hour)
	second := signIn()
	if last() != second || second == first {
		t.Errorf("last sign-in: %s, want %s", last(), second)
	}
	g.exec(`DELETE FROM iam.sessions`)
	if last() != second {
		t.Errorf("last sign-in without a session: %s, want %s", last(), second)
	}
	if g.version() != version {
		t.Error("a sign-in tells every replica that the policy has changed")
	}
}

func TestGroupNames(t *testing.T) {
	g, op := fakeGateway(t, nil)
	long := strings.Repeat("x", 300)
	g.exec(`INSERT INTO iam.groups (name) VALUES ('admins'), ('ops'), ('ops (Example)')`)
	op.next(map[string]any{"sub": "alice", "groups": []string{"admins", "ops", long, "\u202eevil", strings.Repeat("y", maxGroupClaim+1), ""}})
	if p := g.browser().get("/auth/login?return=/whoami"); p.status != http.StatusOK {
		t.Fatalf("%d %s", p.status, p.body)
	}
	got := g.groupsOf("alice")
	for _, want := range []string{"admins (Example)", "ops (", strings.Repeat("x", 200), "evil"} {
		if !strings.Contains(got, want) {
			t.Errorf("no group %q in %q", want, got)
		}
	}
	if strings.Contains(got, "\u202e") || strings.Count(got, ",") != 3 {
		t.Errorf("groups: %q", got)
	}
	if n := g.one(`SELECT count(*)::text FROM iam.memberships m JOIN iam.groups g ON g.id = m.group_id WHERE g.issuer IS NULL`); n != "0" {
		t.Error("the claim put somebody into a local group of the same name")
	}
}

func TestAdministrators(t *testing.T) {
	var issuer string
	g, op := fakeGateway(t, func(c *config.Config) {
		issuer = c.Auth.Issuers[0].URL
		c.Auth.Administrators = []string{issuer + " alice", issuer + " group:it admins"}
	})
	roles := func(claims map[string]any) string {
		t.Helper()
		op.next(claims)
		if p := g.browser().get("/auth/login?return=/whoami"); p.status != http.StatusOK {
			t.Fatalf("%d %s", p.status, p.body)
		}
		return g.rolesOf(claims["sub"].(string))
	}
	if got := roles(map[string]any{"sub": "alice"}); got != "administrator,member" {
		t.Errorf("by subject: %s", got)
	}
	if got := roles(map[string]any{"sub": "bob", "groups": []string{"it admins"}}); got != "administrator,member" {
		t.Errorf("by group: %s", got)
	}
	if got := roles(map[string]any{"sub": "carol", "name": "alice", "preferred_username": "alice", "email": "alice@example.com", "groups": []string{"alice", "group:it admins"}}); got != "member" {
		t.Errorf("somebody who only looks like an administrator: %s", got)
	}
	if n := len(g.audit.of("policy.binding.create")); n != 2 {
		t.Errorf("%d audit events for 2 bindings", n)
	}
	before := g.version()
	if got := roles(map[string]any{"sub": "alice"}); got != "administrator,member" || g.version() != before {
		t.Errorf("second sign-in: %s, policy version %s, then %s", got, before, g.version())
	}
	if got := roles(map[string]any{"sub": "bob"}); got != "member" {
		t.Errorf("bob left the group and still has: %s", got)
	}
	// Somebody gave the binding an end. The configuration wins, or everybody could be locked out.
	g.exec(`UPDATE policy.bindings SET expires_at = now() - interval '1 day' WHERE user_id = $1 AND role_id = (SELECT id FROM policy.roles WHERE name = 'administrator')`, g.userID("alice"))
	roles(map[string]any{"sub": "alice"})
	if n := g.one(`SELECT count(*)::text FROM policy.bindings WHERE expires_at IS NOT NULL`); n != "0" {
		t.Error("the binding of a configured administrator still has an end")
	}
	// The member role is given once. If an administrator takes it away, it stays away.
	g.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, g.userID("carol"))
	if got := roles(map[string]any{"sub": "carol", "name": "alice", "email": "alice@example.com"}); got != "" {
		t.Errorf("carol got back: %s", got)
	}
}

// restart makes the sign-in of a replica that has this list of administrators.
func (g *gateway) restart(administrators ...string) *SignIn {
	g.t.Helper()
	o, c := g.signIn.o, *g.cfg
	c.Auth.Administrators = administrators
	o.Config = &c
	s, err := NewSignIn(o)
	if err != nil {
		g.t.Fatal(err)
	}
	return s
}

// The configuration that made somebody an administrator also ends it.
func TestFormerAdministrators(t *testing.T) {
	var issuer string
	g, op := fakeGateway(t, func(c *config.Config) {
		issuer = c.Auth.Issuers[0].URL
		c.Auth.Administrators = []string{issuer + " alice", issuer + " dave", issuer + " group:it admins", issuer + " group:owners"}
	})
	signIn := func(sub string, groups ...string) {
		t.Helper()
		op.next(map[string]any{"sub": sub, "groups": groups})
		if p := g.browser().get("/auth/login?return=/whoami"); p.status != http.StatusOK {
			t.Fatalf("%d %s", p.status, p.body)
		}
	}
	const all = "administrator,member"
	roles := func(when string, want map[string]string) {
		t.Helper()
		for who, w := range want {
			if got := g.rolesOf(who); got != w {
				t.Errorf("%s: %s is %s, want %s", when, who, got, w)
			}
		}
	}
	signIn("alice")
	signIn("dave")
	signIn("bob", "it admins")
	signIn("erin", "owners")
	signIn("carol")
	// An administrator gave these two the role by hand. One of them also has it from the configuration.
	for _, who := range []string{"carol", "dave"} {
		g.exec(`INSERT INTO policy.bindings (role_id, user_id) SELECT id, $1 FROM policy.roles WHERE name = 'administrator' AND built_in`, g.userID(who))
	}
	roles("at first", map[string]string{"alice": all, "bob": all, "carol": all, "dave": all, "erin": all})

	before := g.version()
	same := g.restart(g.cfg.Auth.Administrators...)
	if err := same.unbindUnlisted(t.Context()); err != nil || g.version() != before || len(g.audit.of("policy.binding.delete")) != 0 {
		t.Errorf("the same list changed something: %v", err)
	}

	next := g.restart(issuer + " group:owners")
	var wg sync.WaitGroup
	for range 8 { // all replicas start at the same time
		wg.Go(func() {
			if err := next.unbindUnlisted(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	roles("off the list", map[string]string{"alice": "member", "bob": "member", "carol": all, "dave": all, "erin": all})
	gone := g.audit.of("policy.binding.delete")
	if len(gone) != 3 {
		t.Errorf("%d audit events for 3 bindings: %+v", len(gone), gone)
	}
	for _, e := range gone {
		if e.RequestID == (uuid.UUID{}) || e.User != (uuid.UUID{}) || e.OccurredAt.IsZero() || !strings.Contains(string(e.Detail), `"by":"configuration"`) || !strings.Contains(string(e.Detail), `"role":"administrator"`) {
			t.Errorf("audit: %+v %s", e, e.Detail)
		}
	}
	g.signIn.admins = next.admins
	signIn("alice")
	signIn("bob", "it admins")
	signIn("frank", "it admins")
	signIn("grace", "owners")
	roles("after signing in again", map[string]string{"alice": "member", "bob": "member", "frank": "member", "grace": all})

	// Without a trace in the audit log nothing is taken away, and it is tried again.
	g.audit.setFail(errors.New("full"))
	if err := g.restart().unbindUnlisted(t.Context()); err == nil {
		t.Error("the audit log is full, and it worked all the same")
	}
	roles("with a full audit log", map[string]string{"erin": all})
	g.audit.setFail(nil)
	if err := g.restart().unbindUnlisted(t.Context()); err != nil {
		t.Error(err)
	}
	roles("with an empty list", map[string]string{"erin": "member", "grace": "member", "carol": all, "dave": all})
}

// A user can have several identities. One that is listed is enough.
func TestFormerAdministratorWithTwoIdentities(t *testing.T) {
	var issuer string
	g, op := fakeGateway(t, func(c *config.Config) {
		issuer = c.Auth.Issuers[0].URL
		c.Auth.Administrators = []string{issuer + " alice"}
	})
	op.next(map[string]any{"sub": "alice"})
	g.browser().get("/auth/login")
	g.exec(`INSERT INTO iam.identities (issuer, subject, user_id) VALUES ($1, 'alice-2', $2)`, issuer, g.userID("alice"))
	if err := g.restart(issuer + " alice-2").unbindUnlisted(t.Context()); err != nil || g.rolesOf("alice") != "administrator,member" {
		t.Errorf("%v, %s", err, g.rolesOf("alice"))
	}
	if err := g.restart(issuer + " group:alice").unbindUnlisted(t.Context()); err != nil || g.rolesOf("alice") != "member" {
		t.Errorf("%v, %s", err, g.rolesOf("alice"))
	}
}

// Run does it by itself, and once more for what a replica with the former configuration did in the meantime.
func TestFormerAdministratorsDuringAnUpdate(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) { c.Auth.Administrators = []string{c.Auth.Issuers[0].URL + " alice"} })
	op.next(map[string]any{"sub": "alice"})
	signIn := func() { g.browser().get("/auth/login") }
	ends := func(when string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); g.rolesOf("alice") != "member"; time.Sleep(2 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %s", when, g.rolesOf("alice"))
			}
		}
	}
	signIn()
	next := g.restart()
	if next.recheck <= g.cfg.ShutdownGrace {
		t.Errorf("looks again after %s, when the former replicas may still run", next.recheck)
	}
	next.recheck = 500 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = next.Run(ctx) }()
	defer func() { cancel(); <-done }()
	ends("at the start")
	signIn() // at the old replica
	if got := g.rolesOf("alice"); got != "administrator,member" {
		t.Fatalf("control: %s", got)
	}
	ends("later")
}

// What a provider says only at its UserInfo endpoint counts like the ID token.
func TestUserInfo(t *testing.T) {
	g, op := fakeGateway(t, func(c *config.Config) { c.Auth.Administrators = []string{c.Auth.Issuers[0].URL + " group:it admins"} })
	says := func(v map[string]any) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.MarshalWrite(w, v)
		}
	}
	status := func(n int) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(n)
			_, _ = w.Write([]byte(`{"sub":"alice","groups":["canary"]}`))
		}
	}
	raw := func(s string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { _, _ = w.Write([]byte(s)) }
	}
	full := map[string]any{"sub": "alice", "name": "Alice Example", "email": "alice@example.com", "groups": []string{"it admins", "support"}}
	pointer := func(claim string) map[string]any {
		return map[string]any{
			"sub": "alice", "_claim_names": map[string]any{claim: "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://idp.example.com/more"}},
		}
	}
	only := map[string]any{"sub": "alice"}
	for name, c := range map[string]struct {
		token  map[string]any
		info   func(http.ResponseWriter)
		status int
		person string // name, address and groups
		asked  int64
	}{
		"everything there":               {only, says(full), 200, "Alice Example|alice@example.com|it admins,support", 1},
		"nothing is missing":             {full, status(500), 200, "Alice Example|alice@example.com|it admins,support", 0},
		"the ID token wins":              {map[string]any{"sub": "alice", "name": "A", "groups": []string{"a"}}, says(full), 200, "A|alice@example.com|a", 1},
		"an empty list is an answer":     {map[string]any{"sub": "alice", "name": "A", "groups": []string{}}, says(full), 200, "A|alice@example.com|", 1},
		"address not verified":           {only, says(merge(full, map[string]any{"email_verified": false})), 200, "Alice Example||it admins,support", 1},
		"no groups anywhere":             {only, says(map[string]any{"sub": "alice", "name": "A"}), 200, "A||", 1},
		"about somebody else":            {only, says(merge(full, map[string]any{"sub": "bob"})), 400, "", 1},
		"about nobody":                   {only, says(merge(full, map[string]any{"sub": nil})), 400, "", 1},
		"groups in yet another place":    {only, says(pointer("groups")), 400, "", 1},
		"another claim in another place": {pointer("phone"), says(pointer("groups")), 400, "", 1},
		"both point somewhere":           {pointer("groups"), says(pointer("phone")), 400, "", 1},
		"UserInfo has them after all":    {pointer("groups"), says(full), 200, "Alice Example|alice@example.com|it admins,support", 1},
		"groups are no list":             {only, says(merge(full, map[string]any{"groups": 7})), 400, "", 1},
		"refused":                        {only, status(403), 400, "", 1},
		"down":                           {only, status(502), 503, "", 1},
		"too many requests":              {only, status(429), 503, "", 1},
		"no JSON":                        {only, raw("eyJhbGciOiJFUzI1NiJ9.e30."), 400, "", 1},
		"null":                           {only, raw("null"), 400, "", 1},
		"claim twice":                    {only, raw(`{"sub":"alice","groups":["a"],"groups":[]}`), 400, "", 1},
		"down, but the groups are known": {map[string]any{"sub": "alice", "groups": []string{"a"}}, status(500), 200, "alice||a", 1},
		"somebody else's name":           {map[string]any{"sub": "alice", "groups": []string{"a"}}, says(merge(full, map[string]any{"sub": "bob"})), 200, "alice||a", 1},
	} {
		op.next(c.token)
		op.setInfo(c.info)
		g.exec(`DELETE FROM iam.users`)
		asked := op.infoHits.Load()
		b := g.browser()
		p := b.get("/auth/login?return=/whoami")
		if p.status != c.status || (b.cookie(SessionCookie) != "") != (c.status == 200) || op.infoHits.Load()-asked != c.asked {
			t.Errorf("%s: %d %q, UserInfo asked %d times", name, p.status, p.body, op.infoHits.Load()-asked)
			continue
		}
		got := g.one(`SELECT coalesce((SELECT display_name || '|' || coalesce(email, '') FROM iam.users), '')`)
		if c.status == 200 {
			got += "|" + g.groupsOf("alice")
		}
		if got != c.person {
			t.Errorf("%s: %q, want %q", name, got, c.person)
		}
	}
	op.next(only)
	op.setInfo(says(full))
	if g.browser().get("/auth/login"); g.rolesOf("alice") != "administrator,member" {
		t.Errorf("a role through a group from UserInfo: %s", g.rolesOf("alice"))
	}
}

// Many first sign-ins of one person at the same time make one user, and new groups are made once.
func TestFirstSignInRace(t *testing.T) {
	g, op := fakeGateway(t, nil)
	op.next(map[string]any{"sub": "alice", "name": "Alice", "groups": []string{"a", "b", "c"}})
	var wg sync.WaitGroup
	for range 12 {
		b := g.browser()
		wg.Go(func() {
			resp, err := b.Get(g.base + "/auth/login?return=/whoami")
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("%v %v", resp, err)
			}
		})
	}
	wg.Wait()
	if got := g.one(`SELECT (SELECT count(*) FROM iam.users)::text || ' ' || (SELECT count(*) FROM iam.groups)::text || ' ' || (SELECT count(*) FROM iam.sessions)::text`); got != "1 3 12" {
		t.Errorf("users, groups, sessions: %s", got)
	}
}

func TestLongIDTokenIsNotKept(t *testing.T) {
	g, op := fakeGateway(t, nil)
	op.next(map[string]any{"sub": "alice", "name": "Alice", "extra": strings.Repeat("x", maxIDTokenHint)})
	b := g.browser()
	b.get("/auth/login")
	if n := g.one(`SELECT count(*)::text FROM iam.sessions WHERE sealed_id_token IS NULL`); n != "1" {
		t.Error("the token was kept")
	}
	b.post("/auth/logout", b.form())
	if op.lastEnd == nil || op.lastEnd.Has("id_token_hint") || op.lastEnd.Get("client_id") != "gatehouse" {
		t.Errorf("sign-out at the provider: %v", op.lastEnd)
	}
}

func TestSecretBoxFails(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	g.box.fail = errors.New("no master key")
	b := g.browser()
	if p := b.get("/auth/login"); p.status != http.StatusServiceUnavailable || b.cookie(SessionCookie) != "" {
		t.Errorf("%d", p.status)
	}
}

// What is in the Location header, after everything that could change it?
func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/a?b=c": "/a?b=c", "/": "/", "/a//b": "/a//b", "/oauth/authorize?redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb&x=%5C": "/oauth/authorize?redirect_uri=https%3A%2F%2Fclient.example.com%2Fcb&x=%5C",
		"/search?q=a/../b": "/search?q=a/../b", "/authors": "/authors",

		"": "/", "a": "/", "//evil.example": "/", "///evil.example": "/", `/\evil.example`: "/", `\/evil.example`: "/", `/./\evil.example`: "/",
		`/a/../\evil.example/x`: "/", "https://evil.example": "/", "https:/evil.example": "/", "javascript:alert(1)": "/", "/%5cevil.example": "/", "/%5C%5Cevil.example": "/",
		"/\t/evil.example": "/", "/\n/evil.example": "/", "\t//evil.example": "/", " //evil.example": "/", "/%09/evil.example": "/", "/%0d%0aLocation:%20https://evil.example": "/",
		"/a\r\nSet-Cookie: x=y": "/", "/\x00": "/", "/a\u0085b": "/", "http://evil.example@gatehouse.example.com/": "/",
		"/auth/login": "/", "/auth/logout": "/", "/x/../auth/login": "/", "/auth": "/",
		"/" + strings.Repeat("a", maxReturn): "/",
	} {
		if got := LocalPath(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// These are harmless as they are, because they are only ever sent behind our own origin. Check that.
	for _, in := range []string{"/.//evil.example", "/x/..//evil.example", "/..//evil.example"} {
		stays(t, LocalPath(in))
	}
}

func stays(t *testing.T, back string) {
	t.Helper()
	w := httptest.NewRecorder()
	http.Redirect(w, httptest.NewRequest(http.MethodGet, "/auth/callback", nil), "https://gatehouse.example.com"+back, http.StatusSeeOther)
	loc := w.Header().Get("Location")
	// A browser drops tabs and line ends and takes a backslash for a slash.
	seen := strings.NewReplacer("\t", "", "\n", "", "\r", "", `\`, "/").Replace(loc)
	if u, err := url.Parse(seen); err != nil || u.Host != "gatehouse.example.com" || u.Scheme != "https" {
		t.Errorf("return path %q leads to %q", back, loc)
	}
}

func FuzzLocalPath(f *testing.F) {
	for _, s := range []string{"/", "//x", `/\x`, "/%5cx", "/a/../b", "/x?y=//z", "https://x", "/\t/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := LocalPath(s)
		if got != "/" && got != s {
			t.Fatalf("%q became %q", s, got)
		}
		stays(t, got)
		// As a relative redirect, which other code may make of it.
		if strings.HasPrefix(got, "//") || strings.ContainsAny(got, "\\\r\n\t") {
			t.Fatalf("%q", got)
		}
	})
}

func TestReadPerson(t *testing.T) {
	for name, c := range map[string]struct {
		claims      map[string]any
		name, email string
	}{
		"name first":              {map[string]any{"name": " Alice \t Example ", "preferred_username": "alice", "email": "alice@example.com"}, "Alice Example", "alice@example.com"},
		"then the user name":      {map[string]any{"name": "\u200b", "preferred_username": "alice"}, "alice", ""},
		"then the address":        {map[string]any{"email": "alice@example.com", "email_verified": true}, "alice@example.com", "alice@example.com"},
		"then the subject":        {map[string]any{}, "sub-1", ""},
		"name is no text":         {map[string]any{"name": 1.0}, "sub-1", ""},
		"address not verified":    {map[string]any{"name": "a", "email": "ceo@example.com", "email_verified": false}, "a", ""},
		"not verified, as a word": {map[string]any{"name": "a", "email": "ceo@example.com", "email_verified": "false"}, "a", ""},
		"verified, as a word":     {map[string]any{"name": "a", "email": "a@example.com", "email_verified": "true"}, "a", "a@example.com"},
		"address with a trick":    {map[string]any{"name": "a", "email": "a@example.com\u202e"}, "a", ""},
		"no address":              {map[string]any{"name": "a", "email": "nobody"}, "a", ""},
		"tricks in the name":      {map[string]any{"name": "Al\u202eice\x00\x1b[31m"}, "Alice[31m", ""},
		"long name":               {map[string]any{"name": strings.Repeat("ä", 300)}, strings.Repeat("ä", 200), ""},
	} {
		p, err := readPerson("https://idp.example.com", "sub-1", "groups", c.claims)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		mail := ""
		if p.email != nil {
			mail = *p.email
		}
		if p.name != c.name || mail != c.email {
			t.Errorf("%s: %q, %q", name, p.name, mail)
		}
	}
}

func FuzzReadPerson(f *testing.F) {
	f.Add("a", "Alice", "alice@example.com", "group")
	f.Add("\x00", "\xff", "@", "\u202e")
	f.Fuzz(func(t *testing.T, sub, name, mail, group string) {
		p, err := readPerson("https://idp.example.com", sub, "groups", map[string]any{"name": name, "email": mail, "groups": []any{group}})
		if err != nil {
			return
		}
		// Exactly what the database accepts.
		if n := len([]rune(p.name)); n < 1 || n > maxName || !storable(p.name) || !storable(p.subject) || (p.email != nil && (len(*p.email) > 320 || !storable(*p.email))) {
			t.Fatalf("%+v", p)
		}
		for _, g := range p.groups {
			if n := len([]rune(printable(g, maxName))); n < 1 || n > maxName || !storable(g) {
				t.Fatalf("group %q", g)
			}
		}
	})
}

func TestSignInConfiguration(t *testing.T) {
	g, op := fakeGateway(t, nil)
	good := op.config()
	issuer := func(f func(*config.Issuer)) func(*config.Config) {
		return func(c *config.Config) {
			i := good
			f(&i)
			c.Auth.Issuers = []config.Issuer{i}
		}
	}
	for name, f := range map[string]func(*config.Config){
		"symmetric algorithm":           issuer(func(i *config.Issuer) { i.Algorithms = []string{"HS256"} }),
		"no algorithm":                  issuer(func(i *config.Issuer) { i.Algorithms = []string{"none"} }),
		"no client id":                  issuer(func(i *config.Issuer) { i.ClientID = "" }),
		"issuer is no address":          issuer(func(i *config.Issuer) { i.URL = "idp" }),
		"the same issuer twice":         func(c *config.Config) { c.Auth.Issuers = []config.Issuer{good, good} },
		"administrator elsewhere":       func(c *config.Config) { c.Auth.Administrators = []string{"https://idp.example.com alice"} },
		"administrator without a name":  func(c *config.Config) { c.Auth.Administrators = []string{good.URL} },
		"administrators without a name": func(c *config.Config) { c.Auth.Administrators = []string{good.URL + " group:"} },
		"public address without TLS":    func(c *config.Config) { c.PublicURL = "http://gatehouse.example.com" },
		"public address with a path":    func(c *config.Config) { c.PublicURL = "https://gatehouse.example.com/x" },
	} {
		o := g.signIn.o
		c := *g.cfg
		c.Auth.Issuers = []config.Issuer{good}
		f(&c)
		o.Config = &c
		if _, err := NewSignIn(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	o := g.signIn.o
	o.Client = func([]netip.Prefix, bool) (*http.Client, error) { return &http.Client{}, nil }
	if _, err := NewSignIn(o); err == nil {
		t.Error("a client without a guarded transport was accepted")
	}
}

// A provider with TLS must not make us send the client secret or a person to a plain address.
func TestProviderEndpoints(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://idp.example.com/token": true, "https://other.example.com/token": true, "http://idp.example.com/token": false, "": false, "/token": false,
		"javascript:alert(1)": false, "https://user@idp.example.com/": false, "ftp://idp.example.com/": false,
	} {
		if _, err := endpointURL("https://idp.example.com", address); (err == nil) != ok {
			t.Errorf("%q: %v", address, err)
		}
	}
	if _, err := endpointURL("http://idp.localhost:5556", "http://idp.localhost:5556/token"); err != nil {
		t.Error(err)
	}
}

// Each of these gets a person, a code, our secret or an access token.
func TestDiscoveryChecksEveryAddress(t *testing.T) {
	g, op := fakeGateway(t, nil)
	p := g.signIn.providers[0]
	for _, name := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "end_session_endpoint"} {
		for _, address := range []string{"ftp://idp.example.com/x", "/x", "https://user@idp.example.com/x"} {
			op.mu.Lock()
			op.metadata = map[string]any{name: address}
			op.mu.Unlock()
			if _, err := p.discover(t.Context()); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s is %q: %v", name, address, err)
			}
		}
	}
	op.mu.Lock()
	op.metadata = nil
	op.mu.Unlock()
	if _, err := p.discover(t.Context()); err != nil {
		t.Errorf("control: %v", err)
	}
}

func TestRepeatSurvivesPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	n := 0
	repeat(ctx, quiet(), "test", pace{time.Microsecond, time.Microsecond, time.Microsecond}, func(context.Context) error {
		if n++; n == 3 {
			cancel()
		}
		panic("from outside")
	})
	if n != 3 {
		t.Errorf("ran %d times", n)
	}
}
