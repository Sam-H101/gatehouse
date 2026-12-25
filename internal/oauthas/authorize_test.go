package oauthas

import (
	"encoding/json/v2"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/grants"
)

// Nobody has approved the client: a page says so, administrators get a line in their list, and nothing goes to the client or its host.
func TestUnapprovedClient(t *testing.T) {
	e := setup(t)
	b := e.signIn(alice)
	id := e.docs.URL + "/desktop.json"
	stays := func(what string, r reply, why Why) *Blocked {
		t.Helper()
		if r.status != http.StatusForbidden || r.to != nil || r.blocked == nil || r.blocked.Why != why {
			t.Fatalf("%s: %d %v %s", what, r.status, r.to, r.body)
		}
		if n := e.fetched.Load(); n != 0 {
			t.Errorf("%s: %d requests to the host of the client", what, n)
		}
		return r.blocked
	}
	p := stays("new", b.open(e.query(id, loopback, newVerifier())), NotApproved)
	if p.ClientID != id || p.ClientHost != strings.TrimPrefix(e.docs.URL, "https://") || p.Person != "Alice" || !p.Noted || p.Client != "" {
		t.Errorf("%+v", p)
	}
	// Whatever else is wrong with the request, there is no redirect, because nothing else is looked at.
	for _, bad := range []url.Values{
		e.query(id, "https://attacker.example.net/", newVerifier()), e.query(id, loopback, "", "code_challenge", ""),
		e.query(id, loopback, newVerifier(), "scope", "nonsense"), e.query(id, loopback, newVerifier(), "response_type", "token"),
		{"client_id": {id}},
	} {
		stays("a bad request", b.open(bad), NotApproved)
	}
	if n := e.count(`SELECT attempts FROM oauth.client_requests WHERE client_id = $1 AND requested_by = $2`, id, alice); n != 6 {
		t.Errorf("%d attempts are noted", n)
	}
	if ev := e.audit.of(eventBlocked); len(ev) != 6 || ev[0].User != alice || ev[0].Decision != audit.Deny || ev[0].Reason != "not_approved" || e.detailOf(ev[0]).Client != id {
		t.Errorf("audit: %+v", ev)
	}

	e.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, status, scopes) VALUES ($1, 'metadata', 'Desktop', $2, 'blocked', '{mcp}')`, id, helper)
	if p := stays("blocked", b.open(e.query(id, loopback, newVerifier())), Refused); p.Client != "Desktop" || p.Noted {
		t.Errorf("%+v", p)
	}
	e.exec(`UPDATE oauth.clients SET status = 'approved'`)
	e.exec(`UPDATE iam.agents SET status = 'disabled' WHERE id = $1`, helper)
	stays("agent disabled", b.open(e.query(id, loopback, newVerifier())), AgentDisabled)
	if n := e.count(`SELECT attempts FROM oauth.client_requests`); n != 6 {
		t.Errorf("a known client was noted as a request: %d", n)
	}
	// The control: it is the approval that was missing.
	e.exec(`UPDATE iam.agents SET status = 'active'`)
	e.settle()
	if r := b.allow(e.query(id, loopback, newVerifier())); r.client.Get("code") == "" {
		t.Errorf("approved: %d %s", r.status, r.body)
	}
	// The same id at another authorization server is another client.
	e.exec(`UPDATE oauth.clients SET issuer = 'https://login.example.com'`)
	if r := b.open(e.query(id, loopback, newVerifier())); r.blocked == nil || r.blocked.Why != NotApproved {
		t.Errorf("a client of another server: %d %s", r.status, r.body)
	}
}

// Whoever can sign in can cause requests for clients, but not without end.
func TestClientRequestsAreBounded(t *testing.T) {
	e := setup(t)
	noted := func(who uuid.UUID, id string) bool {
		t.Helper()
		e.clock.add(3 * time.Second) // for the rate limit
		r := e.signIn(who).open(url.Values{"client_id": {id}})
		if r.blocked == nil {
			t.Fatalf("%s: %d %s", id, r.status, r.body)
		}
		return r.blocked.Noted
	}
	for i := range mostByEach {
		if !noted(alice, "https://app.example.com/"+string(rune('a'+i))) {
			t.Fatalf("number %d was not noted", i+1)
		}
	}
	if noted(alice, "https://app.example.com/one-more") || !noted(alice, "https://app.example.com/a") || !noted(bob, "https://app.example.com/bob") {
		t.Error("the limit for one person is not kept, stops known ones, or stops others")
	}
	e.exec(`INSERT INTO oauth.client_requests (client_id) SELECT 'https://filler.example.com/' || n FROM generate_series(1, $1) n`, mostNoted-mostByEach-1)
	if noted(bob, "https://app.example.com/too-many") || !noted(bob, "https://app.example.com/bob") {
		t.Error("the limit for everybody is not kept, or stops known ones")
	}
	for _, id := range []string{"", "a\nb", "\u202e", strings.Repeat("x", maxClientID+1), "\x00", "\xff"} {
		if r := e.signIn(bob).open(url.Values{"client_id": {id}}); r.status != http.StatusBadRequest || r.to != nil || r.blocked != nil {
			t.Errorf("client id %.20q: %d %s", id, r.status, r.body)
		}
	}
	if n := e.count(`SELECT count(*) FROM oauth.client_requests`); n != mostNoted {
		t.Errorf("%d rows", n)
	}
}

// What the page shows, and that nobody else can press its button.
func TestConsentPage(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	b := e.signIn(alice)
	v := newVerifier()
	r := b.open(e.query(id, loopback, v, "scope", "mcp files:read files:write"))
	c := r.consent
	if c == nil {
		t.Fatalf("%d %s", r.status, r.body)
	}
	for name, want := range map[string]string{
		"X-Frame-Options": "DENY", "Cache-Control": "no-store", "Referrer-Policy": "same-origin",
	} {
		if got := r.header.Get(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.HasSuffix(csp, "form-action 'self'") {
		t.Errorf("policy: %s", csp)
	}
	if c.Client != "Approved name" || c.ClientID != id || c.ClientHost != strings.TrimPrefix(e.docs.URL, "https://") || c.RedirectHost != "127.0.0.1:49152" || c.RedirectScheme != "" ||
		!c.Local || c.Agent != "Helper" || c.Person != "Alice" || c.Before || c.Action != consentPath || c.Stays != e.cfg.OAuth.RefreshMax ||
		!c.Expires.Equal(e.clock.now().Add(transactionLife)) ||
		!slices.Equal(c.Scopes, []Scope{{core.ScopeMCP, true}, {core.ScopeFilesRead, true}, {core.ScopeFilesWrite, true}}) {
		t.Errorf("%+v", *c)
	}
	// The browser's request was not repeated anywhere: what waits is on the server, without the id that the page has.
	if n := e.count(`SELECT count(*) FROM oauth.transactions WHERE position($1 in id_hash::text || query) > 0`, c.Transaction); n != 0 {
		t.Error("the id of the transaction is in the database")
	}

	stranger, second := e.signIn(bob), e.signIn(alice)
	for name, try := range map[string]func() reply{
		"without a session": func() reply { return (&browser{e: e, c: e.plainClient()}).decide(c, Allow) },
		"another person":    func() reply { return stranger.decide(c, Allow) },
		"another session":   func() reply { return second.decide(c, Allow) },
		"without the form token": func() reply {
			return b.send(http.MethodPost, e.base+consentPath, with(b.form(c, Allow), httpx.FormTokenField, ""))
		},
		"the form token of another": func() reply {
			return b.send(http.MethodPost, e.base+consentPath, with(b.form(c, Allow), httpx.FormTokenField, httpx.FormToken(second.cookie)))
		},
		"another transaction": func() reply {
			return b.send(http.MethodPost, e.base+consentPath, with(b.form(c, Allow), TransactionField, "guess"))
		},
		"no decision":                func() reply { return b.decide(c, "") },
		"something else as decision": func() reply { return b.decide(c, "yes") },
		"in the address": func() reply {
			return b.send(http.MethodPost, e.base+consentPath+"?"+b.form(c, Allow).Encode(), url.Values{})
		},
		"as a link": func() reply { return b.send(http.MethodGet, e.base+consentPath+"?"+b.form(c, Allow).Encode(), nil) },
	} {
		if r := try(); r.client != nil || r.status < 300 || r.status == http.StatusOK {
			t.Errorf("%s: %d %v %s", name, r.status, r.to, r.body)
		}
	}
	if n := e.count(`SELECT count(*) FROM oauth.consents`); n != 0 {
		t.Fatalf("%d consents", n)
	}
	// Nothing of this has used it up. It works once.
	// The answer is no redirect: the browser would apply the policy of the page to it, and to every redirect that the client adds.
	if r := b.decide(c, Allow); r.status != http.StatusOK || r.header.Get("Location") != "" || r.client.Get("code") == "" || r.client.Get("iss") != e.base || r.client.Get("state") != "state-1234567890" ||
		r.to.Host != "127.0.0.1:49152" || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", r.status, r.to, r.body)
	}
	if r := b.decide(c, Allow); r.status != http.StatusForbidden || r.to != nil {
		t.Errorf("the second time: %d %v", r.status, r.to)
	}
	// Ten minutes.
	c = b.open(e.query(id, loopback, v)).consent
	e.clock.add(transactionLife)
	b.p.SignedInAt = e.clock.now()
	if r := b.decide(c, Allow); r.status != http.StatusForbidden || r.to != nil {
		t.Errorf("after its time: %d %v", r.status, r.to)
	}

	var actions []string
	for _, ev := range e.audit.all() {
		actions = append(actions, ev.Action+" "+string(ev.Status))
		if ev.User != alice || ev.Token != b.p.CredentialID {
			t.Errorf("an event of somebody else: %+v", ev)
		}
	}
	if want := []string{eventShow + " ok", eventGive + " started", eventGive + " ok", eventShow + " ok"}; !slices.Equal(actions, want) {
		t.Errorf("audit: %q", actions)
	}
	if d := e.detailOf(e.audit.of(eventGive)[0]); d.Client != id || d.Name == "" || d.Redirect != "http://127.0.0.1:49152" || !slices.Equal(d.Scopes, []string{"mcp", "files:read", "files:write"}) {
		t.Errorf("%+v", d)
	}
}

func TestConsentRefused(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	b := e.signIn(alice)
	q := e.query(id, "https://app.example.com/callback", newVerifier())
	c := b.open(q).consent
	r := b.decide(c, Deny)
	if r.client.Get("error") != "access_denied" || r.client.Get("iss") != e.base || r.client.Get("state") == "" || r.client.Has("code") || r.status != http.StatusOK || r.header.Get("Location") != "" {
		t.Errorf("%d %v", r.status, r.to)
	}
	if r := b.decide(c, Allow); r.status != http.StatusForbidden || r.to != nil {
		t.Errorf("the page works after a refusal: %d %v", r.status, r.to)
	}
	if n := e.count(`SELECT count(*) FROM oauth.consents`) + e.count(`SELECT count(*) FROM oauth.grants`); n != 0 {
		t.Errorf("%d rows", n)
	}
	if ev := e.audit.of(eventDeny); len(ev) != 1 || ev[0].User != alice || ev[0].Agent != helper || e.detailOf(ev[0]).Client != id {
		t.Errorf("%+v", ev)
	}
	if c := b.open(q).consent; c == nil || c.Before || c.Local || c.RedirectHost != "app.example.com" {
		t.Errorf("asked again: %+v", c)
	}
}

// A browser without scripts sends the first button of the page as a wish to be asked once more, and only the second page decides.
func TestConsentIsAskedOnceMore(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	b := e.signIn(alice)
	c := b.open(e.query(id, "https://app.example.com/callback", newVerifier(), "scope", "mcp files:read")).consent
	again := func(c *Consent) url.Values {
		return with(with(b.form(c, ""), DecisionField, ""), httpx.AgainField, "1")
	}
	r := b.send(http.MethodPost, e.base+consentPath, again(c))
	if r.consent == nil || r.to != nil || r.consent.Transaction == c.Transaction || r.consent.Client != c.Client || !slices.Equal(r.consent.Scopes, c.Scopes) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if n := e.count(`SELECT count(*) FROM oauth.consents`); n != 0 {
		t.Errorf("the first button has allowed it: %d", n)
	}
	if r := b.send(http.MethodPost, e.base+consentPath, again(c)); r.status != http.StatusForbidden {
		t.Errorf("the first page works twice: %d", r.status)
	}
	if r = b.decide(r.consent, Allow); r.client.Get("code") == "" {
		t.Errorf("the second page: %d %s", r.status, r.body)
	}
}

// The person is asked again for what is new, and only for that.
func TestConsentIsRemembered(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	const redirect = "https://app.example.com/callback"
	b := e.signIn(alice)
	ask := func(b *browser, id, redirect string, scopes string) reply {
		t.Helper()
		return b.open(e.query(id, redirect, newVerifier(), "scope", scopes))
	}
	if r := b.decide(ask(b, id, redirect, "mcp files:read offline_access").consent, Allow); r.client.Get("code") == "" {
		t.Fatal(r.body)
	}
	for _, scopes := range []string{"mcp files:read offline_access", "mcp", "files:read"} {
		if r := ask(b, id, redirect, scopes); r.client.Get("code") == "" || r.client.Get("iss") != e.base {
			t.Errorf("%s: asked again: %d %s", scopes, r.status, r.body)
		}
	}
	if r := ask(e.signIn(bob), id, redirect, "mcp"); r.consent == nil || r.consent.Before {
		t.Errorf("somebody else was not asked: %d %s", r.status, r.body)
	}
	// Step-up: the page marks what is new, and afterwards both count.
	c := ask(b, id, redirect, "mcp files:read files:write").consent
	if c == nil || !c.Before || !slices.Equal(c.Scopes, []Scope{{core.ScopeMCP, false}, {core.ScopeFilesRead, false}, {core.ScopeFilesWrite, true}}) {
		t.Fatalf("%+v", c)
	}
	if ev := e.audit.of(eventShow); !slices.Equal(e.detailOf(ev[len(ev)-1]).New, []string{core.ScopeFilesWrite}) {
		t.Errorf("%s", ev[len(ev)-1].Detail)
	}
	c2 := ask(b, id, redirect, "mcp repo:read").consent // a second page, open at the same time
	b.decide(c, Allow)
	b.decide(c2, Allow)
	if r := ask(b, id, redirect, "mcp files:read files:write repo:read"); r.client.Get("code") == "" {
		t.Errorf("the scopes of two consents do not add up: %d %s", r.status, r.body)
	}
	// Any program on the computer can listen at a loopback address, so there the person decides each time.
	desktop := e.approve("/desktop.json")
	b.allow(e.query(desktop, loopback, newVerifier()))
	if c := ask(b, desktop, loopback, "mcp files:read").consent; c == nil || !c.Before || !c.Local || slices.ContainsFunc(c.Scopes, func(s Scope) bool { return s.New }) {
		t.Errorf("a program on the computer got a code without a question: %+v", c)
	}
	// Other redirect addresses can lead to somebody else: what was allowed before does not count.
	web := e.register(client{id: "web", redirects: []string{redirect}})
	b.allow(e.query(web, redirect, newVerifier(), "scope", "mcp files:read files:write"))
	e.exec(`UPDATE oauth.clients SET redirect_uris = redirect_uris || '{https://new.example.com/}' WHERE client_id = 'web'`)
	if c := ask(b, web, redirect, "mcp").consent; c == nil || c.Before || !c.Scopes[0].New {
		t.Errorf("new redirect addresses: %+v", c)
	} else {
		b.decide(c, Allow)
	}
	if c := ask(b, web, redirect, "mcp files:read").consent; c == nil || !slices.Equal(c.Scopes, []Scope{{core.ScopeMCP, false}, {core.ScopeFilesRead, true}}) {
		t.Errorf("after them: %+v", c)
	}
	// A consent that was withdrawn.
	e.exec(`DELETE FROM oauth.consents WHERE client_id = $1`, id)
	if r := ask(b, id, redirect, "mcp"); r.consent == nil || r.consent.Before {
		t.Errorf("after the consent was withdrawn: %d %s", r.status, r.body)
	}
}

// People allow a client to act as one agent. When the agent goes, the ids of its clients can come back for another one, which may do far more,
// and then everybody decides anew.
func TestConsentIsForOneAgent(t *testing.T) {
	const redirect = "https://app.example.com/callback"
	for name, leave := range map[string]string{
		"the agent was deleted":                `DELETE FROM iam.agents WHERE id = $1`,
		"only the client was":                  `DELETE FROM oauth.clients WHERE agent_id = $1`,
		"a replica of the version before":      `WITH x AS (UPDATE oauth.consents SET agent_id = NULL) DELETE FROM oauth.clients WHERE agent_id = $1`,
		"the client was linked to another one": `UPDATE oauth.clients SET agent_id = '0193b3a0-0000-7000-8000-0000000000f1' WHERE agent_id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			next := uuid.MustParse("0193b3a0-0000-7000-8000-0000000000f1")
			e.exec(`INSERT INTO iam.agents (id, slug, name) VALUES ($1, 'next', 'Next')`, next)
			id := e.approve("/web.json")
			b := e.signIn(alice)
			ask := func() reply { return b.open(e.query(id, redirect, newVerifier(), "scope", "mcp files:read")) }
			b.decide(ask().consent, Allow)
			if r := ask(); r.client.Get("code") == "" {
				t.Fatalf("asked twice: %d %s", r.status, r.body)
			}
			e.exec(leave, helper)
			e.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes) VALUES ($1, 'metadata', 'Approved name', $2, $3) ON CONFLICT DO NOTHING`, id, next, everything)
			e.settle()
			r := ask()
			if c := r.consent; c == nil || r.client.Has("code") || c.Before || !c.Scopes[0].New {
				t.Fatalf("a code for another agent without a question: %d %v %+v", r.status, r.to, c)
			}
			if r = b.decide(r.consent, Allow); r.client.Get("code") == "" {
				t.Errorf("%d %s", r.status, r.body)
			}
			if r = ask(); r.client.Get("code") == "" {
				t.Errorf("asked again about the same agent: %d %s", r.status, r.body)
			}
		})
	}
}

// The page says whether the client stays connected. Whoever has allowed it for a short time only is asked again when an administrator lets it stay.
func TestLastingConnection(t *testing.T) {
	const redirect = "https://app.example.com/callback"
	for kind, prepare := range map[string]func(e *env) string{
		"document":   func(e *env) string { return e.approve("/web.json", "mcp", "files:read") },
		"registered": func(e *env) string { return e.register(client{id: "web", scopes: []string{"mcp", "files:read"}}) },
	} {
		t.Run(kind, func(t *testing.T) {
			e := setup(t)
			id := prepare(e)
			b := e.signIn(alice)
			lets := func(scopes string) {
				t.Helper()
				e.exec(`UPDATE oauth.clients SET scopes = $1::text[]`, scopes)
				e.settle()
			}
			// Many clients never name offline_access.
			ask := func() (string, reply) {
				t.Helper()
				v := newVerifier()
				return v, b.open(e.query(id, redirect, v, "scope", "mcp files:read"))
			}
			redeem := func(v string, r reply) tokens {
				t.Helper()
				tok := e.token(e.codeForm(id, redirect, v, r.client.Get("code")))
				if tok.status != http.StatusOK {
					t.Fatalf("%d %s: %+v", r.status, r.body, tok)
				}
				return tok
			}
			v, r := ask()
			if r.consent == nil || r.consent.Stays != 0 || r.consent.StaysNew {
				t.Fatalf("%+v", r.consent)
			}
			open := r.consent // answered after the administrator's change
			v2, r := ask()
			if tok := redeem(v2, b.decide(r.consent, Allow)); tok.Refresh != "" {
				t.Errorf("more than the page has said: %+v", tok)
			}
			if v2, r = ask(); redeem(v2, r).Refresh != "" { // no question, and no refresh token
				t.Error("a refresh token without offline_access")
			}

			lets("{mcp,files:read,offline_access}")
			if tok := redeem(v, b.decide(open, Allow)); tok.Refresh != "" {
				t.Errorf("the page said nothing of a lasting connection: %+v", tok)
			}
			v, r = ask()
			if c := r.consent; c == nil || r.client.Has("code") || !c.Before || c.Stays != e.cfg.OAuth.RefreshMax || !c.StaysNew || slices.ContainsFunc(c.Scopes, func(s Scope) bool { return s.New }) {
				t.Fatalf("not asked about the lasting connection: %d %v %+v", r.status, r.to, c)
			}
			shown := e.audit.of(eventShow)
			if d := e.detailOf(shown[len(shown)-1]); !d.Stays || !slices.Equal(d.New, []string{core.ScopeOffline}) {
				t.Errorf("%+v", d)
			}
			tok := redeem(v, b.decide(r.consent, Allow))
			if tok.Refresh == "" {
				t.Errorf("%+v", tok)
			}
			given := e.audit.of(eventGive)
			if d := e.detailOf(given[len(given)-1]); !d.Stays {
				t.Errorf("%+v", d)
			}
			if v, r = ask(); redeem(v, r).Refresh == "" {
				t.Error("asked for the second time, or no refresh token")
			}
			// More rights: the lasting connection is not new on that page.
			if c := b.open(e.query(id, redirect, newVerifier(), "scope", "mcp files:read files:write")).consent; c != nil {
				t.Errorf("a scope that the client may not have: %+v", c)
			}
			lets("{mcp,files:read,files:write,offline_access}")
			if c := b.open(e.query(id, redirect, newVerifier(), "scope", "mcp files:write")).consent; c == nil || c.StaysNew || c.Stays == 0 {
				t.Errorf("%+v", c)
			}
			// Without it for a while, and agreed to anew in that time: the last page counts.
			lets("{mcp,files:read,files:write}")
			v, r = ask()
			redeem(v, r)
			b.decide(b.open(e.query(id, redirect, newVerifier(), "scope", "mcp files:write")).consent, Allow)
			lets("{mcp,files:read,files:write,offline_access}")
			if _, r = ask(); r.consent == nil || !r.consent.StaysNew {
				t.Errorf("%d %v %s", r.status, r.to, r.body)
			}
		})
	}
	// On a computer the page comes each time. It marks the lasting connection once.
	e := setup(t)
	id := e.approve("/desktop.json")
	b := e.signIn(alice)
	first := b.open(e.query(id, loopback, newVerifier())).consent
	b.decide(first, Allow)
	if c := b.open(e.query(id, loopback, newVerifier())).consent; !first.StaysNew || c == nil || c.StaysNew || c.Stays == 0 {
		t.Errorf("%+v, then %+v", first, c)
	}
}

// https proves who gets the code only when a name on the internet belongs to somebody. A program on the computer can listen at https://localhost.
func TestProven(t *testing.T) {
	for address, want := range map[string]bool{
		"https://app.example.com/callback":      true,
		"https://app.example.com:8443/callback": true,
		"https://192.0.2.1/callback":            true,
		"https://[2001:db8::1]/callback":        true,
		"https://localhost.example.com/":        true,
		"https://notlocalhost/":                 true,
		"https://localhost/callback":            false,
		"https://localhost:8443/callback":       false,
		"https://LOCALHOST/callback":            false,
		"https://localhost./callback":           false,
		"https://app.localhost/callback":        false,
		"https://127.0.0.1/callback":            false,
		"https://127.8.9.10/callback":           false,
		"https://[::1]/callback":                false,
		"https://[::ffff:127.0.0.1]/callback":   false,
		"https://0.0.0.0/callback":              false,
		"https://[::]/callback":                 false,
		"https:///callback":                     false,
		"http://localhost/callback":             false,
		"http://127.0.0.1:3000/callback":        false,
		"com.example.app:/callback":             false,
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if proven(u) != want {
			t.Errorf("%s: %v", address, !want)
		}
	}
	e := setup(t)
	b := e.signIn(alice)
	for _, address := range []string{"https://localhost:8443/callback", "https://app.localhost/callback", "https://127.0.0.1/callback"} {
		id := e.register(client{id: rndName(), redirects: []string{address}})
		if r := b.allow(e.query(id, address, newVerifier())); r.client.Get("code") == "" {
			t.Fatalf("%s: %d %s", address, r.status, r.body)
		}
		if r := b.open(e.query(id, address, newVerifier())); r.consent == nil || !r.consent.Local || !r.consent.Before || r.to != nil {
			t.Errorf("%s: a program on the computer got a code without a question: %d %v %+v", address, r.status, r.to, r.consent)
		}
	}
}

// Between the page and the button things can change.
func TestChangesWhileThePageIsOpen(t *testing.T) {
	const redirect = "https://app.example.com/callback"
	for _, c := range []struct {
		name, change string
		args         []any
		status       int
		blocked      bool
	}{
		{"blocked", `UPDATE oauth.clients SET status = 'blocked'`, nil, http.StatusForbidden, true},
		{"deleted", `DELETE FROM oauth.clients`, nil, http.StatusForbidden, true},
		{"another agent", `UPDATE oauth.clients SET agent_id = $1`, []any{other}, http.StatusConflict, false},
		{"agent disabled", `UPDATE iam.agents SET status = 'disabled'`, nil, http.StatusForbidden, true},
		{"nothing that was shown is left", `UPDATE oauth.clients SET scopes = '{repo:read}'`, nil, http.StatusConflict, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			id := e.approve("/web.json")
			b := e.signIn(alice)
			p := b.open(e.query(id, redirect, newVerifier(), "scope", "mcp files:read repo:read")).consent
			if c.name == "nothing that was shown is left" { // the page was about something else
				e.exec(`UPDATE oauth.transactions SET query = replace(query, '"repo:read"]', '"code:read"]')`)
			}
			e.exec(c.change, c.args...)
			e.settle()
			if r := b.decide(p, Allow); r.to != nil || r.status != c.status || (r.blocked != nil) != c.blocked {
				t.Errorf("%d %v %s", r.status, r.to, r.body)
			}
			if n := e.count(`SELECT count(*) FROM oauth.consents`) + e.count(`SELECT count(*) FROM oauth.codes`); n != 0 {
				t.Errorf("%d rows", n)
			}
		})
	}
	t.Run("fewer scopes", func(t *testing.T) {
		e := setup(t)
		id := e.approve("/web.json")
		b := e.signIn(alice)
		v := newVerifier()
		p := b.open(e.query(id, redirect, v, "scope", "mcp files:read files:write")).consent
		e.exec(`UPDATE oauth.clients SET scopes = '{mcp,files:read,code:run}'`)
		e.settle()
		r := b.decide(p, Allow)
		if tok := e.token(e.codeForm(id, redirect, v, r.client.Get("code"))); tok.Scope != "mcp files:read" {
			t.Errorf("%+v", tok)
		}
	})
	t.Run("more scopes", func(t *testing.T) { // the person has not read about them
		e := setup(t)
		id := e.approve("/web.json", "mcp", "files:read")
		b := e.signIn(alice)
		v := newVerifier()
		p := b.open(e.query(id, redirect, v, "scope", "mcp files:read files:write")).consent
		e.exec(`UPDATE oauth.clients SET scopes = $1`, everything)
		e.settle()
		r := b.decide(p, Allow)
		if tok := e.token(e.codeForm(id, redirect, v, r.client.Get("code"))); tok.Scope != "mcp files:read" {
			t.Errorf("%+v", tok)
		}
	})
}

// Everything wrong at the authorization endpoint, with a client that is approved. sent says that the answer went to the client.
func TestAuthorizeRefusals(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	good := e.query(id, loopback, newVerifier())
	twice := func(name, value string) url.Values {
		v := maps.Clone(good)
		v[name] = append(slices.Clone(v[name]), value)
		return v
	}
	for _, c := range []struct {
		name, want string
		sent       bool
		v          url.Values
	}{
		{"no resource", "invalid_target", true, with(good, "resource", "")},
		{"another resource", "invalid_target", true, with(good, "resource", "https://other.example.com/mcp")},
		{"resource with a slash at the end", "invalid_target", true, with(good, "resource", e.resource+"/")},
		{"resource without the path", "invalid_target", true, with(good, "resource", e.base)},
		{"two resources", "invalid_target", true, twice("resource", "https://other.example.com/mcp")},
		{"no PKCE", "invalid_request", true, with(good, "code_challenge", "", "code_challenge_method", "")},
		{"plain PKCE", "invalid_request", true, with(good, "code_challenge_method", "plain")},
		{"PKCE without a method, which means plain", "invalid_request", true, with(good, "code_challenge_method", "")},
		{"PKCE challenge too short", "invalid_request", true, with(good, "code_challenge", "abc")},
		{"unknown scope", "invalid_scope", true, with(good, "scope", "mcp nonsense")},
		{"scope admin", "invalid_scope", true, with(good, "scope", "mcp admin")},
		{"scope in capitals", "invalid_scope", true, with(good, "scope", "MCP")},
		{"implicit grant", "unsupported_response_type", true, with(good, "response_type", "token")},
		{"hybrid flow", "unsupported_response_type", true, with(good, "response_type", "code token")},
		{"ID token", "unsupported_response_type", true, with(good, "response_type", "code id_token")},
		{"answer in the fragment", "", false, with(good, "response_mode", "fragment")},
		{"answer as a form", "", false, with(good, "response_mode", "form_post")},
		{"another path", "", false, with(good, "redirect_uri", "http://127.0.0.1:49152/other")},
		{"longer path", "", false, with(good, "redirect_uri", loopback+"/x")},
		{"query added", "", false, with(good, "redirect_uri", loopback+"?a=b")},
		{"fragment added", "", false, with(good, "redirect_uri", loopback+"#a")},
		{"another loopback address", "", false, with(good, "redirect_uri", "http://127.0.0.2:49152/callback")},
		{"https on loopback", "", false, with(good, "redirect_uri", "https://127.0.0.1:49152/callback")},
		{"user info", "", false, with(good, "redirect_uri", "http://127.0.0.1:80@attacker.example.net/callback")},
		{"another host", "", false, with(good, "redirect_uri", "https://attacker.example.net/callback")},
		{"looks like localhost", "", false, with(good, "redirect_uri", "http://localhost.attacker.example.net/callback")},
		{"script", "", false, with(good, "redirect_uri", "javascript:alert(1)")},
		{"no redirect", "", false, with(good, "redirect_uri", "")},
		{"two redirects", "", false, twice("redirect_uri", "https://attacker.example.net/")},
		{"two client ids", "", false, twice("client_id", "https://attacker.example.net/c")},
		{"two states", "", false, twice("state", "another-state")},
		{"two scopes", "", false, twice("scope", "mcp")},
		{"state that can be guessed", "invalid_request", true, with(good, "state", "short")},
		{"a zero byte", "", false, with(good, "state", "12345678\x00")},
		{"not UTF-8", "", false, with(good, "state", "12345678\xff")},
		{"very long", "", false, with(good, "state", strings.Repeat("s", maxQuery))},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.clock.add(3 * time.Second) // for the rate limit
			b := e.signIn(alice)
			r := b.open(c.v)
			if r.consent != nil || r.client.Has("code") {
				t.Fatalf("accepted: %d %v %s", r.status, r.to, r.body)
			}
			if (r.client != nil) != c.sent || c.sent && r.client.Get("error") != c.want {
				t.Errorf("%d %v %s", r.status, r.to, r.body)
			}
			switch {
			case c.sent:
				if r.client.Get("iss") != e.base || r.client.Get("state") == "" || !strings.HasPrefix(r.to.String(), loopback) {
					t.Errorf("sent to %v", r.to)
				}
			case r.status != http.StatusBadRequest || r.message == "":
				t.Errorf("%d %s", r.status, r.body)
			case strings.Contains(r.body, "attacker") || strings.Contains(r.body, "alert"):
				t.Errorf("the page repeats what a link says: %s", r.body)
			}
			if r.header.Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control: %q", r.header.Get("Cache-Control"))
			}
		})
	}
	// Without a state a client relies on PKCE, which OAuth 2.1 allows.
	if r := e.signIn(alice).allow(with(good, "state", "")); r.client.Get("code") == "" || r.client.Has("state") {
		t.Errorf("without a state: %d %v", r.status, r.to)
	}
	if ev := e.audit.of(eventRefuse); len(ev) < 15 || ev[0].User != alice || ev[0].Reason != "invalid_target" || e.detailOf(ev[0]).Client != id {
		t.Errorf("%d events, %+v", len(ev), ev[0])
	}
}

// Request objects are a second way to send the same parameters. They are refused before anything reads them.
func TestRequestObjects(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	b := e.signIn(alice)
	good := e.query(id, loopback, newVerifier())
	for name, v := range map[string]url.Values{
		"unsigned":             with(good, "request", "eyJhbGciOiJub25lIn0.e30."),
		"empty":                func() url.Values { v := maps.Clone(good); v["request"] = []string{""}; return v }(),
		"by address":           with(good, "request_uri", e.docs.URL+"/request.jwt"),
		"pushed":               with(good, "request_uri", "urn:ietf:params:oauth:request_uri:abc"),
		"only the object":      {"client_id": {id}, "request": {"eyJhbGciOiJub25lIn0.e30."}},
		"of an unknown client": {"client_id": {"nobody"}, "request_uri": {e.docs.URL + "/request.jwt"}},
	} {
		if r := b.open(v); r.status != http.StatusBadRequest || r.to != nil || r.consent != nil || r.blocked != nil {
			t.Errorf("%s: %d %v %s", name, r.status, r.to, r.body)
		}
	}
	if n := e.fetched.Load(); n != 0 {
		t.Errorf("%d requests to the host of the client", n)
	}
}

// Our address must not lead a visitor who has not signed in to an address of somebody's choice, not even with an error.
func TestRedirectBeforeSignIn(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	anybody := &browser{e: e, c: e.plainClient()}
	for name, q := range map[string]url.Values{
		"good":          e.query(id, "https://app.example.com/callback", newVerifier()),
		"invalid scope": e.query(id, "https://app.example.com/callback", newVerifier(), "scope", "nonsense"),
		"no approval":   e.query(e.docs.URL+"/desktop.json", loopback, newVerifier()),
	} {
		if r := anybody.open(q); r.status != http.StatusSeeOther || r.client != nil || r.to.Path != "/auth/login" {
			t.Errorf("%s: %d %v", name, r.status, r.to)
		}
	}
	if n := e.fetched.Load(); n != 0 || e.count(`SELECT count(*) FROM oauth.client_requests`) != 0 || len(e.audit.all()) != 0 {
		t.Errorf("a visitor caused %d requests, a row or an event", n)
	}
	// The handlers do not rely on the route table alone.
	for name, p := range map[string]*core.Principal{
		"nobody":              nil,
		"an API token":        {UserID: alice, Credential: core.APIToken, SignedInAt: e.clock.now()},
		"an access token":     {UserID: alice, AgentID: helper, Credential: core.AccessToken, SignedInAt: e.clock.now()},
		"a session of nobody": {Credential: core.Session, SignedInAt: e.clock.now()},
	} {
		e.mu.Lock()
		e.sessions["x"] = p
		e.mu.Unlock()
		for path, h := range map[string]http.HandlerFunc{authorizePath: e.as.authorize, consentPath: e.as.consent} {
			w := newRecorder()
			r, _ := http.NewRequestWithContext(core.WithPrincipal(t.Context(), p), http.MethodGet, e.base+path+"?"+e.query(id, "https://app.example.com/callback", newVerifier()).Encode(), nil)
			h(w, r)
			if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
				t.Errorf("%s at %s: %d", name, path, w.Code)
			}
		}
	}
}

// RFC 8252, section 7.3: only the port of a loopback address may differ.
func TestLoopbackPorts(t *testing.T) {
	e := setup(t)
	for _, d := range []string{"/desktop.json", "/example.json", "/editor.json", "/web.json"} {
		e.approve(d)
	}
	e.register(client{id: "program", redirects: []string{"http://127.0.0.1/callback", "http://[::1]:8000/callback", "com.example.app:/callback"}})
	for _, c := range []struct {
		client, redirect string
		ok               bool
	}{
		{"/desktop.json", "http://127.0.0.1:1234/callback", true},
		{"/desktop.json", "http://127.0.0.1/callback", true},
		{"/desktop.json", "http://localhost:1234/callback", true},
		{"/desktop.json", "http://[::1]:1234/callback", false}, // not in the document
		{"/desktop.json", "http://LOCALHOST:1234/callback", false},
		{"/desktop.json", "http://localhost.:1234/callback", false},
		{"/desktop.json", "http://127.1:1234/callback", false},
		{"/desktop.json", "http://2130706433:1234/callback", false},
		{"/desktop.json", "http://[::ffff:127.0.0.1]:1234/callback", false},
		{"/desktop.json", "http://127.0.0.1:1234/callback/", false},
		{"/desktop.json", "http://127.0.0.1:1234//callback", false},
		{"/desktop.json", "http://127.0.0.1:1234/x/../callback", false},
		{"/desktop.json", "http://user@127.0.0.1:1234/callback", false},
		{"/desktop.json", "http://127.0.0.1:1234\\@attacker.example.net/callback", false},
		{"/example.json", "http://127.0.0.1:3000/callback", true},
		{"/example.json", "http://127.0.0.1:55555/callback", true},
		{"/example.json", "http://localhost:55555/callback", true},
		{"/editor.json", "http://127.0.0.1:40000/", true},
		{"/editor.json", "https://editor.example.com/redirect", true},
		{"/editor.json", "https://editor.example.com:8443/redirect", false},
		{"/editor.json", "https://editor.example.com/redirect?url=https://attacker.example.net", false},
		{"/web.json", "https://app.example.com/callback", true},
		{"/web.json", "https://app.example.com:444/callback", false},
		{"/web.json", "https://APP.example.com/callback", false},
		{"/web.json", "https://app.example.com/callback/", false},
		{"/web.json", "https://sub.app.example.com/callback", false},
		{"program", "http://127.0.0.1:9/callback", true},
		{"program", "http://[::1]:9/callback", true},
		{"program", "com.example.app:/callback", true},
		{"program", "com.example.app:/other", false},
		{"program", "com.example.other:/callback", false},
	} {
		e.clock.add(3 * time.Second)
		id := c.client
		if id[0] == '/' {
			id = e.docs.URL + id
		}
		r := e.signIn(alice).open(e.query(id, c.redirect, newVerifier()))
		if (r.consent != nil) != c.ok || r.to != nil {
			t.Errorf("%s %s: %d %v %s", c.client, c.redirect, r.status, r.to, r.body)
		}
	}
	r := e.signIn(alice).open(e.query("program", "com.example.app:/callback", newVerifier()))
	if c := r.consent; c == nil || !c.Local || c.RedirectHost != "" || c.RedirectScheme != "com.example.app" || c.ClientHost != "" ||
		!strings.HasSuffix(r.header.Get("Content-Security-Policy"), "form-action 'self'") {
		t.Errorf("%+v %s", r.consent, r.header.Get("Content-Security-Policy"))
	}
}

// A token has what was asked for, cut by the client's maximum and by what person and agent can use together.
func TestScopes(t *testing.T) {
	e := setup(t)
	all := strings.Join(everything, " ")
	for _, c := range []struct {
		name  string
		who   uuid.UUID
		max   []string // of the client
		asked string
		want  string
	}{
		// Alice can use everything but code:read, which no tool needs, and api:call. The agent cannot use code:run.
		{"all", alice, everything, all, "mcp files:read files:write repo:read offline_access"},
		{"all, for somebody who can use less", bob, everything, all, "mcp files:read offline_access"},
		{"the client may less", alice, []string{"mcp", "files:write", "code:run"}, all, "mcp files:write"},
		{"asked for less", alice, everything, "files:read", "files:read"},
		{"asked for nothing", alice, everything, "", "mcp"},
		{"asked for nothing but to stay", alice, everything, "offline_access", "mcp offline_access"},
		{"each once, in our order", alice, everything, "files:read mcp files:read", "mcp files:read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := e.register(client{id: rndName(), scopes: c.max})
			v := newVerifier()
			r := e.signIn(c.who).open(e.query(id, loopback, v, "scope", c.asked))
			if r.consent == nil {
				t.Fatalf("%d %v %s", r.status, r.to, r.body)
			}
			var shown []string
			for _, s := range r.consent.Scopes {
				shown = append(shown, s.Name)
			}
			if want := rights(strings.Fields(c.want)); !slices.Equal(shown, want) {
				t.Errorf("the page shows %q", shown)
			}
			_, _, tok := e.login(e.signIn(c.who), id, loopback, "scope", c.asked)
			if tok.Scope != c.want {
				t.Errorf("the client heard %q", tok.Scope)
			}
			if p := e.who(tok.Access); p == nil || !slices.Equal(p.Scopes, slices.Sorted(slices.Values(shown))) {
				t.Errorf("the token gives %+v", p)
			}
			if d := e.count(`SELECT count(*) FROM oauth.consents WHERE client_id = $1 AND 'offline_access' = ANY (scopes)`, id); d != 0 {
				t.Error("the consent has offline_access")
			}
		})
	}
	// Nothing is left: the client hears so.
	id := e.register(client{id: "narrow", scopes: []string{"code:run", "offline_access"}})
	if r := e.signIn(alice).open(e.query(id, "https://app.example.com/callback", newVerifier(), "scope", "code:run offline_access")); r.client.Get("error") != "invalid_scope" {
		t.Errorf("%d %v %s", r.status, r.to, r.body)
	}
}

func rndName() string { return "c" + strings.ReplaceAll(uuid.New().String(), "-", "") }

// A code makes a right that lasts, so it needs a recent sign-in.
func TestFreshSignIn(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	const redirect = "https://app.example.com/callback"
	b := e.signIn(alice)
	q := e.query(id, redirect, newVerifier())
	if b.open(q).consent == nil {
		t.Fatal("no page")
	}
	again := func(what string, r reply) {
		t.Helper()
		if r.status != http.StatusSeeOther || r.client != nil || r.to.Path != "/auth/login" || r.to.Query().Get("again") != "1" || !strings.HasPrefix(r.to.Query().Get("return"), authorizePath) {
			t.Errorf("%s: %d %v %s", what, r.status, r.to, r.body)
		}
	}
	e.clock.add(e.cfg.Auth.FreshSignIn - tooLate)
	if r := b.open(q); r.consent == nil {
		t.Errorf("just in time: %d %v", r.status, r.to)
	}
	e.clock.add(time.Second)
	again("too little time is left", b.open(q))
	if u := b.open(q).to; u.Query().Get("return") != authorizePath+"?"+q.Encode() {
		t.Errorf("it leads back to %s", u.Query().Get("return"))
	}
	b2 := e.signIn(alice)
	c := b2.open(q).consent
	b2.p.SignedInAt = e.clock.now().Add(-e.cfg.Auth.FreshSignIn - time.Second)
	// The browser would not follow a redirect to the provider from this form, see httpx.AllowFormTarget.
	if r := b2.decide(c, Allow); r.status != http.StatusUnauthorized || r.to != nil || !strings.Contains(r.message, "too long ago") {
		t.Errorf("the button: %d %v %q", r.status, r.to, r.message)
	}
	// A refusal gives nothing away.
	if r := b2.decide(c, Deny); r.client.Get("error") != "access_denied" {
		t.Errorf("refused: %d %v", r.status, r.to)
	}
	// Also when nobody would be asked.
	if r := e.signIn(alice).allow(q); r.client.Get("code") == "" {
		t.Fatal(r.body)
	}
	again("remembered", b2.open(q))
	if n := e.count(`SELECT count(*) FROM oauth.codes`); n != 1 {
		t.Errorf("%d codes", n)
	}
}

func TestAuthorizeLimits(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	b := e.signIn(alice)
	q := e.query(id, "https://app.example.com/callback", newVerifier())
	var limited reply
	for range perPerson + 1 {
		if limited = b.open(q); limited.status == http.StatusTooManyRequests {
			break
		}
	}
	if limited.status != http.StatusTooManyRequests || limited.header.Get("Retry-After") == "" || limited.message == "" {
		t.Errorf("%d %v %s", limited.status, limited.header, limited.body)
	}
	if r := e.signIn(bob).open(q); r.consent == nil {
		t.Errorf("somebody else: %d %s", r.status, r.body)
	}
	if e.counted("authorize", "limited") == 0 || e.counted("authorize", "page") == 0 {
		t.Error("not counted")
	}
	// HEAD is not a way to get a code.
	if r := e.signIn(bob).send(http.MethodHead, e.base+authorizePath+"?"+q.Encode(), nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("HEAD: %d %v", r.status, r.to)
	}
}

// When a part of us is down, the person sees a page, and nothing is allowed.
func TestAuthorizeWhenThingsFail(t *testing.T) {
	e := setup(t)
	id := e.approve("/web.json")
	b := e.signIn(alice)
	q := e.query(id, "https://app.example.com/callback", newVerifier())
	c := b.open(q).consent

	e.audit.setFail(audit.ErrUnconfirmed)
	if r := b.decide(c, Allow); r.status != http.StatusServiceUnavailable || r.to != nil || r.header.Get("Retry-After") == "" {
		t.Errorf("without the audit log: %d %v %s", r.status, r.to, r.body)
	}
	e.audit.setFail(nil)
	if n := e.count(`SELECT count(*) FROM oauth.consents`); n != 0 {
		t.Error("a consent without a line in the audit log")
	}
	e.holder.down.Store(true)
	if r := b.open(q); r.status != http.StatusServiceUnavailable || r.to != nil {
		t.Errorf("without the policy: %d %v %s", r.status, r.to, r.body)
	}
	e.holder.down.Store(false)
	e.keys.change(func() { e.keys.fail = http.ErrServerClosed })
	if r := b.allow(q); r.client.Has("code") || r.client.Get("error") != "server_error" {
		t.Errorf("without keys: %d %v %s", r.status, r.to, r.body)
	}
	e.keys.change(func() { e.keys.fail = nil })
	e.owner(`ALTER TABLE oauth.clients RENAME TO gone`)
	if r := b.open(q); r.status != http.StatusInternalServerError || r.to != nil || strings.Contains(r.body, "gone") || strings.Contains(r.body, "relation") {
		t.Errorf("without the table: %d %v %s", r.status, r.to, r.body)
	}
}

// A client that registered itself shows its own name, marked as such.
func TestBlockedSelfRegistered(t *testing.T) {
	e := setup(t)
	id, err := grants.Registration{Name: "Some program", RedirectURIs: []string{loopback}, Refresh: true}.ClientID()
	if err != nil {
		t.Fatal(err)
	}
	r := e.signIn(alice).open(e.query(id, loopback, newVerifier()))
	if b := r.blocked; b == nil || b.Client != "Some program" || !b.SelfNamed || !slices.Equal(b.Redirects, []string{"http://127.0.0.1/callback"}) || b.ClientHost != "" || !b.Noted {
		t.Errorf("%d %+v", r.status, r.blocked)
	}
}

func FuzzReadQuery(f *testing.F) {
	for _, s := range []string{"client_id=a&state=b", "a=1&a=2", "resource=a&resource=b", "a=%00", "a=%ff", "a;b", "%zz", strings.Repeat("a=b&", 3000)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := readQuery(raw)
		if err != nil {
			return
		}
		// What is accepted is the same after it was stored and read, which is what the consent page does.
		b, err := json.Marshal(pending{Query: q.Encode()})
		if err != nil {
			t.Fatal(err)
		}
		var p pending
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		again, err := url.ParseQuery(p.Query)
		if err != nil || !maps.EqualFunc(q, again, slices.Equal) {
			t.Errorf("%q became %q (%v)", q, again, err)
		}
		for name, all := range q {
			if len(all) > 1 && name != "resource" || strings.ContainsRune(name+strings.Join(all, ""), 0) {
				t.Errorf("%q accepted", raw)
			}
		}
	})
}
