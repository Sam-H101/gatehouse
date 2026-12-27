package oauthas

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/oauthas/grants"
)

func claims(token string) (header, body map[string]any) {
	parts := strings.Split(token+"..", ".")
	for i, into := range []*map[string]any{&header, &body} {
		b, _ := base64.RawURLEncoding.DecodeString(parts[i])
		_ = json.Unmarshal(b, into)
	}
	return header, body
}

// The good way, checked with the verifier that the MCP endpoint uses.
func TestTokens(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	_, _, first := e.login(e.signIn(alice), id, loopback)
	if first.Type != "bearer" && first.Type != "Bearer" || first.Scope != "mcp files:read offline_access" || first.Expires != 600 || first.Refresh == "" ||
		first.header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(first.header.Get("Content-Type"), "application/json") {
		t.Errorf("%+v", first)
	}
	h, c := claims(first.Access)
	if h["alg"] != "ES256" || h["typ"] != "at+jwt" || h["kid"] != "k1" || c["iss"] != e.base || c["sub"] != alice.String() || c["client_id"] != id || c["gid"] == "" || c["jti"] == "" {
		t.Errorf("%v %v", h, c)
	}
	p := e.who(first.Access)
	if p == nil || p.UserID != alice || p.AgentID != helper || p.ClientID != id || p.GrantID != c["gid"] || p.Credential != core.AccessToken || !p.ExpiresAt.Equal(e.clock.now().Add(10*time.Minute)) {
		t.Fatalf("%+v", p)
	}
	// Refreshing gives a new pair of the same grant.
	e.clock.add(9 * time.Minute)
	second := e.token(refreshForm(id, first.Refresh))
	if second.status != http.StatusOK || second.Refresh == "" || second.Refresh == first.Refresh || second.Access == first.Access || second.Scope != first.Scope {
		t.Fatalf("%+v", second)
	}
	if q := e.who(second.Access); q == nil || q.GrantID != p.GrantID || e.who(first.Access) == nil {
		t.Errorf("%+v", q)
	}
	e.clock.add(time.Minute + 6*time.Second)
	if e.who(first.Access) != nil || e.who(second.Access) == nil {
		t.Error("an access token lives too long or too short")
	}
	// A new one for the same person is another grant.
	if _, _, third := e.login(e.signIn(alice), id, loopback); e.who(third.Access).GrantID == p.GrantID {
		t.Error("two sign-ins share a grant")
	}

	create := e.audit.of(eventCreate)
	if len(create) != 4 || create[0].Status != audit.Started || create[1].Status != audit.OK || !create[1].Concludes || create[0].User != alice || create[0].Agent != helper ||
		e.detailOf(create[0]).Grant != p.GrantID || create[0].SourceIP.String() != "127.0.0.1" {
		t.Errorf("%+v", create)
	}
	for _, ev := range create {
		if e.detailOf(ev).Name == "" {
			t.Error("the log does not say how the client is called")
		}
		if got := e.detailOf(ev).Scopes; !slices.Equal(got, []string{"mcp", "files:read", "offline_access"}) {
			t.Errorf("the log says that the client got %q", got)
		}
	}
	// The first refresh came on the day of the sign-in, which is in the log already.
	refreshed := func() int { return len(e.audit.of(eventRefresh)) }
	before := refreshed()
	e.clock.add(24 * time.Hour)
	for range 3 {
		if second = e.token(refreshForm(id, second.Refresh)); second.status != http.StatusOK {
			t.Fatalf("%+v", second)
		}
	}
	if n := refreshed() - before; n != 1 {
		t.Errorf("%d events for three refreshes on another day", n)
	}
	if e.counted("token", "ok") != 6 {
		t.Errorf("%v good answers counted", e.counted("token", "ok"))
	}
}

// RFC 9700, section 4.2.4: a code works once, and the second use ends what the first one gave.
func TestCodeReplayRevokes(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	code, verifier, tok := e.login(e.signIn(alice), id, loopback)
	grant := e.who(tok.Access).GrantID
	if r := e.token(e.codeForm(id, loopback, verifier, code)); r.status != http.StatusBadRequest || r.Error != "invalid_grant" {
		t.Errorf("%+v", r)
	}
	if e.who(tok.Access) != nil {
		t.Error("the access token works after the replay")
	}
	if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" {
		t.Errorf("the refresh token works after the replay: %+v", r)
	}
	ev := e.audit.of(eventReuse)
	if len(ev) != 1 || ev[0].User != alice || e.detailOf(ev[0]).Grant != grant || e.detailOf(ev[0]).Client != id {
		t.Errorf("%+v", ev)
	}
}

// RFC 9700, section 4.14.2: whoever uses an old refresh token ends all of them.
func TestRefreshReuseRevokesFamily(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	_, _, first := e.login(e.signIn(alice), id, loopback)
	_, _, unrelated := e.login(e.signIn(alice), id, loopback)
	second := e.token(refreshForm(id, first.Refresh))
	third := e.token(refreshForm(id, second.Refresh))
	if e.who(third.Access) == nil {
		t.Fatalf("%+v", third)
	}
	if r := e.token(refreshForm(id, first.Refresh)); r.status != http.StatusBadRequest || r.Error != "invalid_grant" {
		t.Errorf("%+v", r)
	}
	if e.who(third.Access) != nil || e.who(second.Access) != nil || e.who(first.Access) != nil {
		t.Error("an access token of the grant works")
	}
	if r := e.token(refreshForm(id, third.Refresh)); r.Error != "invalid_grant" {
		t.Errorf("the newest refresh token works: %+v", r)
	}
	if e.who(unrelated.Access) == nil || e.token(refreshForm(id, unrelated.Refresh)).status != http.StatusOK {
		t.Error("another grant of the same person ended as well")
	}
	if n := len(e.audit.of(eventReuse)); n != 1 {
		t.Errorf("%d events", n)
	}
}

// Many at the same moment: one can win, and as the others are a second use, in the end nobody has anything.
func TestRaces(t *testing.T) {
	const n = 16
	race := func(e *env, form url.Values) (won []tokens) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range n {
			wg.Go(func() {
				<-start
				r := e.token(form)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.status == http.StatusOK:
					won = append(won, r)
				case r.status != http.StatusBadRequest || r.Error != "invalid_grant":
					e.t.Errorf("%+v", r)
				}
			})
		}
		close(start)
		wg.Wait()
		return won
	}
	e := setup(t)
	id := e.approve("/desktop.json")
	for range 8 {
		v := newVerifier()
		r := e.signIn(alice).allow(e.query(id, loopback, v))
		if won := race(e, e.codeForm(id, loopback, v, r.client.Get("code"))); len(won) > 1 || slices.ContainsFunc(won, func(r tokens) bool { return e.who(r.Access) != nil }) {
			t.Errorf("code: %d have won, or their tokens work", len(won))
		}
		_, _, tok := e.login(e.signIn(alice), id, loopback)
		if won := race(e, refreshForm(id, tok.Refresh)); len(won) > 1 || slices.ContainsFunc(won, func(r tokens) bool { return e.token(refreshForm(id, r.Refresh)).status == http.StatusOK }) {
			t.Errorf("refresh token: %d have won, or theirs works", len(won))
		}
		e.clock.add(time.Minute) // for the rate limits
	}
	// Two honest answers to one consent page: a double click.
	b := e.signIn(alice)
	c := b.open(e.query(id, loopback, newVerifier())).consent
	var codes atomic.Int64
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if b.decide(c, Allow).client.Get("code") != "" {
				codes.Add(1)
			}
		})
	}
	wg.Wait()
	if codes.Load() != 1 {
		t.Errorf("one page gave %d codes", codes.Load())
	}
}

// The sender of a used token hangs up before the grant is revoked. It has to be revoked all the same.
func TestReplayThenHangUp(t *testing.T) {
	var arm atomic.Pointer[context.CancelFunc]
	e := setup(t, func(o *Options) {
		cfg := o.Pool.Config()
		cfg.ConnConfig.Tracer = tracer(func(sql string) {
			if cancel := arm.Load(); cancel != nil && strings.Contains(sql, "-- name: RefreshToken ") {
				(*cancel)()
			}
		})
		o.Pool = newPool(t, cfg)
	})
	id := e.approve("/desktop.json")
	_, _, first := e.login(e.signIn(alice), id, loopback)
	second := e.token(refreshForm(id, first.Refresh))
	if e.who(second.Access) == nil {
		t.Fatalf("%+v", second)
	}
	ctx, cancel := context.WithCancel(t.Context())
	arm.Store(&cancel)
	r, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.base+tokenPath, strings.NewReader(refreshForm(id, first.Refresh).Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.as.token(newRecorder(), r) // what net/http does when the connection ends: it cancels the context of the request
	arm.Store(nil)
	if ctx.Err() == nil {
		t.Fatal("the request did not end early")
	}
	if e.who(second.Access) != nil {
		t.Error("the grant lives on after a replay whose sender has hung up")
	}
}

// Somebody revokes the grant after the refresh token was used up and before the new one is written. The revocation wins.
func TestRevokedDuringRefresh(t *testing.T) {
	var arm atomic.Bool
	var e *env
	e = setup(t, func(o *Options) {
		cfg := o.Pool.Config()
		cfg.ConnConfig.Tracer = tracer(func(sql string) {
			if strings.Contains(sql, "-- name: RotateRefreshToken ") && arm.CompareAndSwap(true, false) {
				if err := pgx.BeginFunc(context.Background(), e.d.Pool, func(tx pgx.Tx) error {
					n, err := grants.Revoke(context.Background(), tx, grants.Which{User: alice}, "test")
					if n != 1 {
						t.Errorf("%d revoked", n)
					}
					return err
				}); err != nil {
					t.Error(err)
				}
			}
		})
		o.Pool = newPool(t, cfg)
	})
	id := e.approve("/desktop.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	arm.Store(true)
	if r := e.token(refreshForm(id, tok.Refresh)); r.status == http.StatusOK || r.Access != "" || r.Refresh != "" {
		t.Errorf("%+v", r)
	}
	if arm.Load() {
		t.Fatal("nothing was revoked in between")
	}
	if n := e.count(`SELECT count(*) FROM oauth.refresh_tokens`); n != 1 {
		t.Errorf("%d refresh tokens", n)
	}
}

type (
	tracer func(sql string)
	sqlKey struct{}
)

func (f tracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, sqlKey{}, d.SQL)
}

func (f tracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(sqlKey{}).(string)
	f(sql)
}

func newPool(t *testing.T, cfg *pgxpool.Config) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// What is taken away ends at the next request at the latest, also when nobody has revoked the grant, and for every kind of client.
func ended(t *testing.T, change string, args ...any) {
	t.Helper()
	for _, kind := range []string{"document", "registered"} {
		t.Run(kind, func(t *testing.T) {
			e := setup(t)
			var id string
			if kind == "document" {
				id = e.approve("/desktop.json")
			} else {
				id = e.register(client{id: "desktop"})
			}
			_, _, tok := e.login(e.signIn(alice), id, loopback)
			v := newVerifier()
			code := e.signIn(alice).allow(e.query(id, loopback, v)).client.Get("code") // not redeemed yet
			if code == "" {
				t.Fatal("no code")
			}
			e.exec(change, args...)
			e.settle()
			if r := e.token(refreshForm(id, tok.Refresh)); r.status == http.StatusOK || r.Error != "invalid_grant" && r.Error != "invalid_client" {
				t.Errorf("refresh: %+v", r)
			}
			if r := e.token(e.codeForm(id, loopback, v, code)); r.status == http.StatusOK || r.Error != "invalid_grant" && r.Error != "invalid_client" {
				t.Errorf("code: %+v", r)
			}
			if e.who(tok.Access) != nil {
				t.Error("the access token works")
			}
			// A withdrawal that is taken back does not bring the grant back.
			if n := e.count(`SELECT count(*) FROM oauth.access_tokens a JOIN oauth.grants g ON g.id = a.grant_id WHERE g.revoked_at IS NULL AND a.expires_at > now() + interval '20 minutes'`); n != 0 {
				t.Errorf("%d new access tokens", n)
			}
		})
	}
}

func TestApprovalWithdrawn(t *testing.T) {
	ended(t, `UPDATE oauth.clients SET status = 'blocked'`)
	t.Run("deleted", func(t *testing.T) { ended(t, `DELETE FROM oauth.clients`) })
}

// Disabling an agent is a pause for its clients: they hear that they should try again later, and nothing of what they have is used up or revoked.
// Otherwise the clients that ask during the pause would lose the connection, and those that sleep would keep it.
func TestAgentPaused(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	b := e.signIn(alice)
	_, _, busy := e.login(b, id, loopback)
	_, _, quiet := e.login(b, id, loopback)
	v := newVerifier()
	code := b.allow(e.query(id, loopback, v)).client.Get("code")
	e.exec(`UPDATE iam.agents SET status = 'disabled'`)
	e.settle()
	for name, form := range map[string]url.Values{"refresh token": refreshForm(id, busy.Refresh), "code": e.codeForm(id, loopback, v, code)} {
		if r := e.token(form); r.status != http.StatusServiceUnavailable || r.Error != "temporarily_unavailable" || r.header.Get("Retry-After") != "60" || r.Access != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if e.who(busy.Access) != nil {
		t.Error("the access token works while the agent is disabled")
	}
	if ev := e.audit.of(eventRefuse); len(ev) != 2 || ev[0].Reason != string(AgentDisabled) || ev[0].User != alice || ev[0].Agent != helper || ev[0].Decision != audit.Deny {
		t.Errorf("%+v", ev)
	}
	if n := e.counted("token", "blocked"); n != 2 || strings.Contains(e.log.String(), "level=ERROR") {
		t.Errorf("%v counted; a client that is refused on purpose is no error of ours", n)
	}

	e.exec(`UPDATE iam.agents SET status = 'active'`)
	e.settle()
	if n := e.count(`SELECT count(*) FROM oauth.grants WHERE revoked_at IS NOT NULL`); n != 0 || e.who(busy.Access) == nil {
		t.Errorf("%d grants were revoked", n)
	}
	for name, form := range map[string]url.Values{
		"refresh token": refreshForm(id, busy.Refresh), "code": e.codeForm(id, loopback, v, code), "refresh token of one that slept": refreshForm(id, quiet.Refresh),
	} {
		r := e.token(form)
		if r.status != http.StatusOK {
			t.Errorf("%s after the pause: %+v", name, r)
		}
		if name == "refresh token" {
			busy = r
		}
	}

	// What is taken away during the pause is gone for good.
	e.exec(`UPDATE iam.agents SET status = 'disabled'`)
	e.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, alice)
	e.settle()
	if r := e.token(refreshForm(id, busy.Refresh)); r.Error != "invalid_grant" {
		t.Errorf("the person is disabled as well: %+v", r)
	}
	if ev := e.audit.of(eventRevoke); len(ev) != 1 || ev[0].Reason != "the person is disabled" {
		t.Errorf("%+v", ev)
	}
}

func TestPersonDisabled(t *testing.T) {
	ended(t, `UPDATE iam.users SET status = 'disabled'`)
	t.Run("deleted", func(t *testing.T) { ended(t, `DELETE FROM iam.users`) })
	// The grant stays dead when the person comes back.
	t.Run("enabled again", func(t *testing.T) {
		e := setup(t)
		id := e.approve("/desktop.json")
		_, _, tok := e.login(e.signIn(alice), id, loopback)
		e.exec(`UPDATE iam.users SET status = 'disabled'`)
		e.token(refreshForm(id, tok.Refresh))
		e.exec(`UPDATE iam.users SET status = 'active'`)
		if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" || e.who(tok.Access) != nil {
			t.Errorf("%+v", r)
		}
		if ev := e.audit.of(eventRevoke); len(ev) != 1 || ev[0].Reason != "the person is disabled" || ev[0].User != alice {
			t.Errorf("%+v", ev)
		}
		if ev := e.audit.of(eventReuse); len(ev) != 0 {
			t.Errorf("counted as reuse: %+v", ev)
		}
	})
}

// The person has allowed one agent. With another one behind the client, the consent says nothing.
func TestAgentLinkChanged(t *testing.T) {
	for _, kind := range []string{"document", "registered"} {
		e := setup(t)
		id := "desktop"
		if kind == "document" {
			id = e.approve("/desktop.json")
		} else {
			e.register(client{id: id})
		}
		_, _, tok := e.login(e.signIn(alice), id, loopback)
		v := newVerifier()
		code := e.signIn(alice).allow(e.query(id, loopback, v)).client.Get("code")
		e.exec(`UPDATE oauth.clients SET agent_id = $1`, other)
		e.settle()
		if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" {
			t.Errorf("%s: %+v", kind, r)
		}
		if r := e.token(e.codeForm(id, loopback, v, code)); r.Error != "invalid_grant" {
			t.Errorf("%s: %+v", kind, r)
		}
		if ev := e.audit.of(eventRevoke); len(ev) != 2 || ev[0].Reason != "the client is linked to another agent" {
			t.Errorf("%s: %+v", kind, ev)
		}
	}
}

func TestConsentWithdrawn(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	_, _, theirs := e.login(e.signIn(bob), id, loopback)
	e.exec(`DELETE FROM oauth.consents WHERE user_id = $1`, alice)
	if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" || e.who(tok.Access) != nil {
		t.Errorf("%+v", r)
	}
	if theirs = e.token(refreshForm(id, theirs.Refresh)); theirs.status != http.StatusOK {
		t.Errorf("somebody else: %+v", theirs)
	}
	// An administrator no longer lets the client stay connected.
	e.exec(`UPDATE oauth.clients SET scopes = '{mcp,files:read}'`)
	e.settle()
	_, _, tok = e.login(e.signIn(alice), id, loopback)
	if tok.Refresh != "" || tok.Scope != "mcp files:read" {
		t.Errorf("without offline_access: %+v", tok)
	}
	if r := e.token(refreshForm(id, theirs.Refresh)); r.Error != "invalid_grant" || e.who(theirs.Access) != nil {
		t.Errorf("an old refresh token: %+v", r)
	}
	if ev := e.audit.of(eventRevoke); len(ev) != 2 || ev[1].Reason != "the client may not stay connected" || ev[1].User != bob {
		t.Errorf("%+v", ev)
	}
}

// Each refusal has to leave a good code usable, or somebody else could burn it.
func TestTokenRefusals(t *testing.T) {
	e := setup(t)
	id, another := e.approve("/desktop.json"), e.approve("/editor.json")
	b := e.signIn(alice)
	basic := func(user, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(user)+":"+url.QueryEscape(password)))
	}
	for _, c := range []struct {
		name, want string
		change     []string
		auth       string
		burnt      bool // the good request fails afterwards
	}{
		{name: "no verifier", want: "invalid_grant", change: []string{"code_verifier", ""}},
		{name: "wrong verifier", want: "invalid_grant", change: []string{"code_verifier", strings.Repeat("w", 50)}},
		{name: "wrong resource", want: "invalid_target", change: []string{"resource", "https://other.example.com/mcp"}},
		{name: "wrong redirect", want: "invalid_grant", change: []string{"redirect_uri", "http://127.0.0.1:1/callback"}},
		{name: "another client", want: "invalid_grant", change: []string{"client_id", another}},
		{name: "unknown client", want: "invalid_client", change: []string{"client_id", "nobody"}},
		{name: "unapproved client", want: "invalid_client", change: []string{"client_id", e.docs.URL + "/web.json"}},
		{name: "no client", want: "invalid_client", change: []string{"client_id", ""}},
		{name: "wrong code", want: "invalid_grant", change: []string{"code", "x.y"}},
		{name: "code with a zero byte", want: "invalid_request", change: []string{"code", "x.\x00"}},
		{name: "not UTF-8", want: "invalid_request", change: []string{"code", "x.\xff"}},
		{name: "no grant type", want: "invalid_request", change: []string{"grant_type", ""}},
		{name: "password", want: "unsupported_grant_type", change: []string{"grant_type", "password"}},
		{name: "device code", want: "unsupported_grant_type", change: []string{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"}},
		{name: "assertion", want: "unsupported_grant_type", change: []string{"grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"}},
		{name: "two grant types", want: "", change: []string{"grant_type", "authorization_code client_credentials"}},
		{name: "a made-up secret in the header", want: "invalid_client", auth: basic(id, "made-up")},
		{name: "a made-up secret in the form", want: "invalid_client", change: []string{"client_secret", "made-up"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.clock.add(3 * time.Second)
			b.p.SignedInAt = e.clock.now()
			v := newVerifier()
			good := e.codeForm(id, loopback, v, b.allow(e.query(id, loopback, v)).client.Get("code"))
			var header []string
			form := with(good, c.change...)
			if c.auth != "" {
				header, form = []string{"Authorization", c.auth}, with(form, "client_id", "")
			}
			r := e.token(form, header...)
			if r.status < 400 || r.status > 401 || c.want != "" && r.Error != c.want || r.Access != "" || r.header.Get("Cache-Control") != "no-store" {
				t.Errorf("%+v", r)
			}
			if (r.status == http.StatusUnauthorized) != (r.header.Get("WWW-Authenticate") != "") && c.auth != "" {
				t.Errorf("%d with the header %q", r.status, r.header.Get("WWW-Authenticate"))
			}
			if after := e.token(good); (after.status == http.StatusOK) == c.burnt {
				t.Errorf("the good request afterwards: %+v", after)
			}
		})
	}
	// Both of these may be left out: the code belongs to one redirect address and one resource anyway.
	for _, leave := range []string{"redirect_uri", "resource"} {
		v := newVerifier()
		form := e.codeForm(id, loopback, v, b.allow(e.query(id, loopback, v)).client.Get("code"), leave, "")
		if r := e.token(form); r.status != http.StatusOK {
			t.Errorf("without %s: %+v", leave, r)
		}
	}
	// A code lives for one minute.
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{codeLife - time.Second, http.StatusOK}, {codeLife + time.Second, http.StatusBadRequest}} {
		v := newVerifier()
		form := e.codeForm(id, loopback, v, b.allow(e.query(id, loopback, v)).client.Get("code"))
		e.clock.add(c.after)
		if r := e.token(form); r.status != c.want {
			t.Errorf("after %v: %+v", c.after, r)
		}
	}
	// Nothing counts that stands in the address, where it ends up in logs.
	v := newVerifier()
	form := e.codeForm(id, loopback, v, b.allow(e.query(id, loopback, v)).client.Get("code"))
	if r := e.post(tokenPath+"?"+form.Encode(), url.Values{}); r.status != http.StatusBadRequest {
		t.Errorf("in the address: %+v", r)
	}
	for _, path := range []string{tokenPath, revokePath, registerPath} {
		resp, err := e.srv.Client().Get(e.base + path + "?" + form.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, resp.StatusCode)
		}
	}
	big := e.post(tokenPath, with(form, "padding", strings.Repeat("x", 65<<10)))
	if big.status != http.StatusRequestEntityTooLarge {
		t.Errorf("a big form: %d", big.status)
	}
	if ev := e.audit.of(eventRefuse); len(ev) == 0 || ev[0].Decision != audit.Deny || e.detailOf(ev[0]).Endpoint != "token" {
		t.Errorf("%+v", ev)
	}
}

func TestRefreshRefusals(t *testing.T) {
	e := setup(t)
	id, another := e.approve("/desktop.json"), e.approve("/editor.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	for _, c := range []struct {
		name, want string
		change     []string
	}{
		{"another resource", "invalid_target", []string{"resource", "https://other.example.com/mcp"}},
		{"more than was allowed", "invalid_scope", []string{"scope", "mcp files:read files:write offline_access"}},
		{"admin", "invalid_scope", []string{"scope", "mcp admin"}},
		{"another client", "invalid_grant", []string{"client_id", another}},
		{"an access token", "invalid_grant", []string{"refresh_token", tok.Access}},
		{"nothing", "", []string{"refresh_token", ""}},
		{"nonsense", "invalid_grant", []string{"refresh_token", "x.y"}},
		{"only its second half", "invalid_grant", []string{"refresh_token", "x." + strings.Split(tok.Refresh, ".")[1]}},
	} {
		if r := e.token(refreshForm(id, tok.Refresh, c.change...)); r.status == http.StatusOK || c.want != "" && r.Error != c.want {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	// A client can take less, and can have the rest again later.
	less := e.token(refreshForm(id, tok.Refresh, "resource", e.resource, "scope", "mcp"))
	if p := e.who(less.Access); less.status != http.StatusOK || less.Scope != "mcp" || !slices.Equal(p.Scopes, []string{"mcp"}) {
		t.Errorf("less: %+v", less)
	}
	again := e.token(refreshForm(id, less.Refresh))
	if again.Scope != "mcp files:read offline_access" {
		t.Errorf("again: %+v", again)
	}
	// Whatever the policy says now is all that a new token gets.
	e.exec(`UPDATE oauth.clients SET scopes = '{mcp,files:write,offline_access}' WHERE client_id = $1`, id)
	e.settle()
	narrow := e.token(refreshForm(id, again.Refresh))
	if narrow.Scope != "mcp offline_access" || !slices.Equal(e.who(narrow.Access).Scopes, []string{"mcp"}) {
		t.Errorf("narrowed by the client: %+v", narrow)
	}
	e.exec(`UPDATE oauth.clients SET scopes = $1`, everything)
	e.exec(`UPDATE policy.roles SET grants = '[{"action": "tool:call", "resource": "tool/whoami"}]' WHERE id IN (SELECT role_id FROM policy.bindings WHERE user_id = $1)`, alice)
	e.settle()
	narrow = e.token(refreshForm(id, narrow.Refresh))
	if narrow.Scope != "mcp offline_access" {
		t.Errorf("narrowed by the person's rights: %+v", narrow)
	}
	// The person has agreed anew, to less.
	e.exec(`UPDATE oauth.consents SET scopes = '{files:read}'`)
	if r := e.token(refreshForm(id, narrow.Refresh)); r.Error != "invalid_scope" {
		t.Errorf("nothing left: %+v", r)
	}
	e.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, alice)
	e.allow("user_id", alice, "whoami", "files_read")
	e.settle()
	if r := e.token(refreshForm(id, narrow.Refresh)); r.Scope != "files:read offline_access" { // and nothing was used up before
		t.Errorf("narrowed by the consent: %+v", r)
	}
}

// A grant ends when it was not used for refresh_idle, and after refresh_max in any case.
func TestLifetimes(t *testing.T) {
	const day = 24 * time.Hour
	e := setup(t)
	id := e.approve("/desktop.json")
	b := e.signIn(alice)
	_, _, used := e.login(b, id, loopback)
	_, _, unused := e.login(b, id, loopback)
	_, _, almost := e.login(b, id, loopback)
	begin := e.clock.now()
	at := func(d time.Duration) { e.clock.at.Store(begin.Add(d).UnixNano()) }

	for d := 5 * day; d <= 35*day; d += 5 * day {
		if d == 10*day {
			at(7*day - time.Minute)
			if r := e.token(refreshForm(id, almost.Refresh)); r.status != http.StatusOK {
				t.Errorf("a minute before the end: %+v", r)
			}
			at(7*day + time.Minute)
			if r := e.token(refreshForm(id, unused.Refresh)); r.Error != "invalid_grant" {
				t.Errorf("a minute after the end: %+v", r)
			}
		}
		at(d - time.Hour)
		r := e.token(refreshForm(id, used.Refresh))
		if (r.status == http.StatusOK) != (d <= 30*day) || r.status != http.StatusOK && r.Error != "invalid_grant" {
			t.Errorf("day %d: %+v", d/day, r)
		}
		if r.status == http.StatusOK {
			used = r
		}
	}
}

func TestRevocation(t *testing.T) {
	e := setup(t)
	id, another := e.approve("/desktop.json"), e.approve("/editor.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	revoke := func(client, token string, more ...string) tokens {
		return e.post(revokePath, with(url.Values{"client_id": {client}, "token": {token}}, more...))
	}
	if r := revoke(another, tok.Refresh); e.who(tok.Access) == nil {
		t.Errorf("another client revoked it: %+v", r)
	}
	if r := revoke("nobody", tok.Refresh); r.status < 400 || r.Error != "invalid_client" || e.who(tok.Access) == nil {
		t.Errorf("an unknown client: %+v", r)
	}
	for _, token := range []string{"nonsense", "x.y", tok.Refresh + "x"} {
		if r := revoke(id, token); r.status != http.StatusOK || e.who(tok.Access) == nil { // RFC 7009, section 2.2
			t.Errorf("%.12s: %+v", token, r)
		}
	}
	if r := revoke(id, tok.Refresh); r.status != http.StatusOK || r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%+v", r)
	}
	if e.who(tok.Access) != nil {
		t.Error("the access token works after its refresh token was revoked")
	}
	if ev := e.audit.of(eventRevoke); len(ev) != 1 || ev[0].Reason != "revoked by the client" || ev[0].User != alice || e.detailOf(ev[0]).Client != id || e.detailOf(ev[0]).Name == "" {
		t.Errorf("%+v", ev)
	}
	_, _, tok = e.login(e.signIn(alice), id, loopback)
	revoke(id, tok.Access, "token_type_hint", "access_token")
	if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" || e.who(tok.Access) != nil {
		t.Errorf("the refresh token works after its access token was revoked: %+v", r)
	}
}

// Keys change while tokens live.
func TestKeyRotation(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	kid := func(token string) any { h, _ := claims(token); return h["kid"] }
	_, _, old := e.login(e.signIn(alice), id, loopback)

	second := newECKey(t)
	e.keys.change(func() { e.keys.signing["k2"] = second }) // published, and does not sign yet
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	if kid(tok.Access) != "k1" {
		t.Errorf("signed with %v", kid(tok.Access))
	}
	e.keys.change(func() {
		e.keys.active = "k2"
		e.keys.secrets = append([]keys.Secret{newSecretKey("h2")}, e.keys.secrets...)
	})
	next := e.token(refreshForm(id, tok.Refresh)) // a refresh token from the old secret
	if next.status != http.StatusOK || kid(next.Access) != "k2" || e.who(next.Access) == nil || e.who(old.Access) == nil {
		t.Errorf("%+v", next)
	}
	// The old ones still work for what matters: a replay and a revocation.
	if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" || e.who(next.Access) != nil {
		t.Errorf("a replay with the old secret: %+v", r)
	}
	if r := e.post(revokePath, url.Values{"client_id": {id}, "token": {old.Access}}); r.status != http.StatusOK || e.who(old.Access) != nil {
		t.Errorf("a token of the old key was not revoked: %+v", r)
	}
	_, _, tok = e.login(e.signIn(alice), id, loopback)
	e.keys.change(func() { delete(e.keys.signing, "k1"); e.keys.secrets = []keys.Secret{newSecretKey("h3")} })
	if e.who(tok.Access) == nil {
		t.Error("a token of the new key ended with the old one")
	}
	if r := e.token(refreshForm(id, tok.Refresh)); r.Error != "invalid_grant" {
		t.Errorf("a refresh token of a secret that is gone: %+v", r)
	}
}

// Nothing in a copy of the database is a credential.
func TestNoCredentialsInDatabase(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	code, verifier, tok := e.login(e.signIn(alice), id, loopback)
	next := e.token(refreshForm(id, tok.Refresh))
	unused := e.signIn(alice).allow(e.query(id, loopback, newVerifier())).client.Get("code")
	waiting := e.signIn(alice).open(e.query(id, loopback, newVerifier())).consent.Transaction
	secret, hash := newSecret(t)
	e.register(client{id: "robot", auth: authForm, secret: &hash, agent: robot, types: []string{grantMachine}})
	machine := e.token(url.Values{"grant_type": {grantMachine}, "client_id": {"robot"}, "client_secret": {secret}})
	key := newECKey(t)
	e.register(client{id: "robot-key", auth: authKey, jwks: jwks(t, key), agent: robot, types: []string{grantMachine}})
	signed := e.assertion(key, "robot-key")
	if r := e.token(assertionForm(signed)); r.status != http.StatusOK || machine.status != http.StatusOK || next.status != http.StatusOK {
		t.Fatalf("%+v %+v %+v", next, machine, r)
	}

	rows, err := e.d.Pool.Query(t.Context(), `SELECT table_name FROM information_schema.tables WHERE table_schema = 'oauth'`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 9 {
		t.Fatal(tables, err)
	}
	var all strings.Builder
	for _, name := range tables {
		rows, err := e.d.Pool.Query(t.Context(), "SELECT row_to_json(x)::text FROM oauth."+pgx.Identifier{name}.Sanitize()+" x")
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		all.WriteString(strings.Join(lines, "\n"))
	}
	stored := all.String()
	for name, s := range map[string]string{
		"used code": code, "unused code": unused, "refresh token": tok.Refresh, "newest refresh token": next.Refresh, "access token": tok.Access,
		"verifier": verifier, "consent page": waiting, "client secret": secret, "assertion": signed, "access token of an agent": machine.Access,
	} {
		if s == "" || strings.Contains(stored, s) {
			t.Errorf("%s: missing, or in the database", name)
		}
		if head, _, ok := strings.Cut(s, "."); ok && !strings.HasPrefix(s, "eyJ") && strings.Contains(stored, head) {
			t.Errorf("%s: its secret half is in the database", name)
		}
	}
}

// ---- Load and failure ----

func TestTokenLimits(t *testing.T) {
	e := setup(t)
	id := e.register(client{id: "desktop"})
	ask := func(client, address string) tokens {
		return e.token(refreshForm(client, "x.y"), "X-Forwarded-For", address)
	}
	var last tokens
	n := 0
	for ; n < perClientBurst+10; n++ {
		if last = ask(id, ""); last.status == http.StatusTooManyRequests {
			break
		}
	}
	if n < perClientBurst || n > perClientBurst+1 || last.Error != "temporarily_unavailable" || last.header.Get("Retry-After") == "" {
		t.Errorf("after %d: %+v", n, last)
	}
	// The limit is for this client from this address. Otherwise anybody could keep a client from its tokens by using its name.
	if r := ask(id, "203.0.113.7"); r.status != http.StatusBadRequest {
		t.Errorf("the same client from another address: %+v", r)
	}
	// Another client behind the same address goes on, until the address has had its share.
	if r := ask("another", ""); r.status == http.StatusTooManyRequests {
		t.Errorf("another client: %+v", r)
	}
	for n = 0; n < perSourceBurst; n++ {
		if last = ask(fmt.Sprint("client-", n), ""); last.status == http.StatusTooManyRequests {
			break
		}
	}
	if n >= perSourceBurst-perClientBurst {
		t.Errorf("one address may ask for ever: %d", n)
	}
	// Failures fill neither log: only failures_per_minute of each address are in there.
	most := e.cfg.Limits.FailuresPerMinute + 1
	if n := len(e.audit.of(eventRefuse)); n < 2 || n > most {
		t.Errorf("%d events", n)
	}
	if n := strings.Count(e.log.String(), "token request refused"); n < 2 || n > most {
		t.Errorf("%d lines", n)
	}
	e.clock.add(time.Minute)
	if r := ask(id, ""); r.status != http.StatusBadRequest {
		t.Errorf("a minute later: %+v", r)
	}
	if e.counted("token", "limited") < 2 {
		t.Error("not counted")
	}
}

func TestGate(t *testing.T) {
	g := newGate(8)
	if cap(g.places) != 2 || cap(newGate(1).places) != 1 {
		t.Fatalf("%d places", cap(g.places))
	}
	g.wait = time.Minute
	first, ok1 := g.enter(t.Context())
	_, ok2 := g.enter(t.Context())
	if !ok1 || !ok2 {
		t.Fatal("no place in an empty gate")
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok := g.enter(gone); ok {
		t.Error("a client that has gone got a place")
	}
	in := make(chan bool)
	for range waitsForPlace * 2 {
		go func() { _, ok := g.enter(t.Context()); in <- ok }()
	}
	for end := time.Now().Add(5 * time.Second); g.waiting.Load() < waitsForPlace*2 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if _, ok := g.enter(t.Context()); ok || g.waiting.Load() != waitsForPlace*2 {
		t.Errorf("the queue has no end: %d", g.waiting.Load())
	}
	first()
	if !<-in {
		t.Error("nobody follows")
	}
	for range waitsForPlace*2 - 1 {
		<-g.places
		if !<-in {
			t.Error("nobody follows")
		}
	}
	g.wait = time.Millisecond
	if _, ok := g.enter(t.Context()); ok || g.waiting.Load() != 0 {
		t.Error("it waits for ever")
	}
}

// Few connections and a crowd of replays, each of which needs a second connection to revoke. In the first version they blocked each other.
func TestSmallPool(t *testing.T) {
	e := setup(t, func(o *Options) {
		cfg := o.Pool.Config()
		cfg.MaxConns = 4
		o.Pool = newPool(t, cfg)
	})
	id := e.approve("/desktop.json")
	_, _, tok := e.login(e.signIn(alice), id, loopback)
	var good, bad atomic.Int64
	var wg sync.WaitGroup
	begun := time.Now()
	for range 64 {
		wg.Go(func() {
			switch r := e.token(refreshForm(id, tok.Refresh)); {
			case r.status == http.StatusOK:
				good.Add(1)
			case r.Error == "invalid_grant":
				bad.Add(1)
			case r.status != http.StatusServiceUnavailable:
				t.Errorf("%+v", r)
			}
		})
	}
	wg.Wait()
	if d := time.Since(begun); d > tokenWait || good.Load() > 1 || bad.Load() == 0 {
		t.Errorf("%v: %d good, %d refused", d, good.Load(), bad.Load())
	}
}

// A failure of ours must not use anything up, end a grant, or say what is broken.
func TestTokenWhenThingsFail(t *testing.T) {
	e := setup(t)
	id := e.register(client{id: "desktop"})
	b := e.signIn(alice)
	_, _, tok := e.login(b, id, loopback)
	v := newVerifier()
	code := b.allow(e.query(id, loopback, v)).client.Get("code")
	broken := func(what string, r tokens) {
		t.Helper()
		if r.status != http.StatusServiceUnavailable && r.status != http.StatusInternalServerError || r.Access != "" || r.Error != "temporarily_unavailable" && r.Error != "server_error" {
			t.Errorf("%s: %+v", what, r)
		}
		if strings.Contains(r.Description, "relation") || strings.Contains(r.Description, "SQL") {
			t.Errorf("%s: the answer says what is broken: %s", what, r.Description)
		}
		if (r.status == http.StatusServiceUnavailable) != (r.header.Get("Retry-After") != "") {
			t.Errorf("%s: Retry-After %q", what, r.header.Get("Retry-After"))
		}
	}
	e.audit.setFail(audit.ErrUnconfirmed)
	broken("a code without the audit log", e.token(e.codeForm(id, loopback, v, code)))
	e.audit.setFail(nil)
	e.holder.down.Store(true)
	broken("a refresh without the policy", e.token(refreshForm(id, tok.Refresh)))
	e.holder.down.Store(false)
	for _, table := range []string{"iam.agents", "oauth.refresh_tokens", "oauth.clients", "oauth.access_tokens"} {
		schema, name, _ := strings.Cut(table, ".")
		e.owner(`ALTER TABLE ` + table + ` RENAME TO away`)
		broken("without "+table, e.token(refreshForm(id, tok.Refresh)))
		e.owner(`ALTER TABLE ` + schema + `.away RENAME TO ` + name)
	}
	e.keys.change(func() { e.keys.fail = http.ErrServerClosed })
	broken("without keys", e.token(refreshForm(id, tok.Refresh)))
	e.keys.change(func() { e.keys.fail = nil })

	if n := e.count(`SELECT count(*) FROM oauth.grants WHERE revoked_at IS NOT NULL`); n != 0 {
		t.Errorf("%d grants were revoked", n)
	}
	if r := e.token(e.codeForm(id, loopback, v, code)); r.status != http.StatusOK {
		t.Errorf("the code afterwards: %+v", r)
	}
	if r := e.token(refreshForm(id, tok.Refresh)); r.status != http.StatusOK {
		t.Errorf("the refresh token afterwards: %+v", r)
	}
	// A replay that cannot be punished is reported.
	failures := testutil.ToFloat64(e.as.figures.unrevoked)
	e.owner(`ALTER TABLE oauth.grants RENAME COLUMN revoke_reason TO away`)
	e.token(refreshForm(id, tok.Refresh))
	e.owner(`ALTER TABLE oauth.grants RENAME COLUMN away TO revoke_reason`)
	if !strings.Contains(e.log.String(), "a grant could not be revoked") {
		t.Error("nobody hears that a revocation failed")
	}
	if n := testutil.ToFloat64(e.as.figures.unrevoked) - failures; n != 1 {
		t.Errorf("gatehouse_oauth_revoke_failures_total counts %v, and an alert waits for it", n)
	}
}
