package authn

import (
	"context"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

// testService returns the address of a service of the test environment (scripts/test-env.sh up full).
func testService(t *testing.T, name string) string {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not set", name)
		}
		t.Skipf("%s is not set: run scripts/test-env.sh up full", name)
	}
	return s
}

// networkOf is the address of a test service as a network that may be reached, like allow_networks in the configuration.
func networkOf(t *testing.T, address string) []netip.Prefix {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", u.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, ip := range ips {
		out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
	}
	return out
}

// Sign-in at a real provider, through its own login page.
func TestDex(t *testing.T) {
	issuer := testService(t, "GATEHOUSE_TEST_IDP")
	g := newGateway(t, "https://gatehouse.localhost:8443", []config.Issuer{{Name: "Example", URL: issuer, ClientID: "gatehouse", ClientSecret: secret("gatehouse-test-secret"), AllowNetworks: networkOf(t, issuer)}},
		nil, func(c *config.Config) { c.Auth.Administrators = []string{issuer + " group:gatehouse-admins"} })
	g.waitReady()
	password := func(b *browser, name string) page {
		t.Helper()
		return b.submit(b.get("/auth/login?return=/whoami"), url.Values{"login": {name + "@example.com"}, "password": {"password"}})
	}
	for _, c := range []struct{ name, groups, roles string }{
		{"alice", "engineering,gatehouse-admins", "administrator,member"},
		{"bob", "support", "member"},
		{"carol", "", "member"}, // her token has no group claim at all
	} {
		b := g.browser()
		if p := password(b, c.name); p.status != http.StatusOK || p.body != c.name || p.url.String() != g.base+"/whoami" {
			t.Fatalf("%s landed on %s: %d %.200s", c.name, p.url, p.status, p.body)
		}
		subject := g.one(`SELECT subject FROM iam.sessions s JOIN iam.users u ON u.id = s.user_id WHERE u.email = $1`, c.name+"@example.com")
		if got := g.groupsOf(subject); got != c.groups {
			t.Errorf("%s: groups %q", c.name, got)
		}
		if got := g.rolesOf(subject); got != c.roles {
			t.Errorf("%s: roles %q", c.name, got)
		}
	}

	if p := g.browser().submit(g.browser().get("/auth/login"), url.Values{"login": {"alice@example.com"}, "password": {"wrong"}}); strings.HasPrefix(p.url.String(), g.base) {
		t.Errorf("wrong password came back to %s", p.url)
	}

	stop := func(b *browser) *url.URL { return b.stopAt("/auth/callback", func() { password(b, "alice") }) }
	refused := func(name string, b *browser, u string) {
		t.Helper()
		if p := b.get(u); p.status != http.StatusBadRequest || b.cookie(SessionCookie) != "" {
			t.Errorf("%s: %d", name, p.status)
		}
	}
	b := g.browser()
	refused("wrong state", b, change(stop(b), func(q url.Values) { q.Set("state", "x") }))
	b = g.browser()
	refused("wrong issuer", b, change(stop(b), func(q url.Values) { q.Set("iss", "https://idp.example.com") }))
	b = g.browser()
	refused("wrong code", b, change(stop(b), func(q url.Values) { q.Set("code", "x") }))
	victim, attacker := g.browser(), g.browser()
	stop(victim)
	refused("the callback of another browser", victim, stop(attacker).String())
	// The provider itself checks PKCE: a code that was stolen before the callback is useless with another sign-in.
	b = g.browser()
	mine, stolen := stop(b), stop(g.browser())
	refused("a stolen code", b, change(mine, func(q url.Values) { q.Set("code", stolen.Query().Get("code")) }))

	b = g.browser()
	u := stop(b)
	if p := b.get(u.String()); p.body != "alice" {
		t.Fatalf("control: %d %s", p.status, p.body)
	}
	if p := b.get(u.String()); p.status != http.StatusBadRequest {
		t.Errorf("replayed callback: %d", p.status)
	}
	// Signing in again, at a session that is too old for a change: the provider names the time, and nobody else gets in.
	g.exec(`UPDATE iam.sessions SET signed_in_at = signed_in_at - interval '3 hours'`)
	old := g.who(b)
	again := func(name string) page {
		return b.submit(b.get(link("/whoami")), url.Values{"login": {name + "@example.com"}, "password": {"password"}})
	}
	if p := again("bob"); p.status != http.StatusForbidden || !strings.Contains(p.body, msgOtherPerson) || g.who(b).CredentialID != old.CredentialID {
		t.Errorf("signing in again as somebody else: %d %s", p.status, p.body)
	}
	if p := again("alice"); p.body != "alice" || g.who(b).CredentialID == old.CredentialID || g.clock.now().Sub(g.who(b).SignedInAt) > time.Minute {
		t.Errorf("signing in again: %d %s, %+v", p.status, p.body, g.who(b))
	}
	if e, detail := g.lastStart(); e.Status != audit.OK || detail["auth_time"] == "missing" {
		t.Errorf("audit: %+v %v", e, detail)
	}
	// This provider has no sign-out of its own, so ours is all there is.
	if p := b.post("/auth/logout", b.form()); p.body != "home" || b.whoami() != "" {
		t.Errorf("sign-out: %d %s", p.status, p.url)
	}
}

// ask posts to a token endpoint and returns the token with this name.
func ask(t *testing.T, issuer, name string, form url.Values) string {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c, _ := plainClient(nil, true)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if err := json.Unmarshal(b, &out); err != nil || out[name] == nil {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	return out[name].(string)
}

// The second provider signs whatever claims it is told to, so it can also make a logout token.
func TestSecondProvider(t *testing.T) {
	issuer := testService(t, "GATEHOUSE_TEST_IDP2")
	g := newGateway(t, "https://gatehouse.localhost:8443", []config.Issuer{{Name: "Second", URL: issuer, ClientID: "gatehouse", ClientSecret: secret("anything"), AllowNetworks: networkOf(t, issuer)}}, nil, nil)
	g.waitReady()
	signIn := func(name, sid string) *browser {
		t.Helper()
		b := g.browser()
		p := b.submit(b.get("/auth/login?return=/whoami"), url.Values{"username": {name}, "claims": {`{"groups": ["testers"], "sid": "` + sid + `"}`}})
		if p.body != name {
			t.Fatalf("landed on %s: %d %.200s", p.url, p.status, p.body)
		}
		return b
	}
	dora, again, erik := signIn("dora", "s1"), signIn("dora", "s2"), signIn("erik", "s3")
	if got := g.groupsOf("dora"); got != "testers" {
		t.Errorf("groups: %s", got)
	}
	// It says what it is told to, also that the person has not proved anything for a day.
	b := g.browser()
	for _, to := range []string{"/auth/login?return=/whoami", link("/whoami")} {
		p := b.submit(b.get(to), url.Values{"username": {"fred"}, "claims": {`{"auth_time": ` + strconv.FormatInt(time.Now().Add(-24*time.Hour).Unix(), 10) + `}`}})
		if age := g.clock.now().Sub(g.who(b).SignedInAt); age < 23*time.Hour || (p.status == http.StatusForbidden) != strings.Contains(to, "again") {
			t.Errorf("%s: %d, %s old", to, p.status, age)
		}
	}

	logoutToken := func(claims string) string {
		t.Helper()
		b := g.browser()
		const back = "https://gatehouse.localhost:8443/auth/callback"
		q := url.Values{"client_id": {"gatehouse"}, "response_type": {"code"}, "redirect_uri": {back}, "scope": {"openid"}, "state": {"12345678"}}
		u := b.stopAt("/auth/callback", func() {
			b.post(issuer+"/authorize?"+q.Encode(), url.Values{"username": {"dora"}, "claims": {claims}})
		})
		return ask(t, issuer, "id_token", url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "client_id": {"gatehouse"}, "client_secret": {"x"}, "redirect_uri": {back}})
	}
	const event = `"events": {"http://schemas.openid.net/event/backchannel-logout": {}}`
	if st := g.backChannel(logoutToken(`{"sid": "s1"}`)); st != http.StatusBadRequest || dora.whoami() != "dora" {
		t.Errorf("an ID token as logout token: %d", st)
	}
	if st := g.backChannel(logoutToken(`{"sid": "s1", ` + event + `}`)); st != http.StatusOK || dora.whoami() != "" || again.whoami() != "dora" || erik.whoami() != "erik" {
		t.Errorf("one session: %d", st)
	}
	if st := g.backChannel(logoutToken(`{` + event + `}`)); st != http.StatusOK || again.whoami() != "" || erik.whoami() != "erik" {
		t.Errorf("all sessions of a person: %d", st)
	}

	// Sign-out from our side goes to the provider and comes back.
	var visited []string
	erik.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		visited = append(visited, req.URL.Scheme+"://"+req.URL.Host+req.URL.Path)
		return nil
	}
	if p := erik.post("/auth/logout", erik.form()); p.body != "home" || !reflect.DeepEqual(visited, []string{issuer + "/endsession", g.base + "/"}) {
		t.Errorf("sign-out went through %v", visited)
	}
}

// Access tokens of a real external server, with its metadata and keys fetched from there.
func TestExternalServer(t *testing.T) {
	issuer := testService(t, "GATEHOUSE_TEST_IDP2")
	b := newBench(t, func(c *config.Config) {
		c.Auth.External = []config.External{{Issuer: issuer, Types: []string{"JWT"}, ClientClaim: "sub", AllowNetworks: networkOf(t, issuer)}}
	})
	b.client(issuer, "robot", snapshot.Client{Agent: robot, Approved: true, Scopes: core.Scopes})
	b.v.o.ExternalKeys, b.v.o.Client = cachedKeys, guardedClients(b.v.o.Config)
	e, err := newExternalServer(b.v.o.Config.Auth.External[0], 0, b.v.audience, b.v.o)
	if err != nil {
		t.Fatal(err)
	}
	e.pace = pace{5 * time.Millisecond, 20 * time.Millisecond, time.Hour}
	b.v.external[issuer] = e
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"robot"}, "client_secret": {"x"}, "scope": {ourMCP}} // this server makes the scope the audience
	token := ask(t, issuer, "access_token", form)
	if _, err := b.check(token); !core.Is(err, core.Unavailable) {
		t.Errorf("before the metadata was read: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = b.v.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); e.ready.Load() == nil; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the metadata was not read")
		}
	}
	p, err := b.check(token)
	if err != nil || p.Credential != core.ExternalToken || !p.AgentOnly || p.AgentID != robot || p.ClientID != "robot" {
		t.Errorf("%+v, %v", p, err)
	}
	form.Set("scope", "https://other.example.com/mcp")
	b.refused("made for somebody else", ask(t, issuer, "access_token", form))
	form.Set("scope", ourMCP)
	form.Set("client_id", "stranger")
	b.refused("a client that is not registered", ask(t, issuer, "access_token", form))
	b.client(issuer, "robot", snapshot.Client{Agent: robot})
	b.refused("a client whose approval was withdrawn", token)
	b.v.external[issuer].cfg.Types = []string{accessTokenType}
	b.client(issuer, "robot", snapshot.Client{Agent: robot, Approved: true})
	b.refused("typ JWT when only at+jwt is accepted", token)
}
