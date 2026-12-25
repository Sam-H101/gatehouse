package integration

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
)

// both starts two gateways that know each other.
func (in *installation) both() []*replica {
	in.t.Helper()
	two := []*replica{in.start("a"), in.start("b")}
	for _, r := range two {
		eventually(in.t, "both replicas know each other", 10*time.Second, func() bool { return strings.Contains(r.metrics(), "\ngatehouse_replicas 2\n") })
	}
	return two
}

// service makes a client that signs in with a secret, for an agent that acts on its own, and gives its access token.
func (r *replica) service(boss staff, agent string) (client, access string) {
	t := r.in.t
	t.Helper()
	made := struct {
		ID     string
		Client string `json:"client_id"`
		Secret string `json:"client_secret"`
	}{}
	a := r.rest(boss, http.MethodPost, "/clients", `{"kind":"registered","name":"Service","agent":"`+agent+`","approved":true,"scopes":["mcp"],"grant_types":["client_credentials"],"auth_method":"client_secret_basic"}`)
	if err := json.Unmarshal([]byte(a.body), &made); err != nil || made.Secret == "" {
		t.Fatalf("no client: %d %s", a.status, a.body)
	}
	return made.ID, r.exchange(url.Values{"grant_type": {"client_credentials"}, "scope": {"mcp"}, "resource": {endpoint}},
		"Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(made.Client)+":"+url.QueryEscape(made.Secret))))
}

func (r *replica) exchange(form url.Values, proof string) (access string) {
	t := r.in.t
	t.Helper()
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	if proof != "" {
		h.Set("Authorization", proof)
	}
	a := do(t, r.client, http.MethodPost, base+"/oauth/token", h, form.Encode())
	var got struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(a.body), &got); err != nil || got.Token == "" {
		t.Fatalf("no access token: %d %s", a.status, a.body)
	}
	return got.Token
}

// allows is a person who lets a program use Gatehouse, from the first request to the access token. Each step meets another replica.
func allows(two []*replica, s staff, client string) (access string) {
	t := two[0].in.t
	t.Helper()
	const back, verifier = "https://client.example.com/callback", "a-verifier-that-is-long-enough-to-be-one-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {back}, "scope": {"mcp"}, "state": {"0123456789abcdef"}, "resource": {endpoint},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	page := two[0].sends(s, http.MethodGet, "/oauth/authorize?"+q.Encode(), "", "")
	form := url.Values{"decision": {"allow"}}
	for _, m := range hiddenField.FindAllStringSubmatch(page.body, -1) {
		form.Set(m[1], m[2])
	}
	a := two[1].form(s, "/oauth/consent", form)
	_, to, _ := strings.Cut(a.header.Get("Refresh"), "url=")
	u, err := url.Parse(to)
	if err != nil || !strings.HasPrefix(to, back+"?") || u.Query().Get("code") == "" {
		t.Fatalf("no code: %d %s, then %d %q %s", page.status, words(page.body), a.status, to, words(a.body))
	}
	return two[0].exchange(url.Values{
		"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {back}, "client_id": {client}, "code_verifier": {verifier}, "resource": {endpoint},
	}, "")
}

// Whatever somebody takes away on a page ends on every replica within a second, for every kind of credential that an assistant can have.
func TestTakenAwayOnAPage(t *testing.T) {
	in := install(t, "")
	two := in.both()
	r := two[0]
	boss := in.staff("boss", in.person("Boss", "administrator"), 0)
	x := &things{in, boss.person}

	// Everybody here can call whoami, and the way to it is what the page takes away.
	type taken struct {
		token, method, pattern string
		asked                  asked
	}
	headless := func(role string) *app.CreatedToken {
		roles := []string{}
		if role != "" {
			roles = append(roles, role)
		}
		return in.token(app.TokenRequest{Agent: name(), Headless: true, Roles: roles})
	}
	slug := func(k *app.CreatedToken) string {
		return one[string](in, `SELECT slug FROM iam.agents WHERE id = $1`, k.AgentID)
	}
	bound := func(role string, k *app.CreatedToken) string {
		return x.add(`INSERT INTO policy.bindings (role_id, agent_id) VALUES ($1, $2)`, role, k.AgentID)
	}
	of := func(person string) *app.CreatedToken {
		return in.token(app.TokenRequest{Agent: name(), User: person, Roles: []string{"connect"}})
	}
	inGroup := func() (group, person string) {
		role, _ := x.role()
		group, person = x.member()
		in.exec(`INSERT INTO policy.bindings (role_id, group_id) VALUES ($1, $2)`, role, group)
		return group, person
	}
	program := func(person string) (client string, s staff) {
		client = "program-" + name()
		k := headless("connect")
		in.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes, redirect_uris) VALUES ($1, 'registered', 'Program', $2, '{mcp}', '{https://client.example.com/callback}')`,
			client, k.AgentID)
		return client, in.staff("somebody", person, 0)
	}
	for _, c := range []struct {
		name, says string
		status     int
		make       func() taken
	}{
		{"a token", "", 401, func() taken {
			k := headless("connect")
			return taken{k.Text, "POST", "/tokens/{id}/revoke", asked{vars: []string{k.ID.String()}}}
		}},
		{"one of my own tokens", "", 401, func() taken {
			k := of(boss.person)
			return taken{k.Text, "POST", "/account/tokens/{id}/revoke", asked{vars: []string{k.ID.String()}}}
		}},
		{"an agent that is switched off", "", 401, func() taken {
			k := headless("connect")
			return taken{k.Text, "POST", "/agents/{slug}/disable", asked{vars: []string{slug(k)}}}
		}},
		{"an agent that is deleted", "", 401, func() taken {
			k := headless("connect")
			return taken{k.Text, "POST", "/agents/{slug}/delete", asked{vars: []string{slug(k)}, form: fields("typed", slug(k))}}
		}},
		{"an agent that no longer acts on its own", "", 401, func() taken {
			k := headless("connect")
			return taken{k.Text, "POST", "/agents/{slug}/edit", asked{vars: []string{slug(k)}, form: fields("name", "Changed", "acts", "people")}}
		}},
		{"a person", "", 401, func() taken {
			who := in.person("Somebody", "connect")
			return taken{of(who).Text, "POST", "/people/{id}/disable", asked{vars: []string{who}}}
		}},
		{"a role of an agent", "unknown tool", 400, func() taken {
			k := headless("")
			role, _ := x.role()
			return taken{k.Text, "POST", "/bindings/{id}/remove", asked{vars: []string{bound(role, k)}}}
		}},
		{"what a role allows", "unknown tool", 400, func() taken {
			k := headless("")
			role, called := x.role()
			bound(role, k)
			return taken{k.Text, "POST", "/roles/{id}/edit", asked{vars: []string{role}, form: fields("do", "save", "name", called, "view", "json", "json", "[]")}}
		}},
		{"a role that is deleted", "unknown tool", 400, func() taken {
			k := headless("")
			role, called := x.role()
			bound(role, k)
			return taken{k.Text, "POST", "/roles/{id}/delete", asked{vars: []string{role}, form: fields("typed", called)}}
		}},
		{"a place in a group", "unknown tool", 400, func() taken {
			group, who := inGroup()
			return taken{of(who).Text, "POST", "/groups/{id}/remove/{user}", asked{vars: []string{group, who}}}
		}},
		{"a group", "unknown tool", 400, func() taken {
			group, who := inGroup()
			return taken{of(who).Text, "POST", "/groups/{id}/delete", asked{vars: []string{group}}}
		}},
		{"a client that is blocked", "", 401, func() taken {
			id, access := r.service(boss, headless("connect").AgentID.String())
			return taken{access, "POST", "/clients/{id}/block", asked{vars: []string{id}}}
		}},
		{"a client that is deleted", "", 401, func() taken {
			id, access := r.service(boss, headless("connect").AgentID.String())
			return taken{access, "POST", "/clients/{id}/delete", asked{vars: []string{id}}}
		}},
		{"the secret of a client", "", 401, func() taken {
			id, access := r.service(boss, headless("connect").AgentID.String())
			return taken{access, "POST", "/clients/{id}/secret", asked{vars: []string{id}}}
		}},
		{"what I allowed a program", "", 401, func() taken {
			client, me := program(boss.person)
			return taken{allows(two, me, client), "POST", "/account/assistants/withdraw", asked{query: fields("client_id", client, "resource", endpoint), form: fields("client_id", client, "resource", endpoint)}}
		}},
		{"what somebody allowed a program", "", 401, func() taken {
			who := in.person("Somebody", "connect")
			client, them := program(who)
			return taken{allows(two, them, client), "POST", "/people/{id}/assistants/withdraw", asked{
				vars: []string{who}, query: fields("client_id", client, "resource", endpoint), form: fields("client_id", client, "resource", endpoint),
			}}
		}},
		{"a person who allowed a program", "", 401, func() taken {
			who := in.person("Somebody", "connect")
			client, them := program(who)
			return taken{allows(two, them, client), "POST", "/people/{id}/disable", asked{vars: []string{who}}}
		}},
		{"the key that signs access tokens", "", 401, func() taken {
			_, access := r.service(boss, headless("connect").AgentID.String())
			return taken{access, "POST", "/system/keys/{purpose}/rotate", asked{vars: []string{"oauth_signing"}, form: fields("how", "once", "typed", "replace")}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := c.make()
			for _, r := range two {
				eventually(t, "it works", 5*time.Second, func() bool { return r.call(k.token, "whoami", "{}").status == http.StatusOK })
			}
			if a := r.open(boss, boss, k.method, k.pattern, k.asked); became(a) != "yes" {
				t.Fatalf("%s: %d %s", k.pattern, a.status, words(a.body))
			}
			for i, r := range two {
				took := eventually(t, "it is refused", time.Second, func() bool {
					a := r.call(k.token, "whoami", "{}")
					return a.status == c.status && strings.Contains(a.body, c.says)
				})
				t.Logf("replica %d: %s", i+1, took.Round(time.Millisecond))
			}
		})
	}

	// The browser of somebody who is signed out by an administrator, and that of somebody who signs out their other browsers.
	who := in.person("Somebody", "member")
	first, second := in.staff("one", who, 0), in.staff("two", who, 0)
	works := func(r *replica, s staff) bool {
		return r.sends(s, http.MethodGet, "/account", "", "").status == http.StatusOK
	}
	for _, r := range two {
		if !works(r, first) || !works(r, second) {
			t.Fatal("the sessions do not work")
		}
	}
	if a := two[0].open(first, first, http.MethodPost, "/account/sessions/others/end", asked{}); became(a) != "yes" {
		t.Fatalf("%d %s", a.status, words(a.body))
	}
	for i, r := range two {
		if !works(r, first) || works(r, second) {
			t.Errorf("replica %d: the other browser is still signed in, or this one is not", i+1)
		}
	}
	if a := two[0].open(boss, boss, http.MethodPost, "/people/{id}/end-sessions", asked{vars: []string{who}}); became(a) != "yes" {
		t.Fatalf("%d %s", a.status, words(a.body))
	}
	for i, r := range two {
		if works(r, first) {
			t.Errorf("replica %d: the person is still signed in", i+1)
		}
	}
}

// What somebody gives works at once at the replica where they gave it: the next page already shows it, and the next call already has it. Somebody who
// has just signed in for the first time is known at every replica.
func TestGivenOnAPage(t *testing.T) {
	in := install(t, "")
	two := in.both()
	r := two[0]
	for i := range 20 {
		who := in.staff("new", in.person("New", "member"), 0)
		if a := two[i%2].sends(who, http.MethodGet, "/account", "", ""); a.status != http.StatusOK {
			t.Fatalf("right after the first sign-in: %d %s", a.status, words(a.body))
		}
	}
	boss := in.staff("boss", in.person("Boss", "administrator"), 0)
	x := &things{in, boss.person}
	for range 20 {
		k := in.token(app.TokenRequest{Agent: name(), Headless: true})
		eventually(t, "the token is known", 5*time.Second, func() bool { return r.call(k.Text, "whoami", "{}").status != http.StatusUnauthorized })
		role, _ := x.role()
		if a := r.rest(boss, http.MethodPost, "/bindings", fmt.Sprintf(`{"role":%q,"kind":"agent","subject":%q}`, role, k.AgentID)); a.status != http.StatusCreated {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if a := r.call(k.Text, "whoami", "{}"); a.status != http.StatusOK {
			t.Fatalf("right after the role was given: %d %s", a.status, a.body)
		}
	}
}

// limits.requests_per_minute counts for each person and each agent, on the pages and in the REST API together. Whoever has used it up holds up
// nobody else, and calls of tools have limits of their own.
func TestRequestsOfEachCaller(t *testing.T) {
	in := install(t, "")
	in.change = func(c *config.Config) { c.Limits.RequestsPerMinute = 60 } // 20 at once
	r := in.start("a")
	busy, calm := in.staff("busy", in.person("Busy", "administrator"), 0), in.staff("calm", in.person("Calm", "administrator"), 0)
	helper := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}})
	script := staff{name: "script", token: r.adminToken(calm, helper.AgentID.String())}

	admitted, last := 0, answer{}
	for i := range 40 {
		path := "/api/v1/roles"
		if i%2 == 0 {
			path = "/roles"
		}
		if last = r.sends(busy, http.MethodGet, path, "", ""); last.status == http.StatusOK {
			admitted++
		}
	}
	if admitted < 15 || admitted > 25 {
		t.Errorf("%d of 40 requests at once were answered", admitted)
	}
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" || last.header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("the REST API says %d %v %s", last.status, last.header, last.body)
	}
	if a := r.sends(busy, http.MethodGet, "/roles", "", ""); a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") == "" || !strings.Contains(a.body, "<main") {
		t.Errorf("the page says %d %v %s", a.status, a.header, a.body)
	}
	for who, s := range map[string]staff{"another person": calm, "a token": script} {
		for _, path := range []string{"/roles", "/api/v1/roles"} {
			if s.token != "" && path == "/roles" {
				continue
			}
			if a := r.sends(s, http.MethodGet, path, "", ""); a.status != http.StatusOK {
				t.Errorf("%s at %s: %d", who, path, a.status)
			}
		}
	}
	tok := in.token(app.TokenRequest{Agent: "assistant", User: busy.person, Roles: []string{"connect"}})
	eventually(t, "tools can still be called for them", 5*time.Second, func() bool { return r.call(tok.Text, "whoami", "{}").status == http.StatusOK })
}
