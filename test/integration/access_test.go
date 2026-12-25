package integration

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
)

var update = flag.Bool("update", false, "write what the program does now as the approved result; read the difference before you commit it")

// approved compares a result with the one that somebody has read and stored.
func approved(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	only := func(in, other string) string {
		return strings.Join(slices.DeleteFunc(strings.Split(in, "\n"), func(l string) bool { return slices.Contains(strings.Split(other, "\n"), l) }), "\n")
	}
	t.Errorf("%s has changed. If that is right, run the test with -update and have the difference reviewed.\nnew:\n%s\ngone:\n%s", name, only(got, string(want)), only(string(want), got))
}

// person makes somebody who has signed in at some time.
func (in *installation) person(name string, roles ...string) string {
	in.t.Helper()
	id := newID()
	in.admin(func(c *pgx.Conn) error {
		return pgx.BeginFunc(in.t.Context(), c, func(tx pgx.Tx) error { // as a sign-in does it: nobody sees the person without the roles
			if _, err := tx.Exec(in.t.Context(), `INSERT INTO iam.users (id, display_name) VALUES ($1, $2)`, id, name); err != nil {
				return err
			}
			for _, r := range roles {
				if _, err := tx.Exec(in.t.Context(), `INSERT INTO policy.bindings (role_id, user_id) SELECT id, $2 FROM policy.roles WHERE name = $1`, r, id); err != nil {
					return err
				}
			}
			return nil
		})
	})
	return id
}

// The smallest useful installation: one token from the command line, and a real MCP client that asks who it is.
func TestWhoami(t *testing.T) {
	in := install(t, "")
	r := in.start("a")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}})
	eventually(t, "a running gateway learns of the token", time.Second, func() bool { return r.call(tok.Text, "whoami", "{}").status == http.StatusOK })
	cs := r.connect(tok.Text)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "whoami" {
		t.Fatalf("tools: %+v %v", tools, err)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "whoami"})
	if err != nil || !strings.Contains(text(res), "The agent helper acts on its own.") {
		t.Fatalf("%s %v", text(res), err)
	}
}

// What each role can do through the real endpoint, against the table that somebody has read and approved. Every caller is asked twice:
// what it is shown, and what happens when it calls the tool nevertheless.
func TestPermissionMatrix(t *testing.T) {
	in := install(t, "")
	in.role("writer", `[{"action":"tool:call","resource":"tool/ledger_*"}]`)
	in.role("writer-of-notes", `[{"action":"tool:call","resource":"tool/ledger_*","where":{"item":"note/*"}}]`)
	in.role("careful", `[{"action":"tool:call","resource":"tool/**"},{"effect":"deny","action":"tool:call","resource":"tool/ledger_add"}]`)
	in.role("asking", `[{"action":"tool:call","resource":"tool/ledger_*","confirm":"approval"}]`)
	in.role("far-away", `[{"action":"tool:call","resource":"tool/**","networks":["198.51.100.0/24"]}]`)
	in.role("broken", `[{"action":"tool:call","resource":"tool/**","unless":"friday"}]`)
	in.exec(`INSERT INTO policy.projects (slug, name) VALUES ('other', 'Other')`)
	r := in.start("a")

	alice, bob, gone := in.person("Alice", "member", "administrator"), in.person("Bob", "member"), in.person("Gone", "administrator")
	callers := []struct {
		name   string
		roles  []string // of the agent, which acts on its own when there is no person
		person string
		scopes []string
	}{
		{name: "nothing"},
		{name: "member", roles: []string{"member"}},
		{name: "auditor", roles: []string{"auditor"}},
		{name: "connect", roles: []string{"connect"}},
		{name: "administrator", roles: []string{"administrator"}},
		{name: "administrator-elsewhere"}, // of one project
		{name: "administrator-files-only", roles: []string{"administrator"}, scopes: []string{"files:read"}},
		{name: "writer", roles: []string{"writer"}},
		{name: "writer-of-notes", roles: []string{"writer-of-notes"}},
		{name: "careful", roles: []string{"careful"}},
		{name: "careful-and-administrator", roles: []string{"careful", "administrator"}},
		{name: "asking", roles: []string{"asking"}},
		{name: "far-away", roles: []string{"far-away"}},
		{name: "broken-and-connect", roles: []string{"broken", "connect"}},
		{name: "nothing-for-alice", person: alice},
		{name: "connect-for-alice", roles: []string{"connect"}, person: alice},
		{name: "administrator-for-alice", roles: []string{"administrator"}, person: alice},
		{name: "administrator-for-bob", roles: []string{"administrator"}, person: bob},
		{name: "administrator-for-gone", roles: []string{"administrator"}, person: gone},
	}
	tokens := map[string]*app.CreatedToken{}
	for _, c := range callers {
		tokens[c.name] = in.token(app.TokenRequest{Agent: c.name, Headless: c.person == "", Roles: c.roles, User: c.person, Scopes: c.scopes})
	}
	in.exec(`INSERT INTO policy.bindings (role_id, agent_id, project_id) SELECT r.id, $1, p.id FROM policy.roles r, policy.projects p
		WHERE r.name = 'administrator' AND r.project_id IS NULL AND p.slug = 'other'`, tokens["administrator-elsewhere"].AgentID)
	in.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, gone)
	last := in.token(app.TokenRequest{Agent: "last", Headless: true, Roles: []string{"connect"}})
	eventually(t, "every change has arrived", 5*time.Second, func() bool { return strings.Contains(r.call(last.Text, "whoami", "{}").body, "agent last") })

	calls := []struct{ head, tool, args string }{
		{"whoami", "whoami", `{}`},
		{"ledger_look", "ledger_look", `{"item":"x"}`},
		{"ledger_add x", "ledger_add", `{"item":"x"}`},
		{"ledger_add note/x", "ledger_add", `{"item":"note/x"}`},
	}
	var b strings.Builder
	row := func(cells ...string) {
		for i, c := range cells {
			if i == len(cells)-1 {
				b.WriteString(c + "\n")
			} else {
				fmt.Fprintf(&b, "%-32s ", c)
			}
		}
	}
	row("caller", calls[0].head, calls[1].head, calls[2].head, calls[3].head)
	added := 0
	for _, c := range callers {
		token := tokens[c.name].Text
		list := r.ask(token, "tools/list", "").body
		cells := []string{c.name}
		for _, x := range calls {
			a := r.call(token, x.tool, x.args)
			got := outcome(t, a)
			if got == "allowed" && x.tool == "ledger_add" {
				added++
			}
			if strings.Contains(list, `"name":"`+x.tool+`"`) {
				got += ", shown"
			}
			cells = append(cells, got)
		}
		row(cells...)
	}
	approved(t, "permissions.txt", b.String())
	if n := one[int](in, `SELECT count(*) FROM public.ledger`); n != added {
		t.Errorf("%d calls were allowed to write, and %d rows were written", added, n)
	}
}

// outcome names what became of a call, as the caller sees it.
func outcome(t *testing.T, a answer) string {
	t.Helper()
	for _, o := range []struct {
		status     int
		part, name string
	}{
		{400, "unknown tool", "unknown"},
		{401, "", "no sign-in"},
		{403, "insufficient_scope", "scope missing"},
		{200, "Somebody who may approve calls has to approve", "asks"},
		{200, "not allowed with these arguments", "not with these arguments"},
		{200, `"isError":true`, "failed"},
		{200, `"result":`, "allowed"},
	} {
		if a.status == o.status && strings.Contains(a.body+a.header.Get("WWW-Authenticate"), o.part) {
			return o.name
		}
	}
	t.Errorf("an answer that nobody expects: %d %s", a.status, a.body)
	return "?"
}

// A call without a grant is answered exactly like a call of a tool that does not exist, and the audit log knows the difference.
func TestDeniedLooksUnknown(t *testing.T) {
	in := install(t, "")
	r := in.start("a")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}})
	eventually(t, "the token is known", 5*time.Second, func() bool { return r.call(tok.Text, "whoami", "{}").status == http.StatusOK })
	denied, missing := r.call(tok.Text, "ledger_add", `{"item":"x"}`), r.call(tok.Text, "ledger_zap", `{"item":"x"}`)
	if denied.status != missing.status || strings.ReplaceAll(denied.body, "ledger_add", "ledger_zap") != missing.body || !strings.Contains(denied.body, "unknown tool") {
		t.Errorf("without a grant: %d %s\nwithout a tool: %d %s", denied.status, denied.body, missing.status, missing.body)
	}
	for name := range missing.header {
		if name != "Date" && name != "X-Request-Id" && !slices.Equal(denied.header[name], missing.header[name]) {
			t.Errorf("the header %s tells them apart: %q and %q", name, denied.header[name], missing.header[name])
		}
	}
	if len(denied.header) != len(missing.header) {
		t.Errorf("one answer has more headers: %v and %v", denied.header, missing.header)
	}
	for _, c := range []struct {
		a                    answer
		tool, reason, status string
	}{{denied, "ledger_add", "no_agent_grant", "refused"}, {missing, "ledger_zap", "unknown_tool", "refused"}} {
		q := `SELECT coalesce(string_agg(tool || ' ' || decision || ' ' || coalesce(reason, '') || ' ' || status, ', '), '') FROM audit.events WHERE request_id = $1`
		id := c.a.header.Get("X-Request-Id")
		eventually(t, "the event is stored", 5*time.Second, func() bool { return one[string](in, q, id) != "" })
		if got, want := one[string](in, q, id), c.tool+" deny "+c.reason+" "+c.status; got != want {
			t.Errorf("audit log: %q, want %q", got, want)
		}
	}
	if n := one[int](in, `SELECT count(*) FROM public.ledger`); n != 0 {
		t.Errorf("%d rows were written", n)
	}
}

// signed asks the second provider, which signs whatever it is told to, for an access token with an audience of our choice.
func signed(t *testing.T, issuer, audience string) string {
	t.Helper()
	const back = "https://client.example.com/callback"
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	claims, _ := json.Marshal(map[string]any{"aud": audience, "scope": "mcp", "sub": "robot"})
	q := url.Values{"client_id": {"robot"}, "response_type": {"code"}, "redirect_uri": {back}, "scope": {"openid"}, "state": {"12345678"}}
	a := do(t, plain, http.MethodPost, issuer+"/authorize?"+q.Encode(), form, url.Values{"username": {"robot"}, "claims": {string(claims)}}.Encode())
	to, err := url.Parse(a.header.Get("Location"))
	if err != nil || to.Query().Get("code") == "" {
		t.Fatalf("no code: %d %s", a.status, a.body)
	}
	a = do(t, plain, http.MethodPost, issuer+"/token", form, url.Values{
		"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")}, "client_id": {"robot"}, "client_secret": {"x"}, "redirect_uri": {back},
	}.Encode())
	var out struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(a.body), &out); err != nil || out.Token == "" {
		t.Fatalf("no token: %d %s", a.status, a.body)
	}
	return out.Token
}

// A token from an authorization server that we trust is still of no use here when it was made for another server.
func TestTokenForAnotherAudience(t *testing.T) {
	issuer := service(t, "GATEHOUSE_TEST_IDP2")
	in := install(t, "")
	in.change = func(c *config.Config) { // the test provider has no https, which the configuration would refuse
		c.Auth.External = []config.External{{
			Issuer: issuer, Audience: endpoint, UserIssuer: issuer, Types: []string{"JWT"}, Algorithms: []string{"RS256"}, ClientClaim: "sub",
			AllowNetworks: networks(t, issuer),
		}}
	}
	agent := in.token(app.TokenRequest{Agent: "robot", Headless: true, Roles: []string{"connect"}}).AgentID
	in.exec(`INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, scopes) VALUES ($2, 'robot', 'registered', 'Robot', $1, '{mcp}')`, agent, issuer)
	r := in.start("a")
	ours := signed(t, issuer, endpoint)
	eventually(t, "the provider's keys are known", 10*time.Second, func() bool { return r.call(ours, "whoami", "{}").status == http.StatusOK })
	if a := r.call(ours, "whoami", "{}"); !strings.Contains(a.body, "The agent robot acts on its own.") {
		t.Errorf("a token for this server: %d %s", a.status, a.body)
	}
	nothing := r.call("nothing", "whoami", "{}")
	for _, audience := range []string{"https://other.example.com/mcp", base, endpoint + "/", endpoint + "2", "http" + strings.TrimPrefix(endpoint, "https"), "https://gatehouse.localhost/mcp"} {
		a := r.call(signed(t, issuer, audience), "whoami", "{}")
		if a.status != http.StatusUnauthorized || a.body != nothing.body || a.header.Get("WWW-Authenticate") != nothing.header.Get("WWW-Authenticate") {
			t.Errorf("a token for %s: %d %s", audience, a.status, a.body)
		}
	}
}
