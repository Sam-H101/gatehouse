package integration

import (
	"html"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
)

// The groups of the provider come with every sign-in, and nobody here decides about them. A role of such a group that refuses something must not
// end with an installation that nobody can administer any more.
func TestLastAdministratorOutlivesTheGroupsOfTheProvider(t *testing.T) {
	issuer := service(t, "GATEHOUSE_TEST_IDP2")
	in := install(t, "")
	in.change = func(c *config.Config) { // the test provider has no https, which the configuration would refuse
		second := c.Auth.Issuers[0]
		second.Name, second.URL, second.AllowNetworks = "Second", issuer, networks(t, issuer)
		c.Auth.Issuers, c.Auth.Administrators = []config.Issuer{second}, []string{issuer + " dora"}
	}
	r := in.start("a")
	signIn := func(name string, status int) page {
		t.Helper()
		b := r.browser()
		start := b.get("/")
		m := regexp.MustCompile(`href="(/auth/login[^"]*)"`).FindStringSubmatch(start.body)
		if m == nil {
			t.Fatalf("no sign-in on %s: %d %s", start.url, start.status, start.body)
		}
		form := b.get(html.UnescapeString(m[1])) // it is sent to its own address
		p := b.send(http.MethodPost, form.url.String(), url.Values{"username": {name}, "claims": {`{"groups": ["restricted"]}`}})
		if p.status != status || p.url.Path != "/" || !strings.Contains(p.body, "<bdi>"+name+"</bdi>") {
			t.Fatalf("%s landed on %s: %d %s", name, p.url, p.status, p.body)
		}
		return p
	}
	signIn("erik", http.StatusOK) // this makes the group
	in.role("nothing", `[{"action":"*","resource":"**","effect":"deny"}]`)
	in.exec(`INSERT INTO policy.bindings (role_id, group_id) SELECT r.id, g.id FROM policy.roles r, iam.groups g WHERE r.name = 'nothing' AND g.name = 'restricted'`)

	home := signIn("dora", http.StatusOK)
	if !strings.Contains(home.body, "<h1>Dashboard</h1>") || !strings.Contains(home.body, "People are missing in a group") {
		t.Errorf("the last administrator sees %s", home.body)
	}
	if n := one[int](in, `SELECT count(*) FROM iam.memberships m JOIN iam.identities i ON i.user_id = m.user_id WHERE i.subject = 'dora'`); n != 0 {
		t.Error("the last administrator is in the group")
	}
	eventually(t, "the audit log says who was left out", 5*time.Second, func() bool {
		return one[int](in, `SELECT count(*) FROM audit.events WHERE action = 'iam.membership.create' AND status = 'refused' AND reason = 'last_administrator'
			AND person_id = (SELECT user_id FROM iam.identities WHERE subject = 'dora')`) == 1
	})

	// With a second one there is nothing to protect.
	in.exec(`INSERT INTO iam.users (id, display_name) VALUES ('00000000-0000-7000-8000-000000000001', 'Frida')`)
	in.exec(`INSERT INTO policy.bindings (role_id, user_id) SELECT id, '00000000-0000-7000-8000-000000000001' FROM policy.roles WHERE built_in AND name = 'administrator'`)
	signIn("dora", http.StatusForbidden)
}

// A token that is used from where it should not be may have been stolen. The caller hears nothing, and the audit log says which token it is.
func TestStolenTokenIsInTheAuditLog(t *testing.T) {
	in := install(t, "")
	r := in.start("a")
	bound := in.token(app.TokenRequest{Agent: "robot", Headless: true, Roles: []string{"connect"}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	open := in.token(app.TokenRequest{Agent: "robot"})
	eventually(t, "the tokens are known", 5*time.Second, func() bool { return r.ask(open.Text, "tools/list", "").status == http.StatusOK })
	unknown := r.ask("nothing", "tools/list", "")
	if a := r.ask(bound.Text, "tools/list", ""); a.status != http.StatusUnauthorized || a.body != unknown.body {
		t.Errorf("from another network: %d %s", a.status, a.body)
	}
	in.exec(`UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1`, open.ID)
	eventually(t, "the token is revoked", 5*time.Second, func() bool { return r.ask(open.Text, "tools/list", "").status == http.StatusUnauthorized })
	for reason, id := range map[string]any{"another_network": bound.ID, "token_revoked": open.ID} {
		eventually(t, reason+" is in the audit log", 5*time.Second, func() bool {
			return one[int](in, `SELECT count(*) FROM audit.events WHERE action = 'iam.token.refuse' AND status = 'refused' AND decision = 'deny' AND reason = $1
				AND token_id = $2 AND source_ip IS NOT NULL AND agent_id = (SELECT id FROM iam.agents WHERE slug = 'robot')`, reason, id) > 0
		})
	}
	if strings.Contains(r.log.String(), bound.Text) {
		t.Error("the log has the token itself")
	}
}
