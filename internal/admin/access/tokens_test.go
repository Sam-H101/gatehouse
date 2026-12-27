package access

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

func nets(list ...string) (out []netip.Prefix) {
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestToken(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	made, err := w.CreateToken(ctx, p, admin.NewToken{
		Name: " Nightly report ", Agent: robot, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeMCP}, Life: 30 * 24 * time.Hour,
		Networks: nets("192.0.2.77/24", "2001:db8::1/64", "192.0.2.0/24"),
	})
	w.done("create", err)
	if made.Name != "Nightly report" || made.Agent.Slug != "robot" || made.User != nil || !slices.Equal(made.Scopes, []string{core.ScopeFilesRead, core.ScopeMCP}) ||
		!slices.Equal(made.Networks, nets("192.0.2.0/24", "2001:db8::/64")) || !made.ExpiresAt.Equal(w.Now().Add(30*24*time.Hour)) || made.CreatedBy.ID != alice {
		t.Errorf("%+v", made.Token)
	}
	// The text is in the answer and nowhere else.
	hash := sha256.Sum256([]byte(made.Text))
	if w.text(`SELECT id FROM iam.api_tokens WHERE secret_hash = $1`, hash[:]) != made.ID.String() || !strings.HasSuffix(made.Text, made.Hint) || len(made.Hint) > 6 {
		t.Errorf("%q does not open the stored token", made.Text)
	}
	secret := strings.TrimSuffix(made.Text, made.Hint)
	secret = secret[len(secret)-20:]
	if strings.Contains(w.log.text(), secret) || strings.Contains(w.state(), secret) {
		t.Error("the text of the token is stored or logged")
	}
	if !strings.Contains(w.log.text(), made.ID.String()) {
		t.Error("the audit log does not say which token it was")
	}

	list := func(f admin.TokenFilter) string {
		page, err := w.Tokens(ctx, p, f)
		if err != nil {
			t.Fatal(err)
		}
		return names(page.Items, func(t admin.Token) string { return t.Name })
	}
	own, err := w.CreateMyToken(ctx, w.as(bob), admin.NewToken{Name: "Mine", Agent: helper, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
	w.done("a token of bob", err)
	w.exec(`INSERT INTO iam.api_token_use (token_id, used_at, source_ip) VALUES ($1, $2, '192.0.2.9')`, own.ID, w.Now())
	for want, f := range map[string]admin.TokenFilter{
		"Mine Nightly report": {}, "Mine": {User: bob}, "Nightly report": {Agent: robot}, "": {User: bob, Agent: robot},
	} {
		if got := list(f); got != want {
			t.Errorf("%+v finds %q, want %q", f, got, want)
		}
	}
	if got := list(admin.TokenFilter{Listing: admin.Listing{Search: made.Hint}}); got != "Nightly report" {
		t.Errorf("its last characters find %q", got)
	}
	if page, err := w.Tokens(ctx, w.as(erin), admin.TokenFilter{User: bob}); err != nil || !page.Items[0].UsedAt.Equal(w.Now()) || page.Items[0].UsedFrom.String() != "192.0.2.9" || page.Items[0].User.Name != "Bob" {
		t.Errorf("%+v, %v", page, err)
	}

	stale := w.as(alice)
	stale.SignedInAt = w.Now().Add(-time.Hour)
	w.done("revoke, without a new sign-in", w.RevokeToken(ctx, stale, made.ID))
	if got := list(admin.TokenFilter{}); got != "Mine" {
		t.Errorf("after revoking: %q", got)
	}
	if got := list(admin.TokenFilter{Dead: true}); got != "Mine Nightly report" {
		t.Errorf("with the dead ones: %q", got)
	}
	before := w.state()
	w.done("revoke once more", w.RevokeToken(ctx, p, made.ID))
	if w.state() != before {
		t.Error("the time of the first revocation is lost")
	}
	if e := w.log.last(); !strings.Contains(string(e.Detail), "was so already") {
		t.Errorf("the audit log says %s", e.Detail)
	}
	w.refused("revoke nothing", core.NotFound, func() error { return w.RevokeToken(ctx, p, id(0x99)) })
	w.pass(2 * time.Hour)
	if got := list(admin.TokenFilter{}); got != "" {
		t.Errorf("after its end: %q", got)
	}
}

func TestTokenRequests(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`INSERT INTO iam.agents (id, slug, name, headless, status) VALUES ($1, 'off', 'Off', true, 'disabled')`, id(23))
	good := func() admin.NewToken {
		return admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour}
	}
	for name, c := range map[string]struct {
		change func(n *admin.NewToken)
		field  string // empty: allowed
	}{
		"as it is":            {func(*admin.NewToken) {}, ""},
		"no name":             {func(n *admin.NewToken) { n.Name = " " }, "name"},
		"no scope":            {func(n *admin.NewToken) { n.Scopes = nil }, "scopes"},
		"a scope of clients":  {func(n *admin.NewToken) { n.Scopes = []string{core.ScopeOffline} }, "scopes"},
		"an invented scope":   {func(n *admin.NewToken) { n.Scopes = []string{core.ScopeMCP, "root"} }, "scopes"},
		"no end":              {func(n *admin.NewToken) { n.Life = 0 }, "expires_at"},
		"an end":              {func(n *admin.NewToken) { n.Life, n.Expires = 0, w.Now().Add(time.Hour) }, ""},
		"an end in the past":  {func(n *admin.NewToken) { n.Life, n.Expires = 0, w.Now().Add(-time.Hour) }, "expires_at"},
		"a life backwards":    {func(n *admin.NewToken) { n.Life = -time.Hour }, "life"},
		"the shortest life":   {func(n *admin.NewToken) { n.Life = time.Minute }, ""},
		"too short":           {func(n *admin.NewToken) { n.Life = time.Minute - 1 }, "life"},
		"the longest life":    {func(n *admin.NewToken) { n.Life = 365 * 24 * time.Hour }, ""},
		"too long":            {func(n *admin.NewToken) { n.Life = 365*24*time.Hour + 1 }, "life"},
		"an end too far away": {func(n *admin.NewToken) { n.Life, n.Expires = 0, w.Now().Add(365*24*time.Hour+time.Microsecond) }, "expires_at"},
		"longer than time":    {func(n *admin.NewToken) { n.Life = 1<<63 - 1 }, "life"},
		"an end after all":    {func(n *admin.NewToken) { n.Life, n.Expires = 0, authz.Forever }, "expires_at"},
		"no network at all":   {func(n *admin.NewToken) { n.Networks = []netip.Prefix{{}} }, "networks"},
		"every address":       {func(n *admin.NewToken) { n.Networks = nets("0.0.0.0/0") }, "networks"},
		"every IPv6 address":  {func(n *admin.NewToken) { n.Networks = nets("192.0.2.0/24", "::/0") }, "networks"},
		"IPv4 in IPv6":        {func(n *admin.NewToken) { n.Networks = nets("::ffff:192.0.2.0/120") }, "networks"},
		"many networks": {func(n *admin.NewToken) {
			for i := range 101 {
				n.Networks = append(n.Networks, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 32))
			}
		}, "networks"},
		"no agent":              {func(n *admin.NewToken) { n.Agent = uuid.UUID{} }, "agent"},
		"an unknown agent":      {func(n *admin.NewToken) { n.Agent = id(0x99) }, "agent"},
		"a disabled agent":      {func(n *admin.NewToken) { n.Agent = id(23) }, "agent"},
		"an agent for a person": {func(n *admin.NewToken) { n.Agent = helper }, "agent"},
	} {
		n := good()
		c.change(&n)
		call := func() error { _, err := w.CreateToken(t.Context(), w.as(alice), n); return err }
		if c.field == "" {
			w.done(name, call())
		} else if e := w.refused(name, core.Invalid, call); e.Field != c.field {
			t.Errorf("%s: the field is %q, want %q (%s)", name, e.Field, c.field, e.Message)
		}
		if n.Agent == robot && c.field != "" {
			w.refused(name+", for oneself", core.Invalid, func() error { _, err := w.CreateMyToken(t.Context(), w.as(bob), n); return err })
		}
	}
	w.refused("a disabled agent for oneself", core.Invalid, func() error {
		n := good()
		n.Agent = id(23)
		_, err := w.CreateMyToken(t.Context(), w.as(bob), n)
		return err
	})
}

func TestHowManyTokens(t *testing.T) {
	t.Parallel()
	w := setup(t)
	fill := func(n int, agent uuid.UUID, user *uuid.UUID) {
		w.exec(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, user_id, scopes, expires_at, revoked_at)
			SELECT 't', sha256(uuid_send(gen_random_uuid())), 'abcd', $2::uuid, $3::uuid, '{mcp}'::text[], $4::timestamptz + interval '1 day' * CASE WHEN n % 2 = 0 THEN 1 ELSE -1 END, NULL FROM generate_series(1, $1::integer * 2) n
			UNION ALL SELECT 't', sha256(uuid_send(gen_random_uuid())), 'abcd', $2::uuid, $3::uuid, '{mcp}'::text[], $4::timestamptz + interval '1 day', now() FROM generate_series(1, 9)`, n, agent, user, w.Now())
	}
	fill(mostOfPerson-1, helper, &bob) // that work, and as many that do not any more
	fill(mostOfAgent-1, robot, nil)
	mineOf := func(user uuid.UUID) func() error {
		return func() error {
			_, err := w.CreateMyToken(t.Context(), w.as(user), admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
			return err
		}
	}
	agents := func() error {
		_, err := w.CreateToken(t.Context(), w.as(alice), admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
		return err
	}
	w.done("the last of a person", mineOf(bob)())
	w.refused("one more of a person", core.Conflict, mineOf(bob))
	w.done("the last of an agent", agents())
	w.refused("one more of an agent", core.Conflict, agents)
	w.pass(2 * time.Hour) // then these two have ended
	w.done("a person after that", mineOf(bob)())
	w.done("an agent after that", agents())
}

// The scope admin opens the administration to a token, which has no sign-in that could be asked for again.
// issued stores the token of a caller, as if Alice had made it, and gives the caller its id.
func (w *world) issued(p *core.Principal, until time.Time, networks ...string) *core.Principal {
	w.t.Helper()
	p.Credential, p.CredentialID = core.APIToken, uuid.NewV7()
	var user *uuid.UUID
	if p.HasUser() {
		user = &p.UserID
	}
	w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, networks, created_by, expires_at) VALUES ($1, 'mine', sha256($1::uuid::text::bytea), 'abcd', $2, $3, $4, $5, $6, $7)`,
		p.CredentialID, p.AgentID, user, p.Scopes, append([]netip.Prefix{}, nets(networks...)...), alice, until)
	return p
}

// What a token makes cannot do more than the token: it ends no later, has no other scope and works from no other network.
func TestTokenOfAToken(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, end := t.Context(), w.Now().Add(10*24*time.Hour)
	w.bind(authz.AgentSubject, helper, w.builtIn(administrator), nil, time.Time{})
	w.bind(authz.AgentSubject, robot, w.builtIn(administrator), nil, time.Time{})
	scopes := []string{core.ScopeAdmin, core.ScopeMCP}
	bound := w.issued(&core.Principal{UserID: alice, AgentID: helper, Scopes: scopes}, end, "192.0.2.0/24", "2001:db8::/32")
	free := w.issued(&core.Principal{UserID: alice, AgentID: helper, Scopes: scopes}, end)
	create := func(p *core.Principal, change func(*admin.NewToken)) (*admin.CreatedToken, error) {
		n := admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Expires: end, Networks: nets("192.0.2.0/24")}
		if change != nil {
			change(&n)
		}
		return w.CreateToken(ctx, p, n)
	}
	for name, change := range map[string]func(*admin.NewToken){
		"the same limits": nil,
		"narrower ones": func(n *admin.NewToken) {
			n.Networks, n.Expires = nets("192.0.2.128/25", "2001:db8:1::/48"), end.Add(-time.Hour)
		},
		"every scope it has": func(n *admin.NewToken) { n.Scopes = scopes },
	} {
		_, err := create(bound, change)
		w.done(name, err)
	}
	_, err := create(free, func(n *admin.NewToken) { n.Networks = nil })
	w.done("without networks, like the token that asks", err)
	for name, c := range map[string]struct {
		field  string
		change func(*admin.NewToken)
	}{
		"a later end":        {"expires_at", func(n *admin.NewToken) { n.Expires = end.Add(time.Second) }},
		"a longer life":      {"life", func(n *admin.NewToken) { n.Life = 11 * 24 * time.Hour }},
		"another scope":      {"scopes", func(n *admin.NewToken) { n.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead} }},
		"from everywhere":    {"networks", func(n *admin.NewToken) { n.Networks = nil }},
		"another network":    {"networks", func(n *admin.NewToken) { n.Networks = nets("198.51.100.0/24") }},
		"a larger network":   {"networks", func(n *admin.NewToken) { n.Networks = nets("192.0.2.0/23") }},
		"one network of two": {"networks", func(n *admin.NewToken) { n.Networks = nets("192.0.2.0/24", "198.51.100.0/24") }},
	} {
		if e := w.refused(name, core.Forbidden, func() error { _, err := create(bound, c.change); return err }); e.Field != c.field {
			t.Errorf("%s: the field is %q", name, e.Field)
		}
	}
	// At a browser there is no such limit.
	w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, time.Time{})
	_, err = create(w.as(bob), func(n *admin.NewToken) { n.Networks, n.Expires = nil, end.Add(24*time.Hour) })
	w.done("a person at a browser", err)

	// Whoever made the token of an agent on its own also has what that token makes.
	alone := w.issued(&core.Principal{AgentID: robot, AgentOnly: true, Scopes: scopes}, end)
	made, err := create(alone, nil)
	w.done("an agent on its own", err)
	if by := w.text(`SELECT created_by FROM iam.api_tokens WHERE id = $1`, made.ID); by != alice.String() {
		t.Errorf("the token of an agent made one, and %s counts as its maker", by)
	}

	w.exec(`UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1`, bound.CredentialID)
	w.refused("a token that was revoked", core.Forbidden, func() error { _, err := create(bound, nil); return err })
	w.exec(`UPDATE iam.api_tokens SET expires_at = $2 WHERE id = $1`, free.CredentialID, w.Now())
	w.refused("a token that has expired", core.Forbidden, func() error { _, err := create(free, nil); return err })
}

func TestScopeAdmin(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	n := admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP, core.ScopeAdmin}, Life: 30 * 24 * time.Hour}
	create := func(p *core.Principal) func() error {
		return func() error { _, err := w.CreateToken(ctx, p, n); return err }
	}
	own := func(p *core.Principal) func() error {
		return func() error { _, err := w.CreateMyToken(ctx, p, n); return err }
	}
	w.done("an administrator", create(w.as(alice))())
	w.done("an administrator for themselves", own(w.as(alice))())
	for name, call := range map[string]func() error{"who may make tokens": create(w.as(carol)), "for themselves": own(w.as(bob))} {
		if e := w.refused(name, core.Forbidden, call); e.Field != "scopes" {
			t.Errorf("%s: the field is %q", name, e.Field)
		}
	}
	// A role that allows as much is not the role. An administrator of one project, or until tomorrow, is not enough either.
	w.role(id(0x60), "all", nil, `[{"action":"*","resource":"**"}]`)
	w.bind(authz.UserSubject, frank, id(0x60), nil, time.Time{})
	w.bind(authz.UserSubject, frank, w.builtIn(administrator), &p1, time.Time{})
	w.refused("another role", core.Forbidden, create(w.as(frank)))
	b := w.bind(authz.UserSubject, frank, w.builtIn(administrator), nil, w.Now().Add(29*24*time.Hour))
	w.refused("an administrator for a shorter time", core.Forbidden, create(w.as(frank)))
	w.exec(`UPDATE policy.bindings SET expires_at = $2 WHERE id = $1`, b, w.Now().Add(30*24*time.Hour))
	w.done("for as long", create(w.as(frank))())
	w.exec(`UPDATE policy.bindings SET expires_at = NULL, user_id = NULL, group_id = $2 WHERE id = $1`, b, eng)
	w.refused("a group without them", core.Forbidden, create(w.as(frank)))
	w.join(eng, frank)
	w.done("through a group", create(w.as(frank))())

	// An agent that acts for an administrator needs the role itself, or its tokens could give more than it has.
	both := w.issued(&core.Principal{UserID: alice, AgentID: helper, Scopes: core.TokenScopes}, w.Now().Add(40*24*time.Hour))
	w.bind(authz.AgentSubject, helper, id(0x60), nil, time.Time{})
	w.refused("an agent without the role", core.Forbidden, create(both))
	w.bind(authz.AgentSubject, helper, w.builtIn(administrator), nil, time.Time{})
	w.done("an agent with the role", create(both)())
	alone := w.issued(&core.Principal{AgentID: robot, AgentOnly: true, Scopes: core.TokenScopes}, w.Now().Add(40*24*time.Hour))
	w.bind(authz.AgentSubject, robot, id(0x60), nil, time.Time{})
	w.refused("an agent on its own", core.Forbidden, create(alone))
}

// Everything about an account is for the person, in a browser. A token that acts for them must not be able to make itself another one.
func TestAccountIsPersonal(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.bind(authz.AgentSubject, helper, w.builtIn(administrator), nil, time.Time{})
	w.bind(authz.AgentSubject, robot, w.builtIn(administrator), nil, time.Time{})
	w.signedIn(alice)
	n := admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour}
	callers := map[string]*core.Principal{
		"a token of the person":     {UserID: alice, Credential: core.APIToken, Scopes: core.TokenScopes},
		"an agent for the person":   {UserID: alice, AgentID: helper, Credential: core.APIToken, Scopes: core.TokenScopes},
		"an agent with the session": {UserID: alice, AgentID: helper, Credential: core.Session, SignedInAt: w.Now()},
		"an agent on its own":       {AgentID: robot, AgentOnly: true, Credential: core.APIToken, Scopes: core.TokenScopes},
		"somebody without a role":   w.as(frank),
	}
	calls := map[string]func(p *core.Principal) error{
		"me":           func(p *core.Principal) error { _, err := w.Me(ctx, p); return err },
		"sessions":     func(p *core.Principal) error { _, err := w.MySessions(ctx, p); return err },
		"end session":  func(p *core.Principal) error { return w.EndMySession(ctx, p, id(0x99)) },
		"end others":   func(p *core.Principal) error { _, err := w.EndMyOtherSessions(ctx, p); return err },
		"tokens":       func(p *core.Principal) error { _, err := w.MyTokens(ctx, p, admin.TokenFilter{}); return err },
		"agents":       func(p *core.Principal) error { _, err := w.AgentsForMe(ctx, p); return err },
		"create token": func(p *core.Principal) error { _, err := w.CreateMyToken(ctx, p, n); return err },
		"revoke token": func(p *core.Principal) error { return w.RevokeMyToken(ctx, p, id(0x99)) },
	}
	if n := reflect.TypeFor[admin.Account]().NumMethod(); n != len(calls) {
		t.Errorf("an account has %d methods, and this looks at %d", n, len(calls))
	}
	for name, call := range calls {
		for who, p := range callers {
			before := w.log.count()
			w.refused(who+": "+name, core.Forbidden, func() error { return call(p) })
			if changes := strings.Contains(name, " "); changes != (w.log.count() > before) || changes && w.log.last().Status != audit.Refused {
				t.Errorf("%s: %s: the audit log has %d new events", who, name, w.log.count()-before)
			}
		}
		w.refused("nobody: "+name, core.Unauthenticated, func() error { return call(nil) })
	}
}

func TestAccount(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(bob)
	w.signedIn(bob)
	w.signedIn(erin)
	w.join(eng, bob)
	w.bind(authz.GroupSubject, eng, roleFiles, nil, time.Time{})
	w.bind(authz.UserSubject, bob, w.builtIn("connect"), nil, time.Time{})

	me, err := w.Me(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(me.Tools)
	if me.User.Name != "Bob" || len(me.Bindings) != 3 || names(me.Groups, func(r admin.Ref) string { return r.Name }) != "engineering" ||
		strings.Join(me.Tools, " ") != "files_read files_write tool_describe tool_invoke tool_search whoami" || strings.Join(me.May, " ") != "account:manage" {
		t.Errorf("%+v", me)
	}
	if boss, err := w.Me(ctx, w.as(alice)); err != nil || !slices.Contains(boss.May, "admin:access") || slices.Contains(boss.May, "tool:call") {
		t.Errorf("%+v, %v", boss, err)
	}
	// Those that have a tool in common with the person come first.
	agents := func(a admin.MyAgent) string { return fmt.Sprintf("%s:%d", a.Slug, a.Tools) }
	if got, err := w.AgentsForMe(ctx, p); err != nil || names(got, agents) != "helper:0 robot:0" {
		t.Errorf("%v, %v", got, err)
	}
	w.bind(authz.AgentSubject, robot, roleEvery, nil, time.Time{})
	if got, err := w.AgentsForMe(ctx, p); err != nil || names(got, agents) != "robot:6 helper:0" {
		t.Errorf("with a role: %v, %v", got, err)
	}
	w.exec(`INSERT INTO iam.agents (slug, name) SELECT 'a' || n, 'Many' FROM generate_series(1, 600) n`)
	if got, err := w.AgentsForMe(ctx, p); err != nil || len(got) != 500 || agents(got[0]) != "robot:6" || agents(got[1]) != "a1:0" {
		t.Errorf("behind many others: %d, %v", len(got), err)
	}
	w.exec(`DELETE FROM iam.agents WHERE name = 'Many'`)
	for scopes, want := range map[string]int{core.ScopeFilesRead: 1, core.ScopeRepoRead: 0, core.ScopeFilesRead + " " + core.ScopeFilesWrite: 2} {
		made, err := w.CreateMyToken(ctx, p, admin.NewToken{Name: "for " + scopes, Agent: robot, Scopes: strings.Fields(scopes), Life: time.Hour})
		if err != nil || made.Tools == nil || *made.Tools != want {
			t.Fatalf("a token with %s: %+v, %v", scopes, made, err)
		}
		list, err := w.MyTokens(ctx, p, admin.TokenFilter{Listing: admin.Listing{Limit: 1}})
		if err != nil || list.Items[0].ID != made.ID || *list.Items[0].Tools != want {
			t.Errorf("in the list: %+v, %v", list, err)
		}
		w.done("revoke it", w.RevokeMyToken(ctx, p, made.ID))
		if list, err = w.MyTokens(ctx, p, admin.TokenFilter{Dead: true}); err != nil || list.Items[0].Tools != nil {
			t.Errorf("when it has ended: %+v, %v", list, err)
		}
	}
	w.exec(`UPDATE iam.agents SET status = 'disabled' WHERE id = $1`, robot)
	if got, err := w.AgentsForMe(ctx, p); err != nil || names(got, agents) != "helper:0" {
		t.Errorf("with a disabled agent: %v, %v", got, err)
	}

	mine, err := w.MySessions(ctx, p)
	if err != nil || len(mine) != 2 || mine[0].Current || mine[1].Current {
		t.Fatalf("%+v, %v", mine, err)
	}
	p.CredentialID = mine[0].ID
	if again, err := w.MySessions(ctx, p); err != nil || !again[0].Current || again[1].Current {
		t.Errorf("%+v, %v", again, err)
	}
	other := uuid.MustParse(w.text(`SELECT min(id::text) FROM iam.sessions WHERE user_id = $1`, erin))
	w.refused("the session of somebody else", core.NotFound, func() error { return w.EndMySession(ctx, p, other) })
	n, err := w.EndMyOtherSessions(ctx, p)
	w.done("end the others", err)
	if left, err := w.MySessions(ctx, p); n != 1 || err != nil || len(left) != 1 || !left[0].Current {
		t.Errorf("ended %d, left %+v, %v", n, left, err)
	}
	old := w.as(bob)
	old.SignedInAt = w.Now().Add(-time.Hour)
	w.done("end this one", w.EndMySession(ctx, old, mine[0].ID))
	if got := w.signIns(bob) + ", " + w.signIns(erin); got != "0 sessions 1 grants, 2 sessions 1 grants" {
		t.Errorf("left: %s", got)
	}
}

func TestOwnTokens(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	n := admin.NewToken{Name: "laptop", Agent: helper, Scopes: []string{core.ScopeMCP}, Life: time.Hour}
	bobs, err := w.CreateMyToken(ctx, w.as(bob), n)
	w.done("bob", err)
	if bobs.User == nil || bobs.User.ID != bob || bobs.CreatedBy.ID != bob {
		t.Errorf("%+v", bobs.Token)
	}
	n.Name = "alice"
	alices, err := w.CreateMyToken(ctx, w.as(alice), n)
	w.done("alice", err)
	stale := w.as(bob)
	stale.SignedInAt = w.Now().Add(-time.Hour)
	w.refused("without a fresh sign-in", core.NeedsSignIn, func() error { _, err := w.CreateMyToken(ctx, stale, n); return err })

	for _, f := range []admin.TokenFilter{{}, {User: alice}, {Dead: true}} { // whoever they ask for
		if page, err := w.MyTokens(ctx, w.as(bob), f); err != nil || len(page.Items) != 1 || page.Items[0].ID != bobs.ID {
			t.Errorf("%+v: %+v, %v", f, page, err)
		}
	}
	w.refused("the token of somebody else", core.NotFound, func() error { return w.RevokeMyToken(ctx, w.as(bob), alices.ID) })
	made, err := w.CreateToken(ctx, w.as(alice), admin.NewToken{Name: "r", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
	w.done("of an agent", err)
	w.refused("the token of an agent", core.NotFound, func() error { return w.RevokeMyToken(ctx, w.as(bob), made.ID) })
	w.done("one's own", w.RevokeMyToken(ctx, stale, bobs.ID))
	if page, err := w.MyTokens(ctx, w.as(bob), admin.TokenFilter{}); err != nil || len(page.Items) != 0 {
		t.Errorf("%+v, %v", page, err)
	}
	// An administrator can end the token of a person, and cannot make one.
	w.done("by an administrator", w.RevokeToken(ctx, w.as(alice), alices.ID))
	n.Agent = helper
	w.refused("by an administrator", core.Invalid, func() error { _, err := w.CreateToken(ctx, w.as(alice), n); return err })
}
