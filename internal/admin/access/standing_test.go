package access

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// A role that refuses the audit log hides what happens where it is given. Only somebody who is an administrator everywhere can make or give one.
func TestNobodyHidesTheLog(t *testing.T) {
	t.Parallel()
	deny := func(action, resource string) string {
		return `[{"action":"` + action + `","resource":"` + resource + `","effect":"deny"}]`
	}
	hiding := []string{
		deny("audit:read", "**"), deny("audit:read", "*"), deny("audit:read", "audit"), deny("audit:read", "a*t"), deny("audit:*", "**"), deny("*", "**"),
		`[{"action":"tool:call","resource":"tool/files_*"},{"action":"audit:read","resource":"audit","effect":"deny","networks":["192.0.2.0/24"]}]`,
	}
	for i, grants := range hiding {
		t.Run(grants, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			ctx := t.Context()
			made := id(0x60)
			w.role(made, "hides", nil, grants) // as an administrator made it for another purpose
			w.bind(authz.GroupSubject, eng, made, &p1, time.Time{})
			w.role(id(0x61), "mine", &p1, grantFiles)
			for name, call := range map[string]func(p *core.Principal) error{
				"make one": func(p *core.Principal) error {
					_, err := w.CreateRole(ctx, p, admin.RoleEdit{Name: "quiet", Project: p1, Grants: parse(t, grants)})
					return err
				},
				"turn one into it": func(p *core.Principal) error {
					_, err := w.UpdateRole(ctx, p, id(0x61), admin.RoleEdit{Name: "mine", Project: p1, Grants: parse(t, grants), Revision: 1})
					return err
				},
				"give one to the auditor": func(p *core.Principal) error {
					_, err := w.Bind(ctx, p, admin.NewBinding{Role: made, Kind: authz.UserSubject, Subject: erin, Project: p1})
					return err
				},
			} {
				e := w.refused(name, core.Forbidden, func() error { return call(w.as(dave)) })
				if !strings.Contains(e.Message, "audit:read") {
					t.Errorf("%s: they hear %q", name, e.Message)
				}
			}
			// Somebody who manages access everywhere is not an administrator yet.
			w.refused("give one everywhere", core.Forbidden, func() error {
				_, err := w.Bind(ctx, w.as(carol), admin.NewBinding{Role: made, Kind: authz.UserSubject, Subject: erin})
				return err
			})
			w.refused("put the auditor into its group", core.Forbidden, func() error { return w.SetMember(ctx, w.as(carol), eng, erin, true) })
			if !w.guard.Can(w.as(erin), core.AuditRead, "audit", p1) {
				t.Error("the auditor lost a project")
			}
			if i == 0 {
				_, err := w.Bind(ctx, w.as(alice), admin.NewBinding{Role: made, Kind: authz.UserSubject, Subject: erin, Project: p1})
				w.done("an administrator", err)
				if w.guard.Can(w.as(erin), core.AuditRead, "audit", p1) {
					t.Error("the role refuses nothing, so this test shows nothing")
				}
			}
		})
	}
	// What does not touch the log is theirs to refuse.
	w := setup(t)
	for i, grants := range []string{deny("tool:call", "tool/files_write"), `[{"action":"tool:call","resource":"tool/files_*"}]`} {
		_, err := w.CreateRole(t.Context(), w.as(dave), admin.RoleEdit{Name: fmt.Sprintf("careful-%d", i), Project: p1, Grants: parse(t, grants)})
		w.done(grants, err)
	}
}

// The provider decides who is in its groups, and a role of a group can refuse something. The last administrator who is allowed everything does not
// get into such a group.
func TestJoin(t *testing.T) {
	t.Parallel()
	never := time.Time{}
	join := func(w *world, user uuid.UUID, groups ...uuid.UUID) string {
		w.t.Helper()
		var left []uuid.UUID
		if err := pgx.BeginFunc(t.Context(), w.d.Pool, func(tx pgx.Tx) (err error) {
			left, err = Join(t.Context(), tx, user, groups, w.Now())
			return err
		}); err != nil {
			w.t.Fatal(err)
		}
		in := w.text(`SELECT string_agg(g.name, ' ' ORDER BY g.name) FROM iam.memberships m JOIN iam.groups g ON g.id = m.group_id WHERE m.user_id = $1`, user)
		if n := w.text(`SELECT count(*) FROM iam.left_out WHERE user_id = $1`, user); n != fmt.Sprint(len(left)) {
			w.t.Errorf("%s are noted, and %d left out", n, len(left))
		}
		return fmt.Sprintf("in %s, out %d", in, len(left))
	}
	third := id(13)
	for name, c := range map[string]struct {
		before func(w *world)
		who    uuid.UUID
		want   string
	}{
		"nothing is refused":       {func(w *world) { w.bind(authz.GroupSubject, ops, roleFiles, nil, never) }, alice, "in operations plain, out 0"},
		"a deny":                   {func(w *world) { w.bind(authz.GroupSubject, ops, roleNoFiles, nil, never) }, alice, "in plain, out 1"},
		"a deny in one project":    {func(w *world) { w.bind(authz.GroupSubject, ops, roleNoFiles, &p1, never) }, alice, "in plain, out 1"},
		"a role that nobody reads": {func(w *world) { w.bind(authz.GroupSubject, ops, roleBroken, nil, never) }, alice, "in plain, out 1"},
		"a deny that has ended":    {func(w *world) { w.bind(authz.GroupSubject, ops, roleNoFiles, nil, w.Now().Add(-time.Hour)) }, alice, "in operations plain, out 0"},
		"a deny for somebody else": {func(w *world) { w.bind(authz.GroupSubject, ops, roleNoFiles, nil, never) }, bob, "in operations plain, out 0"},
		"there is another one": {func(w *world) {
			w.bind(authz.GroupSubject, ops, roleNoFiles, nil, never)
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, never)
		}, alice, "in operations plain, out 0"},
		"the other one is refused": {func(w *world) {
			w.bind(authz.GroupSubject, ops, roleNoFiles, nil, never)
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, never)
			w.join(ops, bob)
		}, alice, "in plain, out 1"},
		"she is one by a group": {func(w *world) {
			w.bind(authz.GroupSubject, ops, roleNoFiles, nil, never)
			w.bind(authz.GroupSubject, third, w.builtIn(administrator), nil, never)
		}, bob, "in operations plain, out 0"},
		"the only one by that group": {func(w *world) {
			w.bind(authz.GroupSubject, ops, roleNoFiles, nil, never)
			w.bind(authz.GroupSubject, third, w.builtIn(administrator), nil, never)
			w.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, alice)
		}, bob, "in plain, out 1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, order := range [][]uuid.UUID{{ops, third}, {third, ops}} { // the provider may name them in any
				w := setup(t)
				w.exec(`INSERT INTO iam.groups (id, name, issuer, claim_value) VALUES ($1, 'plain', 'https://login.example.com', 'plain')`, third)
				c.before(w)
				if got := join(w, c.who, order...); got != c.want {
					t.Errorf("%s, want %s", got, c.want)
				}
			}
		})
	}
}

// Whoever takes a person off the list of those who may do something must not be asked for a password first when something goes wrong.
func TestTakingAwayNeverAsks(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, stale := t.Context(), w.as(alice)
	stale.SignedInAt = w.Now().Add(-time.Hour)
	e := admin.AgentEdit{Slug: "robot", Name: "Robot", Active: false, Headless: true}
	for name, change := range map[string]func(*admin.AgentEdit){
		"and a new name":        func(e *admin.AgentEdit) { e.Name = "Other" },
		"and a new description": func(e *admin.AgentEdit) { e.Description = "x" },
		"and people behind it":  func(e *admin.AgentEdit) { e.Headless = false },
		"and searching":         func(e *admin.AgentEdit) { e.Discovery = true },
		"nothing but the name":  func(e *admin.AgentEdit) { e.Active, e.Name = true, "Other" },
	} {
		x := e
		change(&x)
		w.refused("disable "+name, core.NeedsSignIn, func() error { return w.editAgent(ctx, stale, x) })
	}
	x := e
	x.Revision = 7
	w.refused("disable another state", core.NeedsSignIn, func() error { _, err := w.UpdateAgent(ctx, stale, x); return err })
	w.done("disable", w.editAgent(ctx, stale, e))
	w.refused("enable", core.NeedsSignIn, func() error { e.Active = true; return w.editAgent(ctx, stale, e) })
	w.done("delete", w.DeleteAgent(ctx, stale, "robot"))
	w.refused("an auditor", core.Forbidden, func() error { return w.DeleteAgent(ctx, w.as(erin), "helper") })
}

// What goes away along with something cannot be looked up afterwards, so the log has it.
func TestTheLogHasWhatWasRemoved(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	type lost struct {
		Bindings, Tokens, Roles []map[string]any
		Members, Clients        []string
		MoreMembers             int `json:"more_members"`
		Before                  map[string]any
		Grants                  []map[string]any
	}
	outcome := func(what string, err error) lost {
		t.Helper()
		w.done(what, err)
		var d struct{ Outcome lost }
		if err := json.Unmarshal(w.log.last().Detail, &d); err != nil {
			t.Fatalf("%s: %v in %s", what, err, w.log.last().Detail)
		}
		return d.Outcome
	}

	w.exec(`INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, status, scopes, redirect_uris, grant_types, auth_method)
		VALUES ('', 'mine', 'registered', 'Mine', $1, 'approved', '{mcp}', '{}', '{}', 'none')`, helper)
	w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, expires_at) VALUES
		($1, 'Laptop', sha256('t'), 'abcd', $2, $3, '{mcp}', now() + interval '1 day'), ($4, 'Old', sha256('o'), 'abcd', $2, $3, '{mcp}', now() - interval '1 day')`,
		id(0x70), helper, bob, id(0x71))
	w.bind(authz.AgentSubject, helper, roleFiles, &p1, w.Now().Add(time.Hour))
	got := outcome("an agent", w.DeleteAgent(ctx, p, "helper"))
	if len(got.Bindings) != 1 || got.Bindings[0]["role"] != "files" || got.Bindings[0]["project"] != p1.String() || got.Bindings[0]["expires_at"] == nil {
		t.Errorf("the bindings are %v", got.Bindings)
	}
	if len(got.Tokens) != 1 || got.Tokens[0]["id"] != id(0x70).String() || got.Tokens[0]["name"] != "Laptop" || got.Tokens[0]["user"] != bob.String() || len(got.Clients) != 1 {
		t.Errorf("the tokens are %v, the clients %v", got.Tokens, got.Clients)
	}

	if _, err := w.UpdateRole(ctx, p, roleOfOne, admin.RoleEdit{Name: "readers", Project: p1, Grants: parse(t, grantNoFiles), Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(outcome("a role that changes", nil).Before["grants"]); !strings.Contains(string(b), "files_*") {
		t.Errorf("the grants before are %s", b)
	}
	w.bind(authz.UserSubject, bob, roleOfOne, &p1, time.Time{})
	got = outcome("a project", w.DeleteProject(ctx, p, "one"))
	if len(got.Roles) != 1 || got.Roles[0]["name"] != "readers" || !strings.Contains(fmt.Sprint(got.Roles[0]["grants"]), "files_write") || len(got.Bindings) != 2 {
		t.Errorf("the roles are %v, the bindings %v", got.Roles, got.Bindings)
	}

	w.exec(`INSERT INTO iam.users (display_name) SELECT 'Somebody ' || n FROM generate_series(1, 700) n`)
	w.exec(`INSERT INTO iam.memberships (group_id, user_id) SELECT $1, id FROM iam.users WHERE display_name LIKE 'Somebody %'`, eng)
	w.bind(authz.GroupSubject, eng, roleFiles, nil, time.Time{})
	got = outcome("a group", w.DeleteGroup(ctx, p, eng))
	if len(got.Bindings) != 1 || got.Bindings[0]["subject"] != eng.String() || len(got.Members) < 100 || len(got.Members)+got.MoreMembers != 700 {
		t.Errorf("the bindings are %v, and %d members with %d more", got.Bindings, len(got.Members), got.MoreMembers)
	}

	w.bind(authz.UserSubject, frank, roleFiles, nil, time.Time{})
	got = outcome("a role", w.DeleteRole(ctx, p, roleFiles))
	if len(got.Bindings) != 1 || got.Bindings[0]["subject"] != frank.String() || len(got.Grants) != 1 {
		t.Errorf("the bindings are %v, the grants %v", got.Bindings, got.Grants)
	}
}

// The largest things still leave an event that has a list of what went away.
func TestWhatWasRemovedFits(t *testing.T) {
	t.Parallel()
	w := setup(t)
	big := func(n int) string {
		grants := make([]string, 100)
		for i := range grants {
			grants[i] = fmt.Sprintf(`{"action":"tool:call","resource":"tool/files_%03d_%s"}`, i, strings.Repeat("x", n))
		}
		return "[" + strings.Join(grants, ",") + "]"
	}
	for i := range 4 {
		w.role(id(0x60+i), fmt.Sprintf("big-%d", i), &p1, big(100))
	}
	w.exec(`INSERT INTO policy.bindings (role_id, project_id, user_id) SELECT r.id, $1, u.id FROM policy.roles r, iam.users u WHERE r.project_id = $1`, p1)
	w.done("a project", w.DeleteProject(t.Context(), w.as(alice), "one"))
	d := w.log.last().Detail
	var got struct {
		Outcome struct {
			Roles []struct {
				Name   string
				Grants json.RawMessage
				Sum    string `json:"grants_sha256"`
			}
			Bindings []any
		}
	}
	if err := json.Unmarshal(d, &got); err != nil || len(d) > audit.MaxDetail || len(got.Outcome.Roles) != 5 || len(got.Outcome.Bindings) < 20 {
		t.Fatalf("%d bytes, %d roles, %d bindings, %v", len(d), len(got.Outcome.Roles), len(got.Outcome.Bindings), err)
	}
	for _, r := range got.Outcome.Roles {
		if (len(r.Grants) > 0) == (r.Sum != "") {
			t.Errorf("%s has %d bytes of grants and the hash %q", r.Name, len(r.Grants), r.Sum)
		}
	}
}

// A client goes with its agent, and what people allowed it as well. Approved again for another agent, it has to ask.
func TestConsentsGoWithTheAgent(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, status, scopes, redirect_uris, grant_types, auth_method)
		SELECT '', x.client, 'registered', x.client, x.agent, 'approved', '{mcp}', '{}', '{}', 'none' FROM (VALUES ('mine', $1::uuid), ('theirs', $2)) x (client, agent)`, helper, robot)
	w.exec(`INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash, agent_id) SELECT $1, client_id, 'https://gatehouse.example.com/mcp', '{mcp}', sha256('r'),
		agent_id FROM oauth.clients`, bob)
	// Written by a replica of the version before, which names no agent.
	w.exec(`INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) VALUES ($1, 'mine', 'https://gatehouse.example.com/mcp', '{mcp}', sha256('r'))`, frank)
	w.exec(`INSERT INTO oauth.documents (client_id, domain, metadata, fetched_at, expires_at) VALUES ('mine', 'example.com', '{}', now(), now() + interval '1 day')`)
	w.done("delete", w.DeleteAgent(t.Context(), w.as(alice), "helper"))
	if got := w.text(`SELECT string_agg(client_id, ' ') FROM oauth.consents`); got != "theirs" {
		t.Errorf("consents of %s are left", got)
	}
	if got := w.text(`SELECT count(*) FROM oauth.documents`); got != "0" {
		t.Errorf("%s documents are left", got)
	}
}
