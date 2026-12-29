package access

import (
	"context"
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

// signedIn gives a person two browser sessions and a client that acts for them.
func (w *world) signedIn(user uuid.UUID) {
	w.t.Helper()
	for range 2 {
		w.exec(`INSERT INTO iam.sessions (id_hash, id, user_id, issuer, subject, expires_at) VALUES (sha256(uuid_send(gen_random_uuid())), uuidv7(), $1, 'https://login.example.com', 's', now() + interval '1 day')`, user)
	}
	w.exec(`INSERT INTO oauth.grants (id, client_id, user_id) VALUES (gen_random_uuid()::text, 'https://client.example.com', $1)`, user)
}

func (w *world) signIns(user uuid.UUID) string {
	w.t.Helper()
	return w.text(`SELECT (SELECT count(*) FROM iam.sessions WHERE user_id = $1) || ' sessions ' || (SELECT count(*) FROM oauth.grants WHERE user_id = $1 AND revoked_at IS NULL) || ' grants'`, user)
}

// allows lets an agent call a tool without asking the person, as the page of a call does.
func (w *world) allows(user, agent uuid.UUID, tool string) {
	w.t.Helper()
	w.exec(`INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, approval_id)
		VALUES ($1, $2, $3, sha256('x'), now(), now() + interval '7 days', uuidv7())`, user, agent, tool)
}

// allowed says who does not have to be asked, as "person of an agent: tool".
func (w *world) allowed() string {
	w.t.Helper()
	return w.text(`SELECT coalesce(string_agg(u.display_name || ' ' || s.tool, ', ' ORDER BY u.display_name, s.tool), '') FROM tools.standing s JOIN iam.users u ON u.id = s.user_id
		WHERE s.ended_at IS NULL`)
}

// Whoever comes back is asked again, and so is everybody for an agent that comes back.
func TestStandingPermissionsEnd(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	w.allows(bob, helper, "one")
	w.allows(bob, robot, "two")
	w.allows(erin, helper, "one")
	w.allows(erin, robot, "two")
	w.done("disable", w.SetUserActive(ctx, p, bob, false))
	if got := w.allowed(); got != "Erin one, Erin two" {
		t.Errorf("left after a person was disabled: %s", got)
	}
	if e := w.log.last(); !strings.Contains(string(e.Detail), `"ended_standing_permissions":2`) {
		t.Errorf("the audit log says %s", e.Detail)
	}
	if by := w.text(`SELECT count(*) FROM tools.standing WHERE ended_by = $1`, alice); by != "2" {
		t.Errorf("Alice has ended %s", by)
	}
	w.allows(bob, helper, "late") // the page of a call that was open at that moment
	w.done("enable", w.SetUserActive(ctx, p, bob, true))
	if got := w.allowed(); got != "Erin one, Erin two" {
		t.Errorf("left after the person was enabled: %s", got)
	}

	a, err := w.Agent(ctx, p, "helper")
	if err != nil {
		t.Fatal(err)
	}
	e := admin.AgentEdit{Slug: a.Slug, Name: "Another name", Description: a.Description, Active: true, Discovery: a.Discovery}
	w.done("rename", w.editAgent(ctx, p, e))
	if got := w.allowed(); got != "Erin one, Erin two" {
		t.Errorf("a new name has ended something: %s", got)
	}
	e.Active = false
	w.done("disable an agent", w.editAgent(ctx, p, e))
	if got := w.allowed(); got != "Erin two" {
		t.Errorf("left after an agent was disabled: %s", got)
	}
	if e := w.log.last(); !strings.Contains(string(e.Detail), `"ended_standing_permissions":1`) {
		t.Errorf("the audit log says %s", e.Detail)
	}
	w.allows(bob, helper, "late")
	e.Active = true
	w.done("enable the agent", w.editAgent(ctx, p, e))
	if got := w.allowed(); got != "Erin two" {
		t.Errorf("left after the agent was enabled: %s", got)
	}
	w.allows(bob, helper, "one")
	w.done("delete the agent", w.DeleteAgent(ctx, p, "helper"))
	if got := w.allowed(); got != "Erin two" {
		t.Errorf("left after the agent was deleted: %s", got)
	}
	if e := w.log.last(); !strings.Contains(string(e.Detail), `"ended_standing_permissions":1`) {
		t.Errorf("the audit log says %s", e.Detail)
	}
}

func TestDisable(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.signedIn(bob)
	w.signedIn(erin)
	w.done("disable", w.SetUserActive(ctx, w.as(alice), bob, false))
	if got := w.signIns(bob); got != "0 sessions 0 grants" {
		t.Errorf("a disabled person still has %s", got)
	}
	if got := w.signIns(erin); got != "2 sessions 1 grants" {
		t.Errorf("somebody else is left with %s", got)
	}
	if e := w.log.last(); e.Action != "iam.user.disable" || !strings.Contains(string(e.Detail), `"ended_sessions":2,"revoked_grants":1`) {
		t.Errorf("the audit log says %s %s", e.Action, e.Detail)
	}
	if u, err := w.User(ctx, w.as(alice), bob); err != nil || u.Active {
		t.Errorf("%+v, %v", u, err)
	}
	// A sign-in that was under way at that moment has left a session. It must not work when the person is enabled again.
	w.signedIn(bob)
	stale := w.as(alice)
	stale.SignedInAt = w.Now().Add(-time.Hour)
	w.refused("enable with an old sign-in", core.NeedsSignIn, func() error { return w.SetUserActive(ctx, stale, bob, true) })
	w.done("enable", w.SetUserActive(ctx, w.as(alice), bob, true))
	if got := w.signIns(bob); got != "0 sessions 0 grants" {
		t.Errorf("enabled with %s", got)
	}
	w.signedIn(bob)
	w.done("enable once more", w.SetUserActive(ctx, w.as(alice), bob, true))
	if got := w.signIns(bob); got != "2 sessions 1 grants" {
		t.Errorf("a second click ended something: %s are left", got)
	}
	w.refused("a person who is not there", core.NotFound, func() error { return w.SetUserActive(ctx, w.as(alice), id(0x99), false) })
}

// All in one transaction: when one part cannot be done, the person is not disabled either, and nobody believes that they are.
func TestDisableIsWhole(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.signedIn(bob)
	conn, err := pgx.Connect(t.Context(), w.d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	w.allows(bob, helper, "one")
	for _, table := range []string{"oauth.grants", "iam.sessions", "tools.standing"} {
		if _, err := conn.Exec(t.Context(), `CREATE OR REPLACE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''no''; END';
			CREATE TRIGGER fail BEFORE UPDATE OR DELETE ON `+table+` FOR EACH STATEMENT EXECUTE FUNCTION public.fail()`); err != nil {
			t.Fatal(err)
		}
		w.refused(table, core.Internal, func() error { return w.SetUserActive(t.Context(), w.as(alice), bob, false) })
		if e := w.log.last(); e.Status != audit.Failed {
			t.Errorf("%s: the audit log says %s", table, e.Status)
		}
		if _, err := conn.Exec(t.Context(), `DROP TRIGGER fail ON `+table); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEndSessions(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.signedIn(bob)
	n, err := w.EndSessions(t.Context(), w.as(alice), bob)
	w.done("end sessions", err)
	if got := w.signIns(bob); n != 2 || got != "0 sessions 1 grants" {
		t.Errorf("ended %d, left %s", n, got)
	}
	w.refused("nobody", core.NotFound, func() error { _, err := w.EndSessions(t.Context(), w.as(alice), id(0x99)); return err })
}

func TestGroups(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	g, err := w.CreateGroup(ctx, p, "  Data team ", "People who\r\nlook at data.\n")
	w.done("create", err)
	if g.Name != "Data team" || g.Description != "People who\nlook at data." {
		t.Errorf("%+v", g)
	}
	if e := w.refused("the same name", core.Conflict, func() error { _, err := w.CreateGroup(ctx, p, "Data team", ""); return err }); e.Field != "name" {
		t.Errorf("the field is %q", e.Field)
	}
	w.refused("renamed to the same name", core.Conflict, func() error { return w.editGroup(ctx, p, g.ID, "engineering", "") })
	w.done("rename", w.editGroup(ctx, p, g.ID, "Data", ""))
	w.done("a member", w.SetMember(ctx, p, g.ID, bob, true))
	w.done("the member once more", w.SetMember(ctx, p, g.ID, bob, true))
	d, err := w.Group(ctx, p, g.ID)
	if err != nil || d.Name != "Data" || d.Members != 1 || len(d.Users) != 1 || d.Users[0].Name != "Bob" {
		t.Errorf("%+v, %v", d, err)
	}
	w.done("no member", w.SetMember(ctx, p, g.ID, bob, false))
	w.done("delete", w.DeleteGroup(ctx, p, g.ID))
	for name, call := range map[string]func(g uuid.UUID) error{
		"show": func(g uuid.UUID) error { _, err := w.Group(ctx, p, g); return err }, "update": func(g uuid.UUID) error { return w.editGroup(ctx, p, g, "x", "") },
		"delete": func(g uuid.UUID) error { return w.DeleteGroup(ctx, p, g) }, "join": func(g uuid.UUID) error { return w.SetMember(ctx, p, g, bob, true) },
		"leave": func(g uuid.UUID) error { return w.SetMember(ctx, p, g, bob, false) },
	} {
		w.refused(name+" a group that is gone", core.NotFound, func() error { return call(g.ID) })
	}
	w.refused("a member who is not there", core.NotFound, func() error { return w.SetMember(ctx, p, eng, id(0x99), true) })
	// The provider would undo it at the next sign-in, and until then the group would say something that is not so.
	w.refused("into a group of the provider", core.Conflict, func() error { return w.SetMember(ctx, p, ops, bob, true) })
	w.join(ops, bob)
	w.refused("out of a group of the provider", core.Conflict, func() error { return w.SetMember(ctx, p, ops, bob, false) })
}

func TestAgents(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	e := admin.AgentEdit{Slug: "desk", Name: "Desk", Description: "Answers.", Active: true, Discovery: true}
	a, err := w.CreateAgent(ctx, p, e)
	w.done("create", err)
	d, err := w.Agent(ctx, p, "desk")
	if err == nil && d.CreatedAt.Equal(a.CreatedAt) {
		d.CreatedAt = a.CreatedAt // the same moment, in another form
	}
	if err != nil || d.Agent != *a || !d.Discovery || d.Headless {
		t.Errorf("made %+v, stored %+v, %v", a, d, err)
	}
	if x := w.refused("the same slug", core.Conflict, func() error { _, err := w.CreateAgent(ctx, p, e); return err }); x.Field != "slug" {
		t.Errorf("the field is %q", x.Field)
	}
	e.Name, e.Discovery, e.Active = "Front desk", false, false
	w.done("update", w.editAgent(ctx, p, e))
	if d, err := w.Agent(ctx, p, "desk"); err != nil || d.Name != "Front desk" || d.Discovery || d.Active {
		t.Errorf("%+v, %v", d, err)
	}

	// What clients got in the name of the agent ends with it. Those of other agents and other authorization servers with the same id stay.
	w.exec(`INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, status, scopes, redirect_uris, grant_types, auth_method)
		SELECT x.issuer, x.client, 'registered', x.client, x.agent, 'approved', '{mcp}', '{}', '{}', 'none'
		FROM (VALUES ('', 'mine', $1::uuid), ('https://other.example.com', 'theirs', $1), ('', 'theirs', $2)) x (issuer, client, agent)`, a.ID, helper)
	w.exec(`INSERT INTO oauth.grants (id, client_id, user_id) VALUES ('g1', 'mine', $1), ('g2', 'theirs', $1)`, bob)
	w.exec(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, scopes, expires_at) VALUES ('t', sha256('t'), 'abcd', $1, '{mcp}', now() + interval '1 day')`, a.ID)
	if d, err := w.Agent(ctx, p, "desk"); err != nil || len(d.Clients) != 2 || d.Tokens != 1 {
		t.Errorf("%+v, %v", d, err)
	}
	w.done("delete", w.DeleteAgent(ctx, p, "desk"))
	if got := w.text(`SELECT string_agg(id, ' ') FROM oauth.grants WHERE revoked_at IS NULL`); got != "g2" {
		t.Errorf("the grants %s still work", got)
	}
	if got := w.text(`SELECT count(*) FROM iam.api_tokens`); got != "0" {
		t.Errorf("%s tokens are left", got)
	}
	for _, slug := range []string{"desk", "nothing", "Not a slug", "", "a/b"} {
		w.refused("show "+slug, core.NotFound, func() error { _, err := w.Agent(ctx, p, slug); return err })
	}
	w.refused("update", core.NotFound, func() error { return w.editAgent(ctx, p, e) })
	w.refused("delete", core.NotFound, func() error { return w.DeleteAgent(ctx, p, "desk") })
	w.refused("delete what is no slug", core.Invalid, func() error { return w.DeleteAgent(ctx, p, "../x") })
}

// Every text that somebody can send is checked, and the form hears which field it was.
func TestTextsAreChecked(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	const bad, fine = "a\u202eb", "Fine"
	long := strings.Repeat("x", 1001)
	for _, c := range []struct {
		what, field string
		call        func() error
	}{
		{"group", "name", func() error { _, err := w.CreateGroup(ctx, p, bad, ""); return err }},
		{"group", "description", func() error { _, err := w.CreateGroup(ctx, p, fine, long); return err }},
		{"change of a group", "name", func() error { return w.editGroup(ctx, p, eng, bad, "") }},
		{"change of a group", "description", func() error { return w.editGroup(ctx, p, eng, fine, long) }},
		{"agent", "slug", func() error { _, err := w.CreateAgent(ctx, p, admin.AgentEdit{Slug: "A b", Name: fine}); return err }},
		{"agent", "name", func() error { _, err := w.CreateAgent(ctx, p, admin.AgentEdit{Slug: "a", Name: bad}); return err }},
		{"agent", "description", func() error {
			_, err := w.CreateAgent(ctx, p, admin.AgentEdit{Slug: "a", Name: fine, Description: long})
			return err
		}},
		{"change of an agent", "name", func() error { return w.editAgent(ctx, p, admin.AgentEdit{Slug: "robot", Name: bad}) }},
		{"project", "slug", func() error { _, err := w.CreateProject(ctx, p, admin.Project{Slug: "-", Name: fine}); return err }},
		{"project", "name", func() error { _, err := w.CreateProject(ctx, p, admin.Project{Slug: "a", Name: bad}); return err }},
		{"project", "description", func() error {
			_, err := w.CreateProject(ctx, p, admin.Project{Slug: "a", Name: fine, Description: long})
			return err
		}},
		{"change of a project", "name", func() error { return w.editProject(ctx, p, admin.Project{Slug: "one", Name: bad}) }},
		{"role", "name", func() error { _, err := w.CreateRole(ctx, p, admin.RoleEdit{Name: "A b"}); return err }},
		{"role", "description", func() error { _, err := w.CreateRole(ctx, p, admin.RoleEdit{Name: "a", Description: long}); return err }},
		{"token", "name", func() error { _, err := w.CreateToken(ctx, p, admin.NewToken{Name: bad}); return err }},
	} {
		if e := w.refused(c.what+", "+c.field, core.Invalid, c.call); e.Field != c.field {
			t.Errorf("%s: the field is %q, want %q", c.what, e.Field, c.field)
		}
	}
}

func TestProjects(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(alice)
	made, err := w.CreateProject(ctx, p, admin.Project{ID: id(0x99), Slug: "three", Name: "Three"})
	w.done("create", err)
	if made.ID == id(0x99) {
		t.Error("the caller chose the id")
	}
	w.refused("the same slug", core.Conflict, func() error { _, err := w.CreateProject(ctx, p, admin.Project{Slug: "three", Name: "3"}); return err })
	w.done("update", w.editProject(ctx, p, admin.Project{Slug: "three", Name: "Third", Description: "x"}))
	w.role(id(0x60), "of-three", &made.ID, grantFiles)
	w.bind(authz.UserSubject, bob, id(0x60), &made.ID, time.Time{})
	w.exec(`INSERT INTO tools.workspaces (project_id, slug, name) VALUES ($1, 'drafts', 'Drafts')`, made.ID)
	if e := w.refused("one that is in use", core.Conflict, func() error { return w.DeleteProject(ctx, p, "three") }); !strings.Contains(e.Message, "workspaces") {
		t.Errorf("the caller hears %q", e.Message)
	}
	w.exec(`DELETE FROM tools.workspaces`)
	w.done("delete", w.DeleteProject(ctx, p, "three"))
	if n := w.text(`SELECT count(*) FROM policy.bindings WHERE role_id = $1`, id(0x60)); n != "0" {
		t.Error("a binding outlived its project")
	}
	w.refused("delete it once more", core.NotFound, func() error { return w.DeleteProject(ctx, p, "three") })
	w.refused("update what is gone", core.NotFound, func() error { return w.editProject(ctx, p, admin.Project{Slug: "three", Name: "x"}) })

	list := func(user uuid.UUID) string {
		page, err := w.Projects(ctx, w.as(user), admin.Listing{})
		if err != nil {
			t.Fatal(err)
		}
		return names(page.Items, func(p admin.Project) string { return p.Slug })
	}
	if got := list(erin); got != "one two" {
		t.Errorf("an auditor sees %q", got)
	}
	if got := list(dave); got != "one" {
		t.Errorf("who manages one project sees %q", got)
	}
	w.done("somebody describes their own project", w.editProject(ctx, p, admin.Project{Slug: "one", Name: "The first"}))
}

func TestUser(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.join(eng, bob)
	w.join(ops, bob)
	w.bind(authz.GroupSubject, eng, roleFiles, &p1, time.Time{})
	w.bind(authz.AgentSubject, robot, roleFiles, nil, time.Time{})
	w.signedIn(bob)
	w.exec(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, user_id, scopes, expires_at) VALUES ('t', sha256('t'), 'abcd', $1, $2, '{mcp}', now() + interval '1 day'),
		('old', sha256('o'), 'abcd', $1, $2, '{mcp}', now() - interval '1 day')`, helper, bob)
	u, err := w.User(t.Context(), w.as(erin), bob)
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "Bob" || u.Email != "bob@example.com" || u.Sessions != 2 || u.Tokens != 1 || u.LastSignIn.IsZero() || len(u.Identities) != 1 || u.Identities[0].Subject != "bob" {
		t.Errorf("%+v", u)
	}
	if got := names(u.Groups, func(r admin.Ref) string { return r.Name }); got != "engineering operations" {
		t.Errorf("the groups are %q", got)
	}
	if got := names(u.Bindings, func(b admin.Binding) string { return string(b.Kind) + ":" + b.Role.Name }); got != "group:files user:member" {
		t.Errorf("the bindings are %q", got)
	}
	// The time stays when the sessions are gone, and somebody without one is not said to have never been here.
	w.exec(`DELETE FROM iam.sessions`)
	if u, err := w.User(t.Context(), w.as(erin), bob); err != nil || !u.LastSignIn.IsZero() {
		t.Errorf("nobody knows when: %+v, %v", u, err)
	}
	at := w.Now().Add(-50 * 24 * time.Hour)
	w.exec(`INSERT INTO iam.last_sign_ins (user_id, at) VALUES ($1, $2)`, bob, at)
	if u, err := w.User(t.Context(), w.as(erin), bob); err != nil || !u.LastSignIn.Equal(at) || u.Sessions != 0 {
		t.Errorf("after the end of the sessions: %+v, %v", u, err)
	}
	if _, err := w.User(t.Context(), w.as(erin), id(0x99)); !core.Is(err, core.NotFound) {
		t.Errorf("%v", err)
	}
}
