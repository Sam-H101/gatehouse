package access

import (
	"context"
	"maps"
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

type kindOfCall int

const (
	reads     kindOfCall = iota // for whoever may read, everywhere
	readsPart                   // the same, and in a project for those who may in that project
	changes                     // after a fresh sign-in
	routine                     // without one
)

// Who may call what, for each method that there is.
func TestPermissions(t *testing.T) {
	t.Parallel()
	calls := map[string]struct {
		kind kindOfCall
		call func(ctx context.Context, w *world, p *core.Principal) error
	}{
		"Users": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Users(ctx, p, admin.Listing{})
			return err
		}},
		"User": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.User(ctx, p, bob)
			return err
		}},
		"SetUserActive": {routine, func(ctx context.Context, w *world, p *core.Principal) error {
			return w.SetUserActive(ctx, p, bob, false)
		}},
		"EndSessions": {routine, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.EndSessions(ctx, p, bob)
			return err
		}},
		"Groups": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Groups(ctx, p, admin.Listing{})
			return err
		}},
		"Group": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Group(ctx, p, eng)
			return err
		}},
		"CreateGroup": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.CreateGroup(ctx, p, "new", "")
			return err
		}},
		"UpdateGroup": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			return w.editGroup(ctx, p, eng, "new", "")
		}},
		"DeleteGroup": {changes, func(ctx context.Context, w *world, p *core.Principal) error { return w.DeleteGroup(ctx, p, eng) }},
		"SetMember": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			return w.SetMember(ctx, p, eng, bob, true)
		}},
		"Agents": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Agents(ctx, p, admin.Listing{})
			return err
		}},
		"Agent": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Agent(ctx, p, "robot")
			return err
		}},
		"CreateAgent": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.CreateAgent(ctx, p, admin.AgentEdit{Slug: "new", Name: "New"})
			return err
		}},
		"UpdateAgent": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			return w.editAgent(ctx, p, admin.AgentEdit{Slug: "robot", Name: "New"})
		}},
		"DeleteAgent": {changes, func(ctx context.Context, w *world, p *core.Principal) error { return w.DeleteAgent(ctx, p, "robot") }},
		"Projects": {readsPart, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Projects(ctx, p, admin.Listing{})
			return err
		}},
		"Project": {readsPart, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Project(ctx, p, "one")
			return err
		}},
		"CreateProject": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.CreateProject(ctx, p, admin.Project{Slug: "new", Name: "New"})
			return err
		}},
		"UpdateProject": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			return w.editProject(ctx, p, admin.Project{Slug: "two", Name: "New"})
		}},
		"DeleteProject": {changes, func(ctx context.Context, w *world, p *core.Principal) error { return w.DeleteProject(ctx, p, "two") }},
		"Roles": {readsPart, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Roles(ctx, p, admin.Listing{})
			return err
		}},
		"Role": {readsPart, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Role(ctx, p, roleFiles)
			return err
		}},
		"CreateRole": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.CreateRole(ctx, p, admin.RoleEdit{Name: "new"})
			return err
		}},
		"UpdateRole": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.UpdateRole(ctx, p, roleFiles, admin.RoleEdit{Name: "files", Revision: 1})
			return err
		}},
		"DeleteRole": {changes, func(ctx context.Context, w *world, p *core.Principal) error { return w.DeleteRole(ctx, p, roleFiles) }},
		"Bindings": {readsPart, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Bindings(ctx, p, admin.BindingFilter{})
			return err
		}},
		"Binding": {readsPart, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Binding(ctx, p, uuid.MustParse(w.text(`SELECT id FROM policy.bindings WHERE project_id = $1 LIMIT 1`, p1)))
			return err
		}},
		"Bind": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Bind(ctx, p, admin.NewBinding{Role: roleFiles, Kind: authz.UserSubject, Subject: bob})
			return err
		}},
		"Unbind": {routine, func(ctx context.Context, w *world, p *core.Principal) error {
			b := uuid.MustParse(w.text(`SELECT id FROM policy.bindings WHERE user_id = $1`, erin))
			return w.Unbind(ctx, p, b)
		}},
		"Simulate": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Simulate(ctx, p, admin.Question{User: frank, Resource: "tool/files_read"})
			return err
		}},
		"WhyDenied": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, _, err := w.WhyDenied(ctx, p, id(0x80))
			return err
		}},
		"Matrix": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, _, err := w.Matrix(ctx, p, "user", admin.Listing{}, "")
			return err
		}},
		"Warnings": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Warnings(ctx, p, robot)
			return err
		}},
		"Tokens": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Tokens(ctx, p, admin.TokenFilter{})
			return err
		}},
		"Token": {reads, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.Token(ctx, p, id(0x81))
			return err
		}},
		"CreateToken": {changes, func(ctx context.Context, w *world, p *core.Principal) error {
			_, err := w.CreateToken(ctx, p, admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
			return err
		}},
		"RevokeToken": {routine, func(ctx context.Context, w *world, p *core.Principal) error { return w.RevokeToken(ctx, p, id(0x81)) }},
	}
	var methods []string
	for _, x := range []reflect.Type{reflect.TypeFor[admin.People](), reflect.TypeFor[admin.Policy](), reflect.TypeFor[admin.Explainer](), reflect.TypeFor[admin.Tokens]()} {
		for m := range x.Methods() {
			methods = append(methods, m.Name)
		}
	}
	slices.Sort(methods)
	if have := slices.Sorted(maps.Keys(calls)); !slices.Equal(methods, have) {
		t.Fatalf("the methods are %v, and this looks at %v", methods, have)
	}

	for name, c := range calls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			ctx := t.Context()
			w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, scopes, expires_at) VALUES ($1, 't', sha256('t'), 'abcd', $2, '{mcp}', now() + interval '1 day')`, id(0x81), robot)
			w.bind(authz.AgentSubject, helper, w.builtIn(administrator), nil, time.Time{})
			e := audit.Entry{}
			e.ID, e.User, e.Action, e.Resource, e.OccurredAt = id(0x80), bob, "tool:call", "tool/files_read", w.Now()
			w.events[e.ID] = e
			call := func(p *core.Principal) func() error { return func() error { return c.call(ctx, w, p) } }

			w.refused("nobody", core.Unauthenticated, call(nil))
			w.refused("a member", core.Forbidden, call(w.as(bob)))
			client := &core.Principal{UserID: alice, AgentID: helper, Credential: core.AccessToken, Scopes: core.Scopes}
			w.refused("a client of an administrator", core.MissingScope, call(client))
			client.Scopes = core.TokenScopes // which no client can get
			w.refused("a client with the scope admin", core.MissingScope, call(client))
			w.refused("a token without the scope admin", core.MissingScope, call(&core.Principal{UserID: alice, Credential: core.APIToken, Scopes: core.Scopes}))
			w.refused("an agent without the role", core.Forbidden, call(&core.Principal{UserID: alice, AgentID: robot, Credential: core.APIToken, Scopes: core.TokenScopes}))

			err := call(w.as(erin))()
			if reading := c.kind == reads || c.kind == readsPart; reading && err != nil || !reading && !core.Is(err, core.Forbidden) {
				t.Errorf("an auditor: %v", err)
			}
			err = call(w.as(dave))() // who manages the access of the project one
			// What is elsewhere looks to them as if it were not there.
			want := core.Forbidden
			if name == "Unbind" {
				want = core.NotFound
			}
			if c.kind == readsPart && err != nil || c.kind != readsPart && !core.Is(err, want) {
				t.Errorf("somebody of one project: %v", err)
			}
			stale := w.as(alice)
			stale.SignedInAt = w.Now().Add(-time.Hour)
			if c.kind == changes {
				w.refused("an old sign-in", core.NeedsSignIn, call(stale))
				stale = w.as(alice)
			}
			if err := call(stale)(); err != nil {
				t.Errorf("an administrator: %v", err)
			}
			if last := w.log.last(); c.kind >= changes && (last.Status != audit.OK || last.User != alice || !strings.Contains(last.Action, ".")) {
				t.Errorf("the audit log says %+v", last)
			}
		})
	}
}
