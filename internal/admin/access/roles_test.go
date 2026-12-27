package access

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

// Restore puts back what the migrations make, so the two must say the same. And every one of them must be a role that can be read: a rule about grants
// that breaks one would lock out everybody who has it.
func TestBuiltInRoles(t *testing.T) {
	t.Parallel()
	w := setup(t)
	if n := w.text(`SELECT count(*) FROM policy.roles WHERE built_in`); n != "4" || len(builtInRoles) != 4 {
		t.Errorf("%s built-in roles in the database, %d in the program", n, len(builtInRoles))
	}
	for _, r := range builtInRoles {
		var text string
		var stored []byte
		if err := w.d.Pool.QueryRow(t.Context(), `SELECT description, grants FROM policy.roles WHERE built_in AND name = $1 AND project_id IS NULL`, r.name).Scan(&text, &stored); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if text != r.description {
			t.Errorf("%s: described as %q and %q", r.name, text, r.description)
		}
		var a, b any
		if json.Unmarshal(stored, &a) != nil || json.Unmarshal([]byte(r.grants), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: %s and %s", r.name, stored, r.grants)
		}
		if _, err := authz.ParseGrants(stored); err != nil {
			t.Errorf("%s: %v", r.name, err)
		}
	}
	for _, r := range builtInRoles {
		role := w.builtIn(r.name)
		w.refused(r.name+" changed", core.Forbidden, func() error {
			e := edit(w, role, "")
			e.Description = "Mine."
			_, err := w.UpdateRole(t.Context(), w.as(alice), role, e)
			return err
		})
		w.refused(r.name+" deleted", core.Forbidden, func() error { return w.DeleteRole(t.Context(), w.as(alice), role) })
	}
}

// The largest role that is accepted is in the audit log word for word, whatever characters it is made of, and it is a role that works.
func TestTheLargestRoleIsInTheLog(t *testing.T) {
	t.Parallel()
	for name, pad := range map[string]string{
		"letters": "x", "two bytes": "ä", "line separators": "\u2028", "paragraph separators": "\u2029", "signs of HTML": "&", "quotes": `"`, "short patterns": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			writer, err := audit.Open(t.Context(), w.d.Pool, audit.Options{Replica: "test"})
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close(context.Background())
			grants := make([]authz.Grant, 80)
			first := []string{"p"}
			if pad == "" {
				first = slices.Repeat(first, 120) // one by one it would take long
			}
			for i := range grants {
				grants[i] = authz.Grant{Action: "tool:call", Resource: "tool/files_read", Where: map[string]authz.OneOrMany{"path": first}}
			}
			size := 0
			for _, long := range []int{50, 1} { // patterns of this length, as long as the role may have one more
				for i := 0; ; i++ {
					where := grants[i%len(grants)].Where
					was := where["path"]
					where["path"] = append(slices.Clone(was), "p"+strings.Repeat(pad, long))
					text, err := authz.FormatGrants(grants)
					if err != nil {
						where["path"] = was
						break
					}
					size = len(text)
				}
			}
			if size < authz.MaxGrantsBytes-100 {
				t.Fatalf("the role is not large: %d bytes", size)
			}
			role, err := w.CreateRole(t.Context(), w.as(alice), admin.RoleEdit{Name: strings.Repeat("r", 63), Description: strings.Repeat("\"", 1000), Grants: grants})
			w.done("the largest role", err)
			if role.Broken != "" || !reflect.DeepEqual(role.Grants, grants) {
				t.Errorf("the role does not come back: %s", role.Broken)
			}
			e := w.log.last()
			if err := writer.LogSync(t.Context(), e); err != nil {
				t.Fatal(err)
			}
			var kept struct {
				Asked struct{ Grants []authz.Grant }
			}
			page, err := (&audit.Reader{DB: w.d.Pool}).List(t.Context(), audit.Filter{Action: "policy.role.create"}, "", 1)
			if err != nil || len(page.Events) != 1 {
				t.Fatal(page, err)
			}
			if err := json.Unmarshal(page.Events[0].Detail, &kept); err != nil || !reflect.DeepEqual(kept.Asked.Grants, grants) {
				t.Errorf("the log has %.200s: %v", page.Events[0].Detail, err)
			}
		})
	}
}

func TestRolesOfAProject(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	bind := func(p uuid.UUID, b admin.NewBinding) func() error {
		return func() error { _, err := w.Bind(ctx, w.as(p), b); return err }
	}
	for name, project := range map[string]uuid.UUID{"in another project": p2, "everywhere": core.NoProject} {
		if e := w.refused(name, core.Invalid, bind(alice, admin.NewBinding{Role: roleOfOne, Kind: authz.UserSubject, Subject: bob, Project: project})); e.Field != "project" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	w.done("in its project", bind(alice, admin.NewBinding{Role: roleOfOne, Kind: authz.UserSubject, Subject: bob, Project: p1})())

	// Somebody who manages the project two does not learn that a role of the project one exists.
	w.bind(authz.UserSubject, frank, roleOneLead, &p2, time.Time{})
	hidden := w.refused("a role that is hidden", core.Invalid, bind(frank, admin.NewBinding{Role: roleOfOne, Kind: authz.UserSubject, Subject: bob, Project: p2}))
	missing := w.refused("a role that is not there", core.Invalid, bind(frank, admin.NewBinding{Role: id(0x99), Kind: authz.UserSubject, Subject: bob, Project: p2}))
	if hidden.Message != missing.Message || hidden.Field != missing.Field {
		t.Errorf("the answers tell them apart: %v, %v", hidden, missing)
	}
	for name, call := range map[string]func(role uuid.UUID) error{
		"read":   func(role uuid.UUID) error { _, err := w.Role(ctx, w.as(frank), role); return err },
		"delete": func(role uuid.UUID) error { return w.DeleteRole(ctx, w.as(frank), role) },
		"update": func(role uuid.UUID) error {
			_, err := w.UpdateRole(ctx, w.as(frank), role, admin.RoleEdit{Name: "x", Revision: 1})
			return err
		},
	} {
		w.refused(name, core.NotFound, func() error { return call(roleOfOne) })
		w.refused(name, core.NotFound, func() error { return call(id(0x99)) })
	}

	made, err := w.CreateRole(ctx, w.as(dave), admin.RoleEdit{Name: "writers", Project: p1, Grants: parse(t, grantFiles)})
	w.done("a role of his project", err)
	if made.Project == nil || made.Project.Slug != "one" {
		t.Errorf("%+v", made)
	}
	w.refused("moved", core.Invalid, func() error {
		_, err := w.UpdateRole(ctx, w.as(alice), made.ID, admin.RoleEdit{Name: "writers", Project: p2, Revision: 1})
		return err
	})
	for name, e := range map[string]admin.RoleEdit{"for everybody": {Name: "mine"}, "of another project": {Name: "mine", Project: p2}} {
		w.refused(name, core.Forbidden, func() error { _, err := w.CreateRole(ctx, w.as(dave), e); return err })
	}
	// Two roles called administrator in one list, and only one of them is.
	for _, r := range builtInRoles {
		w.refused("a role called "+r.name, core.Conflict, func() error {
			_, err := w.CreateRole(ctx, w.as(alice), admin.RoleEdit{Name: r.name, Project: p1})
			return err
		})
		w.refused("a role that is renamed to "+r.name, core.Conflict, func() error {
			_, err := w.UpdateRole(ctx, w.as(alice), made.ID, admin.RoleEdit{Name: r.name, Grants: made.Grants, Revision: 1})
			return err
		})
	}
	w.refused("a project that is not there", core.Invalid, func() error {
		_, err := w.CreateRole(ctx, w.as(alice), admin.RoleEdit{Name: "x", Project: id(0x99)})
		return err
	})
}

// The number of bindings that a role is shown with is the length of the list that the same person gets. More would tell somebody of one project how
// many people of others have it.
func TestCountOfBindings(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.bind(authz.UserSubject, bob, roleFiles, &p1, time.Time{})
	w.bind(authz.UserSubject, bob, roleFiles, &p2, time.Time{})
	w.bind(authz.UserSubject, frank, roleFiles, &p2, time.Time{})
	w.bind(authz.GroupSubject, eng, roleFiles, nil, time.Time{})
	w.role(id(0x60), "sees-roles", nil, `[{"action":"admin:read","resource":"roles"}]`)
	w.bind(authz.UserSubject, frank, id(0x60), nil, time.Time{})
	for name, c := range map[string]struct {
		who  uuid.UUID
		want int
	}{"everywhere": {alice, 4}, "one project": {dave, 1}, "roles, and no bindings": {frank, 0}} {
		roles, err := w.Roles(ctx, w.as(c.who), admin.Listing{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		found := false
		for _, r := range roles.Items {
			list, err := w.Bindings(ctx, w.as(c.who), admin.BindingFilter{Role: r.ID})
			if err != nil && c.want > 0 {
				t.Fatalf("%s: %v", name, err)
			}
			one, err := w.Role(ctx, w.as(c.who), r.ID)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if r.Bindings != len(list.Items) || one.Bindings != len(list.Items) {
				t.Errorf("%s: %s has %d bindings in the list of roles, %d on its page and %d in the list of bindings", name, r.Name, r.Bindings, one.Bindings, len(list.Items))
			}
			if r.ID == roleFiles {
				if found = true; r.Bindings != c.want {
					t.Errorf("%s: %d bindings, want %d", name, r.Bindings, c.want)
				}
			}
		}
		if !found {
			t.Errorf("%s: the role is not in the list", name)
		}
	}
}

func TestNamesOfRoles(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.refused("taken", core.Conflict, func() error { _, err := w.CreateRole(ctx, w.as(alice), admin.RoleEdit{Name: "files"}); return err })
	if e := w.refused("renamed to a taken one", core.Conflict, func() error {
		x := edit(w, roleEvery, "")
		x.Name = "files"
		_, err := w.UpdateRole(ctx, w.as(alice), roleEvery, x)
		return err
	}); e.Field != "name" {
		t.Errorf("the field is %q", e.Field)
	}
	// The right is for a name, so a rename needs it for both.
	w.role(id(0x60), "team-lead", nil, `[{"action":"admin:access","resource":"roles/team-*"},{"action":"admin:read","resource":"**"}]`)
	w.role(id(0x61), "team-readers", nil, `[]`)
	w.bind(authz.UserSubject, frank, id(0x60), nil, time.Time{})
	rename := func(to string) func() error {
		return func() error {
			_, err := w.UpdateRole(ctx, w.as(frank), id(0x61), admin.RoleEdit{Name: to, Revision: 1})
			return err
		}
	}
	w.refused("out of what he manages", core.Forbidden, rename("readers"))
	w.refused("into what he does not", core.Forbidden, func() error {
		_, err := w.UpdateRole(ctx, w.as(frank), roleFiles, admin.RoleEdit{Name: "team-files", Revision: 1})
		return err
	})
	w.done("within", rename("team-visitors")())
}

// A role whose grants cannot be read takes everything from everybody who has it. It must be possible to see what is wrong, and to repair it.
func TestBrokenRole(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.bind(authz.UserSubject, bob, roleBroken, nil, time.Time{})
	r, err := w.Role(ctx, w.as(erin), roleBroken)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Broken, "since") || len(r.Grants) != 1 || r.Grants[0].Resource != "tool/files_read" || r.Bindings != 1 {
		t.Errorf("%+v", r)
	}
	list, err := w.Roles(ctx, w.as(erin), admin.Listing{Search: "broken"})
	if err != nil || len(list.Items) != 1 || list.Items[0].Broken == "" {
		t.Errorf("in the list: %+v, %v", list, err)
	}
	w.refused("given to somebody", core.Conflict, func() error {
		_, err := w.Bind(ctx, w.as(alice), admin.NewBinding{Role: roleBroken, Kind: authz.UserSubject, Subject: frank})
		return err
	})
	w.bind(authz.GroupSubject, eng, roleBroken, nil, time.Time{})
	w.refused("given through a group", core.Conflict, func() error { return w.SetMember(ctx, w.as(alice), eng, frank, true) })
	w.bind(authz.AgentSubject, robot, roleBroken, nil, time.Time{})
	w.refused("given through a token", core.Conflict, func() error {
		_, err := w.CreateToken(ctx, w.as(alice), admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
		return err
	})
	w.done("repaired", w.replace(roleBroken, grantFiles))
	if r, err := w.Role(ctx, w.as(erin), roleBroken); err != nil || r.Broken != "" || r.Revision != 2 {
		t.Errorf("%+v, %v", r, err)
	}
	// Not even a list of objects.
	w.exec(`UPDATE policy.roles SET grants = '[1, "x"]' WHERE id = $1`, roleBroken)
	if r, err := w.Role(ctx, w.as(erin), roleBroken); err != nil || r.Broken == "" || r.Grants == nil {
		t.Errorf("%+v, %v", r, err)
	}
	w.done("deleted", w.DeleteRole(ctx, w.as(alice), roleBroken))
}

func TestNoLostUpdates(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	e := edit(w, roleFiles, "")
	e.Description = "First."
	first, err := w.UpdateRole(ctx, w.as(alice), roleFiles, e)
	w.done("first", err)
	if first.Revision != e.Revision+1 {
		t.Errorf("the revision is %d", first.Revision)
	}
	e.Description = "Second."
	w.refused("with an old revision", core.Conflict, func() error { _, err := w.UpdateRole(ctx, w.as(alice), roleFiles, e); return err })
	e.Revision = 0
	w.refused("without a revision", core.Conflict, func() error { _, err := w.UpdateRole(ctx, w.as(alice), roleFiles, e); return err })

	e.Revision = first.Revision
	var done, lost atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			switch _, err := w.UpdateRole(ctx, w.as(alice), roleFiles, e); {
			case err == nil:
				done.Add(1)
			case core.Is(err, core.Conflict):
				lost.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if done.Load() != 1 || lost.Load() != 3 {
		t.Errorf("%d of four edits of one revision were made", done.Load())
	}
}

// The same for everything else that people edit: what somebody saved in the meantime is not written over by who did not see it.
func TestNoLostUpdatesElsewhere(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		event string
		save  func(ctx context.Context, w *world, description string, revision int) (string, int, error)
	}{
		"group": {"iam.group.update", func(ctx context.Context, w *world, text string, revision int) (string, int, error) {
			g, err := w.UpdateGroup(ctx, w.as(alice), eng, admin.GroupEdit{Name: "Engineering", Description: text, Revision: revision})
			if err != nil {
				return "", 0, err
			}
			return g.Description, g.Revision, nil
		}},
		"agent": {"iam.agent.update", func(ctx context.Context, w *world, text string, revision int) (string, int, error) {
			a, err := w.UpdateAgent(ctx, w.as(alice), admin.AgentEdit{Slug: "helper", Name: "Helper", Description: text, Active: true, Revision: revision})
			if err != nil {
				return "", 0, err
			}
			return a.Description, a.Revision, nil
		}},
		"project": {"policy.project.update", func(ctx context.Context, w *world, text string, revision int) (string, int, error) {
			x, err := w.UpdateProject(ctx, w.as(alice), admin.Project{Slug: "one", Name: "One", Description: text, Revision: revision})
			if err != nil {
				return "", 0, err
			}
			return x.Description, x.Revision, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			save := func(text string, revision int) error { _, _, err := c.save(t.Context(), w, text, revision); return err }
			if text, revision, err := c.save(t.Context(), w, "First.", 1); err != nil || text != "First." || revision != 2 {
				t.Fatalf("%q, revision %d, %v", text, revision, err)
			}
			w.refused("an old revision", core.Conflict, func() error { return save("Second.", 1) })
			w.refused("no revision", core.Conflict, func() error { return save("Second.", 0) })
			w.refused("one that will be", core.Conflict, func() error { return save("Second.", 3) })
			if last := w.log.last(); last.Action != c.event || last.Status == audit.OK {
				t.Errorf("the audit log says %+v", last)
			}
			var done atomic.Int32
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					if err := save("Third.", 2); err == nil {
						done.Add(1)
					} else if !core.Is(err, core.Conflict) {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if done.Load() != 1 {
				t.Errorf("%d of four edits of one revision were made", done.Load())
			}
		})
	}
}

// One thing by its name or id: the same rows as in the lists, and what is out of reach looks as if it were not there.
func TestOneOfAList(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	here, there, everywhere := w.bind(authz.UserSubject, frank, roleOfOne, &p1, time.Time{}), w.bind(authz.UserSubject, frank, roleFiles, &p2, time.Time{}),
		w.bind(authz.UserSubject, frank, roleFiles, nil, time.Time{})
	w.exec(`INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, scopes, expires_at, revoked_at) VALUES ($1, 'ended', sha256('t'), 'abcd', $2, '{mcp}', now() + interval '1 day', now())`, id(0x81), robot)

	for name, c := range map[string]struct {
		who  uuid.UUID
		read func(p *core.Principal) (any, error)
		want bool
	}{
		"a project, for an auditor":          {erin, func(p *core.Principal) (any, error) { return w.Project(ctx, p, "two") }, true},
		"the own project":                    {dave, func(p *core.Principal) (any, error) { return w.Project(ctx, p, "one") }, true},
		"another project":                    {dave, func(p *core.Principal) (any, error) { return w.Project(ctx, p, "two") }, false},
		"a part of a slug":                   {erin, func(p *core.Principal) (any, error) { return w.Project(ctx, p, "on") }, false},
		"what is no slug":                    {erin, func(p *core.Principal) (any, error) { return w.Project(ctx, p, "%") }, false},
		"a binding, for an auditor":          {erin, func(p *core.Principal) (any, error) { return w.Binding(ctx, p, there) }, true},
		"a binding of the own project":       {dave, func(p *core.Principal) (any, error) { return w.Binding(ctx, p, here) }, true},
		"a binding of another project":       {dave, func(p *core.Principal) (any, error) { return w.Binding(ctx, p, there) }, false},
		"a binding of the installation":      {dave, func(p *core.Principal) (any, error) { return w.Binding(ctx, p, everywhere) }, false},
		"no binding":                         {erin, func(p *core.Principal) (any, error) { return w.Binding(ctx, p, id(0x99)) }, false},
		"a token that ended, for an auditor": {erin, func(p *core.Principal) (any, error) { return w.Token(ctx, p, id(0x81)) }, true},
		"no token":                           {erin, func(p *core.Principal) (any, error) { return w.Token(ctx, p, id(0x99)) }, false},
	} {
		if got, err := c.read(w.as(c.who)); c.want && err != nil || !c.want && !core.Is(err, core.NotFound) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if b, err := w.Binding(ctx, w.as(erin), here); err != nil || b.ID != here || b.Subject.ID != frank || b.Role.ID != roleOfOne || b.Project.ID != p1 {
		t.Errorf("%+v, %v", b, err)
	}
	if x, err := w.Token(ctx, w.as(erin), id(0x81)); err != nil || x.Name != "ended" || x.Agent.ID != robot || x.RevokedAt.IsZero() {
		t.Errorf("%+v, %v", x, err)
	}
	if x, err := w.Project(ctx, w.as(erin), "two"); err != nil || x.ID != p2 || x.Revision != 1 {
		t.Errorf("%+v, %v", x, err)
	}
}

func TestBind(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	good := admin.NewBinding{Role: roleFiles, Kind: authz.UserSubject, Subject: bob}
	for name, c := range map[string]struct {
		change func(b *admin.NewBinding)
		field  string
	}{
		"no role":              {func(b *admin.NewBinding) { b.Role = uuid.UUID{} }, "role"},
		"a role without a row": {func(b *admin.NewBinding) { b.Role = id(0x99) }, "role"},
		"a kind of nothing":    {func(b *admin.NewBinding) { b.Kind = "robot" }, "kind"},
		"no kind":              {func(b *admin.NewBinding) { b.Kind = "" }, "kind"},
		"nobody":               {func(b *admin.NewBinding) { b.Subject = id(0x99) }, "subject"},
		"another kind":         {func(b *admin.NewBinding) { b.Kind = authz.AgentSubject }, "subject"},
		"a group for a person": {func(b *admin.NewBinding) { b.Kind = authz.GroupSubject }, "subject"},
		"no project":           {func(b *admin.NewBinding) { b.Project = id(0x99) }, "project"},
		"the past":             {func(b *admin.NewBinding) { b.ExpiresAt = w.Now() }, "expires_at"},
		"too far away":         {func(b *admin.NewBinding) { b.ExpiresAt = time.Date(12000, 1, 1, 0, 0, 0, 0, time.UTC) }, "expires_at"},
	} {
		b := good
		c.change(&b)
		if e := w.refused(name, core.Invalid, func() error { _, err := w.Bind(ctx, w.as(alice), b); return err }); e.Field != c.field {
			t.Errorf("%s: the field is %q", name, e.Field)
		}
	}
	until := w.Now().Add(time.Hour).Add(1234 * time.Nanosecond)
	good.ExpiresAt = until
	b, err := w.Bind(ctx, w.as(alice), good)
	w.done("bind", err)
	if b.Role.Name != "files" || b.Subject.Name != "Bob" || b.CreatedBy == nil || b.CreatedBy.Name != "Alice" || !b.ExpiresAt.Equal(until.Truncate(time.Microsecond)) {
		t.Errorf("%+v", b)
	}
	w.refused("the same once more", core.Conflict, func() error { _, err := w.Bind(ctx, w.as(alice), good); return err })
	good.Project = p1
	_, err = w.Bind(ctx, w.as(alice), good)
	w.done("the same in a project", err)
	w.refused("a binding that is not there", core.NotFound, func() error { return w.Unbind(ctx, w.as(alice), id(0x99)) })
}
