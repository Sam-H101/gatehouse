package access

import (
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

func edit(w *world, role uuid.UUID, grants string) admin.RoleEdit {
	w.t.Helper()
	r, err := w.Role(w.t.Context(), w.as(alice), role)
	if err != nil {
		w.t.Fatal(err)
	}
	e := admin.RoleEdit{Name: r.Name, Description: r.Description, Grants: r.Grants, Revision: r.Revision}
	if grants != "" {
		e.Grants = nil
		for _, g := range []string{grants} {
			e.Grants = append(e.Grants, parse(w.t, g)...)
		}
	}
	return e
}

// Carol manages access and may use the tools for files, and nothing else. Each of these would give somebody more than that. Alice, who has
// everything, may do all of it, so it is the rule that refuses and not a mistake in the call.
func TestNobodyGivesMoreThanTheyHave(t *testing.T) {
	t.Parallel()
	soon := func(w *world) time.Time { return w.Now().Add(time.Hour) }
	never := time.Time{}
	for name, c := range map[string]struct {
		before func(w *world)
		call   func(w *world, p *core.Principal) error
		field  string
	}{
		"a new role": {
			nil, func(w *world, p *core.Principal) error {
				_, err := w.CreateRole(t.Context(), p, admin.RoleEdit{Name: "new", Grants: append(parse(t, grantFiles), parse(t, grantEvery)...)})
				return err
			}, "grants/1",
		},
		"a role that others have": {
			func(w *world) { w.bind(authz.UserSubject, bob, roleFiles, nil, never) }, func(w *world, p *core.Principal) error {
				_, err := w.UpdateRole(t.Context(), p, roleFiles, edit(w, roleFiles, grantEvery))
				return err
			}, "grants/0",
		},
		"a role that nobody has": {
			nil, func(w *world, p *core.Principal) error {
				_, err := w.UpdateRole(t.Context(), p, roleFiles, edit(w, roleFiles, grantEvery))
				return err
			}, "grants/0",
		},
		"a deny that a role gives up": {
			func(w *world) {
				w.exec(`UPDATE policy.roles SET grants = '[{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}]' WHERE id = $1`, roleNoFiles)
				w.bind(authz.UserSubject, bob, roleNoFiles, &p1, never)
			}, func(w *world, p *core.Principal) error {
				_, err := w.UpdateRole(t.Context(), p, roleNoFiles, edit(w, roleNoFiles, grantFiles))
				return err
			}, "",
		},
		"a role that cannot be read": {
			func(w *world) { w.bind(authz.UserSubject, bob, roleBroken, nil, never) }, func(w *world, p *core.Principal) error {
				_, err := w.UpdateRole(t.Context(), p, roleBroken, admin.RoleEdit{Name: "broken", Grants: parse(t, grantFiles), Revision: 1})
				return err
			}, "",
		},
		"the role administrator": {
			nil, func(w *world, p *core.Principal) error {
				_, err := w.Bind(t.Context(), p, admin.NewBinding{Role: w.builtIn(administrator), Kind: authz.UserSubject, Subject: bob})
				return err
			}, "",
		},
		"a role to oneself": {
			nil, func(w *world, p *core.Principal) error {
				_, err := w.Bind(t.Context(), p, admin.NewBinding{Role: roleEvery, Kind: authz.UserSubject, Subject: p.UserID})
				return err
			}, "",
		},
		"a role to a group": {
			nil, func(w *world, p *core.Principal) error {
				_, err := w.Bind(t.Context(), p, admin.NewBinding{Role: roleEvery, Kind: authz.GroupSubject, Subject: eng, Project: p2})
				return err
			}, "",
		},
		"a role to an agent": {
			nil, func(w *world, p *core.Principal) error {
				_, err := w.Bind(t.Context(), p, admin.NewBinding{Role: roleEvery, Kind: authz.AgentSubject, Subject: helper, ExpiresAt: soon(w)})
				return err
			}, "",
		},
		"another end of a binding": {
			func(w *world) { w.bind(authz.UserSubject, bob, roleEvery, nil, soon(w)) }, func(w *world, p *core.Principal) error {
				_, err := w.Bind(t.Context(), p, admin.NewBinding{Role: roleEvery, Kind: authz.UserSubject, Subject: bob})
				return err
			}, "",
		},
		"an earlier end of a deny": {
			func(w *world) {
				w.role(id(0x60), "no-repo", nil, `[{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}]`)
				w.bind(authz.UserSubject, bob, id(0x60), nil, never)
			}, func(w *world, p *core.Principal) error {
				_, err := w.Bind(t.Context(), p, admin.NewBinding{Role: id(0x60), Kind: authz.UserSubject, Subject: bob, ExpiresAt: soon(w)})
				return err
			}, "",
		},
		"the end of a deny": {
			func(w *world) {
				w.role(id(0x60), "no-repo", nil, `[{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}]`)
				w.exec(`INSERT INTO policy.bindings (id, role_id, user_id) VALUES ($1, $2, $3)`, id(0x70), id(0x60), bob)
			}, func(w *world, p *core.Principal) error { return w.Unbind(t.Context(), p, id(0x70)) }, "",
		},
		"the end of a role that cannot be read": {
			func(w *world) {
				w.exec(`INSERT INTO policy.bindings (id, role_id, user_id) VALUES ($1, $2, $3)`, id(0x70), roleBroken, bob)
			}, func(w *world, p *core.Principal) error { return w.Unbind(t.Context(), p, id(0x70)) }, "",
		},
		"the deletion of a deny": {
			func(w *world) {
				w.role(id(0x60), "no-repo", nil, `[{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}]`)
				w.bind(authz.UserSubject, bob, id(0x60), nil, never)
			}, func(w *world, p *core.Principal) error { return w.DeleteRole(t.Context(), p, id(0x60)) }, "",
		},
		"a group with more rights": {
			func(w *world) { w.bind(authz.GroupSubject, eng, roleEvery, nil, never) }, func(w *world, p *core.Principal) error {
				return w.SetMember(t.Context(), p, eng, bob, true)
			}, "",
		},
		"a group with more rights in one project": {
			func(w *world) { w.bind(authz.GroupSubject, eng, roleEvery, &p1, soon(w)) }, func(w *world, p *core.Principal) error {
				return w.SetMember(t.Context(), p, eng, p.UserID, true)
			}, "",
		},
		"out of a group with a deny": {
			func(w *world) {
				w.role(id(0x60), "no-repo", nil, `[{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}]`)
				w.bind(authz.GroupSubject, eng, id(0x60), nil, never)
				w.join(eng, bob)
			}, func(w *world, p *core.Principal) error { return w.SetMember(t.Context(), p, eng, bob, false) }, "",
		},
		"the deletion of a group with a deny": {
			func(w *world) {
				w.role(id(0x60), "no-repo", nil, `[{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}]`)
				w.bind(authz.GroupSubject, eng, id(0x60), nil, never)
			}, func(w *world, p *core.Principal) error { return w.DeleteGroup(t.Context(), p, eng) }, "",
		},
		"an agent that needs nobody any more": {
			func(w *world) { w.bind(authz.AgentSubject, helper, roleEvery, nil, never) }, func(w *world, p *core.Principal) error {
				return w.editAgent(t.Context(), p, admin.AgentEdit{Slug: "helper", Name: "Helper", Active: true, Headless: true})
			}, "",
		},
		"an agent that is enabled again": {
			func(w *world) {
				w.bind(authz.AgentSubject, robot, roleEvery, nil, never)
				w.exec(`UPDATE iam.agents SET status = 'disabled' WHERE id = $1`, robot)
			}, func(w *world, p *core.Principal) error {
				return w.editAgent(t.Context(), p, admin.AgentEdit{Slug: "robot", Name: "Robot", Active: true, Headless: true})
			}, "",
		},
		"a person who is enabled again": {
			func(w *world) {
				w.bind(authz.GroupSubject, ops, roleEvery, nil, never)
				w.join(ops, bob)
				w.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, bob)
			}, func(w *world, p *core.Principal) error { return w.SetUserActive(t.Context(), p, bob, true) }, "",
		},
		"a token of an agent": {
			func(w *world) { w.bind(authz.AgentSubject, robot, roleEvery, nil, never) }, func(w *world, p *core.Principal) error {
				_, err := w.CreateToken(t.Context(), p, admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
				return err
			}, "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			if c.before != nil {
				c.before(w)
			}
			e := w.refused("by carol", core.Forbidden, func() error { return c.call(w, w.as(carol)) })
			if e.Field != c.field {
				t.Errorf("the field is %q, not %q", e.Field, c.field)
			}
			if l := w.log.last(); l.Status != audit.Refused || l.Decision != audit.Deny || !l.Concludes || !strings.Contains(string(l.Detail), `"error"`) {
				t.Errorf("the audit log says %s %s %s", l.Status, l.Decision, l.Detail)
			}
			w.done("by alice", c.call(w, w.as(alice)))
		})
	}
}

// What Carol has herself, she may give away. A rule that refused this would make people use the role administrator for everything.
func TestGivingWhatOneHas(t *testing.T) {
	t.Parallel()
	w := setup(t)
	p := w.as(carol)
	ctx := t.Context()
	made, err := w.CreateRole(ctx, p, admin.RoleEdit{Name: "readers", Grants: parse(t, `[{"action":"tool:call","resource":"tool/files_read","where":{"workspace":["one"]}}]`)})
	w.done("a narrower role", err)
	binding, err := w.Bind(ctx, p, admin.NewBinding{Role: made.ID, Kind: authz.GroupSubject, Subject: eng, ExpiresAt: w.Now().Add(time.Hour)})
	w.done("bind it", err)
	if again, err := w.Bind(ctx, p, admin.NewBinding{Role: made.ID, Kind: authz.GroupSubject, Subject: eng}); err != nil || again.ID != binding.ID || !again.ExpiresAt.IsZero() {
		t.Errorf("another end: %+v, %v", again, err)
	}
	w.done("a member", w.SetMember(ctx, p, eng, bob, true))
	made.Grants = parse(t, grantFiles)
	made, err = w.UpdateRole(ctx, p, made.ID, admin.RoleEdit{Name: "readers", Grants: made.Grants, Revision: made.Revision})
	w.done("wider, within one's own", err)
	_, err = w.Bind(ctx, p, admin.NewBinding{Role: made.ID, Kind: authz.AgentSubject, Subject: robot})
	w.done("bind it to an agent", err)
	_, err = w.CreateToken(ctx, p, admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeFilesRead}, Life: time.Hour})
	w.done("a token for the agent", err)
	w.done("no member", w.SetMember(ctx, p, eng, bob, false))
	w.done("unbind", w.Unbind(ctx, p, binding.ID))
	w.done("delete the role", w.DeleteRole(ctx, p, made.ID))

	// A role with more than she has: she may still describe it better, take it from somebody and delete it.
	e := edit(w, roleEvery, "")
	e.Description = "Every tool there is."
	_, err = w.UpdateRole(ctx, p, roleEvery, e)
	w.done("a description", err)
	w.done("take it away", w.Unbind(ctx, p, w.bind(authz.UserSubject, bob, roleEvery, nil, time.Time{})))
	w.done("disable an administrator who is not the last", func() error {
		w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, time.Time{})
		return w.SetUserActive(ctx, p, bob, false)
	}())
	w.done("delete the role", w.DeleteRole(ctx, p, roleEvery))

	// A role that refuses something: what it goes on refusing is not given to anybody.
	const search = `{"action":"tool:call","resource":"tool/repo_search","effect":"deny"}`
	w.role(id(0x60), "no-search", nil, "["+search+"]")
	soon := w.Now().Add(time.Hour)
	w.bind(authz.UserSubject, bob, id(0x60), nil, soon)
	_, err = w.UpdateRole(ctx, p, id(0x60), edit(w, id(0x60), `[`+search+`,{"action":"tool:call","resource":"tool/files_read"}]`))
	w.done("more in a role that keeps its deny", err)
	_, err = w.Bind(ctx, p, admin.NewBinding{Role: id(0x60), Kind: authz.UserSubject, Subject: bob, ExpiresAt: soon.Add(time.Hour)})
	w.done("a deny that lasts longer", err)
	w.refused("a deny that ends sooner", core.Forbidden, func() error {
		_, err := w.Bind(ctx, p, admin.NewBinding{Role: id(0x60), Kind: authz.UserSubject, Subject: bob, ExpiresAt: soon})
		return err
	})
}

// Rights that end count until then, on both sides.
func TestGivingInTime(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(carol)
	hour := func(n int) time.Time { return w.Now().Add(time.Duration(n) * time.Hour) }
	w.exec(`UPDATE policy.bindings SET expires_at = $1 WHERE user_id = $2`, hour(5), carol)
	w.done("take a deny away that would have ended before her role", w.Unbind(ctx, p, w.bind(authz.UserSubject, bob, roleNoFiles, nil, hour(4))))
	late := w.bind(authz.UserSubject, bob, roleNoFiles, nil, hour(6))
	w.refused("one that would have ended after it", core.Forbidden, func() error { return w.Unbind(ctx, p, late) })
	w.bind(authz.AgentSubject, robot, roleFiles, nil, hour(10))
	_, err := w.CreateToken(ctx, p, admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: time.Hour})
	w.done("a token that ends before the role of its agent", err)

	// A role that several people have, each until another time: the last of them counts.
	edited := func(ends ...any) func() error {
		return func() error {
			w.exec(`DELETE FROM policy.bindings WHERE role_id = $1`, roleNoFiles)
			for i, user := range []uuid.UUID{bob, frank} {
				w.exec(`INSERT INTO policy.bindings (role_id, user_id, expires_at) VALUES ($1, $2, $3::text::timestamptz)`, roleNoFiles, user, ends[i])
			}
			_, err := w.UpdateRole(ctx, p, roleNoFiles, edit(w, roleNoFiles, `[{"action":"tool:call","resource":"tool/files_read"}]`))
			w.exec(`UPDATE policy.roles SET grants = $2 WHERE id = $1`, roleNoFiles, []byte(grantNoFiles))
			return err
		}
	}
	w.done("a role that nobody has for longer than she", edited(hour(1).Format(time.RFC3339), hour(5).Format(time.RFC3339))())
	for name, end := range map[string]string{"for longer": hour(6).Format(time.RFC3339), "to the end of time": "infinity"} {
		if err := edited(hour(1).Format(time.RFC3339), end)(); !core.Is(err, core.Forbidden) {
			t.Errorf("a role that somebody has %s: %v", name, err)
		}
	}
	w.exec(`DELETE FROM policy.bindings WHERE role_id = $1`, roleNoFiles)

	// What she will hold tomorrow is not hers now.
	w.exec(`UPDATE policy.bindings SET expires_at = NULL WHERE user_id = $1`, carol)
	w.bind(authz.UserSubject, carol, roleNoFiles, nil, hour(1))
	w.refused("while something is refused to her", core.Forbidden, func() error {
		_, err := w.Bind(ctx, p, admin.NewBinding{Role: roleFiles, Kind: authz.UserSubject, Subject: frank})
		return err
	})
}

// The roles of a group count in the projects where the group has them.
func TestGivingThroughGroupsInProjects(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, p := t.Context(), w.as(carol)
	w.exec(`UPDATE policy.roles SET grants = '[{"action":"admin:access","resource":"**"}]' WHERE id = $1`, roleLead)
	w.bind(authz.UserSubject, carol, roleFiles, &p1, time.Time{})
	b := w.bind(authz.GroupSubject, eng, roleFiles, &p1, time.Time{})
	w.done("where she has the role as well", w.SetMember(ctx, p, eng, bob, true))
	w.exec(`UPDATE policy.bindings SET project_id = $2 WHERE id = $1`, b, p2)
	w.refused("where she has not", core.Forbidden, func() error { return w.SetMember(ctx, p, eng, frank, true) })
}

// Somebody whose own rights end, or hold in one project only, cannot keep them through somebody else.
func TestGivingForLongerOrElsewhere(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	end := w.Now().Add(24 * time.Hour)
	w.exec(`UPDATE policy.bindings SET expires_at = $1 WHERE user_id = $2`, end, carol)
	bind := func(until time.Time) func() error {
		return func() error {
			_, err := w.Bind(ctx, w.as(carol), admin.NewBinding{Role: roleFiles, Kind: authz.UserSubject, Subject: bob, ExpiresAt: until})
			return err
		}
	}
	for what, until := range map[string]time.Time{"for ever": {}, "a second longer": end.Add(time.Second)} {
		if e := w.refused(what, core.Forbidden, bind(until)); !strings.Contains(e.Message, "not for as long") {
			t.Errorf("%s: the caller hears %q", what, e.Message)
		}
	}
	w.done("until the same moment", bind(end)())
	w.refused("moved to for ever", core.Forbidden, bind(time.Time{}))

	w.bind(authz.GroupSubject, eng, roleFiles, nil, time.Time{})
	w.refused("into a group that keeps its role", core.Forbidden, func() error { return w.SetMember(ctx, w.as(carol), eng, bob, true) })
	w.bind(authz.AgentSubject, robot, roleFiles, nil, time.Time{})
	token := func(life time.Duration) func() error {
		return func() error {
			_, err := w.CreateToken(ctx, w.as(carol), admin.NewToken{Name: "t", Agent: robot, Scopes: []string{core.ScopeMCP}, Life: life})
			return err
		}
	}
	w.refused("a token that outlives the role", core.Forbidden, token(25*time.Hour))
	w.done("a token that does not", token(23*time.Hour)())
	// The role is bound for ever, so a change of it lasts for ever as well.
	w.refused("a role that others keep", core.Forbidden, func() error {
		_, err := w.UpdateRole(ctx, w.as(carol), roleFiles, edit(w, roleFiles, `[{"action":"tool:call","resource":"tool/files_read"}]`))
		return err
	})

	// Dave has his role in the project one.
	give := func(role, project uuid.UUID) func() error {
		return func() error {
			_, err := w.Bind(ctx, w.as(dave), admin.NewBinding{Role: role, Kind: authz.UserSubject, Subject: frank, Project: project})
			return err
		}
	}
	w.done("in his project", give(roleFiles, p1)())
	w.done("a role of his project", give(roleOfOne, p1)())
	w.refused("in another project", core.Forbidden, give(roleFiles, p2))
	w.refused("everywhere", core.Forbidden, give(roleFiles, core.NoProject))
	w.refused("more than he has there", core.Forbidden, give(roleEvery, p1))
}

// The snapshot that the guard asks can be seconds old. Whoever has just lost a right must not use these seconds to hand it on.
func TestRightsAreReadAgain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ take, field string }{
		"the binding is gone":      {`DELETE FROM policy.bindings WHERE user_id = $1`, ""},
		"the binding has expired":  {`UPDATE policy.bindings SET expires_at = now() - interval '1 day' WHERE user_id = $1`, ""},
		"the person is disabled":   {`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, ""},
		"a new deny":               {`WITH r AS (INSERT INTO policy.roles (name, grants) VALUES ('stop', '[{"action":"admin:*","resource":"**","effect":"deny"}]') RETURNING id) INSERT INTO policy.bindings (role_id, user_id) SELECT id, $1 FROM r`, ""},
		"only the tools are taken": {`UPDATE policy.roles SET grants = '[{"action":"admin:access","resource":"**"}]' WHERE id = (SELECT role_id FROM policy.bindings WHERE user_id = $1)`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			old, err := w.load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			w.exec(c.take, carol)
			w.pinned = old
			if err := w.guard.May(w.as(carol), core.AdminAccess, "bindings", core.NoProject); err != nil {
				t.Fatalf("the test needs a snapshot that is behind: %v", err)
			}
			w.refused("bind", core.Forbidden, func() error {
				_, err := w.Bind(t.Context(), w.as(carol), admin.NewBinding{Role: roleFiles, Kind: authz.UserSubject, Subject: bob})
				return err
			})
		})
	}
}

func TestAgentIsReadAgain(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.bind(authz.AgentSubject, helper, w.builtIn(administrator), nil, time.Time{})
	p := &core.Principal{UserID: alice, AgentID: helper, Credential: core.APIToken, Scopes: core.TokenScopes}
	group := func() error { _, err := w.CreateGroup(t.Context(), p, "new", ""); return err }
	old, err := w.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	w.exec(`UPDATE iam.agents SET status = 'disabled' WHERE id = $1`, helper)
	w.pinned = old
	w.refused("an agent that has just been disabled", core.Forbidden, group)
	w.exec(`UPDATE iam.agents SET status = 'active' WHERE id = $1`, helper)
	w.done("the same when it is enabled", group())
}

// The right for a role is asked for by its name. When the role gets another name before the change is made, the question was about something else.
func TestRoleIsRenamedMeanwhile(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.role(id(0x60), "names", nil, `[{"action":"admin:read","resource":"**"},{"action":"admin:access","resource":"roles/files"}]`)
	w.bind(authz.UserSubject, frank, id(0x60), nil, time.Time{})
	w.bind(authz.UserSubject, frank, roleFiles, nil, time.Time{})
	e := edit(w, roleFiles, "")
	for name, call := range map[string]func() error{
		"update": func() error { _, err := w.UpdateRole(t.Context(), w.as(frank), roleFiles, e); return err },
		"delete": func() error { return w.DeleteRole(t.Context(), w.as(frank), roleFiles) },
	} {
		if err := w.meanwhile(call, `UPDATE policy.roles SET name = 'secret' WHERE id = $1`, roleFiles); !core.Is(err, core.Conflict) {
			t.Errorf("%s: %v", name, err)
		}
		w.refused(name+", now that it is known", core.Forbidden, call)
		w.exec(`UPDATE policy.roles SET name = 'files' WHERE id = $1`, roleFiles)
	}
	w.done("with its old name", w.DeleteRole(t.Context(), w.as(frank), roleFiles))
}

// A change that asked for no new sign-in because it only took something away is refused when it would give something by the time it is made.
func TestDenyAppearsMeanwhile(t *testing.T) {
	t.Parallel()
	w := setup(t)
	b := w.bind(authz.UserSubject, bob, roleFiles, nil, time.Time{})
	w.bind(authz.GroupSubject, eng, roleFiles, nil, time.Time{})
	w.join(eng, bob)
	old := w.as(alice)
	old.SignedInAt = w.Now().Add(-time.Hour)

	for name, call := range map[string]func() error{
		"unbind":    func() error { return w.Unbind(t.Context(), old, b) },
		"no member": func() error { return w.SetMember(t.Context(), old, eng, bob, false) },
	} {
		if err := w.meanwhile(call, `UPDATE policy.roles SET grants = $2 WHERE id = $1`, roleFiles, []byte(grantNoFiles)); !core.Is(err, core.Conflict) {
			t.Errorf("%s: %v", name, err)
		}
		// Now that it is known, it needs a new sign-in.
		if err := call(); !core.Is(err, core.NeedsSignIn) {
			t.Errorf("%s: %v", name, err)
		}
		w.exec(`UPDATE policy.roles SET grants = $1 WHERE id = $2`, []byte(grantFiles), roleFiles)
	}
}
