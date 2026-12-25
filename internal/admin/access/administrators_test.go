package access

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

const (
	denyAll    = `[{"action":"*","resource":"**","effect":"deny"}]`
	denyAccess = `[{"action":"admin:access","resource":"**","effect":"deny"}]`
	denyTool   = `[{"action":"tool:call","resource":"tool/files_write","effect":"deny"}]`
)

func (w *world) adminBinding(user uuid.UUID) uuid.UUID {
	w.t.Helper()
	return uuid.MustParse(w.text(`SELECT id FROM policy.bindings WHERE role_id = $1 AND user_id = $2 AND NOT configured`, w.builtIn(administrator), user))
}

// Alice is the only administrator. Each of these would end that, or make her unable to act as one.
func TestLastAdministratorStays(t *testing.T) {
	t.Parallel()
	never := time.Time{}
	unbind := func(w *world) error { return w.Unbind(t.Context(), w.as(alice), w.adminBinding(alice)) }
	inGroup := func(w *world) { // she is one through the group only
		w.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, alice)
		w.bind(authz.GroupSubject, eng, w.builtIn(administrator), nil, never)
		w.join(eng, alice)
	}
	bindTo := func(kind authz.SubjectKind, subject uuid.UUID, grants string) func(w *world) error {
		return func(w *world) error {
			w.role(id(0x60), "stop", nil, grants)
			_, err := w.Bind(t.Context(), w.as(alice), admin.NewBinding{Role: id(0x60), Kind: kind, Subject: subject})
			w.exec(`DELETE FROM policy.roles WHERE id = $1`, id(0x60))
			return err
		}
	}
	for name, c := range map[string]struct {
		before func(w *world)
		call   func(w *world) error
	}{
		"her binding":       {nil, unbind},
		"an end":            {nil, func(w *world) error { return w.expire(alice, w.Now().Add(100*24*time.Hour)) }},
		"she is disabled":   {nil, func(w *world) error { return w.SetUserActive(t.Context(), w.as(alice), alice, false) }},
		"the group is gone": {inGroup, func(w *world) error { return w.DeleteGroup(t.Context(), w.as(alice), eng) }},
		"she leaves the group": {inGroup, func(w *world) error {
			return w.SetMember(t.Context(), w.as(alice), eng, alice, false)
		}},
		"the group loses the role": {inGroup, func(w *world) error {
			return w.Unbind(t.Context(), w.as(alice), uuid.MustParse(w.text(`SELECT id FROM policy.bindings WHERE group_id = $1`, eng)))
		}},
		"the other one is disabled": {func(w *world) {
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, never)
			w.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, bob)
		}, unbind},
		"the other one ends": {func(w *world) {
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, w.Now().Add(1000*24*time.Hour))
		}, unbind},
		"the other one has ended": {func(w *world) {
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, w.Now().Add(-time.Hour))
		}, unbind},
		"the other one is one in a project": {func(w *world) {
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), &p1, never)
		}, unbind},
		"the other one is an agent": {func(w *world) {
			w.bind(authz.AgentSubject, robot, w.builtIn(administrator), nil, never)
		}, unbind},
		"the other one has a role of the same kind": {func(w *world) {
			w.role(id(0x61), "root", nil, `[{"action":"*","resource":"**"}]`)
			w.bind(authz.UserSubject, bob, id(0x61), nil, never)
		}, unbind},
		"the other one is refused everything": {func(w *world) {
			w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, never)
			w.bind(authz.UserSubject, bob, roleBroken, nil, never)
		}, unbind},
		"the group of the others is empty": {func(w *world) {
			w.bind(authz.GroupSubject, eng, w.builtIn(administrator), nil, never)
		}, unbind},
		"a deny of everything":      {nil, bindTo(authz.UserSubject, alice, denyAll)},
		"a deny of what repairs it": {nil, bindTo(authz.UserSubject, alice, denyAccess)},
		"a deny that could not go":  {nil, bindTo(authz.UserSubject, alice, denyTool)},
		"a deny through a group":    {func(w *world) { w.join(eng, alice) }, bindTo(authz.GroupSubject, eng, denyAccess)},
		"into a group with a deny":  {func(w *world) { w.bind(authz.GroupSubject, eng, roleNoFiles, nil, never) }, func(w *world) error { return w.SetMember(t.Context(), w.as(alice), eng, alice, true) }},
		"a deny in a role of hers":  {func(w *world) { w.bind(authz.UserSubject, alice, roleFiles, nil, never) }, func(w *world) error { return w.replace(roleFiles, denyTool) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			if c.before != nil {
				c.before(w)
			}
			want := "leave no administrator"
			if strings.Contains(name, "deny") || strings.Contains(name, "refused") { // then there is one, who cannot act
				want = "refuse something to the last administrator"
			}
			if e := w.refused("the last one", core.Conflict, func() error { return c.call(w) }); !strings.Contains(e.Message, want) {
				t.Errorf("the caller hears %q", e.Message)
			}
			w.bind(authz.UserSubject, erin, w.builtIn(administrator), nil, never)
			w.done("with another one", c.call(w))
		})
	}
}

func (w *world) expire(user uuid.UUID, at time.Time) error {
	_, err := w.Bind(w.t.Context(), w.as(alice), admin.NewBinding{Role: w.builtIn(administrator), Kind: authz.UserSubject, Subject: user, ExpiresAt: at})
	return err
}

func (w *world) replace(role uuid.UUID, grants string) error {
	_, err := w.UpdateRole(w.t.Context(), w.as(alice), role, edit(w, role, grants))
	return err
}

// A binding that ends at 'infinity' never ends. The program does not write one, but somebody at the database might.
func TestInfinityNeverEnds(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.bind(authz.UserSubject, bob, w.builtIn(administrator), nil, time.Time{})
	w.exec(`UPDATE policy.bindings SET expires_at = 'infinity' WHERE user_id = $1`, bob)
	w.done("the other one never ends", w.Unbind(t.Context(), w.as(alice), w.adminBinding(alice)))
	u, err := w.User(t.Context(), w.as(bob), bob)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range u.Bindings {
		if !b.ExpiresAt.IsZero() {
			t.Errorf("shown as ending at %v", b.ExpiresAt)
		}
	}
}

// When there was no administrator before, whoever manages access must still be able to work: it may be what repairs it.
func TestNoAdministratorBefore(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, alice)
	b := w.bind(authz.UserSubject, bob, roleFiles, nil, time.Time{})
	w.done("unbind", w.Unbind(t.Context(), w.as(carol), b))
	w.done("disable", w.SetUserActive(t.Context(), w.as(carol), bob, false))
}

// Two administrators who take the role from each other at the same moment: one of them stays, on every replica.
func TestAdministratorsRemoveEachOther(t *testing.T) {
	t.Parallel()
	w := setup(t)
	people := []uuid.UUID{alice, bob, erin, frank}
	for round := range 6 {
		w.exec(`DELETE FROM policy.bindings WHERE role_id = $1`, w.builtIn(administrator))
		w.exec(`UPDATE iam.users SET status = 'active'`)
		w.exec(`DELETE FROM iam.memberships`)
		w.exec(`DELETE FROM policy.bindings WHERE group_id = $1`, eng)
		for _, u := range people {
			w.bind(authz.UserSubject, u, w.builtIn(administrator), nil, time.Time{})
		}
		var wg sync.WaitGroup
		var done, refused atomic.Int32
		for i, u := range people {
			by, binding := w.as(people[(i+1)%len(people)]), w.adminBinding(u)
			s := w.Service
			if i%2 == 1 { // another replica
				var err error
				g := &admin.Guard{Pool: w.d.Pool, Snapshots: w, Audit: w.log, Fresh: time.Hour, Now: w.Now}
				if s, err = New(Options{Guard: g, Sessions: sessions{w}, Events: reader{w}, TokenMax: time.Hour}); err != nil {
					t.Fatal(err)
				}
			}
			wg.Go(func() {
				var err error
				if (i+round)%2 == 0 {
					err = s.Unbind(t.Context(), by, binding)
				} else {
					err = s.SetUserActive(t.Context(), by, u, false)
				}
				switch {
				case err == nil:
					done.Add(1)
				case core.Is(err, core.Conflict), core.Is(err, core.Forbidden): // the last one, or one who is none any more
					refused.Add(1)
				default:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		left := w.text(`SELECT count(*) FROM policy.bindings b JOIN iam.users u ON u.id = b.user_id AND u.status = 'active' WHERE b.role_id = $1`, w.builtIn(administrator))
		if left == "0" || refused.Load() == 0 {
			t.Fatalf("round %d: %s administrators are left after %d changes", round, left, done.Load())
		}
	}
}

func TestConfiguredBindings(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx := t.Context()
	w.exec(`INSERT INTO policy.bindings (id, role_id, user_id, configured) VALUES ($1, $2, $3, true)`, id(0x70), w.builtIn(administrator), bob)
	w.exec(`INSERT INTO policy.bindings (id, role_id, group_id, configured) VALUES ($1, $2, $3, true)`, id(0x71), w.builtIn(administrator), ops)
	for name, call := range map[string]func() error{
		"of a person": func() error { return w.Unbind(ctx, w.as(alice), id(0x70)) },
		"of a group":  func() error { return w.Unbind(ctx, w.as(alice), id(0x71)) },
		"the group":   func() error { return w.DeleteGroup(ctx, w.as(alice), ops) },
	} {
		if e := w.refused(name, core.Conflict, call); !strings.Contains(e.Message, "auth.administrators") {
			t.Errorf("%s: the caller hears %q", name, e.Message)
		}
	}
	// One that is given by hand stands beside it, and goes away alone.
	b, err := w.Bind(ctx, w.as(alice), admin.NewBinding{Role: w.builtIn(administrator), Kind: authz.UserSubject, Subject: bob, ExpiresAt: w.Now().Add(time.Hour)})
	w.done("by hand", err)
	if b.ID == id(0x70) || b.Configured {
		t.Errorf("the configured binding was changed: %+v", b)
	}
	w.done("by hand, taken back", w.Unbind(ctx, w.as(alice), b.ID))
	if n := w.text(`SELECT count(*) FROM policy.bindings WHERE configured AND expires_at IS NULL`); n != "2" {
		t.Errorf("%s configured bindings are left", n)
	}
	// They count: with Bob from the configuration, Alice may go.
	w.done("alice", w.Unbind(ctx, w.as(alice), w.adminBinding(alice)))
}

// Whoever is looked at first cannot use the role, and there are more of them than are read at a time.
func TestManyAdministrators(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`INSERT INTO iam.users (id, display_name) SELECT ('0193c000-0000-7000-9000-' || lpad(n::text, 12, '0'))::uuid, 'P' || n FROM generate_series(1, 150) n`)
	w.exec(`INSERT INTO policy.bindings (role_id, user_id) SELECT r, id FROM iam.users, unnest(ARRAY[$1, $2]::uuid[]) r WHERE display_name LIKE 'P%'`, w.builtIn(administrator), roleBroken)
	last := id(0x9999)
	last[8] = 0xbf // after all others
	w.exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, 'Last')`, last)
	b := w.bind(authz.UserSubject, last, w.builtIn(administrator), nil, time.Time{})
	w.done("somebody at the end of the list can take over", w.SetUserActive(t.Context(), w.as(alice), alice, false))
	w.exec(`UPDATE iam.users SET status = 'active' WHERE id = $1`, alice)
	w.exec(`DELETE FROM policy.bindings WHERE id = $1`, b)
	w.refused("150 who cannot", core.Conflict, func() error { return w.SetUserActive(t.Context(), w.as(alice), alice, false) })
}
