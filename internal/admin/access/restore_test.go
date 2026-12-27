package access

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

func (w *world) restore(person string, unblock bool) (*Restored, error) {
	return Restore(context.Background(), w.d.Pool, RestoreRequest{Person: person, Unblock: unblock}, "command", slog.New(slog.DiscardHandler))
}

// The roles in the program are those that the migrations make: with a new installation there is nothing to repair.
func TestRestoreFindsNothing(t *testing.T) {
	t.Parallel()
	w := setup(t)
	before := w.state()
	r, err := w.restore("ALICE@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if r.PersonID != alice || r.PersonName != "Alice" || len(r.Roles)+len(r.Removed)+len(r.Blocking) != 0 || r.Activated || r.Bound {
		t.Errorf("%+v", r)
	}
	if w.state() != before {
		t.Error("something changed all the same")
	}
	if n := w.text(`SELECT count(*) FROM policy.roles WHERE built_in`); n != "4" {
		t.Errorf("there are %s built-in roles", n)
	}
}

func TestRestore(t *testing.T) {
	t.Parallel()
	w := setup(t)
	// Everything that can go wrong in the tables, one thing on top of the other.
	w.exec(`UPDATE policy.roles SET grants = '[{"action":"nonsense"}]' WHERE built_in AND name = 'administrator'`)
	w.exec(`UPDATE policy.roles SET built_in = false, grants = '[{"action":"*","resource":"**","effect":"deny"}]' WHERE built_in AND name = 'member'`)
	w.exec(`UPDATE policy.roles SET description = 'x' WHERE built_in AND name = 'connect'`)
	w.exec(`DELETE FROM policy.roles WHERE built_in AND name = 'auditor'`)
	w.exec(`DELETE FROM policy.bindings WHERE user_id = $1`, alice)
	w.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, frank)
	w.join(eng, frank)
	w.bind(authz.GroupSubject, eng, roleNoFiles, &p1, time.Time{})
	w.bind(authz.UserSubject, frank, roleBroken, nil, time.Time{})
	w.bind(authz.UserSubject, frank, roleFiles, nil, time.Time{})
	w.bind(authz.UserSubject, frank, w.builtIn(administrator), nil, w.Now().Add(-time.Hour)) // which has ended

	r, err := w.restore(frank.String(), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.Roles, " "); got != "administrator auditor member connect" || !r.Activated || !r.Bound || len(r.Removed) != 0 {
		t.Errorf("%+v", r)
	}
	said := names(r.Blocking, func(b Blocking) string { return b.String() + ";" })
	if !strings.Contains(said, "the role no-files (group engineering) refuses something;") || !strings.Contains(said, "the role broken (person) cannot be read, and refuses everything;") || len(r.Blocking) != 2 {
		t.Errorf("in the way: %s", said)
	}
	if err := w.guard.May(w.as(frank), core.AdminAccess, "bindings", core.NoProject); err == nil {
		t.Error("the broken role should still be in the way")
	}

	r, err = w.restore(frank.String(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Roles) != 0 || r.Activated || r.Bound || len(r.Removed) != 2 || len(r.Blocking) != 0 {
		t.Errorf("%+v", r)
	}
	now, err := w.Get()
	if err != nil {
		t.Fatal(err)
	}
	if err := now.Policy.Covers(w.as(frank), everything, core.NoProject, w.Now()); err != nil {
		t.Errorf("the new administrator cannot do everything: %v", err)
	}
	if n := w.text(`SELECT count(*) FROM policy.bindings WHERE user_id = $1`, frank); n != "2" {
		t.Errorf("%s bindings are left, and only what was in the way should be gone", n)
	}
	if w.text(`SELECT count(*) FROM policy.bindings WHERE role_id = $1`, w.builtIn("member")) != "1" {
		t.Error("the repaired role lost its bindings")
	}
	// They can work again, through the usual ways.
	w.done("first change", w.SetUserActive(t.Context(), w.as(frank), bob, false))

	// Each run is in the audit log, with a request before it and a result after it.
	rows := w.text(`SELECT string_agg(status || ' ' || (request_id IS NOT NULL) || ' ' || (detail->>'person') || ' ' || coalesce(detail#>>'{result,person_name}', '-'), '; ' ORDER BY logged_at, writer_id, seq) FROM audit.events
		WHERE action = 'policy.restore'`)
	run := "started true " + frank.String() + " -; ok true " + frank.String() + " Frank"
	if rows != run+"; "+run {
		t.Errorf("the audit log says %s", rows)
	}
	// What it did to the person is there as well under the names of the same changes in the web interface.
	rows = w.text(`SELECT string_agg(concat_ws(' ', action, status, detail#>>'{names,role,name}', detail#>>'{names,kind}', detail#>>'{names,subject,name}', detail#>>'{names,project,name}'), '; '
		ORDER BY logged_at, writer_id, seq) FROM audit.events WHERE action <> 'policy.restore' AND status = 'ok' AND detail->>'by' = 'command line'`)
	if want := "iam.user.enable ok user Frank; policy.binding.create ok administrator user Frank; policy.binding.delete ok broken user Frank; policy.binding.delete ok no-files group engineering One"; rows != want {
		t.Errorf("the audit log says %s, want %s", rows, want)
	}
	if n := w.text(`SELECT count(*) FROM audit.events a WHERE status = 'started' AND NOT EXISTS (SELECT FROM audit.events b WHERE b.request_id = a.request_id AND b.action = a.action AND b.status = 'ok')`); n != "0" {
		t.Errorf("%s changes began and never ended", n)
	}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), `"removed":[{"binding":"`) {
		t.Errorf("%s, %v", b, err)
	}
}

func TestRestoreNobody(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`UPDATE policy.roles SET description = 'x' WHERE built_in`)
	w.exec(`INSERT INTO iam.users (display_name, email) VALUES ('Second Bob', 'BOB@example.com')`)
	before := w.state()
	for person, want := range map[string]string{
		"": "name a person", strings.Repeat("x", 321): "name a person", "nobody@example.com": "no person", id(0x99).String(): "no person", "bob@example.com": "use the id", "Alice": "no person",
		"%": "no person",
	} {
		if r, err := w.restore(person, true); err == nil || r != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v", person, r, err)
		}
	}
	if w.state() != before {
		t.Error("a run that failed changed something")
	}
	if n := w.text(`SELECT count(*) FROM audit.events WHERE action = 'policy.restore' AND status = 'failed'`); n != "5" {
		t.Errorf("%s failures in the audit log", n)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Restore(ctx, w.d.Pool, RestoreRequest{Person: alice.String()}, "command", nil); err == nil {
		t.Error("ran although it was cancelled")
	}
	if w.state() != before {
		t.Error("a run that was cancelled changed something")
	}
}

// Without the log nothing happens, however urgent it is.
func TestRestoreNeedsTheLog(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.exec(`DELETE FROM policy.bindings`)
	conn, err := connect(t, w.d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(t.Context(), `CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''full'' USING ERRCODE = ''53100''; END';
		CREATE TRIGGER fail BEFORE INSERT ON audit.events FOR EACH ROW EXECUTE FUNCTION public.fail()`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := Restore(ctx, w.d.Pool, RestoreRequest{Person: alice.String()}, "command", nil); err == nil {
		t.Error("ran without the log")
	}
	if n := w.text(`SELECT count(*) FROM policy.bindings`); n != "0" {
		t.Error("changed something without the log")
	}
}
