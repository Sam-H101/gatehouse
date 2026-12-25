package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

func TestListFilters(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	alice, helper, project, request := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	log := func(change func(*Event)) {
		e := Event{Action: "tool:call", Decision: Allow, Status: OK}
		change(&e)
		if err := w.LogSync(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	log(func(e *Event) { e.User, e.Agent, e.Tool = alice, helper, "files_read" })
	log(func(e *Event) { e.User, e.Project, e.Tool, e.Status = alice, project, "files_write", Started })
	middle := time.Now()
	log(func(e *Event) { e.Agent, e.Decision, e.Status, e.RequestID = helper, Deny, Refused, request })
	log(func(e *Event) { e.Action, e.Status = "policy.role.update", Failed })
	r := &Reader{DB: f.Pool}
	for name, c := range map[string]struct {
		f    Filter
		want int
	}{
		"everything": {Filter{}, 4}, "user": {Filter{User: alice}, 2}, "agent": {Filter{Agent: helper}, 2}, "both": {Filter{User: alice, Agent: helper}, 1},
		"project": {Filter{Project: project}, 1}, "request": {Filter{Request: request}, 1}, "tool": {Filter{Tool: "files_read"}, 1},
		"action": {Filter{Action: "tool:call"}, 3}, "denied": {Filter{Decision: Deny}, 1}, "allowed": {Filter{Decision: Allow}, 3},
		"status": {Filter{Status: Started}, 1}, "from": {Filter{From: middle}, 2}, "to": {Filter{To: middle}, 2}, "nobody": {Filter{User: uuid.New()}, 0},
		"quotes": {Filter{Tool: `' OR 1=1 --`}, 0}, "other decision": {Filter{Decision: "maybe"}, 0},
	} {
		p, err := r.List(t.Context(), c.f, "", 0)
		if err != nil || len(p.Events) != c.want || p.Next != "" {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	for _, bad := range []Filter{{Tool: "a\x00"}, {Status: "\xff"}, {Action: strings.Repeat("x", 301)}} {
		if _, err := r.List(t.Context(), bad, "", 0); !core.Is(err, core.Invalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

// Pages neither repeat nor leave out an event, also when many share their time and new ones come in between.
func TestPages(t *testing.T) {
	f := setup(t)
	now := newClock(time.Now())
	w := f.writer(t, f.Pool, Options{Lanes: 3, Now: now.now})
	fill(t, w, 40)
	fill(t, w, 20)
	time.Sleep(50 * time.Millisecond)
	now.set(now.now().Add(time.Second))
	fill(t, w, 30)
	shut(t, w)
	r := &Reader{DB: f.Pool}
	seen := map[uuid.UUID]bool{}
	cursor, before := "", time.Now().Add(time.Hour)
	for pages := 1; ; pages++ {
		p, err := r.List(t.Context(), Filter{}, cursor, 7)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Events {
			if seen[e.ID] || e.LoggedAt.After(before) {
				t.Fatalf("event %s twice or out of order", e.ID)
			}
			seen[e.ID], before = true, e.LoggedAt
		}
		if pages == 2 {
			o := f.writer(t, f.Pool, Options{Now: func() time.Time { return now.now().Add(time.Minute) }})
			fill(t, o, 10)
		}
		if cursor = p.Next; cursor == "" {
			if len(seen) != 90 || pages != 13 {
				t.Errorf("%d events on %d pages", len(seen), pages)
			}
			break
		}
	}
	for _, c := range []string{"x", "AAA", "%", strings.Repeat("A", 100), position{-1, 1, 1}.String(), position{1 << 62, 1, 1}.String()} {
		if _, err := r.List(t.Context(), Filter{}, c, 7); !core.Is(err, core.Invalid) {
			t.Errorf("cursor %q: %v", c, err)
		}
	}
	if p, err := r.List(t.Context(), Filter{}, "", 100000); err != nil || len(p.Events) != 100 {
		t.Error(err)
	}
}

func TestGet(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	e := ev(1)
	if err := w.LogSync(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	r := &Reader{DB: f.Pool}
	p, err := r.List(t.Context(), Filter{}, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Get(t.Context(), p.Events[0].ID)
	if err != nil || got.RequestID != e.RequestID || got.Seq != 1 || string(got.Detail) != `{"b":1,"a":1,"c":"\u00e9é"}` {
		t.Errorf("%+v, %v", got, err)
	}
	for _, id := range []uuid.UUID{uuid.NewV7(), uuid.NewV4(), {}, uuid.Max()} {
		if _, err := r.Get(t.Context(), id); !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}
}

func TestReaderTimeout(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := (&Reader{DB: f.Pool}).List(ctx, Filter{}, "", 0)
	if !errors.Is(err, context.Canceled) || core.Is(err, core.Timeout) {
		t.Errorf("a caller who went away: %v", err)
	}
}

// The usual pages must come from an index and stop early. Without one, the newest page sorts a whole day of 26 million events.
func TestListUsesIndexes(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	alice, helper, project := uuid.New(), uuid.New(), uuid.New()
	e := ev(1)
	e.User, e.Agent, e.Decision, e.Project = alice, helper, Deny, project
	if err := w.LogSync(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	shut(t, w)
	exec(t, f.admin, `INSERT INTO audit.events (logged_at, writer_id, seq, event_id, occurred_at, request_id, person_id, agent_id, action, tool, decision, policy_version, status,
		bytes_in, bytes_out, duration_us, hash_version, hash)
		SELECT $1::timestamptz + (i / 10) * interval '1 millisecond', 1, i + 1, gen_random_uuid(), now(), gen_random_uuid(), md5((i % 1000)::text)::uuid, md5((i % 100)::text)::uuid,
		'tool:call', 'files_read', CASE WHEN i % 50 = 0 THEN 'deny' ELSE 'allow' END, 1, 'ok', 0, 0, 0, 1, sha256('x') FROM generate_series(1, 200000) i`, today())
	exec(t, f.admin, `ANALYZE audit.events`)
	r := &Reader{DB: f.Pool}
	first, err := r.List(t.Context(), Filter{}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		f      Filter
		cursor string
		scope  *Scope
	}{
		"project": {f: Filter{Project: project}}, "somebody who may see one project": {scope: &Scope{Projects: []uuid.UUID{project}}},
		"newest": {}, "next page": {cursor: first.Next}, "person": {f: Filter{User: alice}}, "agent": {f: Filter{Agent: helper}}, "denied": {f: Filter{Decision: Deny}},
		"since an hour": {f: Filter{From: today()}},
	} {
		x := &explain{DBTX: f.admin}
		if _, err := (&Reader{DB: x, Scope: c.scope}).List(t.Context(), c.f, c.cursor, 50); err != nil {
			t.Fatal(err)
		}
		if x.read > 2000 {
			t.Errorf("%s: read %d rows for a page of 50\n%s", name, x.read, x.plan)
		}
	}
	for i := range 2 { // an id with a time in it, and one without
		x := &explain{DBTX: f.admin}
		if _, err := (&Reader{DB: x}).Get(t.Context(), first.Events[i].ID); err != nil || x.read > 10 {
			t.Errorf("Get read %d rows, %v\n%s", x.read, err, x.plan)
		}
	}
}
