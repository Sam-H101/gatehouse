package audit

import (
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOnce(t *testing.T) {
	f := setup(t)
	now := newClock(time.Now().Add(-time.Minute))
	w := f.writer(t, f.Pool, Options{Now: now.now})
	project, write, lost, twice := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	log := func(name string, request uuid.UUID, status Status, tool, resource string) {
		t.Helper()
		now.set(now.now().Add(time.Second))
		if err := w.LogSync(t.Context(), Event{Action: "tool:call", Reason: name, RequestID: request, Project: project, Status: status, Tool: tool, Resource: resource, Decision: Allow}); err != nil {
			t.Fatal(err)
		}
	}
	r := &Reader{DB: f.Pool}
	began, err := r.Follow(t.Context(), Filter{}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	log("a write begins", write, Started, "files_write", "a.md")
	middle := now.now().Add(500 * time.Millisecond)
	log("it ends", write, OK, "files_write", "a.md")
	log("a lost one", lost, Started, "files_write", "")
	log("a read of the same request", lost, OK, "files_read", "")
	log("first of two", twice, Started, "", "roles/1")
	log("second of two", twice, Started, "", "roles/2")
	log("the second fails", twice, Failed, "", "roles/2")
	log("without a request", uuid.UUID{}, Started, "", "")
	log("another without a request", uuid.UUID{}, OK, "", "")

	names := func(events []Entry) string {
		var out []string
		for _, e := range slices.Backward(events) {
			out = append(out, e.Reason)
		}
		return strings.Join(out, ", ")
	}
	const once = "it ends, a lost one, a read of the same request, first of two, the second fails, without a request, another without a request"
	for name, c := range map[string]struct {
		f    Filter
		want string
	}{
		"once":                      {Filter{Once: true}, once},
		"without an end":            {Filter{Once: true, Status: Started}, "a lost one, first of two, without a request"},
		"all starts":                {Filter{Status: Started}, "a write begins, a lost one, first of two, second of two, without a request"},
		"the end is after the time": {Filter{Once: true, To: middle}, "a write begins"},
		"which has none by now":     {Filter{Once: true, To: middle, Status: Started}, ""},
	} {
		if p, err := r.List(t.Context(), c.f, "", 0); err != nil || names(p.Events) != c.want {
			t.Errorf("%s: %q, want %q; %v", name, names(p.Events), c.want, err)
		}
	}

	// The other ways to read the log leave out the same.
	var pages []Entry
	for next := ""; ; {
		p, err := r.List(t.Context(), Filter{Once: true}, next, 1)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, p.Events...)
		if next = p.Next; next == "" {
			break
		}
	}
	if names(pages) != once {
		t.Errorf("page by page: %q", names(pages))
	}
	for name, cursor := range map[string]string{"a first look": "", "a look at what is new": began.Next} {
		if p, err := r.Follow(t.Context(), Filter{Once: true}, cursor, 50); err != nil || names(p.Events) != once {
			t.Errorf("%s: %q, %v", name, names(p.Events), err)
		}
	}
	var file strings.Builder
	if _, err := r.Each(t.Context(), Filter{Once: true}, 100, nil, func(p Part) error { file.Write(p.Lines); return nil }); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(file.String(), "\n"); n != strings.Count(once, ",")+1 || strings.Contains(file.String(), "a write begins") {
		t.Errorf("an export has %d events:\n%s", n, file.String())
	}

	all, err := r.List(t.Context(), Filter{}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	others, err := r.Others(t.Context(), all.Events)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range all.Events {
		if o, ok := others[e.ID]; ok {
			got[e.Reason] = o.Reason
		}
	}
	for a, b := range map[string]string{"a write begins": "it ends", "second of two": "the second fails"} {
		if got[a] != b || got[b] != a {
			t.Errorf("%s and %s are not a pair: %v", a, b, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("pairs: %v", got)
	}
	// Nobody learns through one half of the other when it lies out of their reach.
	if others, err = (&Reader{DB: f.Pool, Scope: &Scope{Projects: []uuid.UUID{uuid.New()}}}).Others(t.Context(), all.Events); err != nil || len(others) != 0 {
		t.Errorf("out of reach: %v, %v", others, err)
	}
	if others, err = r.Others(t.Context(), nil); err != nil || len(others) != 0 {
		t.Errorf("none: %v, %v", others, err)
	}
}

// The first page of the log looks for the end of every start on it. Without the index of the request each look would read a day.
func TestPairsAreFoundByTheirRequest(t *testing.T) {
	f := setup(t)
	const pairs = 100_000
	f.oldDay(t, today())
	exec(t, f.admin, `INSERT INTO audit.writers (boot_id, lane, genesis, replica, started_at) VALUES (gen_random_uuid(), 0, decode(repeat('00', 32), 'hex'), 'r', $1)`, today())
	exec(t, f.admin, `INSERT INTO audit.events (logged_at, writer_id, seq, event_id, occurred_at, request_id, action, tool, decision, policy_version, status, bytes_in, bytes_out, duration_us, hash_version, hash)
		SELECT $1::timestamptz + i * interval '1 ms' + n * interval '30 ms', w.writer_id, 2 * i + n, gen_random_uuid(), now(), md5(i::text)::uuid, 'tool:call', 'files_write', 'allow', 1,
			CASE WHEN n = 0 THEN 'started' ELSE 'ok' END, 0, 0, 0, 1, sha256('x') FROM audit.writers w, generate_series(1, $2::int) i, generate_series(0, 1) n
		WHERE n = 0 OR i % 5000 <> 0`, today(), pairs)
	exec(t, f.admin, `ANALYZE audit.events`)
	list := func(filter Filter) func(*pgxpool.Pool) error {
		return func(p *pgxpool.Pool) error { _, err := (&Reader{DB: p}).List(t.Context(), filter, "", 50); return err }
	}
	page, err := (&Reader{DB: f.Pool}).List(t.Context(), Filter{}, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	others := func(p *pgxpool.Pool) error { _, err := (&Reader{DB: p}).Others(t.Context(), page.Events); return err }
	f.reads(t, "a page with each thing once", 1000, list(Filter{Once: true}))
	f.reads(t, "one request", 100, list(Filter{Request: page.Events[0].RequestID}))
	f.reads(t, "the other halves of a page", 1000, others)
}
