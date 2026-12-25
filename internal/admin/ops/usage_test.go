package ops

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin/ops/db"
	"example.com/gatehouse/internal/audit"
)

// hours returns the sums as "hour tool result calls", and what counting the log itself gives.
func (w *world) hours() (kept, counted []string) {
	w.t.Helper()
	return w.texts(`SELECT concat_ws(' ', hour, tool, result, sum(calls)) FROM ops.call_hours GROUP BY hour, tool, result ORDER BY 1`),
		w.texts(`SELECT concat_ws(' ', date_trunc('hour', logged_at, 'UTC'), CASE WHEN decision = 'allow' THEN coalesce(tool, '') ELSE '' END,
			CASE WHEN decision <> 'allow' THEN 'denied' WHEN status IN ('ok', 'refused') THEN status ELSE 'failed' END, count(*)) FROM audit.events
			WHERE action = 'tool:call' AND status <> 'started' GROUP BY date_trunc('hour', logged_at, 'UTC'), CASE WHEN decision = 'allow' THEN coalesce(tool, '') ELSE '' END,
			CASE WHEN decision <> 'allow' THEN 'denied' WHEN status IN ('ok', 'refused') THEN status ELSE 'failed' END ORDER BY 1`)
}

// drain counts until nothing is left, with a bound.
func (w *world) drain(s *Service) {
	w.t.Helper()
	for range 100 {
		more, err := s.count(context.Background())
		if err != nil {
			w.t.Fatal(err)
		}
		if !more {
			return
		}
	}
	w.t.Fatal("the count does not end")
}

func mixed(n int) audit.Event {
	e := audit.Event{OccurredAt: time.Now(), Action: "tool:call", Tool: fmt.Sprintf("tool_%d", n%4), User: erin, Decision: audit.Allow, Status: audit.OK, Duration: time.Duration(n) * time.Millisecond}
	switch n % 7 {
	case 1:
		e.Status = audit.Started
	case 2:
		e.Status = audit.Failed
	case 3:
		e.Status, e.Decision = audit.Refused, audit.Deny
	case 4:
		e.Status = audit.Refused
	case 5:
		e.Action = "session.start"
	}
	return e
}

// The sums are what a count of the whole log would give, with many chains and hours, writers beside the count, and several replicas that
// count.
func TestFiguresAreExact(t *testing.T) {
	w := setup(t)
	w.day(today().AddDate(0, 0, -1))
	var writers sync.WaitGroup
	ctx, stop := context.WithCancel(t.Context())
	var counters sync.WaitGroup
	for range 3 {
		s := w.replica()
		counters.Go(func() {
			for ctx.Err() == nil {
				if _, err := s.count(context.Background()); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for lane := range 4 {
		back := time.Duration(lane) * 5 * time.Hour // four chains, in different hours and on two days
		a := w.log2(audit.Options{Lanes: 1, FlushSize: 7, Now: func() time.Time { return time.Now().Add(-back) }})
		writers.Go(func() {
			for n := range 300 {
				if err := a.Log(context.Background(), mixed(n*(lane+1))); err != nil {
					t.Error(err)
				}
				if rand.N(20) == 0 {
					time.Sleep(time.Millisecond)
				}
			}
			w.shut(a)
		})
	}
	writers.Wait()
	stop()
	counters.Wait()
	w.drain(w.Service)
	kept, counted := w.hours()
	if len(kept) < 20 || !slices.Equal(kept, counted) {
		t.Errorf("kept:\n%s\ncounted:\n%s", strings.Join(kept, "\n"), strings.Join(counted, "\n"))
	}
	w.drain(w.Service)
	if again, _ := w.hours(); !slices.Equal(kept, again) {
		t.Error("counting again changes the sums")
	}
}

// A count that ends before its commit leaves nothing, and the next one has it all.
func TestFiguresAfterACrash(t *testing.T) {
	w := setup(t)
	for n := range 30 {
		w.store(mixed(n))
	}
	tx, err := w.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := db.New(tx).Count(t.Context(), db.CountParams{Since: time.Now().Add(-countSince), Chains: 10, Each: 20}); err != nil || n.Events != 20 || !n.More {
		t.Fatalf("%+v, %v", n, err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept, _ := w.hours(); len(kept) > 0 {
		t.Fatalf("%q", kept)
	}
	n, err := w.q.Count(t.Context(), db.CountParams{Since: time.Now().Add(-countSince), Chains: 10, Each: 7}) // and now a part that stays
	if err != nil || n.Events != 7 || !n.More {
		t.Fatalf("%+v, %v", n, err)
	}
	w.drain(w.Service)
	if kept, counted := w.hours(); len(kept) == 0 || !slices.Equal(kept, counted) {
		t.Errorf("%q and %q", kept, counted)
	}
}

// An event with a high number says nothing about those before it: they may be stored later, or somebody has forged it.
func TestFiguresWaitAtAGap(t *testing.T) {
	w := setup(t)
	for n := range 6 {
		w.call(fmt.Sprintf("tool_%d", n), one)
	}
	w.exec(`CREATE TABLE late AS SELECT * FROM audit.events WHERE seq IN (3, 4)`)
	w.exec(`DELETE FROM audit.events WHERE seq IN (3, 4)`)
	w.drain(w.Service)
	if kept, _ := w.hours(); len(kept) != 2 {
		t.Errorf("%q", kept)
	}
	w.exec(`INSERT INTO audit.events SELECT * FROM late`)
	w.drain(w.Service)
	if kept, counted := w.hours(); len(kept) != 6 || !slices.Equal(kept, counted) {
		t.Errorf("%q", kept)
	}
}

// A caller can call tools that do not exist. Their names must not fill the sums and the filters.
func TestMadeUpNamesAreNotKept(t *testing.T) {
	w := setup(t)
	for n := range 20 {
		w.store(audit.Event{Action: "tool:call", Tool: fmt.Sprintf("made_up_%d", n), User: erin, Decision: audit.Deny, Status: audit.Refused})
	}
	w.drain(w.Service)
	if n := value[int](w, `SELECT count(*) FROM ops.call_hours`); n > 2 { // two hours at most
		t.Errorf("%d rows", n)
	}
	if n := value[int](w, `SELECT count(*) FROM ops.audit_values WHERE kind = 'tool'`); n != 0 {
		t.Errorf("%d tools", n)
	}
}

// One replica counts at a time, and the others do not wait for it.
func TestCountsOneAtATime(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	tx, err := w.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if got, err := db.New(tx).TryLock(t.Context(), "gatehouse.usage"); err != nil || !got {
		t.Fatal(got, err)
	}
	began := time.Now()
	if more, err := w.count(t.Context()); err != nil || more || time.Since(began) > 5*time.Second {
		t.Errorf("%v, %v", more, err)
	}
	if n := value[int](w, `SELECT count(*) FROM ops.call_hours`); n != 0 {
		t.Error("two replicas count")
	}
	if at := value[bool](w, `SELECT isfinite(as_of) FROM ops.usage_state`); at {
		t.Error("the figures claim to be new")
	}
}

func TestAsOf(t *testing.T) {
	w := setup(t)
	if at, err := w.q.AsOf(t.Context()); err != nil || !at.IsZero() {
		t.Errorf("%v, %v", at, err)
	}
	w.drain(w.Service)
	first, err := w.q.AsOf(t.Context())
	if err != nil || time.Since(first) > time.Minute {
		t.Errorf("%v, %v", first, err)
	}
	if err := w.q.SetAsOf(t.Context(), first.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if at, _ := w.q.AsOf(t.Context()); !at.Equal(first) {
		t.Errorf("it went back to %v", at)
	}
}

// PostgreSQL would compile the statement each time, for a second or more, whatever there is to count.
func TestCountsWithoutCompiling(t *testing.T) {
	w := setup(t)
	w.exec(`CREATE TABLE public.seen (jit text)`)
	w.exec(`GRANT INSERT ON public.seen TO gatehouse_app`)
	w.exec(`CREATE FUNCTION public.note() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN INSERT INTO public.seen VALUES (current_setting(''jit'')); RETURN NEW; END'`)
	w.exec(`CREATE TRIGGER note BEFORE UPDATE ON ops.usage_state FOR EACH ROW EXECUTE FUNCTION public.note()`)
	c, err := w.Pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), `SET jit = on`); err != nil { // as behind a pooler, whatever store.Open has said
		t.Fatal(err)
	}
	c.Release()
	if _, err := w.count(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.texts(`SELECT DISTINCT jit FROM public.seen`); !slices.Equal(got, []string{"off"}) {
		t.Errorf("jit is %q while it counts", got)
	}
}

func TestRunCounts(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	for end := time.Now().Add(10 * time.Second); value[int](w, `SELECT count(*) FROM ops.call_hours`) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nothing was counted")
		}
	}
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run does not end")
	}
}

func TestForget(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	w.drain(w.Service)
	w.exec(`INSERT INTO ops.call_hours VALUES (now() - interval '71 hours', 'new', 'ok', 1, 1), (now() - interval '73 hours', 'old', 'ok', 1, 1)`)
	w.exec(`INSERT INTO ops.usage_cursors VALUES (-1, 5, now())`)
	w.exec(`INSERT INTO ops.audit_values VALUES ('tool', 'new', $1, now() - interval '89 days'), ('tool', 'old', $1, now() - interval '93 days')`, one)
	w.exec(`INSERT INTO ops.leases (name, holder, leased_until, started_at, result) VALUES ('old', $1, now() - interval '8 days', now() - interval '8 days', NULL),
		('new', $1, now() - interval '6 days', now() - interval '6 days', NULL), ('with a result', $1, now() - interval '8 days', now() - interval '8 days', '{}')`, uuid.New())
	if err := w.forget(t.Context()); err != nil {
		t.Fatal(err)
	}
	for sql, want := range map[string]string{
		`SELECT tool FROM ops.call_hours ORDER BY 1`:                        "files_read new",
		`SELECT seq::text FROM ops.usage_cursors`:                           "1",
		`SELECT value FROM ops.audit_values WHERE kind = 'tool' ORDER BY 1`: "files_read new",
		`SELECT name FROM ops.leases ORDER BY 1`:                            "new with a result",
	} {
		if got := strings.Join(w.texts(sql), " "); got != want {
			t.Errorf("%s: %q, want %q", sql, got, want)
		}
	}
}

func TestHoursOf(t *testing.T) {
	now := time.Date(2026, 3, 1, 5, 59, 0, 0, time.FixedZone("x", 5*3600+1800)) // 00:29 UTC
	at := func(h int) time.Time { return time.Date(2026, 3, 1, h, 0, 0, 0, time.UTC) }
	out := hoursOf([]db.HoursRow{{Hour: at(-24), Calls: 9}, {Hour: at(-23), Calls: 1}, {Hour: at(0).Local(), Calls: 9, Denied: 2, Refused: 3, Failed: 1}, {Hour: at(1), Calls: 9}}, now)
	if len(out) != 24 || !out[0].Start.Equal(at(-23)) || !out[23].Start.Equal(at(0)) || out[0].Calls != 1 || out[23].Calls != 9 || out[23].Denied != 2 || out[23].Refused != 3 || out[23].Failed != 1 {
		t.Errorf("%+v", out)
	}
	sum := int64(0)
	for _, h := range out {
		sum += h.Calls
	}
	if sum != 10 {
		t.Errorf("%d calls", sum)
	}
}

// The 95th percentile comes from classes, and is at most 19% above the true one.
func TestToolUse(t *testing.T) {
	w := setup(t)
	for n := range 100 {
		w.store(audit.Event{Action: "tool:call", Tool: "files_read", User: erin, Duration: time.Duration(n+1) * 10 * time.Millisecond})
	}
	w.store(audit.Event{Action: "tool:call", Tool: "files_read", User: erin, Status: audit.Failed, Duration: time.Microsecond})
	for range 50 { // they did not run, so they would make the tool look fast
		w.store(audit.Event{Action: "tool:call", Tool: "files_read", User: erin, Status: audit.Refused})
	}
	w.store(audit.Event{Action: "tool:call", Tool: "files_write", User: erin, Duration: 90 * time.Hour})
	w.store(audit.Event{Action: "tool:call", Tool: "refused", User: erin, Status: audit.Refused})
	w.drain(w.Service)
	rows, err := w.q.TopTools(t.Context(), db.TopToolsParams{Since: time.Now().Add(-24 * time.Hour), Most: 10})
	if err != nil {
		t.Fatal(err)
	}
	out := toolsOf(rows)
	if len(out) != 3 || out[0].Tool != "files_read" || out[0].Calls != 151 || out[0].Failed != 1 || out[1].Tool != "files_write" || out[2].P95 != 0 {
		t.Fatalf("%+v", out)
	}
	if p := out[0].P95; p < 950*time.Millisecond || p > 1140*time.Millisecond {
		t.Errorf("95%% take up to %v", p)
	}
	if p := out[1].P95; p < 24*time.Hour {
		t.Errorf("a very long call: %v", p)
	}
	if rows, err := w.q.TopTools(t.Context(), db.TopToolsParams{Since: time.Now().Add(-24 * time.Hour), Most: 1}); err != nil || len(toolsOf(rows)) != 1 {
		t.Errorf("%+v, %v", rows, err)
	}
	if out := toolsOf(nil); out == nil || len(out) > 0 {
		t.Errorf("%v", out)
	}
}

// The dashboard and the lists of the filters must not read the log.
func TestFiguresDoNotReadTheLog(t *testing.T) {
	w := setup(t)
	w.call("files_read", one)
	w.drain(w.Service)
	w.exec(`REVOKE SELECT ON audit.events FROM gatehouse_app`)
	if _, _, err := w.Values(t.Context(), session(alice)); err != nil {
		t.Error(err)
	}
	if rows, err := w.q.Hours(t.Context(), time.Now().Add(-24*time.Hour)); err != nil || len(rows) != 1 {
		t.Errorf("%v, %v", rows, err)
	}
	if _, err := w.q.TopTools(t.Context(), db.TopToolsParams{Since: time.Now().Add(-24 * time.Hour), Most: 10}); err != nil {
		t.Error(err)
	}
	if _, err := w.count(t.Context()); err == nil {
		t.Error("the test does not show anything")
	}
}

// Each turn finds the chains by the primary key, whatever plan the connection has settled on. With another index, or none, it would read the
// whole log.
func TestCountsByTheKeyOfTheLog(t *testing.T) {
	w := setup(t)
	yesterday := today().AddDate(0, 0, -1)
	w.day(yesterday)
	const chains, each = 60, 1000
	w.exec(`INSERT INTO audit.writers (boot_id, lane, genesis, replica, started_at)
		SELECT gen_random_uuid(), 0, decode(repeat('00', 32), 'hex'), 'x', $1::timestamptz + n * interval '1 minute' FROM generate_series(1, $2) n`, yesterday, chains)
	w.exec(`INSERT INTO audit.events (logged_at, writer_id, seq, event_id, occurred_at, request_id, action, tool, decision, policy_version, status, bytes_in, bytes_out, duration_us, hash_version, hash)
		SELECT w.started_at + n * interval '1 ms', w.writer_id, n, gen_random_uuid(), now(), gen_random_uuid(), 'tool:call', 'x', 'allow', 1, 'ok', 1, 1, 1, 1, w.genesis FROM audit.writers w, generate_series(1, $1) n
		WHERE replica = 'x'`, each)
	w.exec(`ANALYZE audit.events`)
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		w.exec(`TRUNCATE ops.usage_cursors, ops.call_hours`)
		w.exec(`SELECT pg_stat_reset()`)
		conn, err := pgx.Connect(t.Context(), w.App)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(t.Context(), `SET plan_cache_mode = `+mode); err != nil {
			t.Fatal(err)
		}
		events := int64(0)
		for range 4 { // two for the chains, two that find nothing
			n, err := db.New(conn).Count(t.Context(), db.CountParams{Since: time.Now().Add(-countSince), Chains: 50, Each: countEach})
			if err != nil {
				t.Fatal(err)
			}
			events += n.Events
		}
		conn.Close(t.Context()) // which hands in what it has counted
		var by, other int64
		for end := time.Now().Add(5 * time.Second); by == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			by = value[int64](w, `SELECT coalesce(sum(idx_tup_read), 0)::bigint FROM pg_stat_user_indexes WHERE relname LIKE 'events_2%' AND indexrelname LIKE '%_pkey'`)
		}
		other = value[int64](w, `SELECT (coalesce(sum(idx_tup_read), 0) + (SELECT coalesce(sum(seq_tup_read), 0) FROM pg_stat_user_tables WHERE relname LIKE 'events_2%'))::bigint
			FROM pg_stat_user_indexes WHERE relname LIKE 'events_2%' AND indexrelname NOT LIKE '%_pkey'`)
		if events != chains*each || by == 0 || by > chains*each+4*chains || other != 0 {
			t.Errorf("%s: %d events with %d rows by the key and %d by other ways", mode, events, by, other)
		}
	}
}
