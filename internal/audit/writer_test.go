package audit

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

func noFindings(t *testing.T, r *Report) {
	t.Helper()
	if len(r.Findings) > 0 {
		t.Errorf("findings without tampering: %v", r.Findings)
	}
}

func TestStoresWhatWasLogged(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	e := Event{
		OccurredAt: time.Date(2026, 5, 6, 7, 8, 9, 123456789, time.UTC), RequestID: uuid.New(), TraceID: [16]byte{1, 2}, Project: uuid.New(), User: uuid.New(),
		Agent: uuid.New(), Token: uuid.New(), SourceIP: netip.MustParseAddr("::ffff:192.0.2.7"), Action: "tool:call", Tool: "files_write",
		Resource: "workspace/docs/a.md", Decision: Allow, Reason: "role:editor", PolicyVersion: 42, Status: Started, BytesIn: 10, BytesOut: 20,
		Duration: 1500 * time.Microsecond, Detail: json.RawMessage(`{"args":{"path":"a.md"}}`),
	}
	if err := w.LogSync(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if err := w.LogSync(t.Context(), Event{Action: "x"}); err != nil {
		t.Fatal(err)
	}
	p, err := (&Reader{DB: f.Pool}).List(t.Context(), Filter{}, "", 0)
	if err != nil || len(p.Events) != 2 {
		t.Fatal(p, err)
	}
	e.OccurredAt, e.SourceIP = e.OccurredAt.Truncate(time.Microsecond), netip.MustParseAddr("192.0.2.7")
	if got := p.Events[1].Event; !equal(got, e) {
		t.Errorf("got  %+v\nwant %+v", got, e)
	}
	empty := p.Events[0].Event
	if empty.OccurredAt = (time.Time{}); !equal(empty, Event{Action: "x"}) {
		t.Errorf("%+v", empty)
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events WHERE seq = 2 AND num_nulls(trace_id, project_id, person_id, agent_id, token_id, source_ip, tool, resource, reason, detail) = 10`); n != 1 {
		t.Error("zero values must be NULL")
	}
	shut(t, w)
	noFindings(t, f.day(t, today()))
	if got := f.metric(t, "events_total", "sync"); got != 2 {
		t.Errorf("events_total %v", got)
	}
}

func equal(a, b Event) bool {
	x, y := string(a.Detail), string(b.Detail)
	a.Detail, b.Detail = nil, nil
	ok := a.OccurredAt.Equal(b.OccurredAt)
	a.OccurredAt, b.OccurredAt = time.Time{}, time.Time{}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return ok && x == y && string(ja) == string(jb)
}

// With several lanes a synchronous event does not wait for the batches of the others.
func TestLanes(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{Lanes: 3})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { fill(t, w, 100) })
	}
	wg.Wait()
	shut(t, w)
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != 800 || r.Chains < 2 || r.Chains > 3 {
		t.Errorf("%+v", r)
	}
	if n := one[int64](t, f.admin, `SELECT count(DISTINCT lane) FROM audit.writers`); n != int64(r.Chains) {
		t.Errorf("%d lanes with %d chains", n, r.Chains)
	}
}

// A process that ends before it has logged anything leaves nothing behind. One that fails at every start would otherwise leave a chain for
// each lane each time.
func TestNoChainWithoutEvents(t *testing.T) {
	f := setup(t)
	for range 3 {
		shut(t, f.writer(t, f.Pool, Options{Lanes: 2}))
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.writers`); n != 0 {
		t.Errorf("%d chains", n)
	}
}

func TestLostAnswersStoreNothingTwice(t *testing.T) {
	f := setup(t)
	lost := 0
	w := f.writer(t, f.Pool, Options{afterSend: func(_, attempt int, err error) error {
		if attempt%2 == 0 && err == nil {
			lost++
			return errors.New("connection reset")
		}
		return err
	}})
	fill(t, w, 200)
	shut(t, w)
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != 200 || r.Chains != 1 || lost == 0 {
		t.Errorf("%d events in %d chains, %d answers lost", r.Rows, r.Chains, lost)
	}
}

// Somebody with the application role writes the next event of this chain first, at the same microsecond.
func TestForeignRowRaisesAnAlarm(t *testing.T) {
	f := setup(t)
	now := newClock(time.Now())
	w := f.writer(t, f.Pool, Options{Now: now.now})
	fill(t, w, 10)
	chain := f.onlyChain(t)
	exec(t, f.Pool, forged(`logged_at, writer_id, 11`), chain, 10)
	e := ev(1)
	if err := w.LogSync(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	shut(t, w)
	if got := f.metric(t, "alarms_total", "foreign_row"); got != 1 {
		t.Errorf("%v alarms", got)
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events WHERE request_id = $1 AND writer_id <> $2 AND seq = 1`, e.RequestID, chain); n != 1 {
		t.Error("the real event is not in a new chain")
	}
	if r := f.day(t, today()); len(r.Findings) == 0 {
		t.Error("the verification does not find the forged event")
	}
}

// forged copies event $2 of chain $1 with other values for the first three columns.
func forged(first string) string {
	return `INSERT INTO audit.events (logged_at, writer_id, seq, event_id, occurred_at, request_id, action, decision, policy_version, status,
		bytes_in, bytes_out, duration_us, hash_version, hash)
		SELECT ` + first + `, gen_random_uuid(), occurred_at, gen_random_uuid(), action, decision, policy_version, 'forged', 0, 0, 0, 1, sha256('x')
		FROM audit.events WHERE writer_id = $1 AND seq = $2`
}

func TestOutageLosesNothing(t *testing.T) {
	f := setup(t)
	px := newProxy(t, f.App)
	w := f.writer(t, f.as(t, px.url), Options{RetryFor: 300 * time.Millisecond})
	fill(t, w, 10)
	px.down.Store(true)
	px.cut()
	accepted := 10
	for i := range 40 {
		if w.Log(t.Context(), ev(i)) == nil {
			accepted++
		}
	}
	err := w.LogSync(t.Context(), ev(1))
	accepted++ // it was accepted and is stored later, although the caller was told to refuse the call
	if !errors.Is(err, ErrUnavailable) || !core.Is(err, core.Unavailable) {
		t.Errorf("a synchronous event during the outage: %v", err)
	}
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		if err := w.Log(t.Context(), ev(1)); errors.Is(err, ErrUnavailable) {
			break
		}
		accepted++
		if time.Since(start) > 5*time.Second {
			t.Fatal("events are accepted although the database is away")
		}
	}
	px.down.Store(false)
	for start := time.Now(); w.Log(t.Context(), ev(2)) != nil; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("no events are accepted although the database is back")
		}
	}
	accepted++
	shut(t, w)
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != int64(accepted) || r.Chains != 1 {
		t.Errorf("%d accepted, %d stored in %d chains", accepted, r.Rows, r.Chains)
	}
}

// Calls that run when the database goes away end during the outage. The log has their start, so it must get their end, or they look
// like calls that a dead replica cut off. New calls are refused at the same time.
func TestEndsAreTakenDuringAnOutage(t *testing.T) {
	f := setup(t)
	px := newProxy(t, f.App)
	w := f.writer(t, f.as(t, px.url), Options{Lanes: 2, RetryFor: 300 * time.Millisecond})
	begin := func() (Event, error) {
		e := ev(1)
		e.Status = Started
		return e, w.LogSync(t.Context(), e)
	}
	end := func(e Event) {
		t.Helper()
		e.Status, e.Concludes = OK, true
		if err := w.Log(t.Context(), e); err != nil {
			t.Fatalf("the end of a call was refused: %v", err)
		}
	}
	var running []Event
	for range 20 {
		e, err := begin()
		if err != nil {
			t.Fatal(err)
		}
		running = append(running, e)
	}
	px.down.Store(true)
	px.cut()
	// This one is accepted, but not confirmed in time. It does not run, and is stored later all the same.
	e, err := begin()
	if !errors.Is(err, ErrUnconfirmed) || !errors.Is(err, ErrUnavailable) || !core.Is(err, core.Unavailable) {
		t.Errorf("a start at the beginning of the outage: %v", err)
	}
	running = append(running, e)
	eventually(t, "reads are refused", func() bool { return errors.Is(w.Log(t.Context(), ev(1)), ErrUnavailable) })
	eventually(t, "changes are refused", func() bool {
		_, err := begin()
		return errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrUnconfirmed)
	})
	refused := f.metric(t, "refused_total", "unavailable")
	for _, e := range running {
		end(e)
	}
	if n := f.metric(t, "refused_total", "unavailable"); n != refused {
		t.Errorf("%v ends were counted as refused", n-refused)
	}
	px.down.Store(false)
	shut(t, w)
	noFindings(t, f.day(t, today()))
	for _, e := range running {
		if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events WHERE request_id = $1 AND status IN ('started', 'ok')`, e.RequestID); n != 2 {
			t.Errorf("%d events of a call with a start and an end", n)
		}
	}
}

// The network swallows everything without an error.
func TestFrozenConnection(t *testing.T) {
	f := setup(t)
	px := newProxy(t, f.App)
	w := f.writer(t, f.as(t, px.url), Options{RetryFor: 200 * time.Millisecond})
	fill(t, w, 5)
	px.frozen.Store(true)
	start := time.Now()
	if err := w.LogSync(t.Context(), ev(1)); !errors.Is(err, ErrUnavailable) || time.Since(start) > 2*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	px.frozen.Store(false)
	shut(t, w)
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != 6 {
		t.Errorf("%d events", r.Rows)
	}
}

func TestCloseGivesUp(t *testing.T) {
	f := setup(t)
	px := newProxy(t, f.App)
	w := f.writer(t, f.as(t, px.url), Options{Lanes: 2})
	fill(t, w, 1)
	px.down.Store(true)
	px.cut()
	for i := range 120 {
		if err := w.Log(t.Context(), ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if lost := w.Close(ctx); lost != 120 || time.Since(start) > 3*time.Second {
		t.Errorf("Close reports %d lost events after %v, want 120", lost, time.Since(start))
	}
	if err := w.Log(t.Context(), ev(1)); !errors.Is(err, ErrClosed) {
		t.Error(err)
	}
	if err := w.LogSync(t.Context(), ev(1)); !errors.Is(err, ErrClosed) {
		t.Error(err)
	}
}

// Many goroutines log while the writer closes: every event that was accepted must be a row.
func TestCloseRace(t *testing.T) {
	f := setup(t)
	var accepted atomic.Int64
	for range 10 {
		w := f.writer(t, f.Pool, Options{Lanes: 2})
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Go(func() {
				for i := 0; ; i++ {
					log := w.Log
					if g < 2 {
						log = w.LogSync
					}
					err := log(context.Background(), ev(i))
					if errors.Is(err, ErrClosed) {
						return
					}
					if err != nil {
						t.Error(err)
						return
					}
					accepted.Add(1)
					if i%20 == 0 {
						time.Sleep(time.Millisecond)
					}
				}
			})
		}
		time.Sleep(10 * time.Millisecond)
		shut(t, w)
		wg.Wait()
	}
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != accepted.Load() {
		t.Errorf("%d accepted, %d stored", accepted.Load(), r.Rows)
	}
}

func TestFullBufferIsAnError(t *testing.T) {
	f := setup(t)
	block := make(chan struct{})
	w := f.writer(t, f.Pool, Options{Lanes: 2, Buffer: 1000, RetryFor: time.Minute, afterSend: func(_, _ int, err error) error { <-block; return err }})
	n := 0
	var err error
	for ; err == nil && n < 5000; n++ {
		err = w.Log(t.Context(), ev(n))
	}
	if !errors.Is(err, ErrFull) || !core.Is(err, core.Unavailable) || n != 1001 {
		t.Errorf("event %d: %v", n, err)
	}
	if err := w.LogSync(t.Context(), ev(1)); !errors.Is(err, ErrFull) {
		t.Error(err)
	}
	close(block)
	shut(t, w)
	if r := f.day(t, today()); r.Rows != 1000 {
		t.Errorf("%d events", r.Rows)
	}
	if w.count.Load() != 0 || w.bytes.Load() != 0 {
		t.Errorf("%d events and %d bytes are left in the books", w.count.Load(), w.bytes.Load())
	}
}

// New events cannot take the room that is kept for the ends of calls, and that room has a bound as well.
func TestRoomForEnds(t *testing.T) {
	f := setup(t)
	block := make(chan struct{})
	w := f.writer(t, f.Pool, Options{Lanes: 2, Buffer: 100, FlushSize: 500, RetryFor: time.Minute, afterSend: func(_, _ int, err error) error { <-block; return err }})
	unblock := sync.OnceFunc(func() { close(block) })
	t.Cleanup(unblock) // before the writer ends, also when this test fails
	for i := range 100 {
		if err := w.Log(t.Context(), ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	end := ev(1)
	end.Concludes = true
	for i := range concludingEvents {
		if err := w.Log(t.Context(), end); err != nil {
			t.Fatalf("end %d: %v", i, err)
		}
	}
	if err := w.Log(t.Context(), ev(1)); !errors.Is(err, ErrFull) {
		t.Errorf("a new event: %v", err)
	}
	if err := w.Log(t.Context(), end); !errors.Is(err, ErrFull) {
		t.Errorf("one end too many: %v", err)
	}
	if err := w.LogSync(t.Context(), end); !errors.Is(err, ErrFull) || errors.Is(err, ErrUnconfirmed) {
		t.Errorf("one end too many, synchronous: %v", err)
	}
	unblock()
	shut(t, w)
	if r := f.day(t, today()); r.Rows != 100+concludingEvents {
		t.Errorf("%d events", r.Rows)
	}
	if w.count.Load() != 0 || w.bytes.Load() != 0 {
		t.Errorf("%d events and %d bytes are left in the books", w.count.Load(), w.bytes.Load())
	}
}

// The number of events alone does not bound the memory.
func TestBufferCountsBytes(t *testing.T) {
	f := setup(t)
	block := make(chan struct{})
	w := f.writer(t, f.Pool, Options{RetryFor: time.Minute, afterSend: func(_, _ int, err error) error { <-block; return err }})
	big := ev(1)
	big.Detail = json.RawMessage(`"` + strings.Repeat("x", 60<<10) + `"`)
	n := 0
	var err error
	for ; err == nil && n < 9000; n++ {
		err = w.Log(t.Context(), big)
	}
	if !errors.Is(err, ErrFull) || n > 1200 {
		t.Errorf("event %d: %v", n, err)
	}
	big.Concludes = true
	for n, err = 0, nil; err == nil && n < 9000; n++ {
		err = w.Log(t.Context(), big)
	}
	if !errors.Is(err, ErrFull) || n < 100 || n > 400 {
		t.Errorf("end %d: %v", n, err)
	}
	close(block)
	shut(t, w)
}

// Callers choose names. One that PostgreSQL refuses must not cost the events of other people.
func TestPoisonedEvents(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	n := 0
	for _, bad := range []string{"x\x00y", "a\xffb", strings.Repeat("\x00", 100000)} {
		for i := range 10 {
			w.Log(t.Context(), ev(i))
		}
		e := ev(1)
		e.Tool, e.Resource, e.Reason, e.Action, e.Status = bad, bad, bad, bad, Status(bad)
		e.Detail = json.RawMessage(`{"q":"` + bad)
		w.Log(t.Context(), e)
		n += 11
	}
	for _, detail := range []string{`{"a":"\u0000\ud800"}`, `{"a":"\u0000"}`, `"\udead"`, `1e999999`} {
		e := ev(1)
		e.Detail = json.RawMessage(detail)
		w.Log(t.Context(), e)
		n++
	}
	if err := w.LogSync(t.Context(), ev(5)); err != nil {
		t.Fatal(err)
	}
	shut(t, w)
	r := f.day(t, today())
	noFindings(t, r)
	if refused := f.metric(t, "failures_total", "refused_value"); r.Rows != int64(n+1) || refused != 0 {
		t.Errorf("%d of %d events stored, %v batches refused", r.Rows, n+1, refused)
	}
}

// The last resort: something that newRecord did not foresee reaches PostgreSQL.
func TestHardenedBatch(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 5)
	deep := ev(1)
	deep.Detail = json.RawMessage(strings.Repeat("[", 9000) + strings.Repeat("]", 9000)) // valid, and a challenge for a recursive parser
	if err := w.LogSync(t.Context(), deep); err != nil {
		t.Fatal(err)
	}
	put := func(change func(*record)) {
		it := w.item(ptr(ev(1)))
		change(&it.record)
		w.count.Add(1)
		w.bytes.Add(int64(it.size))
		w.async.in <- it
	}
	put(func(r *record) { r.tool = ptr("a\x00b") }) // the first level helps
	fill(t, w, 5)
	put(func(r *record) { r.traceID = []byte("short") }) // only the second one does
	fill(t, w, 5)
	shut(t, w)
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != 18 || r.Chains != 1 {
		t.Errorf("%d events in %d chains", r.Rows, r.Chains)
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events WHERE action = 'unstorable'`); n < 1 {
		t.Error("the second level was not used")
	}
}

func TestMissingPartitionIsMade(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	exec(t, f.admin, `DROP TABLE audit.events_`+today().Format("20060102"))
	fill(t, w, 4)
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events`); n != 4 {
		t.Errorf("%d events", n)
	}
	if n := f.metric(t, "failures_total", "refused_value"); n != 0 {
		t.Error("a missing partition was taken for a bad value")
	}
}

// Every UTC day has its own chains, so that each day can be verified alone.
func TestNewDayNewChain(t *testing.T) {
	f := setup(t)
	now := newClock(today().Add(24*time.Hour - time.Second))
	w := f.writer(t, f.Pool, Options{Now: now.now})
	fill(t, w, 5)
	now.set(today().Add(24*time.Hour + time.Second))
	fill(t, w, 6)
	now.set(today().Add(12 * time.Hour)) // a clock that is set back changes nothing
	fill(t, w, 7)
	shut(t, w)
	for day, want := range map[time.Time]int64{today(): 5, today().AddDate(0, 0, 1): 13} {
		r := f.day(t, day)
		noFindings(t, r)
		if r.Rows != want || r.Chains != 1 {
			t.Errorf("%s: %d events in %d chains, want %d in 1", day, r.Rows, r.Chains, want)
		}
	}
}

// A writer whose clock is behind meets a closed day.
func TestClosedDay(t *testing.T) {
	f := setup(t)
	day := today().AddDate(0, 0, -3)
	f.oldDay(t, day)
	now := newClock(day.Add(23 * time.Hour))
	w := f.writer(t, f.Pool, Options{Now: now.now})
	fill(t, w, 5)
	exec(t, f.as(t, f.Retention), `SELECT audit.close_day($1)`, day)
	time.AfterFunc(100*time.Millisecond, func() { now.set(time.Now()) })
	fill(t, w, 3)
	shut(t, w)
	for d, want := range map[time.Time]int64{day: 5, today(): 3} {
		r := f.day(t, d)
		noFindings(t, r)
		if r.Rows != want {
			t.Errorf("%s: %d events", d, r.Rows)
		}
	}
}

// The commit went through, its answer was lost, and the day was closed before the next attempt.
func TestLostAnswerThenDayClosed(t *testing.T) {
	f := setup(t)
	day := today().AddDate(0, 0, -3)
	f.oldDay(t, day)
	ret := f.as(t, f.Retention)
	now := newClock(day.Add(23 * time.Hour))
	w := f.writer(t, f.Pool, Options{Now: now.now, afterSend: func(_, attempt int, err error) error {
		if attempt == 0 && err == nil && now.now().Before(today()) {
			exec(t, ret, `SELECT audit.close_day($1)`, day)
			now.set(day.Add(24*time.Hour + time.Minute))
			return errors.New("connection reset")
		}
		return err
	}})
	if err := w.LogSync(t.Context(), ev(1)); err != nil {
		t.Fatal(err)
	}
	shut(t, w)
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.events`); n != 1 {
		t.Errorf("one event was logged, and there are %d", n)
	}
}

// After more than a day the numbers of a batch are given up, unless it was stored under them.
func TestBatchOfYesterday(t *testing.T) {
	for _, stored := range []bool{false, true} {
		f := setup(t)
		day := today().AddDate(0, 0, -3)
		f.oldDay(t, day)
		now := newClock(day.Add(23 * time.Hour))
		px := newProxy(t, f.App)
		var second atomic.Bool // the first batch opens the chain
		w := f.writer(t, f.as(t, px.url), Options{Now: now.now, afterSend: func(_, attempt int, err error) error {
			if attempt == 0 && second.Load() && now.now().Before(today()) {
				now.set(time.Now())
				return errors.New("connection reset")
			}
			return err
		}})
		fill(t, w, 1)
		second.Store(true)
		if !stored { // the first attempt does not reach the database
			px.down.Store(true)
			px.cut()
			time.AfterFunc(300*time.Millisecond, func() { px.down.Store(false) })
		}
		e := ev(1)
		if err := w.LogSync(t.Context(), e); err != nil {
			t.Fatal(err)
		}
		shut(t, w)
		want := today()
		if stored {
			want = day
		}
		if got := startOf(one[time.Time](t, f.admin, `SELECT logged_at FROM audit.events WHERE request_id = $1`, e.RequestID)); !got.Equal(want) {
			t.Errorf("stored %v: the event is on %s, want %s", stored, got, want)
		}
	}
}

func TestLogSyncEndsWithItsContext(t *testing.T) {
	f := setup(t)
	block := make(chan struct{})
	w := f.writer(t, f.Pool, Options{RetryFor: time.Minute, afterSend: func(_, _ int, err error) error { <-block; return err }})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := w.LogSync(ctx, ev(1)); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnconfirmed) {
		t.Error(err)
	}
	// The result of a call that ran into its deadline still has to be logged.
	if err := w.Log(ctx, ev(2)); err != nil {
		t.Error(err)
	}
	close(block)
	shut(t, w)
	if r := f.day(t, today()); r.Rows != 2 {
		t.Errorf("%d events", r.Rows)
	}
}

func TestOpenFailsWithoutDatabase(t *testing.T) {
	f := setup(t)
	px := newProxy(t, f.App)
	px.down.Store(true)
	if _, err := Open(t.Context(), f.as(t, px.url), Options{}); err == nil {
		t.Error("a writer without a database was opened")
	}
}

// About 20 seconds at the peak rate of the plan, with three replicas and one synchronous event in five.
func TestThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 20 seconds")
	}
	const rate, seconds, replicas = 1000, 18, 3
	f := setup(t)
	var writers []*Writer
	for range replicas {
		writers = append(writers, f.writer(t, f.as(t, f.App), Options{Lanes: 2, FlushEvery: 50 * time.Millisecond, FlushSize: 500}))
	}
	k := f.keeper(t)
	k.o.Every = time.Second
	ctx, stop := context.WithCancel(t.Context())
	var background sync.WaitGroup
	background.Go(func() { k.Run(ctx) })
	defer background.Wait()
	defer stop()
	var mu sync.Mutex
	var waits []time.Duration
	var wg sync.WaitGroup
	start := time.Now()
	for i := range rate * seconds {
		time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / rate)))
		wg.Go(func() {
			w := writers[i%replicas]
			if i%5 != 0 {
				if err := w.Log(context.Background(), ev(i)); err != nil {
					t.Error(err)
				}
				return
			}
			begin := time.Now()
			if err := w.LogSync(context.Background(), ev(i)); err != nil {
				t.Error(err)
			}
			mu.Lock()
			waits = append(waits, time.Since(begin))
			mu.Unlock()
		})
	}
	sent := time.Since(start)
	wg.Wait()
	for _, w := range writers {
		shut(t, w)
	}
	stop()
	background.Wait()
	slices.Sort(waits)
	q := func(p float64) time.Duration { return waits[int(p*float64(len(waits)-1))].Round(10 * time.Microsecond) }
	begin := time.Now()
	r := f.day(t, today())
	noFindings(t, r)
	c, err := f.verifier().Checkpoints(t.Context(), k.seen)
	if err != nil {
		t.Fatal(err)
	}
	noFindings(t, c)
	t.Logf("%d events in %v; a synchronous one waited %v (median), %v (95 %%), %v (99 %%); verified in %v; %d checkpoints",
		rate*seconds, sent.Round(time.Millisecond), q(.5), q(.95), q(.99), time.Since(begin).Round(time.Millisecond), c.Rows)
	if r.Rows != rate*seconds {
		t.Errorf("%d events logged, %d stored", rate*seconds, r.Rows)
	}
	if sent > (seconds+2)*time.Second {
		t.Errorf("%d events took %v", rate*seconds, sent)
	}
	// The race detector and a busy test machine cost a lot, so this only finds a design that has become slow.
	if q(.5) > 50*time.Millisecond {
		t.Errorf("the median wait is %v", q(.5))
	}
}
