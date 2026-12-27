package recovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/recovery/db"
	"example.com/gatehouse/internal/testutil/testdb"
)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *buffer) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *buffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// bench is a database and somebody who can do everything with it.
type bench struct {
	*testdb.DB
	t   *testing.T
	log *buffer
	own *keys.Manager
}

func newBench(t *testing.T) *bench {
	t.Helper()
	return &bench{DB: testdb.New(t), t: t, log: &buffer{}}
}

func (b *bench) logger() *slog.Logger { return slog.New(slog.NewTextHandler(b.log, nil)) }

// exec changes something as the owner of the server.
func (b *bench) exec(q string, args ...any) {
	b.t.Helper()
	c, err := pgx.Connect(b.t.Context(), b.Admin)
	if err != nil {
		b.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(b.t.Context(), q, args...); err != nil {
		b.t.Fatalf("%s: %v", q, err)
	}
}

func one[T any](b *bench, q string, args ...any) (v T) {
	b.t.Helper()
	if err := b.Pool.QueryRow(b.t.Context(), q, args...).Scan(&v); err != nil {
		b.t.Fatalf("%s: %v", q, err)
	}
	return v
}

// failover makes the server have another timeline from now on, as after a promotion.
func (b *bench) failover(timeline int) {
	b.t.Helper()
	b.exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION ops.lineage_now(OUT system_id text, OUT timeline bigint) LANGUAGE sql AS $$ SELECT '7', %d::bigint $$`, timeline))
}

// events is an audit.Recorder that keeps what it gets.
type events struct {
	mu   sync.Mutex
	list []audit.Event
	away error // what it says while it takes none
}

func (e *events) Log(_ context.Context, x audit.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.away != nil {
		return e.away
	}
	e.list = append(e.list, x)
	return nil
}
func (e *events) LogSync(ctx context.Context, x audit.Event) error { return e.Log(ctx, x) }

func (e *events) String() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, x := range e.list {
		out = append(out, x.Action+" "+string(x.Detail))
	}
	return strings.Join(out, "\n")
}

type watched struct {
	*Watcher
	whole  bool
	events events
	reg    *prometheus.Registry
}

func (b *bench) watcher(whole bool) *watched {
	b.t.Helper()
	s, err := Open(b.t.Context(), b.Pool, b.logger())
	if err != nil {
		b.t.Fatal(err)
	}
	w := &watched{whole: whole, reg: prometheus.NewRegistry()}
	w.Watcher = NewWatcher(WatchOptions{
		Pool: b.Pool, Whole: func(context.Context) (bool, error) { return w.whole, nil }, Audit: &w.events, Log: b.logger(), Metrics: w.reg, Every: 10 * time.Millisecond,
	}, s)
	return w
}

func (w *watched) gauge(t *testing.T) float64 {
	t.Helper()
	return testutil.ToFloat64(only{w.Watcher})
}

// only shows the doubt alone.
type only struct{ w *Watcher }

func (o only) Describe(ch chan<- *prometheus.Desc) { ch <- doubtDesc }
func (o only) Collect(ch chan<- prometheus.Metric) {
	all := make(chan prometheus.Metric, 8)
	o.w.Collect(all)
	close(all)
	for m := range all {
		if m.Desc() == doubtDesc {
			ch <- m
		}
	}
}

func (w *watched) must(t *testing.T) {
	t.Helper()
	if err := w.look(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// While nothing changes, the time moves on and nobody hears of anything.
func TestSameHistory(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	w := b.watcher(true)
	b.exec(`UPDATE ops.lineage SET seen_at = seen_at - interval '1 hour'`)
	w.known.SeenAt = w.known.SeenAt.Add(-time.Hour)
	w.must(t)
	if age := one[float64](b, `SELECT extract(epoch FROM clock_timestamp() - seen_at)::float8 FROM ops.lineage`); age > 60 {
		t.Errorf("seen %v seconds ago", age)
	}
	seen := one[time.Time](b, `SELECT seen_at FROM ops.lineage`)
	if !w.known.SeenAt.Equal(seen) {
		t.Errorf("knows %v and not %v", w.known.SeenAt, seen)
	}
	w.must(t)
	if again := one[time.Time](b, `SELECT seen_at FROM ops.lineage`); !again.Equal(seen) {
		t.Error("written again at once")
	}
	if w.Doubt() != "" || w.events.String() != "" || w.gauge(t) != 0 {
		t.Errorf("%q, %v", w.Doubt(), w.events.String())
	}
	if problems, err := testutil.GatherAndLint(w.reg); err != nil || len(problems) > 0 {
		t.Errorf("%v, %v", problems, err)
	}
}

// A standby that had everything takes over: the gateways go on, and the audit log says so once.
func TestFailoverWithoutLoss(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	first, second := b.watcher(true), b.watcher(true)
	b.failover(2)
	first.must(t)
	second.must(t)
	for _, w := range []*watched{first, second} {
		if w.Doubt() != "" || w.known.Now != (Lineage{"7", 2}) {
			t.Errorf("%q, %v", w.Doubt(), w.known.Now)
		}
	}
	if got := first.events.String(); !strings.Contains(got, `system.failover {"from":{`) || !strings.Contains(got, `"lost":false`) || strings.Count(got, "\n") != 0 {
		t.Errorf("%s", got)
	}
	if got := second.events.String(); got != "" {
		t.Errorf("told twice: %s", got)
	}
	if _, err := Open(t.Context(), b.Pool, b.logger()); err != nil {
		t.Errorf("a new replica: %v", err)
	}
}

// The audit log takes no events in the moment after a failover, because the database was away. The event is not lost for that.
func TestFailoverIsToldLater(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	w := b.watcher(true)
	w.events.away = errors.New("the database does not confirm events")
	b.failover(2)
	for range 3 {
		if err := w.look(t.Context()); !errors.Is(err, w.events.away) {
			t.Fatal(err)
		}
	}
	w.events.away = nil
	w.must(t)
	w.must(t)
	if got := w.events.String(); strings.Count(got, `system.failover {"from":{`) != 1 || strings.Count(got, "\n") != 0 {
		t.Errorf("the audit log says %q", got)
	}
}

// losesAnswers ends a context as soon as the database has stored the new history.
type losesAnswers struct{ cancel context.CancelFunc }

type adopts struct{}

func (losesAnswers) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, adopts{}, strings.Contains(q.SQL, "name: Adopt "))
}

func (l *losesAnswers) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(adopts{}) == true && l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
}

// Right after a failover the database is slow: a commit waits for a standby that is not there yet, and the time of the look is over.
func TestFailoverIsToldWhenTheAnswerGetsLost(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	ctx, cancel := context.WithCancel(t.Context())
	tracer := &losesAnswers{cancel: cancel}
	cfg := b.Pool.Config()
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	w := b.watcher(true)
	w.o.Pool, w.q = pool, db.New(pool)
	b.failover(2)
	if err := w.look(ctx); err == nil {
		t.Fatal("the answer was not lost")
	}
	if got := one[int64](b, `SELECT timeline FROM ops.lineage`); got != 2 {
		t.Fatalf("the database has timeline %d", got)
	}
	for range 3 {
		if err := w.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.events.String(); strings.Count(got, EventFailover) != 1 {
		t.Errorf("the audit log has %q", got)
	}
}

// A standby without the last commits takes over. The gateways go on, and everybody hears of it until a person has looked.
func TestFailoverWithLoss(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		first, second bool // whether their own events are there
		back          string
	}{
		"both have lost events":            {false, false, "0"},
		"the first one to look has":        {false, true, "0"},
		"the second one has":               {true, false, "0"},
		"only the time says so":            {true, true, "20 seconds"},
		"the time and events of both, too": {false, false, "50 seconds"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			first, second := b.watcher(c.first), b.watcher(c.second)
			b.exec(`UPDATE ops.lineage SET seen_at = seen_at - $1::text::interval`, c.back)
			b.failover(3)
			first.must(t)
			second.must(t)
			first.must(t) // the first hears of what the second found
			for i, w := range []*watched{first, second} {
				if w.Doubt() == "" || w.gauge(t) != 1 {
					t.Errorf("replica %d has no doubt", i)
				}
			}
			if !strings.Contains(b.log.String(), "level=ERROR") {
				t.Errorf("no error in the log:\n%s", b.log)
			}
			// It stays through the next failover, however good that one is, and a new replica knows it.
			first.whole, second.whole = true, true
			b.failover(4)
			first.must(t)
			if fresh := b.watcher(true); fresh.Doubt() == "" || first.Doubt() == "" {
				t.Error("the doubt is gone")
			}
		})
	}
}

// A backup under a running gateway: it stops, and does not say that all is well. When it is started again it has forgotten what it knew, and does not go on either.
func TestRestoreUnderAGateway(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(b *bench){
		"another timeline": func(b *bench) {
			b.exec(`UPDATE ops.lineage SET seen_at = seen_at - interval '2 minutes'`)
			b.failover(2)
		},
		"a copy of the disk, or a dump, on the same server": func(b *bench) { b.exec(`UPDATE ops.lineage SET seen_at = seen_at - interval '10 seconds'`) },
		"another line in the table":                         func(b *bench) { b.exec(`UPDATE ops.lineage SET timeline = 99`) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			w := b.watcher(true)
			change(b)
			before := one[time.Time](b, `SELECT seen_at FROM ops.lineage`)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if err := w.Run(ctx); !errors.Is(err, ErrOtherHistory) {
				t.Errorf("it goes on: %v", err)
			}
			if after := one[time.Time](b, `SELECT seen_at FROM ops.lineage`); !after.Equal(before) {
				t.Errorf("it was there at %s, and says %s", before, after)
			}
			if _, err := Open(ctx, b.Pool, b.logger()); !errors.Is(err, ErrOtherHistory) {
				t.Errorf("it starts again: %v", err)
			}
		})
	}
}

// No gateway ran when somebody loaded an old copy into the same server. The server has the history that it had, and only the numbers of the database and of its
// tables show that this is another one.
func TestCopyOnTheSameServer(t *testing.T) {
	t.Parallel()
	t.Run("into the database", func(t *testing.T) {
		t.Parallel()
		b := newBench(t)
		if _, err := Open(t.Context(), b.Pool, b.logger()); err != nil {
			t.Fatal(err)
		}
		b.exec(`ALTER TABLE ops.lineage RENAME TO before`)
		b.exec(`CREATE TABLE ops.lineage AS SELECT * FROM ops.before`)
		b.exec(`GRANT SELECT, UPDATE ON ops.lineage TO gatehouse_app`)
		if _, err := Open(t.Context(), b.Pool, b.logger()); !errors.Is(err, ErrOtherHistory) {
			t.Errorf("a gateway starts: %v", err)
		}
	})
	t.Run("as another database", func(t *testing.T) {
		t.Parallel()
		b := newBench(t)
		b.Pool.Close()
		c, err := pgx.ParseConfig(b.Admin)
		if err != nil {
			t.Fatal(err)
		}
		from := c.Database
		c.Database = "postgres"
		admin, err := pgx.ConnectConfig(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		defer admin.Close(context.Background())
		if _, err := admin.Exec(t.Context(), fmt.Sprintf(`CREATE DATABASE %q TEMPLATE %q`, from+"_copy", from)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := admin.Exec(context.Background(), fmt.Sprintf(`DROP DATABASE %q WITH (FORCE)`, from+"_copy")); err != nil {
				t.Error(err)
			}
		}()
		copied, err := pgxpool.New(t.Context(), strings.Replace(b.App, from, from+"_copy", 1))
		if err != nil {
			t.Fatal(err)
		}
		defer copied.Close()
		if _, err := Open(t.Context(), copied, b.logger()); !errors.Is(err, ErrOtherHistory) {
			t.Errorf("a gateway starts: %v", err)
		}
	})
}

// A gateway that starts knows nothing. It starts only when somebody who knows has said that the history is right.
func TestStartWithAnotherHistory(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	running := b.watcher(true)
	b.failover(2)
	if _, err := Open(t.Context(), b.Pool, b.logger()); !errors.Is(err, ErrOtherHistory) || !strings.Contains(err.Error(), "gatehouse restore finish") {
		t.Fatalf("nobody else is alive: %v", err)
	}
	b.exec(`INSERT INTO ops.replicas (boot_id, name, version, seen_at) VALUES (gen_random_uuid(), 'a', 'x', now() + interval '1 hour')`)
	short, cancel := context.WithTimeout(t.Context(), 700*time.Millisecond)
	defer cancel()
	if _, err := Open(short, b.Pool, b.logger()); err == nil {
		t.Fatal("it started without a verdict")
	}
	opened := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := Open(ctx, b.Pool, b.logger())
		opened <- err
	}()
	select {
	case err := <-opened:
		t.Fatalf("it did not wait: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	running.must(t)
	if err := <-opened; err != nil {
		t.Errorf("after the verdict: %v", err)
	}
}

// The watch survives a database that does not answer, says so once, and ends with its context.
func TestWatchDuringAnOutage(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	w := b.watcher(true)
	b.exec(`ALTER FUNCTION ops.lineage_now() RENAME TO away`)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	wait := func(text string) {
		t.Helper()
		for start := time.Now(); !strings.Contains(b.log.String(), text); time.Sleep(5 * time.Millisecond) {
			if time.Since(start) > 20*time.Second {
				t.Fatalf("no %q in the log", text)
			}
		}
	}
	wait("cannot be compared")
	b.exec(`ALTER FUNCTION ops.away() RENAME TO lineage_now`)
	wait("can be compared again")
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if n := strings.Count(b.log.String(), "cannot be compared"); n != 1 {
		t.Errorf("said %d times", n)
	}
}

// The gateway may move the line on and look. It may not take numbers of chains away without a bound.
func TestRightsOfTheGateway(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	for _, q := range []string{
		`DELETE FROM ops.lineage`, `INSERT INTO ops.lineage (system_id, timeline) VALUES ('1', 1)`, `SELECT audit.skip_chains(2000000)`, `SELECT audit.copied(1, now())`,
	} {
		if _, err := b.Pool.Exec(t.Context(), q); err == nil {
			t.Errorf("allowed: %s", q)
		}
	}
	for _, q := range []string{`SELECT audit.skip_chains(500)`, `SELECT audit.skip_chains(20)`} { // it never goes back
		if _, err := b.Pool.Exec(t.Context(), q); err != nil {
			t.Error(err)
		}
	}
	if next := one[int64](b, `INSERT INTO audit.writers (replica, boot_id, lane, genesis) VALUES ('x', gen_random_uuid(), 0, sha256('x')) RETURNING writer_id`); next != 501 {
		t.Errorf("the next chain is %d", next)
	}
	if _, err := b.Pool.Exec(t.Context(), `SELECT * FROM ops.standbys()`); err != nil {
		t.Error(err)
	}
}

// Without a standby nothing is behind. The position of the whole log would look like a standby that has fetched nothing.
func TestNoStandby(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	c, err := pgx.Connect(t.Context(), b.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	tx, err := c.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background()) // the test server may be older than this line of roles.sql, and stays as it is
	for _, q := range []string{`GRANT pg_read_all_stats TO gatehouse_owner`, `SET LOCAL ROLE gatehouse_app`} {
		if _, err := tx.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	var got string
	if err := tx.QueryRow(t.Context(), `SELECT format('connected: %s, behind: %s', coalesce(connected::text, 'unknown'), coalesce(behind::text, 'none')) FROM ops.standbys()`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "connected: 0, behind: none" {
		t.Error(got)
	}
}
