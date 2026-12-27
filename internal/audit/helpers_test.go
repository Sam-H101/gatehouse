package audit

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The tests run in a time zone in which it is another day for half of the time, because days of the log are UTC days.
func TestMain(m *testing.M) {
	time.Local = time.FixedZone("test", 13*3600)
	os.Exit(m.Run())
}

// ring is a keys.Source with one purpose.
type ring struct {
	mu     sync.Mutex
	active string
	keys   map[string]ed25519.PrivateKey // those that Verifiers knows
}

func newRing(ids ...string) *ring {
	r := &ring{keys: map[string]ed25519.PrivateKey{}}
	for _, id := range ids {
		_, r.keys[id], _ = ed25519.GenerateKey(nil)
	}
	r.active = ids[0]
	return r
}

func (r *ring) Signer(p keys.Purpose) (string, crypto.Signer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p != keys.AuditSigning || r.active == "" {
		return "", nil, errors.New("no such key")
	}
	return r.active, r.keys[r.active], nil
}

func (r *ring) Verifiers(p keys.Purpose) map[string]crypto.PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := map[string]crypto.PublicKey{}
	for id, k := range r.keys {
		if p == keys.AuditSigning {
			m[id] = k.Public()
		}
	}
	return m
}

func (r *ring) Secrets(keys.Purpose) ([]keys.Secret, error) { return nil, errors.New("none") }

var _ Keys = keys.Source((*ring)(nil))

type fixture struct {
	*testdb.DB
	admin *pgxpool.Pool
	keys  *ring
	reg   *prometheus.Registry
	m     *Metrics
}

func setup(t testing.TB) *fixture {
	t.Helper()
	d := testdb.New(t)
	admin, err := pgxpool.New(t.Context(), d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	reg := prometheus.NewRegistry()
	return &fixture{DB: d, admin: admin, keys: newRing("k1"), reg: reg, m: NewMetrics(reg)}
}

func (f *fixture) writer(t testing.TB, pool *pgxpool.Pool, o Options) *Writer {
	t.Helper()
	if o.Lanes == 0 {
		o.Lanes = 1
	}
	o.Replica, o.Metrics = "test", f.m
	o.FlushEvery, o.FlushSize = either(o.FlushEvery, 20*time.Millisecond), either(o.FlushSize, 50)
	o.RetryFor = either(o.RetryFor, time.Second)
	if o.Log == nil {
		o.Log = testLog(t)
	}
	w, err := Open(context.Background(), pool, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		w.Close(ctx)
	})
	return w
}

func (f *fixture) keeper(t testing.TB) *Keeper {
	return NewKeeper(f.Pool, f.keys, KeeperOptions{Every: time.Nanosecond, Metrics: f.m, Log: testLog(t)})
}

func (f *fixture) verifier() *Verifier { return &Verifier{DB: f.Pool, Keys: f.keys} }

type logWriter struct {
	t    testing.TB
	done atomic.Bool
}

func (w *logWriter) Write(b []byte) (int, error) {
	if !w.done.Load() {
		w.t.Log(strings.TrimSpace(string(b)))
	}
	return len(b), nil
}

func testLog(t testing.TB) *slog.Logger {
	w := &logWriter{t: t}
	t.Cleanup(func() { w.done.Store(true) })
	return slog.New(slog.NewTextHandler(w, nil))
}

func ev(i int) Event {
	return Event{
		OccurredAt: time.Now(), RequestID: uuid.New(), User: uuid.New(), Action: "tool:call", Tool: "repo_read",
		Resource: fmt.Sprintf("tool/repo_read/%d", i), Decision: Allow, PolicyVersion: 7, Status: OK,
		Detail: json.RawMessage(fmt.Sprintf(`{"b":1,  "a":%d, "c":"\u00e9é"}`, i)),
	}
}

// fill logs n events and waits until all are committed. With one lane they are in one chain.
func fill(t testing.TB, w *Writer, n int) {
	t.Helper()
	for i := range n - 1 {
		if err := w.Log(context.Background(), ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.LogSync(context.Background(), ev(n)); err != nil {
		t.Fatal(err)
	}
}

func shut(t testing.TB, w *Writer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if lost := w.Close(ctx); lost != 0 {
		t.Fatalf("lost %d events", lost)
	}
}

func today() time.Time { return startOf(time.Now()) }

func exec(t testing.TB, q db.DBTX, sql string, args ...any) {
	t.Helper()
	if _, err := q.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%.200s: %v", sql, err)
	}
}

func one[T any](t testing.TB, q db.DBTX, sql string, args ...any) (v T) {
	t.Helper()
	if err := q.QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%.200s: %v", sql, err)
	}
	return v
}

// onlyChain returns the chain with events when there is just one.
func (f *fixture) onlyChain(t testing.TB) int64 {
	t.Helper()
	return one[int64](t, f.admin, `SELECT DISTINCT writer_id FROM audit.events`)
}

func (f *fixture) day(t testing.TB, day time.Time) *Report {
	t.Helper()
	r, err := f.verifier().Day(context.Background(), day)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (f *fixture) checkpoint(t testing.TB, k *Keeper) {
	t.Helper()
	if err := k.checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// oldDay makes the partition of a day in the past, which ensure_partitions refuses.
func (f *fixture) oldDay(t testing.TB, day time.Time) {
	t.Helper()
	exec(t, f.admin, fmt.Sprintf(`CREATE TABLE audit.events_%s PARTITION OF audit.events FOR VALUES FROM ('%s 00:00+00') TO ('%s 00:00+00')`,
		day.Format("20060102"), day.Format(time.DateOnly), day.AddDate(0, 0, 1).Format(time.DateOnly)))
	exec(t, f.admin, fmt.Sprintf(`ALTER TABLE audit.events_%s OWNER TO gatehouse_owner`, day.Format("20060102")))
}

func (f *fixture) as(t testing.TB, address string) *pgxpool.Pool {
	t.Helper()
	p, err := store.Open(context.Background(), address, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// clock is a time that tests move.
type clock struct{ us atomic.Int64 }

func newClock(t time.Time) *clock {
	c := &clock{}
	c.set(t)
	return c
}
func (c *clock) set(t time.Time) { c.us.Store(t.UnixMicro()) }
func (c *clock) now() time.Time  { return time.UnixMicro(c.us.Load()) }

// proxy is a TCP proxy to the database that can cut or freeze the connections through it.
type proxy struct {
	url    string
	frozen atomic.Bool // bytes vanish: no error, no close
	down   atomic.Bool // new connections are refused
	mu     sync.Mutex
	conns  []net.Conn
}

func newProxy(t testing.TB, address string) *proxy {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	to := u.Host
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u.Host = l.Addr().String()
	p := &proxy{url: u.String()}
	t.Cleanup(func() { l.Close(); p.cut() })
	go func() {
		for {
			a, err := l.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", to)
			if err != nil || p.down.Load() {
				a.Close()
				if b != nil {
					b.Close()
				}
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, a, b)
			p.mu.Unlock()
			go p.pipe(a, b)
			go p.pipe(b, a)
		}
	}()
	return p
}

func (p *proxy) pipe(dst, src net.Conn) {
	defer dst.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		for p.frozen.Load() {
			time.Sleep(5 * time.Millisecond)
		}
		if n > 0 {
			dst.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func (p *proxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

// records reads the events of a chain as they are stored.
func (f *fixture) records(t testing.TB, chain int64) (out []record) {
	t.Helper()
	rows, err := f.admin.Query(context.Background(), `SELECT `+selected+` FROM audit.events e WHERE e.writer_id = $1 ORDER BY e.seq, e.logged_at`, chain)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		s := newScanner()
		if err := s.scan(rows); err != nil {
			t.Fatal(err)
		}
		out = append(out, s.record)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return out
}

// metric returns a counter or a gauge from what /metrics would show. label is the value of its only label.
func (f *fixture) metric(t testing.TB, name string, label ...string) float64 {
	t.Helper()
	all, err := f.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range all {
		if family.GetName() != "gatehouse_audit_"+name {
			continue
		}
		for _, m := range family.GetMetric() {
			if len(label) == 0 || len(m.GetLabel()) == 1 && m.GetLabel()[0].GetValue() == label[0] {
				return m.GetCounter().GetValue() + m.GetGauge().GetValue()
			}
		}
	}
	return 0
}

// explain runs each query a second time to see how many rows its scans touched.
type explain struct {
	db.DBTX
	plan string
	read int
}

func (x *explain) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := x.DBTX.Query(ctx, "EXPLAIN (ANALYZE, FORMAT TEXT) "+sql, args...)
	if err != nil {
		return nil, err
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	x.plan = strings.Join(lines, "\n")
	for _, l := range lines {
		var n float64
		if i := strings.LastIndex(l, " rows="); strings.Contains(l, "Scan") && i >= 0 {
			fmt.Sscanf(l[i:], " rows=%g", &n)
		}
		if i := strings.Index(l, "Rows Removed by Filter: "); i >= 0 {
			fmt.Sscanf(l[i:], "Rows Removed by Filter: %g", &n)
		}
		x.read += int(n)
	}
	return x.DBTX.Query(ctx, sql, args...)
}
