package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/app/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

var quiet = slog.New(slog.DiscardHandler)

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *buffer) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *buffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// load makes a configuration for tests out of YAML.
func load(t *testing.T, text string) *config.Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "gatehouse.yaml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func gatewayConfig(t *testing.T, url, more string) *config.Config {
	t.Helper()
	return load(t, fmt.Sprintf(`
public_url: https://gatehouse.example.com
roles: [gateway]
shutdown_delay: 0s
http: {listen: "127.0.0.1:0", admin_listen: "127.0.0.1:0"}
database: {url: %q}
secrets: {master_keys: "test:%s"}
auth: {issuers: [{name: Example, issuer: "https://idp.example.com", client_id: gatehouse, client_secret: x}]}
%s`, url, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), more))
}

func get(t *testing.T, address string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen", what)
		}
	}
}

func TestGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failed := make(chan error, 10)
		g := newGroup(quiet, func(err error) { failed <- err })
		var ended bool
		g.Go("good", func(ctx context.Context) error {
			<-ctx.Done()
			time.Sleep(time.Second)
			ended = true
			return errors.New("late")
		})
		synctest.Wait()
		g.Go("broken", func(context.Context) error { return errors.New("no luck") })
		g.Go("short", func(context.Context) error { return nil })
		g.Go("wild", func(context.Context) error { panic("secret") })
		synctest.Wait()
		var got []string
		for len(failed) > 0 {
			got = append(got, (<-failed).Error())
		}
		slices.Sort(got)
		if want := []string{"broken: no luck", "short: ended by itself", "wild: panic"}; !slices.Equal(got, want) {
			t.Errorf("%q", got)
		}
		if names := g.running(); !slices.Equal(names, []string{"good"}) {
			t.Errorf("these are said to run: %q", names)
		}
		g.stop(t.Context())
		if !ended || len(failed) > 0 {
			t.Error("stop did not wait, or a task that was told to end counts as broken")
		}
	})
}

// A task that hangs holds nobody up for longer than there is time, and the log names it.
func TestGroupLeavesATaskThatHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs buffer
		g := newGroup(slog.New(slog.NewTextHandler(&logs, nil)), func(err error) { t.Error(err) })
		g.Go("deaf", func(context.Context) error { time.Sleep(time.Minute); return nil })
		g.Go("good", func(ctx context.Context) error { <-ctx.Done(); return nil })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		start := time.Now()
		g.stop(ctx)
		if d := time.Since(start); d != 3*time.Second {
			t.Errorf("stop took %s", d)
		}
		if s := logs.String(); !strings.Contains(s, "did not end in time") || !strings.Contains(s, "[deaf]") {
			t.Errorf("the log says %s", s)
		}
		time.Sleep(time.Minute)
	})
}

func TestNoRouteWithoutAccess(t *testing.T) {
	h := http.NotFoundHandler()
	for name, c := range map[string]struct {
		add func(*table)
		err string
	}{
		"complete": {func(t *table) { f, done := t.named(map[string]Access{"GET /a": Public}); f("GET /a", h); done() }, ""},
		"a new route": {func(t *table) {
			f, done := t.named(map[string]Access{"GET /a": Public})
			f("GET /a", h)
			f("GET /b", h)
			done()
		}, `"GET /b" does not say who`},
		"a route gone": {func(t *table) {
			f, done := t.named(map[string]Access{"GET /a": Public, "GET /b": Proof})
			f("GET /a", h)
			done()
		}, `no route "GET /b"`},
		"no access":      {func(t *table) { t.add("GET /a", "", h) }, "does not say who"},
		"a wrong access": {func(t *table) { t.add("GET /a", "everybody", h) }, "does not say who"},
	} {
		x := &table{mux: http.NewServeMux()}
		c.add(x)
		if err := x.err(); (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReplicas(t *testing.T) {
	d := testdb.New(t)
	a, b := newReplicas(d.Pool, "a", "1", quiet), newReplicas(d.Pool, "b", "1", quiet)
	if a.alive() != 1 {
		t.Error("a replica that knows nothing counts itself")
	}
	beat := func(r *replicas, want int) {
		t.Helper()
		if err := r.beat(t.Context()); err != nil || r.alive() != want {
			t.Errorf("%s: %d, %v; want %d", r.name, r.alive(), err, want)
		}
	}
	beat(a, 1)
	beat(b, 2)
	beat(a, 2)
	if _, err := d.Pool.Exec(t.Context(), `UPDATE ops.replicas SET seen_at = now() - interval '16 seconds' WHERE name = 'b'`); err != nil {
		t.Fatal(err)
	}
	beat(a, 1) // b died without a word
	beat(b, 2)
	beat(a, 2)

	// Without the database the number stays: a guess of one would triple every limit of three replicas.
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := a.beat(gone); err == nil || a.alive() != 2 {
		t.Errorf("without the database: %d, %v", a.alive(), err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.run(ctx) }()
	stop()
	<-done
	beat(a, 1) // b took itself off the list
}

// Replicas with clocks that differ refuse each other's access tokens, and nobody would think of the clock.
func TestClocksAreCompared(t *testing.T) {
	var log buffer
	r := newReplicas(testdb.New(t).Pool, "a", "1", slog.New(slog.NewTextHandler(&log, nil)))
	const (
		differs = "the clock of this machine differs from the one of the database"
		agrees  = "agrees with the one of the database again"
	)
	said := 0
	step := func(name, want string) {
		t.Helper()
		if err := r.beat(t.Context()); err != nil {
			t.Fatal(err)
		}
		news := log.String()[said:]
		said += len(news)
		if want == "" && news != "" || !strings.Contains(news, want) {
			t.Errorf("%s: the log says %q, want %q", name, news, want)
		}
	}
	at := func(d time.Duration) { r.now = func() time.Time { return time.Now().Add(d) } }
	step("the same clock", "")
	at(-7 * time.Second)
	step("behind", differs)
	_, much, _ := strings.Cut(strings.TrimSpace(log.String()), "behind=")
	if d, err := time.ParseDuration(much); err != nil || d > 7*time.Second || d < 6*time.Second || !strings.Contains(log.String(), "level=WARN") {
		t.Errorf("the log does not say how much: %s", log.String()) // the time that the database took to answer is taken off
	}
	step("still behind", "") // once is enough, for some minutes
	for _, later := range []struct {
		after time.Duration
		lines int
	}{{5 * time.Minute, 0}, {15 * time.Minute, 1}, {16 * time.Minute, 0}} {
		now := time.Now().Add(later.after)
		r.compare(t.Context(), now, now, now.Add(7*time.Second))
		if news := log.String()[said:]; strings.Count(news, differs) != later.lines {
			t.Errorf("behind for %s: the log says %q", later.after, news)
		}
		said = len(log.String())
	}
	at(0)
	step("right again", agrees)
	at(3 * time.Second)
	step("ahead", differs)
	at(0)
	step("right once more", agrees)
	steps := []time.Duration{-3 * time.Second, 0}
	r.now = func() (now time.Time) {
		now, steps = time.Now().Add(steps[0]), steps[1:]
		return now
	}
	step("set right during the question", "")

	// A slow answer is no difference: the database can have read its clock at any moment of the wait. Neither is a clock that is set while we wait, forward
	// or back, which the time service of a virtual machine does again and again.
	now := time.Now()
	for _, c := range []struct {
		theirs, took time.Duration
		apart        bool
	}{
		{1600 * time.Millisecond, 1600 * time.Millisecond, false},
		{-1600 * time.Millisecond, -1600 * time.Millisecond, false},
		{0, -1600 * time.Millisecond, false},
		{-2700 * time.Millisecond, -1600 * time.Millisecond, true},
		{1100 * time.Millisecond, -1600 * time.Millisecond, true},
		{0, 0, false},
		{900 * time.Millisecond, 0, false},
		{-900 * time.Millisecond, 0, false},
		{4 * time.Second, 4 * time.Second, false},
		{5500 * time.Millisecond, 4 * time.Second, true},
		{-1100 * time.Millisecond, 0, true},
		{1100 * time.Millisecond, 0, true},
		{-3 * time.Second, 4 * time.Second, true},
	} {
		r.apart.Over()
		r.compare(t.Context(), now, now.Add(c.took), now.Add(c.theirs))
		if apart := r.apart.Over(); apart != c.apart {
			t.Errorf("the database is %s ahead after %s: %v", c.theirs, c.took, apart)
		}
	}
}

func TestJobs(t *testing.T) {
	d := testdb.New(t)
	ctx := t.Context()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	user := uuid.New()
	exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice')`, user)
	exec(`INSERT INTO oauth.grants (id, client_id) VALUES ('g', 'c')`)
	for i, age := range []string{"-2 days", "-1 hour", "1 hour"} {
		id := fmt.Sprint(i)
		hash := append(make([]byte, 31), byte(i))
		exec(`INSERT INTO oauth.transactions (id_hash, session_id, user_id, query, expires_at) VALUES ($1, $2, $2, '', now() + $3::interval)`, hash, user, age)
		exec(`INSERT INTO oauth.codes (signature, grant_id, request, expires_at) VALUES ($1, 'g', '{}', now() + $2::interval)`, id, age)
		exec(`INSERT INTO oauth.refresh_tokens (signature, grant_id, request, expires_at) VALUES ($1, 'g', '{}', now() + $2::interval)`, id, age)
		exec(`INSERT INTO oauth.access_tokens (signature, grant_id, request, expires_at) VALUES ($1, 'g', '{}', now() + $2::interval)`, id, age)
		exec(`INSERT INTO oauth.used_values (kind, client_id, value_hash, expires_at) VALUES ('jti', 'c', $1, now() + $2::interval)`, hash, age)
		exec(`INSERT INTO oauth.documents (client_id, domain, metadata, fetched_at, expires_at) VALUES ($1, 'd', '{}', now(), now() + $2::interval)`, id, age)
		exec(`INSERT INTO ops.replicas (boot_id, name, version, seen_at) VALUES ($1, 'x', '1', now() + $2::interval)`, uuid.New(), age)
	}
	exec(`INSERT INTO tools.approvals (kind, user_id, tool, arguments, arguments_sha, expires_at) SELECT 'confirm', $1, 'x', '{}', sha256('x'), now() - a
		FROM unnest(ARRAY[interval '31 days', '1 day']) a`, user)
	agent := uuid.New()
	exec(`INSERT INTO iam.agents (id, slug, name) VALUES ($1, 'helper', 'Helper')`, agent)
	exec(`INSERT INTO tools.standing (user_id, agent_id, tool, bound_sha, created_at, expires_at, approval_id)
		SELECT $1, $2, a::text, sha256('x'), now() - a - interval '1 day', now() - a, uuidv7() FROM unnest(ARRAY[interval '31 days', '1 day']) a`, user, agent)
	exec(`INSERT INTO tools.idempotency (principal, tool, key, arguments_sha, expires_at) SELECT 'p', 'x', a::text, sha256('x'), now() - a FROM unnest(ARRAY[interval '1 minute', '-1 hour']) a`)

	box, err := secrets.NewKeyring(secrets.Key{ID: "k", Key: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	m := newJobMetrics(prometheus.NewRegistry())
	j := newJobs(d.Pool, quiet, m, approvals.New(d.Pool, approvals.Options{}), invoke.NewKeys(d.Pool, box, time.Hour, nil))
	left := func() (out []int) {
		t.Helper()
		for _, table := range []string{
			"oauth.transactions", "oauth.codes", "oauth.refresh_tokens", "oauth.access_tokens", "oauth.used_values", "oauth.documents", "ops.replicas", "tools.approvals", "tools.standing",
			"tools.idempotency",
		} {
			var n int
			if err := d.Pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		return out
	}
	runs := func(job, result string) float64 { return testutil.ToFloat64(m.runs.WithLabelValues(job, result)) }

	// While another replica is at it, nothing happens here.
	err = store.Tx(ctx, d.Pool, func(tx pgx.Tx) error {
		for _, one := range j.list {
			if ok, err := db.New(tx).TryJobLock(ctx, one.name); err != nil || !ok {
				return fmt.Errorf("lock %s: %v %w", one.name, ok, err)
			}
			j.once(ctx, one)
			if runs(one.name, "skipped") != 1 {
				t.Errorf("%s ran beside another replica", one.name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := left(); !slices.Equal(got, []int{3, 3, 3, 3, 3, 3, 3, 2, 2, 2}) {
		t.Errorf("rows are gone although nobody may have removed them: %v", got)
	}
	for _, one := range j.list {
		j.once(ctx, one)
		if runs(one.name, "ok") != 1 {
			t.Errorf("%s did not succeed", one.name)
		}
	}
	if got := left(); !slices.Equal(got, []int{2, 2, 2, 2, 2, 2, 2, 1, 1, 1}) {
		t.Errorf("rows afterwards: %v", got)
	}

	// A job that breaks gives its lock back, and the next run finds it free.
	bad := job{"bad", time.Hour, time.Second, func(context.Context) (int64, error) { panic("x") }}
	j.once(ctx, bad)
	j.once(ctx, bad)
	slow := job{"slow", time.Hour, 50 * time.Millisecond, func(ctx context.Context) (int64, error) { <-ctx.Done(); return 0, ctx.Err() }}
	j.once(ctx, slow)
	if runs("bad", "failed") != 2 || runs("slow", "failed") != 1 {
		t.Errorf("failed: %v, %v", runs("bad", "failed"), runs("slow", "failed"))
	}
}

// Each job holds a connection for its lock and needs another one for its work. In the smallest pool, two at the same moment would wait for
// each other until both have failed, and every call would wait with them.
func TestJobsTakeTurns(t *testing.T) {
	d := testdb.New(t)
	pool, err := store.Open(t.Context(), d.App, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	m := newJobMetrics(prometheus.NewRegistry())
	var running, most, done atomic.Int64
	j := &jobs{pool: pool, log: quiet, metrics: m}
	for i := range 4 {
		j.list = append(j.list, job{fmt.Sprint("job", i), 10 * time.Millisecond, 5 * time.Second, func(ctx context.Context) (int64, error) {
			most.Store(max(most.Load(), running.Add(1)))
			defer running.Add(-1)
			time.Sleep(20 * time.Millisecond) // long enough that the others are due as well
			_, err := pool.Exec(ctx, "SELECT 1")
			done.Add(1)
			return 0, err
		}})
	}
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); j.run(ctx) }()
	wait(t, "every job runs a few times", func() bool {
		for _, one := range j.list {
			if testutil.ToFloat64(m.runs.WithLabelValues(one.name, "ok")) < 3 {
				return false
			}
		}
		return true
	})
	stop()
	<-ended
	if most.Load() != 1 {
		t.Errorf("%d jobs ran at the same time", most.Load())
	}
	for _, one := range j.list {
		if n := testutil.ToFloat64(m.runs.WithLabelValues(one.name, "failed")); n != 0 {
			t.Errorf("%s failed %v times", one.name, n)
		}
	}
}

func TestCleanAll(t *testing.T) {
	steps := 0
	good := func(context.Context) (int64, error) { steps++; return int64(max(0, 3-steps)), nil }
	bad := func(context.Context) (int64, error) { return 0, errors.New("no") }
	if n, err := cleanAll(t.Context(), bad, good); n != 3 || err == nil || steps != 3 {
		t.Errorf("%d rows, %v, %d steps", n, err, steps)
	}
}

// One process with two roles: each answers with its own certificate, only the gateway may ask, and the process says when it is ready.
func TestInnerRoles(t *testing.T) {
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway", "executor", "datanode"}, Valid: time.Hour * 24, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	c := load(t, fmt.Sprintf(`
roles: [executor, datanode]
shutdown_delay: 200ms
http: {admin_listen: "127.0.0.1:0"}
internal: {listen: "127.0.0.1:0", cert_dir: %s}
executor: {worker: %s}
datanode: {data_dir: %s, worker: %s}
`, dir, worker, t.TempDir(), worker))
	a, err := New(t.Context(), Options{Config: c, Version: "1", Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	admin := "http://" + a.AdminAddr().String()
	if a.Addr() != nil || a.Routes() != nil {
		t.Error("these roles have no public listener")
	}
	if code, body := get(t, admin+"/readyz"); code != 503 || !strings.Contains(body, "start: failed") {
		t.Errorf("before it serves: %d %s", code, body)
	}
	if code, _ := get(t, admin+"/healthz"); code != 200 {
		t.Errorf("a process that starts is alive: %d", code)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	wait(t, "ready", func() bool { code, _ := get(t, admin+"/readyz"); return code == 200 })
	if _, body := get(t, admin+"/readyz"); !strings.Contains(body, "executor certificate: ok") || !strings.Contains(body, "datanode certificate: ok") ||
		!strings.Contains(body, "datanode: ok") && !strings.Contains(body, "datanode: partly ok: repositories are not served") { // that depends on the git of this machine
		t.Errorf("%s", body)
	}

	gate := *c
	gate.Internal.ExecutorAddr, gate.Internal.DatanodeAddr = a.InternalAddr().String(), a.InternalAddr().String()
	own, err := tlsid.Load(filepath.Join(dir, "gateway"), "gateway", quiet)
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	ps, err := peers(&gate, own, reg, rpcrole.Common{Log: quiet})
	if err != nil || len(ps) != 2 {
		t.Fatal(ps, err)
	}
	defer closeAll(ps)
	for _, p := range ps {
		if err := p.ask(ctx); err != nil {
			t.Errorf("%s: %v", p.role, err)
		}
	}
	thief, err := tlsid.Load(filepath.Join(dir, "executor"), "executor", quiet)
	if err != nil {
		t.Fatal(err)
	}
	others, err := peers(&gate, thief, prometheus.NewRegistry(), rpcrole.Common{Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(others)
	for _, p := range others {
		if err := p.ask(ctx); err == nil {
			t.Errorf("an executor may call the %s", p.role)
		}
	}
	watching, enough := context.WithCancel(ctx)
	seen := make(chan struct{})
	go func() { defer close(seen); ps[0].watch(watching) }()
	wait(t, "the gauge", func() bool { return testutil.ToFloat64(ps[0].up) == 1 })
	enough()
	<-seen
	// The dashboard of administrators says the same, and nothing about a peer that nobody has asked yet.
	looks := func() string {
		var out []string
		for _, p := range (&gateway{peers: ps}).peerStates() {
			out = append(out, fmt.Sprint(p.Role, " up:", p.Up, " seen:", p.Seen, " now:", time.Since(p.Since) < time.Minute))
		}
		return strings.Join(out, ", ")
	}
	if got := looks(); got != ps[0].role+" up:true seen:true now:true" {
		t.Error(got)
	}
	ps[0].found(false, time.Now()) // it has gone, and the other one was never there
	ps[1].found(false, time.Now())
	if got := looks(); got != ps[0].role+" up:false seen:true now:true, "+ps[1].role+" up:false seen:false now:true" {
		t.Error(got)
	}

	stop()
	wait(t, "not ready", func() bool { code, _ := get(t, admin+"/readyz"); return code == 503 })
	if err := ps[0].ask(t.Context()); err != nil {
		t.Errorf("the listener closed before the delay was over: %v", err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	if err := ps[0].ask(t.Context()); err == nil {
		t.Error("it still answers")
	}
}

// An alert asks for the gauge, and the person whom it wakes asks the log for the reason, long after the peer went away.
func TestPeerThatStaysAway(t *testing.T) {
	var log buffer
	reg := prometheus.NewPedanticRegistry()
	c := config.Default()
	c.Internal.ExecutorAddr = "192.0.2.1:7443"
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	own, err := tlsid.Load(filepath.Join(dir, "gateway"), "gateway", quiet)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := peers(c, own, reg, rpcrole.Common{Log: slog.New(slog.NewTextHandler(&log, nil))})
	if err != nil || len(ps) != 1 {
		t.Fatal(ps, err)
	}
	defer closeAll(ps)
	said, start := 0, time.Now()
	for _, c := range []struct {
		after time.Duration
		err   error
		up    int
		want  string
	}{
		{0, nil, 1, "the peer answers"},
		{10 * time.Second, nil, 1, ""},
		{20 * time.Second, errors.New("refused"), 0, "the peer does not answer"},
		{30 * time.Second, errors.New("refused"), 0, ""},
		{11 * time.Minute, errors.New("certificate"), 0, "certificate"},
		{12 * time.Minute, errors.New("certificate"), 0, ""},
		{13 * time.Minute, nil, 1, "the peer answers"},
		{14 * time.Minute, errors.New("refused"), 0, "refused"},
	} {
		ps[0].heard(t.Context(), start.Add(c.after), c.err)
		news := log.String()[said:]
		if said += len(news); c.want == "" && news != "" || !strings.Contains(news, c.want) {
			t.Errorf("after %s the log says %q, want %q", c.after, news, c.want)
		}
		if err := testutil.GatherAndCompare(reg, strings.NewReader(fmt.Sprintf(`
# HELP gatehouse_peer_up Whether the last health check of another role succeeded.
# TYPE gatehouse_peer_up gauge
gatehouse_peer_up{role="executor"} %d
`, c.up)), "gatehouse_peer_up"); err != nil {
			t.Errorf("after %s: %v", c.after, err)
		}
	}
}

func TestPeersNeedCertificates(t *testing.T) {
	c := config.Default()
	c.Internal.ExecutorAddr = "executor.example.com:7443"
	if _, err := peers(c, nil, prometheus.NewRegistry(), rpcrole.Common{Log: quiet}); err == nil || !strings.Contains(err.Error(), "internal.cert_dir") {
		t.Errorf("%v", err)
	}
}

func TestGatewayStartAndStop(t *testing.T) {
	d := testdb.New(t)
	var stream, logs buffer
	c := gatewayConfig(t, d.App, "audit: {stream: stdout, checkpoint: 1s}")
	a, err := New(t.Context(), Options{Config: c, Version: "1", Log: slog.New(slog.NewJSONHandler(&logs, nil)), Stdout: &stream, Replica: "one"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	admin := "http://" + a.AdminAddr().String()
	wait(t, "ready", func() bool { code, _ := get(t, admin+"/readyz"); return code == 200 })
	tok, err := CreateToken(t.Context(), d.Pool, TokenRequest{Agent: "helper", CreateAgent: true, Headless: true, Name: "test", Scopes: []string{"mcp"}, Life: time.Hour}, time.Hour, "cli", quiet)
	if err != nil {
		t.Fatal(err)
	}
	wait(t, "the event stream", func() bool { return strings.Contains(stream.String(), tok.ID.String()) })
	if strings.Contains(stream.String(), tok.Text) || strings.Contains(logs.String(), tok.Text) {
		t.Error("the token went into the audit log or the log")
	}
	var metrics string
	wait(t, "the token is counted", func() bool {
		_, metrics = get(t, admin+"/metrics")
		return strings.Contains(metrics, "\ngatehouse_api_tokens 1\n")
	})
	for _, m := range []string{
		"gatehouse_policy_version ", "gatehouse_policy_age_seconds ", `gatehouse_policy_checks_total{result="ok"} `, "gatehouse_mcp_streams 0",
		"gatehouse_replicas 1", `gatehouse_database_connections{state="idle"} `, "gatehouse_audit_buffer_capacity_events ", "gatehouse_policy_listening 1", `gatehouse_build_info{version="1"} 1`,
	} {
		if !strings.Contains(metrics, "\n"+m) {
			t.Errorf("no metric %s", m)
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
	a.Close() // does no harm after Run
	for _, address := range []net.Addr{a.Addr(), a.AdminAddr()} {
		if conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", address.String()); err == nil {
			_ = conn.Close()
			t.Errorf("%s is still open", address)
		}
	}
}

// A part that breaks ends the whole process in order, and the error says which one.
func TestBrokenPartStopsTheProcess(t *testing.T) {
	d := testdb.New(t)
	a, err := New(t.Context(), Options{Config: gatewayConfig(t, d.App, ""), Version: "1", Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	a.work.Go("fragile", func(context.Context) error { return errors.New("broke") })
	if err := a.Run(t.Context()); err == nil || err.Error() != "fragile: broke" {
		t.Errorf("%v", err)
	}
}

func TestStartRefuses(t *testing.T) {
	d := testdb.New(t)
	good := gatewayConfig(t, d.App, "")
	for name, c := range map[string]struct {
		change func(*config.Config)
		err    string
	}{
		"a certificate that is not there": {func(c *config.Config) { c.Internal.CertDir = t.TempDir() }, "certificate of the role gateway"},
		"a port in use": {func(c *config.Config) {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			c.HTTP.Listen = ln.Addr().String()
		}, "public listener"},
		"an audit stream without a way out": {func(c *config.Config) { c.Audit.Stream = "stdout" }, "audit.stream"},
	} {
		bad := *good
		c.change(&bad)
		if _, err := New(t.Context(), Options{Config: &bad, Version: "1", Log: quiet}); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", name, err)
		}
	}

	away := *good
	away.Database.URL = config.NewSecret("postgres://gatehouse_app:x@127.0.0.1:1/gatehouse") //nolint:gosec // G101: nothing listens there
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, err := New(ctx, Options{Config: &away, Version: "1", Log: quiet}); err == nil || !strings.Contains(err.Error(), "does not answer") || strings.Contains(err.Error(), ":x@") {
		t.Errorf("no database: %v", err)
	}

	owner, err := pgxpool.New(t.Context(), d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := owner.Exec(t.Context(), `DELETE FROM migrations.applied WHERE version = (SELECT max(version) FROM migrations.applied)`); err != nil {
		t.Fatal(err)
	}
	if _, err := New(t.Context(), Options{Config: good, Version: "1", Log: quiet}); !errors.Is(err, store.ErrBehind) {
		t.Errorf("an old schema: %v", err)
	}
}

func TestLoopback(t *testing.T) {
	for host, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "/var/run/postgresql": true, "db.example.com": false, "192.0.2.1": false, "": false} {
		if loopback(host) != want {
			t.Errorf("%q", host)
		}
	}
}

func TestCreateToken(t *testing.T) {
	d := testdb.New(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	alice := uuid.New()
	exec(`INSERT INTO iam.users (id, display_name, email, status) VALUES ($1, 'Alice', 'Alice@example.com', 'active'), ($2, 'Gone', 'gone@example.com', 'disabled'),
		($3, 'Twin', 'twin@example.com', 'active'), ($4, 'Twin', 'TWIN@example.com', 'active')`, alice, uuid.New(), uuid.New(), uuid.New())
	exec(`INSERT INTO iam.agents (slug, name, status, headless) VALUES ('off', 'Off', 'disabled', true), ('personal', 'Personal', 'active', false)`)
	good := TokenRequest{Agent: "helper", CreateAgent: true, Headless: true, Name: "first", Scopes: []string{"mcp"}, Life: time.Hour}
	make := func(change func(*TokenRequest)) (*CreatedToken, error) {
		r := good
		change(&r)
		return CreateToken(t.Context(), d.Pool, r, 24*time.Hour, "cli", quiet)
	}
	for _, c := range []struct {
		err    string
		change func(*TokenRequest)
	}{
		{"must begin with a-z", func(r *TokenRequest) { r.Agent = "Helper" }},
		{`no agent "helper"`, func(r *TokenRequest) { r.CreateAgent, r.Headless = false, false }},
		{"only be given to a new agent", func(r *TokenRequest) { r.CreateAgent = false }},
		{"disabled", func(r *TokenRequest) { r.Agent = "off" }},
		{"acts only for a person", func(r *TokenRequest) { r.Agent = "personal" }},
		{"acts only for a person", func(r *TokenRequest) { r.Headless = false }},
		{"no person", func(r *TokenRequest) { r.User = "nobody@example.com" }},
		{"no person", func(r *TokenRequest) { r.User = uuid.New().String() }},
		{"use the id", func(r *TokenRequest) { r.User = "twin@example.com" }},
		{"is disabled", func(r *TokenRequest) { r.User = "gone@example.com" }},
		{`no role "nothing"`, func(r *TokenRequest) { r.Roles = []string{"connect", "nothing"} }},
		{"no scope", func(r *TokenRequest) { r.Scopes = []string{"everything"} }},
		{"without a scope", func(r *TokenRequest) { r.Scopes = nil }},
		{"must live between", func(r *TokenRequest) { r.Life = 25 * time.Hour }},
		{"must live between", func(r *TokenRequest) { r.Life = -time.Hour }},
		{"name of the token", func(r *TokenRequest) { r.Name = "" }},
		{"name of the agent", func(r *TokenRequest) { r.AgentName = "a\nb" }},
		{"need a person", func(r *TokenRequest) { r.UserRoles = []string{"connect"} }},
		{`no role "nothing"`, func(r *TokenRequest) { r.User, r.UserRoles = "alice@example.com", []string{"nothing"} }},
	} {
		if tok, err := make(c.change); tok != nil || err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("want %q: %v %v", c.err, tok, err)
		}
	}
	var n int
	if err := d.Pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM iam.api_tokens) + (SELECT count(*) FROM iam.agents WHERE slug = 'helper') + (SELECT count(*) FROM policy.bindings)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("a refused request left %d rows, %v", n, err)
	}

	one, err := make(func(r *TokenRequest) {
		r.AgentName, r.Roles, r.Networks = "The helper", []string{"connect"}, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	})
	if err != nil || !one.NewAgent || !slices.Equal(one.Bound, []string{"connect"}) || !strings.HasPrefix(one.Text, "ght_") || one.UserName != "" {
		t.Fatalf("%+v %v", one, err)
	}
	if !slices.Equal(one.Tools, []string{"whoami"}) || !one.AgentAllows {
		t.Errorf("an agent with a role sees %q", one.Tools)
	}
	two, err := make(func(r *TokenRequest) { r.Roles, r.User = []string{"connect"}, "alice@EXAMPLE.com" })
	if err != nil || two.NewAgent || two.AgentID != one.AgentID || len(two.Bound) != 0 || two.UserID != alice || two.UserName != "Alice" {
		t.Fatalf("%+v %v", two, err)
	}
	if len(two.Tools) != 0 || !two.AgentAllows || two.UserAllows {
		t.Errorf("for a person without a role: %q, agent %v, person %v", two.Tools, two.AgentAllows, two.UserAllows)
	}
	var events, stored string
	if err := d.Pool.QueryRow(t.Context(), `SELECT string_agg(action || ' ' || status, ', ' ORDER BY logged_at, writer_id, seq), string_agg(detail::text, ' ') FROM audit.events
		WHERE detail->>'name' = 'first' AND resource IN ('tokens/' || $1, 'tokens/' || $2) OR action <> 'iam.token.create'`, one.ID.String(), two.ID.String()).Scan(&events, &stored); err != nil {
		t.Fatal(err)
	}
	if want := "iam.token.create started, iam.agent.create ok, policy.binding.create ok, iam.token.create ok, iam.token.create started, iam.token.create ok"; events != want {
		t.Errorf("audit log: %s\nwant       %s", events, want)
	}
	if strings.Contains(stored, one.Text) || !strings.Contains(stored, "command line") {
		t.Error("the audit log has the token, or does not say where it came from")
	}

	// The person gets a role as well, and only with both of them there is something to see.
	for _, c := range []struct {
		name                string
		change              func(*TokenRequest)
		tools, given        []string
		agentAllows, person bool
	}{
		{"a role for the person", func(r *TokenRequest) { r.UserRoles = []string{"connect"} }, []string{"whoami"}, []string{"connect"}, true, true},
		{"the same again", func(r *TokenRequest) { r.UserRoles = []string{"connect"} }, []string{"whoami"}, nil, true, true},
		{"an agent without a role", func(r *TokenRequest) { r.Agent = "personal" }, nil, nil, false, true},
		{"without the scope", func(r *TokenRequest) { r.Scopes = []string{"files:read"} }, nil, nil, true, true},
	} {
		tok, err := make(func(r *TokenRequest) { r.CreateAgent, r.Headless, r.User = false, false, alice.String(); c.change(r) })
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(tok.Tools, c.tools) || !slices.Equal(tok.UserBound, c.given) || tok.AgentAllows != c.agentAllows || tok.UserAllows != c.person {
			t.Errorf("%s: tools %q, new roles %q, agent %v, person %v", c.name, tok.Tools, tok.UserBound, tok.AgentAllows, tok.UserAllows)
		}
	}
	if err := d.Pool.QueryRow(t.Context(), `SELECT count(*) FROM audit.events WHERE action = 'policy.binding.create' AND detail->>'user' = $1 AND detail->>'role' = 'connect'`, alice.String()).Scan(&n); err != nil || n != 1 {
		t.Errorf("the role of the person is in the audit log %d times, %v", n, err)
	}
}
