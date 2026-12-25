package ops

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The tests run in a time zone in which it is another day for half of the time, because days of the log are UTC days.
func TestMain(m *testing.M) {
	time.Local = time.FixedZone("test", 13*3600)
	os.Exit(m.Run())
}

func id(n byte) uuid.UUID {
	return uuid.UUID{0xaa, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n}
}

var (
	alice  = id(1)  // everything, everywhere
	bob    = id(2)  // reads the log and decides, everywhere but in the project two
	carol  = id(3)  // reads the log and decides, in the project one only
	dave   = id(4)  // admin:read, and nothing about the log
	erin   = id(5)  // can call files_read
	frank  = id(6)  // looks after the installation, and reads nothing else
	gone   = id(9)  // was deleted
	helper = id(20) // an agent
	left   = id(29) // an agent that was deleted
	one    = id(31)
	two    = id(32)
	lost   = id(39) // a project that was deleted
)

// source is a snapshot that tests can change.
type source struct {
	mu   sync.Mutex
	snap *snapshot.Snapshot
	err  error
}

func (s *source) Get() (*snapshot.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return s.snap, nil
}

func (s *source) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func policy(t testing.TB) *authz.Policy {
	t.Helper()
	src := &authz.Source{
		Version: 7, Agents: []authz.Subject{{ID: helper, Name: "Helper", Headless: true}},
		Tools: []authz.Tool{{Name: "files_read"}, {Name: "files_write"}, {Name: "one_report", Project: one}},
	}
	bind := func(n byte, kind authz.SubjectKind, who, project uuid.UUID, grants string) {
		role := uuid.UUID{0xf0, n}
		src.Roles = append(src.Roles, authz.Role{ID: role, Name: fmt.Sprint("role ", n), Grants: []byte(grants)})
		src.Bindings = append(src.Bindings, authz.Binding{ID: uuid.UUID{0xb0, n}, Role: role, Kind: kind, Subject: who, Project: project})
	}
	for _, u := range []struct {
		id   uuid.UUID
		name string
	}{{alice, "Alice"}, {bob, "Bob"}, {carol, "Carol"}, {dave, "Dave"}, {erin, "Erin"}, {frank, "Frank"}} {
		src.Users = append(src.Users, authz.Subject{ID: u.id, Name: u.name})
	}
	const watch = `[{"action":"audit:read","resource":"audit"},{"action":"admin:approvals","resource":"approvals"}]`
	bind(1, authz.UserSubject, alice, core.NoProject, `[{"action":"*","resource":"**"}]`)
	bind(2, authz.UserSubject, bob, core.NoProject, watch)
	bind(3, authz.UserSubject, bob, two, `[{"action":"audit:read","resource":"audit","effect":"deny"},{"action":"admin:approvals","resource":"approvals","effect":"deny"}]`)
	bind(4, authz.UserSubject, carol, one, watch)
	bind(5, authz.UserSubject, dave, core.NoProject, `[{"action":"admin:read","resource":"**"}]`)
	bind(6, authz.UserSubject, erin, core.NoProject, `[{"action":"tool:call","resource":"tool/files_read"}]`)
	bind(8, authz.UserSubject, frank, core.NoProject, `[{"action":"admin:maintenance","resource":"**"}]`)
	bind(7, authz.AgentSubject, helper, core.NoProject, `[{"action":"*","resource":"**"}]`)
	p, err := authz.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	if b := p.Broken(); len(b) > 0 {
		t.Fatalf("%+v", b)
	}
	return p
}

func people(t testing.TB) *snapshot.Snapshot {
	t.Helper()
	tool := func(name, title string, project uuid.UUID, change func(*catalog.Tool)) *catalog.Tool {
		x := &catalog.Tool{Name: name, Title: title, Description: "about " + name, Family: "files", Project: project, InputSchema: json.RawMessage(`{"type":"object"}`)}
		if change != nil {
			change(x)
		}
		return x
	}
	c, bad := catalog.New(7, []*catalog.Tool{
		tool("files_read", "Read a file", core.NoProject, func(x *catalog.Tool) { x.Scopes = []string{"files:read"} }),
		tool("files_write", "Write a file", core.NoProject, func(x *catalog.Tool) { x.Mutates, x.Destructive = true, true }),
		tool("one_report", "The Report", one, func(x *catalog.Tool) { x.OpenWorld, x.OutputSchema = true, json.RawMessage(`{"type":"object"}`) }),
	})
	if len(bad) > 0 {
		t.Fatal(bad)
	}
	return &snapshot.Snapshot{
		Version: 7, Policy: policy(t), Catalog: c,
		Users:    map[uuid.UUID]snapshot.User{alice: {ID: alice, Name: "Alice"}, bob: {ID: bob, Name: "Bob"}, carol: {ID: carol, Name: "Carol"}, dave: {ID: dave, Name: "Dave"}, erin: {ID: erin, Name: "Erin"}},
		Agents:   map[uuid.UUID]snapshot.Agent{helper: {ID: helper, Slug: "helper", Name: "Helper", Headless: true}},
		Projects: map[uuid.UUID]snapshot.Project{one: {ID: one, Slug: "one", Name: "One"}, two: {ID: two, Slug: "two", Name: "Two"}},
	}
}

// ring has a key for the audit log and says what tests want about the others.
type ring struct {
	private ed25519.PrivateKey
	mu      sync.Mutex
	list    []keys.Info
	rotate  func(p keys.Purpose, immediately bool) (string, time.Time, error)
}

func (r *ring) Signer(keys.Purpose) (string, crypto.Signer, error) { return "k1", r.private, nil }
func (r *ring) Verifiers(keys.Purpose) map[string]crypto.PublicKey {
	return map[string]crypto.PublicKey{"k1": r.private.Public()}
}

func (r *ring) List() []keys.Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list
}

func (r *ring) Rotate(_ context.Context, p keys.Purpose, immediately bool) (string, time.Time, error) {
	return r.rotate(p, immediately)
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// recorder is the audit log, and can be away.
type recorder struct {
	audit.Recorder
	down atomic.Bool
}

func (r *recorder) Log(ctx context.Context, e audit.Event) error {
	if r.down.Load() {
		return audit.ErrUnavailable
	}
	return r.Recorder.Log(ctx, e)
}

func (r *recorder) LogSync(ctx context.Context, e audit.Event) error {
	if r.down.Load() {
		return audit.ErrUnavailable
	}
	return r.Recorder.LogSync(ctx, e)
}

type world struct {
	*Service
	*testdb.DB
	t      testing.TB
	owner  *pgxpool.Pool
	snaps  *source
	ring   *ring
	writer *audit.Writer
	audit  *recorder
	calls  *approvals.DB
	config *config.Config
	logged *syncBuffer
	offset atomic.Int64 // of the clock that the service sees
}

func setup(t testing.TB) *world {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(nil)
	w := &world{t: t, DB: testdb.New(t), snaps: &source{snap: people(t)}, ring: &ring{private: private}, config: config.Default(), logged: &syncBuffer{}}
	var err error
	if w.owner, err = pgxpool.New(t.Context(), w.Admin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.owner.Close)
	for name, u := range map[string]uuid.UUID{"Alice": alice, "Bob": bob, "Carol": carol, "Dave": dave, "Erin": erin} {
		w.exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, $2)`, u, name)
	}
	w.exec(`INSERT INTO iam.agents (id, slug, name) VALUES ($1, 'helper', 'Helper')`, helper)
	w.exec(`INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'one', 'One'), ($2, 'two', 'Two')`, one, two)
	w.writer = w.log2(audit.Options{Lanes: 1})
	w.audit = &recorder{Recorder: w.writer}
	w.calls = approvals.New(w.Pool, approvals.Options{})
	w.Service = w.replica()
	return w
}

// log2 opens a writer, as another process would.
func (w *world) log2(o audit.Options) *audit.Writer {
	w.t.Helper()
	o.Replica, o.FlushEvery = "test", 10*time.Millisecond
	a, err := audit.Open(context.Background(), w.Pool, o)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { w.shut(a) })
	return a
}

func (w *world) shut(a *audit.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a.Close(ctx)
}

// replica makes a service that shares nothing with the others but the database.
func (w *world) replica() *Service {
	w.t.Helper()
	s, err := New(Options{
		Guard: &admin.Guard{
			Pool: w.Pool, Snapshots: w.snaps, Audit: w.audit, Fresh: 15 * time.Minute, Log: slog.New(slog.NewTextHandler(w.logged, nil)),
			Now: func() time.Time { return time.Now().Add(time.Duration(w.offset.Load())) },
		},
		Config: w.config, Approvals: w.calls, Keys: w.ring,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.owner.Exec(context.Background(), sql, args...); err != nil {
		w.t.Fatalf("%.200s: %v", sql, err)
	}
}

func value[T any](w *world, sql string, args ...any) (v T) {
	w.t.Helper()
	if err := w.owner.QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		w.t.Fatalf("%.200s: %v", sql, err)
	}
	return v
}

func (w *world) texts(sql string, args ...any) []string {
	w.t.Helper()
	rows, err := w.owner.Query(context.Background(), sql, args...)
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		w.t.Fatalf("%.200s: %v", sql, err)
	}
	return out
}

// store puts an event into the log and waits until it is there.
func (w *world) store(e audit.Event) {
	w.t.Helper()
	if e.Decision == "" {
		e.Decision = audit.Allow
	}
	if e.Status == "" {
		e.Status = audit.OK
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	if err := w.writer.LogSync(context.Background(), e); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) call(tool string, project uuid.UUID) {
	w.t.Helper()
	w.store(audit.Event{Action: "tool:call", Tool: tool, Project: project, User: erin, Agent: helper})
}

func (w *world) day(d time.Time) {
	w.t.Helper()
	if value[bool](w, `SELECT to_regclass($1) IS NULL`, "audit.events_"+d.Format("20060102")) {
		w.exec(fmt.Sprintf(`CREATE TABLE audit.events_%s PARTITION OF audit.events FOR VALUES FROM ('%s 00:00+00') TO ('%s 00:00+00')`,
			d.Format("20060102"), d.Format(time.DateOnly), d.AddDate(0, 0, 1).Format(time.DateOnly)))
		w.exec(fmt.Sprintf(`ALTER TABLE audit.events_%s OWNER TO gatehouse_owner`, d.Format("20060102")))
	}
}

func today() time.Time { return time.Now().UTC().Truncate(24 * time.Hour) }

// session is a person at a browser who signed in just now.
func session(user uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.Session, SignedInAt: time.Now()}
}

// token is an API token of a person with every scope.
func token(user, agent uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, AgentID: agent, AgentOnly: user == uuid.UUID{}, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}}
}

// events waits until the log has n events of a request and returns "action status decision reason" for each, and the detail of the last one.
func (w *world) events(request uuid.UUID, n int) (list []string, detail string) {
	w.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		list = w.texts(`SELECT concat_ws(' ', action, status, decision, reason) FROM audit.events WHERE request_id = $1 ORDER BY logged_at, seq`, request)
		if len(list) >= n {
			for _, d := range w.texts(`SELECT coalesce(detail::text, '') FROM audit.events WHERE request_id = $1 ORDER BY logged_at DESC, seq DESC LIMIT 1`, request) {
				detail = d
			}
			return list, detail
		}
		if time.Now().After(end) {
			w.t.Fatalf("the audit log has %q, not %d events", list, n)
		}
	}
}

func request(t testing.TB) (context.Context, uuid.UUID) {
	r := uuid.New()
	return telemetry.WithRequestID(t.Context(), r), r
}

func isKind(t testing.TB, what string, err error, kind core.Kind) {
	t.Helper()
	if !core.Is(err, kind) {
		t.Errorf("%s: %v, want an error of the kind %s", what, err, kind)
	}
}

func TestNewNeedsItsParts(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://db.example.com/gatehouse") // it connects with the first question
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	g := &admin.Guard{Pool: pool, Snapshots: &source{}, Audit: &recorder{}}
	whole := Options{Guard: g, Config: config.Default(), Approvals: &approvals.DB{}, Keys: &ring{}}
	if _, err := New(whole); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Options){
		"guard": func(o *Options) { o.Guard = nil }, "pool": func(o *Options) { o.Guard = &admin.Guard{Snapshots: g.Snapshots, Audit: g.Audit} },
		"config": func(o *Options) { o.Config = nil }, "approvals": func(o *Options) { o.Approvals = nil }, "keys": func(o *Options) { o.Keys = nil },
	} {
		o := whole
		change(&o)
		if _, err := New(o); err == nil {
			t.Errorf("works without %s", name)
		}
	}
}

// Without a policy, or without a caller, nothing answers.
func TestNothingWithoutPolicyOrCaller(t *testing.T) {
	w := setup(t)
	all := func(p *core.Principal) map[string]error {
		ctx := t.Context()
		out := map[string]error{}
		_, out["Events"] = w.Events(ctx, p, audit.Filter{}, admin.Listing{})
		_, out["Follow"] = w.Follow(ctx, p, audit.Filter{}, admin.Listing{})
		_, out["Event"] = w.Event(ctx, p, uuid.NewV7())
		out["Export"] = w.Export(ctx, p, audit.Filter{}, &bytes.Buffer{})
		_, _, out["Values"] = w.Values(ctx, p)
		_, out["Queue"] = w.Queue(ctx, p, approvals.Filter{})
		_, out["Waiting"] = w.Waiting(ctx, p, uuid.NewV7())
		_, out["Decide"] = w.Decide(ctx, p, uuid.NewV7(), approvals.Decision{})
		_, out["Dashboard"] = w.Dashboard(ctx, p)
		_, out["Settings"] = w.Settings(ctx, p)
		_, out["Keys"] = w.Keys(ctx, p)
		out["RotateKey"] = w.RotateKey(ctx, p, "oauth_signing", false)
		_, out["VerifyAudit"] = w.VerifyAudit(ctx, p, today())
		_, out["Checking"] = w.Checking(ctx, p)
		_, out["Tools"] = w.Tools(ctx, p, admin.Listing{})
		_, out["Tool"] = w.Tool(ctx, p, "files_read")
		return out
	}
	for name, err := range all(nil) {
		want := core.Unauthenticated
		if name == "Waiting" || name == "Decide" {
			want = core.NotFound
		}
		isKind(t, name+" without a caller", err, want)
	}
	w.snaps.fail(core.Errorf(core.Unavailable, "the policy is too old"))
	for name, err := range all(session(alice)) {
		isKind(t, name+" without a policy", err, core.Unavailable)
	}
	if n := value[int](w, `SELECT count(*) FROM audit.events`); n != 0 {
		t.Errorf("%d events", n)
	}
}

func TestErrorsHideTheDatabase(t *testing.T) {
	w := setup(t)
	w.exec(`ALTER TABLE ops.audit_values RENAME TO hidden`)
	_, _, err := w.Values(t.Context(), session(alice))
	if public := core.Public(err); public.Kind != core.Unavailable || public.Message != "this cannot be read at the moment" || public.RetryAfter == 0 {
		t.Errorf("%+v", public)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := w.Values(ctx, session(alice)); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller who went away: %v", err)
	}
}

// A database that does not answer must not keep the callers for ever.
func TestQuestionsHaveALimit(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the limits")
	}
	w := setup(t)
	call := w.wait(erin, one, core.ConfirmApproval)
	if _, err := w.Events(t.Context(), session(alice), audit.Filter{}, admin.Listing{}); err != nil { // so that this is on record
		t.Fatal(err)
	}
	tx, err := w.owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `LOCK TABLE ops.leases, ops.audit_values, ops.call_hours, tools.approvals, oauth.client_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for name, do := range map[string]func(context.Context) error{
		"Export": func(ctx context.Context) error { return w.Export(ctx, session(alice), audit.Filter{}, &bytes.Buffer{}) },
		"Values": func(ctx context.Context) error { _, _, err := w.Values(ctx, session(alice)); return err },
		"Queue": func(ctx context.Context) error {
			_, err := w.Queue(ctx, session(alice), approvals.Filter{})
			return err
		},
		"Waiting": func(ctx context.Context) error { _, err := w.Waiting(ctx, session(alice), call); return err },
		"Decide": func(ctx context.Context) error {
			_, err := w.Decide(ctx, session(alice), call, approvals.Decision{})
			return err
		},
		"Dashboard":   func(ctx context.Context) error { _, err := w.Dashboard(ctx, session(alice)); return err },
		"VerifyAudit": func(ctx context.Context) error { _, err := w.VerifyAudit(ctx, session(alice), today()); return err },
		"Checking":    func(ctx context.Context) error { _, err := w.Checking(ctx, session(alice)); return err },
	} {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 2*overviewLimit)
			defer cancel()
			if err := do(ctx); !core.Is(err, core.Timeout) || ctx.Err() != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	wg.Wait()
}
