package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/badnet"
	"example.com/gatehouse/internal/testutil/testdb"
)

var (
	alice   = uuid.MustParse("a11ce000-0000-4000-8000-000000000001")
	bob     = uuid.MustParse("b0b00000-0000-4000-8000-000000000002")
	nobody  = uuid.MustParse("00b0d100-0000-4000-8000-000000000003")
	helper  = uuid.MustParse("4e19e200-0000-4000-8000-000000000004")
	project = uuid.MustParse("90000000-0000-4000-8000-000000000005")
	bigness = Change{Event: "test.change", Action: core.AdminAccess, Resource: "projects/new", Detail: map[string]string{"slug": "<new>"}}
)

type fixed struct {
	policy authz.Authorizer
	err    error
}

func (f fixed) Get() (*snapshot.Snapshot, error) { return &snapshot.Snapshot{Policy: f.policy}, f.err }

// world is a guard with the real database and the real audit log, each behind a network of its own that can break.
type world struct {
	*Guard
	t            *testing.T
	direct       *pgxpool.Pool
	net, auditor *badnet.Proxy
	writer       *audit.Writer
	now          time.Time
	logged       *syncBuffer
}

// recorder passes events on and remembers them.
type recorder struct {
	audit.Recorder
	mu   sync.Mutex
	seen []audit.Event
}

func (r *recorder) note(e audit.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, e)
}

func (r *recorder) Log(ctx context.Context, e audit.Event) error {
	r.note(e)
	return r.Recorder.Log(ctx, e)
}

func (r *recorder) LogSync(ctx context.Context, e audit.Event) error {
	r.note(e)
	return r.Recorder.LogSync(ctx, e)
}

// check: an end that is not marked as one is lost while the log refuses new events.
func (r *recorder) check(t *testing.T) {
	r.mu.Lock()
	defer r.mu.Unlock()
	begun := map[uuid.UUID]bool{}
	for _, e := range r.seen {
		if e.RequestID == (uuid.UUID{}) { // several changes that nobody can tell apart
			continue
		}
		if e.Concludes != begun[e.RequestID] {
			t.Errorf("%s of %s: marked as an end: %v", e.Status, e.Action, e.Concludes)
		}
		begun[e.RequestID] = e.Status == audit.Started
	}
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

func compile(t *testing.T) *authz.Policy {
	t.Helper()
	role := func(n byte, grants string) authz.Role {
		return authz.Role{ID: uuid.UUID{0xf0, n}, Name: "role", Grants: []byte(grants)}
	}
	bind := func(n byte, kind authz.SubjectKind, who, project uuid.UUID) authz.Binding {
		return authz.Binding{ID: uuid.UUID{0xb0, n}, Role: uuid.UUID{0xf0, n}, Kind: kind, Subject: who, Project: project}
	}
	p, err := authz.Compile(&authz.Source{
		Version: 42, Users: []authz.Subject{{ID: alice, Name: "alice"}, {ID: bob, Name: "bob"}}, Agents: []authz.Subject{{ID: helper, Name: "helper"}},
		Roles:    []authz.Role{role(1, `[{"action":"*","resource":"**"}]`), role(2, `[{"action":"admin:*","resource":"**"},{"action":"admin:access","resource":"roles/**","effect":"deny"}]`), role(3, `[{"action":"*","resource":"**"}]`)},
		Bindings: []authz.Binding{bind(1, authz.UserSubject, alice, core.NoProject), bind(2, authz.UserSubject, bob, project), bind(3, authz.AgentSubject, helper, core.NoProject)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func setup(t *testing.T) *world {
	t.Helper()
	return setupWith(t, 5*time.Second)
}

// setupWith says how long the audit log tries before it admits that it is down.
func setupWith(t *testing.T, patience time.Duration) *world {
	t.Helper()
	d := testdb.New(t)
	w := &world{t: t, direct: d.Pool, now: time.Now().Truncate(time.Microsecond), logged: &syncBuffer{}}
	open := func() (*badnet.Proxy, *pgxpool.Pool) {
		p, dsn := badnet.New(t, d.App)
		pool, err := store.Open(context.Background(), dsn, 8)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return p, pool
	}
	var pool, logPool *pgxpool.Pool
	w.net, pool = open()
	w.auditor, logPool = open()
	for end := time.Now().Add(time.Minute); w.writer == nil; { // the server may be busy with the databases of other tests
		var err error
		if w.writer, err = audit.Open(t.Context(), logPool, audit.Options{Replica: "test", RetryFor: patience}); err != nil && time.Now().After(end) {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		w.auditor.Down.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		w.writer.Close(ctx)
	})
	events := &recorder{Recorder: w.writer}
	t.Cleanup(func() { events.check(t) })
	w.Guard = &Guard{
		Pool: pool, Snapshots: fixed{policy: compile(t)}, Audit: events, Fresh: 15 * time.Minute, Log: slog.New(slog.NewTextHandler(w.logged, nil)),
		Now:   func() time.Time { return w.now },
		times: times{queueing: time.Second, working: 2 * time.Second, committing: time.Second, asking: 4 * time.Second},
	}
	return w
}

func (w *world) session(user uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.Session, SignedInAt: w.now.Add(-time.Minute), CredentialID: uuid.UUID{5}, SourceIP: netip.MustParseAddr("192.0.2.1")}
}

// add is a change: it makes a project.
func add(slug string) func(context.Context, pgx.Tx) (any, error) {
	return func(ctx context.Context, tx pgx.Tx) (any, error) {
		_, err := tx.Exec(ctx, `INSERT INTO policy.projects (id, slug, name) VALUES ($1, $2, $2)`, uuid.New(), slug)
		return map[string]string{"made": slug}, err
	}
}

func (w *world) exists(slug string) (yes bool) {
	w.t.Helper()
	if err := w.direct.QueryRow(w.t.Context(), `SELECT EXISTS (SELECT FROM policy.projects WHERE slug = $1)`, slug).Scan(&yes); err != nil {
		w.t.Fatal(err)
	}
	return yes
}

// events waits until the log has n events of a request and returns "status decision reason" for each, and the detail of the last.
func (w *world) events(request uuid.UUID, n int) (list []string, last string) {
	w.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		rows, err := w.direct.Query(context.Background(), `SELECT status || ' ' || decision || ' ' || reason, coalesce(detail::text, '') FROM audit.events
			WHERE request_id = $1 AND policy_version = 42 AND person_id IS NOT NULL ORDER BY status <> 'started', logged_at, seq`, request)
		if err != nil {
			w.t.Fatal(err)
		}
		list, last = nil, ""
		var line string
		if _, err := pgx.ForEachRow(rows, []any{&line, &last}, func() error { list = append(list, line); return nil }); err != nil {
			w.t.Fatal(err)
		}
		if len(list) >= n {
			return list, last
		}
		if time.Now().After(end) {
			w.t.Fatalf("the audit log has %q, not %d events", list, n)
		}
	}
}

func (w *world) request() (context.Context, uuid.UUID) {
	id := uuid.New()
	return telemetry.WithRequestID(w.t.Context(), id), id
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: the audit log has %q, want %q", what, got, want)
	}
}

func TestMay(t *testing.T) {
	g := &Guard{Snapshots: fixed{policy: compile(t)}} // no clock and no log: the usual ones
	person := func(id uuid.UUID) *core.Principal { return &core.Principal{UserID: id, Credential: core.Session} }
	token := func(c core.Credential, scopes ...string) *core.Principal {
		return &core.Principal{UserID: alice, AgentID: helper, Credential: c, Scopes: scopes}
	}
	for name, c := range map[string]struct {
		p        *core.Principal
		action   core.Action
		resource string
		project  uuid.UUID
		want     core.Kind // "": allowed
	}{
		"administrator":              {person(alice), core.AdminAccess, "roles/x", core.NoProject, ""},
		"nobody":                     {nil, core.AdminAccess, "roles/x", core.NoProject, core.Unauthenticated},
		"unknown person":             {person(nobody), core.AdminAccess, "roles/x", core.NoProject, core.Forbidden},
		"elsewhere":                  {person(bob), core.AdminRead, "agents", core.NoProject, core.Forbidden},
		"in the project":             {person(bob), core.AdminRead, "agents", project, ""},
		"denied":                     {person(bob), core.AdminAccess, "roles/x", project, core.Forbidden},
		"token with admin":           {token(core.APIToken, core.ScopeAdmin), core.AdminAccess, "roles/x", core.NoProject, ""},
		"token without admin":        {token(core.APIToken, core.ScopeMCP), core.AdminAccess, "roles/x", core.NoProject, core.MissingScope},
		"access token with admin":    {token(core.AccessToken, core.ScopeAdmin), core.AdminAccess, "roles/x", core.NoProject, core.MissingScope},
		"external token with admin":  {token(core.ExternalToken, core.ScopeAdmin), core.AccountManage, "account", core.NoProject, core.MissingScope},
		"own account":                {person(alice), core.AccountManage, "account", core.NoProject, ""},
		"account by a token":         {&core.Principal{UserID: alice, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}}, core.AccountManage, "account", core.NoProject, core.Forbidden},
		"account by an agent":        {&core.Principal{UserID: alice, AgentID: helper, Credential: core.Session}, core.AccountManage, "account", core.NoProject, core.Forbidden},
		"unknown credential":         {token("", core.ScopeAdmin), core.AdminAccess, "roles/x", core.NoProject, core.MissingScope},
		"access token for the files": {token(core.AccessToken, core.ScopeFilesRead), core.WorkspaceRead, "workspace/a/b", core.NoProject, ""},
	} {
		err := g.May(c.p, c.action, c.resource, c.project)
		if (c.want == "") != (err == nil) || c.want != "" && !core.Is(err, c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if g.Can(c.p, c.action, c.resource, c.project) != (c.want == "") {
			t.Errorf("%s: Can and May do not agree", name)
		}
	}
	down := &Guard{Snapshots: fixed{err: core.Errorf(core.Unavailable, "no policy")}}
	if err := down.May(person(alice), core.AdminRead, "agents", core.NoProject); !core.Is(err, core.Unavailable) {
		t.Errorf("without a policy: %v", err)
	}
	if err := down.Covers(person(alice), nil, core.NoProject); !core.Is(err, core.Unavailable) {
		t.Errorf("Covers without a policy: %v", err)
	}
}

// decided is a policy that answers everything in the same way.
type decided struct {
	authz.Authorizer
	d authz.Decision
}

func (d decided) Decide(*core.Principal, *authz.Query) authz.Decision { return d.d }

// authz stores no grant like that. A policy that has one all the same must not open anything here.
func TestConditionsOfToolCalls(t *testing.T) {
	for name, d := range map[string]authz.Decision{
		"confirmation": {Allowed: true, Reason: authz.Allowed, Confirm: core.ConfirmUser},
		"limit":        {Allowed: true, Reason: authz.Allowed, Limits: []authz.AppliedLimit{{Key: "k"}}},
	} {
		got, err := Ask(decided{d: d}, &core.Principal{UserID: alice, Credential: core.Session}, core.AdminAccess, "roles/x", core.NoProject, time.Now())
		if !core.Is(err, core.Forbidden) || got.Allowed || got.Reason == authz.Allowed {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestGuardCovers(t *testing.T) {
	g := &Guard{Snapshots: fixed{policy: compile(t)}}
	all := []authz.Grant{{Action: "admin:read", Resource: "**"}}
	if err := g.Covers(&core.Principal{UserID: bob, Credential: core.Session}, all, project); err != nil {
		t.Errorf("in the project: %v", err)
	}
	if err := g.Covers(&core.Principal{UserID: bob, Credential: core.Session}, all, core.NoProject); !core.Is(err, core.Forbidden) {
		t.Errorf("everywhere: %v", err)
	}
}

func TestChange(t *testing.T) {
	t.Parallel()
	w := setup(t)
	old := w.session(alice)
	old.SignedInAt = w.now.Add(-16 * time.Minute)
	ahead := w.session(alice)
	ahead.SignedInAt = w.now.Add(time.Hour)
	never := w.session(alice)
	never.SignedInAt = time.Time{}
	token := &core.Principal{UserID: alice, AgentID: helper, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}}
	routine := func(c Change) Change { c.Routine = true; return c }
	const (
		started = "started allow allowed"
		done    = "ok allow allowed"
	)
	fails := func(err error) func(context.Context, pgx.Tx) (any, error) {
		return func(ctx context.Context, tx pgx.Tx) (any, error) {
			if _, err := add("half")(ctx, tx); err != nil {
				return nil, err
			}
			return "secret of a change that failed", err
		}
	}
	for _, c := range []struct {
		name   string
		p      *core.Principal
		c      Change
		do     func(context.Context, pgx.Tx) (any, error)
		want   core.Kind
		events []string
		detail string
	}{
		{"made", w.session(alice), bigness, add("made"), "", []string{started, done}, `{"asked":{"slug":"<new>"},"outcome":{"made":"made"}}`},
		{"by a token", token, bigness, add("token"), "", []string{started, done}, `{"asked":{"slug":"<new>"},"outcome":{"made":"token"}}`},
		{"routine with an old sign-in", old, routine(bigness), add("routine"), "", []string{started, done}, `{"asked":{"slug":"<new>"},"outcome":{"made":"routine"}}`},
		{"denied", w.session(bob), bigness, add("denied"), core.Forbidden, []string{"refused deny no_user_grant"}, `{"asked":{"slug":"<new>"},"needed":"admin:access"}`},
		{"old sign-in", old, bigness, add("stale"), core.NeedsSignIn, []string{"refused deny sign_in_too_old"}, `{"asked":{"slug":"<new>"},"needed":"admin:access"}`},
		{"sign-in in the future", ahead, bigness, add("ahead"), core.NeedsSignIn, []string{"refused deny sign_in_too_old"}, `{"asked":{"slug":"<new>"},"needed":"admin:access"}`},
		{"no time of a sign-in", never, bigness, add("never"), core.NeedsSignIn, []string{"refused deny sign_in_too_old"}, `{"asked":{"slug":"<new>"},"needed":"admin:access"}`},
		{
			"a rule refuses", w.session(alice), bigness, fails(core.Errorf(core.Forbidden, "you do not have that yourself")), core.Forbidden,
			[]string{started, "refused deny forbidden"},
			`{"asked":{"slug":"<new>"},"error":"you do not have that yourself"}`,
		},
		{
			"a conflict", w.session(alice), bigness, fails(core.Errorf(core.Conflict, "the name is taken").Because(errors.New("cause"))), core.Conflict,
			[]string{started, "failed allow conflict"},
			`{"asked":{"slug":"<new>"},"error":"the name is taken"}`,
		},
		{"our own mistake", w.session(alice), bigness, fails(errors.New("nil map at 10.1.2.3")), core.Internal, []string{started, "failed allow internal"}, `{"asked":{"slug":"<new>"}}`},
		{
			"an error that was swallowed", w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
				_, _ = tx.Exec(ctx, `SELECT 1/0`)
				return nil, nil
			}, core.Internal, []string{started, "failed allow internal"}, `{"asked":{"slug":"<new>"}}`,
		},
		{
			"an outcome that is no JSON", w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
				_, err := add("half")(ctx, tx)
				return func() {}, err
			}, core.Internal, []string{started, "failed allow internal"}, `{"asked":{"slug":"<new>"}}`,
		},
		{
			"too slow", w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
				if _, err := add("half")(ctx, tx); err != nil {
					return nil, err
				}
				_, err := tx.Exec(ctx, `SELECT pg_sleep(30)`)
				return nil, err
			}, core.Unavailable,
			[]string{started, "failed allow unavailable"},
			`{"asked":{"slug":"<new>"},"error":"the database did not finish the change, and nothing was changed; try again"}`,
		},
		{
			"the connection breaks", w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
				if _, err := add("half")(ctx, tx); err != nil {
					return nil, err
				}
				w.net.Cut()
				_, err := add("half2")(ctx, tx)
				return nil, err
			}, core.Unavailable,
			[]string{started, "failed allow unavailable"},
			`{"asked":{"slug":"<new>"},"error":"the database did not finish the change, and nothing was changed; try again"}`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, id := w.request()
			ran := false
			err := w.Change(ctx, c.p, c.c, func(ctx context.Context, tx pgx.Tx) (any, error) {
				ran = true
				return c.do(ctx, tx)
			})
			if (c.want == "") != (err == nil) || err != nil && core.Public(err).Kind != c.want {
				t.Fatalf("%v, want %q", err, c.want)
			}
			if ran != (len(c.events) > 1) {
				t.Errorf("the change ran: %v", ran)
			}
			got, detail := w.events(id, len(c.events))
			same(t, c.name, got, c.events)
			if detail != c.detail {
				t.Errorf("detail %s\nwant   %s", detail, c.detail)
			}
		})
	}
	for _, slug := range []string{"half", "half2", "denied", "stale", "ahead", "never"} {
		if w.exists(slug) {
			t.Errorf("%s was made", slug)
		}
	}
	for _, slug := range []string{"made", "token", "routine"} {
		if !w.exists(slug) {
			t.Errorf("%s was not made", slug)
		}
	}
	if err := w.Change(t.Context(), nil, bigness, add("x")); !core.Is(err, core.Unauthenticated) {
		t.Errorf("without a caller: %v", err)
	}
	if err := w.Change(t.Context(), w.session(alice), Change{Event: "x", Action: core.AdminAccess, Resource: "x", Detail: func() {}}, add("x")); err == nil {
		t.Error("a change whose details cannot be recorded was made")
	}
	w.Snapshots = fixed{err: core.Errorf(core.Unavailable, "no policy")}
	if err := w.Change(t.Context(), w.session(alice), bigness, add("x")); !core.Is(err, core.Unavailable) || w.exists("x") {
		t.Errorf("without a policy: %v", err)
	}
}

// The names are found out while the change runs, and the end has as many of them as there were when it broke off.
func TestNamesAreInTheEnd(t *testing.T) {
	t.Parallel()
	w := setup(t)
	for what, wrong := range map[string]error{"": nil, `,"error":"not to them"`: core.Errorf(core.Forbidden, "not to them")} {
		c := bigness
		c.Names = &Names{}
		ctx, id := w.request()
		err := w.Change(ctx, w.session(alice), c, func(context.Context, pgx.Tx) (any, error) {
			c.Names.Role, c.Names.Kind, c.Names.Subject = &Ref{ID: alice, Name: "administrator"}, "user", &Ref{ID: bob, Name: "Bob <b>"}
			return nil, wrong
		})
		if !errors.Is(err, wrong) {
			t.Fatal(err)
		}
		want := `{"asked":{"slug":"<new>"},"names":{"role":{"id":"` + alice.String() + `","name":"administrator"},"kind":"user","subject":{"id":"` + bob.String() + `","name":"Bob <b>"}}` + what + `}`
		if _, end := w.events(id, 2); end != want {
			t.Errorf("the end is %s, want %s", end, want)
		}
		if start := w.first(id); start != `{"asked":{"slug":"<new>"}}` {
			t.Errorf("the start is %s", start)
		}
	}
	c := bigness
	c.Names = &Names{}
	ctx, id := w.request()
	if err := w.Change(ctx, w.session(alice), c, add("nameless")); err != nil {
		t.Fatal(err)
	}
	if _, end := w.events(id, 2); strings.Contains(end, "names") {
		t.Errorf("without a name: %s", end)
	}
}

// Of a change that the log cannot hold nobody could find out later what it was. So it is refused before anything happens.
func TestLargeChange(t *testing.T) {
	t.Parallel()
	w := setup(t)
	asked := func(size int) Change { // {"asked":"…"} has 12 bytes beside the text
		c := bigness
		c.Detail = strings.Repeat("x", size-12)
		return c
	}
	ctx, id := w.request()
	if err := w.Change(ctx, w.session(alice), asked(audit.MaxDetail+1), add("too-large")); !core.Is(err, core.Invalid) || !strings.Contains(err.Error(), "65 KiB") {
		t.Errorf("a change that is too large for the log: %v", err)
	}
	if n := w.count(id); n != 0 || w.exists("too-large") {
		t.Errorf("%d events, and made: %v", n, w.exists("too-large"))
	}

	// The largest one is there in full when it starts. What it brought must not push that out, nor the other way round.
	c := asked(audit.MaxDetail)
	ctx, id = w.request()
	if err := w.Change(ctx, w.session(alice), c, add("largest")); err != nil {
		t.Fatal(err)
	}
	_, end := w.events(id, 2)
	if want := fmt.Sprintf(`{"asked":{"omitted_bytes":%d},"outcome":{"made":"largest"}}`, audit.MaxDetail-10); end != want {
		t.Errorf("at the end: %.200s, want %s", end, want)
	}
	if start := w.first(id); start != `{"asked":"`+c.Detail.(string)+`"}` {
		t.Errorf("at the start: %d bytes, %.100s", len(start), start)
	}

	// What was stored before there was a limit can still be deleted.
	ctx, id = w.request()
	if err := w.Change(ctx, w.session(alice), bigness, func(context.Context, pgx.Tx) (any, error) { return strings.Repeat("y", 100_000), nil }); err != nil {
		t.Fatal(err)
	}
	if _, end := w.events(id, 2); end != `{"asked":{"omitted_bytes":16},"outcome":{"omitted_bytes":100002}}` {
		t.Errorf("an outcome that is too large: %.200s", end)
	}

	ctx, id = w.request()
	if err := w.Change(ctx, w.session(bob), asked(100_000), add("denied")); !core.Is(err, core.Forbidden) {
		t.Error(err)
	}
	if _, detail := w.events(id, 1); !strings.HasSuffix(detail, `,"needed":"admin:access"}`) {
		t.Errorf("a refusal does not say what was missing: %.200s", detail)
	} else if len(detail) > 2*mostRefused {
		t.Errorf("somebody without any right put %d bytes into the log", len(detail))
	}
}

// Whoever has an account can be refused as often as they like, and the log keeps every refusal for years.
func TestRefusedRequestsAreShort(t *testing.T) {
	t.Parallel()
	w := setup(t)
	grants := make([]map[string]string, 1000)
	for i := range grants {
		grants[i] = map[string]string{"action": "tool:invoke", "resource": fmt.Sprintf("tools/server-%d/*", i)}
	}
	refused := func(asked any) string {
		t.Helper()
		c := bigness
		c.Detail = asked
		ctx, id := w.request()
		if err := w.Change(ctx, w.session(bob), c, add("denied")); !core.Is(err, core.Forbidden) {
			t.Error(err)
		}
		_, detail := w.events(id, 1)
		return detail
	}
	var got struct {
		Asked struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Grants      struct {
				Entries int `json:"entries"`
			} `json:"grants"`
			Size int    `json:"whole_bytes"`
			Hash string `json:"whole_sha256"`
		} `json:"asked"`
	}
	role := map[string]any{"name": "everything", "description": strings.Repeat("x", 50_000), "grants": grants}
	whole, err := inJSON(role)
	if err != nil {
		t.Fatal(err)
	}
	detail := refused(role)
	if err := json.Unmarshal([]byte(detail), &got); err != nil {
		t.Fatal(err)
	}
	if a := got.Asked; a.Name != "everything" || a.Grants.Entries != 1000 || a.Size != len(whole) || a.Hash != fmt.Sprintf("%x", sha256.Sum256(whole)) {
		t.Errorf("the log does not say what was asked for: %.500s", detail)
	}
	if len(detail) > 2*mostRefused || got.Asked.Description != "" {
		t.Errorf("a refused request left %d bytes in the log", len(detail))
	}
	// Many short values are as long as a single long one, and a value cannot pass for the size.
	many := map[string]any{"whole_bytes": 1}
	for i := range 10_000 {
		many[fmt.Sprintf("name-%d", i)] = i
	}
	if whole, err = inJSON(many); err != nil {
		t.Fatal(err)
	}
	if detail = refused(many); len(detail) > 2*mostRefused || !strings.Contains(detail, fmt.Sprintf(`"whole_bytes":%d`, len(whole))) {
		t.Errorf("many values left %d bytes: %.300s", len(detail), detail)
	}
	if detail = refused(map[string]string{"name": "small"}); detail != `{"asked":{"name":"small"},"needed":"admin:access"}` {
		t.Errorf("a short request: %s", detail)
	}
}

func (w *world) count(request uuid.UUID) (n int) {
	w.t.Helper()
	if err := w.direct.QueryRow(w.t.Context(), `SELECT count(*) FROM audit.events WHERE request_id = $1`, request).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// first is the detail of the event of the start.
func (w *world) first(request uuid.UUID) (detail string) {
	w.t.Helper()
	if err := w.direct.QueryRow(w.t.Context(), `SELECT detail::text FROM audit.events WHERE request_id = $1 AND status = 'started'`, request).Scan(&detail); err != nil {
		w.t.Fatal(err)
	}
	return detail
}

// Who did it, from where, and to what must be in both events.
// The answer to a change comes when the policy of this replica has it, and only then: a page that follows shows the state after it.
func TestChangeWaitsForThePolicy(t *testing.T) {
	t.Parallel()
	w := setup(t)
	var asked []string
	var answer error
	w.CatchUp = func(ctx context.Context) error {
		for _, slug := range []string{"one", "two"} {
			if w.exists(slug) { // that is, it was committed
				asked = append(asked, slug)
			}
		}
		if at, ok := ctx.Deadline(); !ok || time.Until(at) > catchUp {
			t.Error("nothing ends the wait")
		}
		return answer
	}
	change := func(p *core.Principal, do func(context.Context, pgx.Tx) (any, error)) error {
		ctx, _ := w.request()
		return w.Change(ctx, p, Change{Event: "policy.project.create", Action: core.AdminAccess, Resource: "projects/x"}, do)
	}
	if err := change(w.session(bob), add("one")); !core.Is(err, core.Forbidden) {
		t.Fatal(err)
	}
	if err := change(w.session(alice), func(context.Context, pgx.Tx) (any, error) { return nil, errors.New("broken") }); err == nil {
		t.Fatal("no error")
	}
	if len(asked) > 0 {
		t.Errorf("after changes that were not made: %q", asked)
	}
	if err := change(w.session(alice), add("one")); err != nil || !slices.Equal(asked, []string{"one"}) {
		t.Errorf("%v, %q", err, asked)
	}
	asked, answer = nil, errors.New("the database went away")
	if err := change(w.session(alice), add("two")); err != nil || !slices.Equal(asked, []string{"one", "two"}) {
		t.Errorf("what was committed stands, whatever this replica knows: %v, %q", err, asked)
	}
}

func TestEventSaysWho(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, id := w.request()
	c := bigness
	c.Project = project
	if err := w.Change(ctx, w.session(alice), c, add("who")); err != nil {
		t.Fatal(err)
	}
	w.events(id, 2)
	var n int
	if err := w.direct.QueryRow(t.Context(), `SELECT count(*) FROM audit.events WHERE request_id = $1 AND person_id = $2 AND token_id = $3 AND source_ip = '192.0.2.1'
		AND project_id = $4 AND action = 'test.change' AND resource = 'projects/new'`, id, alice, uuid.UUID{5}, project).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d events say who did what (%v)", n, err)
	}
}

func TestAuditLogDownBefore(t *testing.T) {
	t.Parallel()
	w := setupWith(t, 300*time.Millisecond)
	ctx, first := w.request()
	w.auditor.Down.Store(true)
	w.auditor.Cut()
	// The start of the first change is accepted and not confirmed. It may still be stored, so it needs an end.
	err := w.Change(ctx, w.session(alice), bigness, add("unlogged"))
	if !core.Is(err, core.Unavailable) || !errors.Is(err, audit.ErrUnconfirmed) {
		t.Fatalf("%v", err)
	}
	// Soon the log knows that it is down and takes nothing.
	var second uuid.UUID
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		ctx, second = w.request()
		err := w.Change(ctx, w.session(alice), bigness, add("unlogged"))
		if !core.Is(err, core.Unavailable) || time.Now().After(end) {
			t.Fatalf("%v", err)
		}
		if !errors.Is(err, audit.ErrUnconfirmed) {
			break
		}
	}
	// Somebody without the right hears of the refusal, not of our trouble.
	ctx, _ = w.request()
	if err := w.Change(ctx, w.session(bob), bigness, add("unlogged")); core.Public(err).Kind != core.Forbidden {
		t.Fatalf("%v", err)
	}
	w.auditor.Down.Store(false)
	got, _ := w.events(first, 2)
	same(t, "unconfirmed", got, []string{"started allow allowed", "refused allow audit_unavailable"})
	got, _ = w.events(second, 0)
	same(t, "refused by the log", got, nil)
	if w.exists("unlogged") {
		t.Error("a change was made that the log did not have")
	}
}

func TestAuditLogDownAfter(t *testing.T) {
	t.Parallel()
	w := setupWith(t, 300*time.Millisecond)
	ctx, id := w.request()
	if err := w.Change(ctx, w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
		w.auditor.Down.Store(true)
		w.auditor.Cut()
		return add("late")(ctx, tx)
	}); err != nil {
		t.Fatalf("the change was made, and the caller hears %v", err)
	}
	if !w.exists("late") {
		t.Fatal("not made")
	}
	w.auditor.Down.Store(false)
	got, _ := w.events(id, 2)
	same(t, "end after an outage", got, []string{"started allow allowed", "ok allow allowed"})

	// A log that takes nothing at all any more, not even an end.
	ctx, id = w.request()
	if err := w.Change(ctx, w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
		w.writer.Close(ctx)
		return add("later")(ctx, tx)
	}); err != nil || !w.exists("later") {
		t.Fatalf("the change was made, and the caller hears %v", err)
	}
	got, _ = w.events(id, 1)
	same(t, "no end", got, []string{"started allow allowed"})
	if !strings.Contains(w.logged.String(), "the end of a change is missing in the audit log") {
		t.Errorf("nobody hears of the missing end: %s", w.logged)
	}
	// Whoever may not do it hears that, whatever became of the log.
	ctx, _ = w.request()
	if err := w.Change(ctx, w.session(bob), bigness, add("later")); core.Public(err).Kind != core.Forbidden || !errors.Is(err, audit.ErrClosed) {
		t.Errorf("a refusal that the log did not take: %v", err)
	}
}

func TestPanicInChange(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, id := w.request()
	func() {
		defer func() {
			if v := recover(); v != "broken" {
				t.Errorf("recovered %v: the panic belongs to whoever watches the request", v)
			}
		}()
		_ = w.Change(ctx, w.session(alice), Change{Event: "x", Action: core.AdminAccess, Resource: "x", Policy: true}, func(ctx context.Context, tx pgx.Tx) (any, error) {
			if _, err := add("panic")(ctx, tx); err != nil {
				return nil, err
			}
			panic("broken")
		})
	}()
	got, _ := w.events(id, 2)
	same(t, "panic", got, []string{"started allow allowed", "failed allow panic"})
	if w.exists("panic") {
		t.Error("committed after a panic")
	}
	// The lock, the connection and the place are free again.
	for range changesAtOnce + 1 {
		if err := w.Change(t.Context(), w.session(alice), Change{Event: "x", Action: core.AdminAccess, Resource: "x", Policy: true}, add("after"+strings.ToLower(uuid.New().String()[:8]))); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.Pool.Stat().AcquiredConns(); n != 0 {
		t.Errorf("%d connections are still in use", n)
	}
}

// impatient hangs up while the log takes an event.
type impatient struct {
	audit.Recorder
	hangUp func()
}

func (i *impatient) LogSync(ctx context.Context, e audit.Event) error {
	i.hangUp()
	return i.Recorder.LogSync(ctx, e)
}

func TestCancelledRequest(t *testing.T) {
	t.Parallel()
	w := setup(t)
	started, done := "started allow allowed", "ok allow allowed"

	parent, id := w.request()
	ctx, cancel := context.WithCancel(parent)
	err := w.Change(ctx, w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
		if _, err := add("gone")(ctx, tx); err != nil {
			return nil, err
		}
		cancel()
		_, err := tx.Exec(ctx, `SELECT 1`)
		return nil, err
	})
	if !errors.Is(err, context.Canceled) || w.exists("gone") {
		t.Errorf("in the middle: %v", err)
	}
	got, _ := w.events(id, 2)
	same(t, "in the middle", got, []string{started, "failed allow cancelled"})

	// The last moment before the commit: the change says that it is done, although nobody waits any more.
	parent, id = w.request()
	ctx, cancel = context.WithCancel(parent)
	err = w.Change(ctx, w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
		defer cancel()
		return add("gone")(ctx, tx)
	})
	if !errors.Is(err, context.Canceled) || w.exists("gone") {
		t.Errorf("before the commit: %v", err)
	}
	got, _ = w.events(id, 2)
	same(t, "before the commit", got, []string{started, "failed allow cancelled"})

	// The caller goes away while the commit is on its way, and its answer is lost. The log must say what is true.
	parent, id = w.request()
	ctx, cancel = context.WithCancel(parent)
	w.net.OnCommit.Store(badnet.LoseAnswer)
	stop := make(chan struct{})
	go func() { // cancels at some moment around the commit
		defer close(stop)
		for !w.exists("kept") && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	err = w.Change(ctx, w.session(alice), bigness, add("kept"))
	w.net.OnCommit.Store(badnet.LetThrough)
	cancel()
	<-stop
	if err != nil || !w.exists("kept") {
		t.Errorf("during the commit: %v", err)
	}
	got, _ = w.events(id, 2)
	same(t, "during the commit", got, []string{started, done})

	// Cancelled before it begins.
	parent, id = w.request()
	ctx, cancel = context.WithCancel(parent)
	cancel()
	if err := w.Change(ctx, w.session(alice), bigness, add("early")); !errors.Is(err, context.Canceled) || w.exists("early") {
		t.Errorf("before the start: %v", err)
	}
	got, _ = w.events(id, 0)
	same(t, "before the start", got, nil)

	// The caller goes away while the audit log takes the start.
	parent, id = w.request()
	ctx, cancel = context.WithCancel(parent)
	w.Audit = &impatient{w.Audit, cancel}
	if err := w.Change(ctx, w.session(alice), bigness, add("early")); !errors.Is(err, context.Canceled) || w.exists("early") {
		t.Errorf("during the start: %v", err)
	}
	got, _ = w.events(id, 2)
	same(t, "during the start", got, []string{started, "refused allow cancelled"})
}

func TestCommitWithoutAnswer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		network int32
		made    bool
		want    core.Kind
		end     string
	}{
		{"it was committed", badnet.LoseAnswer, true, "", "ok allow allowed"},
		{"it was not committed", badnet.LoseCommit, false, core.Unavailable, "failed allow unavailable"},
		{"the network drops everything", badnet.Freeze, false, core.Unavailable, "failed allow unavailable"},
		{"the database is gone", badnet.LoseAll, true, core.Internal, "failed allow outcome_unknown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := setup(t)
			ctx, id := w.request()
			w.net.OnCommit.Store(c.network)
			err := w.Change(ctx, w.session(alice), Change{Event: "x", Action: core.AdminAccess, Resource: "x", Policy: true}, add("unheard"))
			w.net.OnCommit.Store(badnet.LetThrough)
			if (c.want == "") != (err == nil) || err != nil && core.Public(err).Kind != c.want {
				t.Fatalf("%v, want %q", err, c.want)
			}
			if c.want == core.Internal && !strings.Contains(core.Public(err).Message, "not known") {
				t.Errorf("the caller hears only %q", core.Public(err).Message)
			}
			if w.exists("unheard") != c.made {
				t.Errorf("made: %v", !c.made)
			}
			got, _ := w.events(id, 2)
			same(t, c.name, got, []string{"started allow allowed", c.end})
		})
	}
}

// A deferred constraint speaks at the commit only. That is an answer, and a clear one.
func TestCommitRefused(t *testing.T) {
	t.Parallel()
	w := setup(t)
	ctx, id := w.request()
	begun := time.Now()
	err := w.Change(ctx, w.session(alice), bigness, func(ctx context.Context, tx pgx.Tx) (any, error) {
		_, err := tx.Exec(ctx, `CREATE TEMP TABLE one (a int UNIQUE DEFERRABLE INITIALLY DEFERRED)`)
		if err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO one VALUES (1), (1)`)
		}
		return nil, err
	})
	if core.Public(err).Kind != core.Internal || errors.Is(err, store.ErrUnknown) || time.Since(begun) > 3*time.Second {
		t.Errorf("%v after %v", err, time.Since(begun))
	}
	got, _ := w.events(id, 2)
	same(t, "refused commit", got, []string{"started allow allowed", "failed allow internal"})
}

// Two administrators who each see the other one must not both leave. The second change has to see what the first one did.
func TestPolicyChangesTakeTurns(t *testing.T) {
	t.Parallel()
	w := setup(t)
	other := setupLike(w) // another replica: the places in one process must not be what makes them wait
	for round := range 5 {
		if _, err := w.direct.Exec(t.Context(), `DELETE FROM policy.projects`); err != nil {
			t.Fatal(err)
		}
		change := bigness
		change.Policy = true
		var wg sync.WaitGroup
		var made atomic.Int32
		for i := range 8 {
			g := []*Guard{w.Guard, other}[i%2]
			wg.Go(func() {
				err := g.Change(t.Context(), w.session(alice), change, func(ctx context.Context, tx pgx.Tx) (any, error) {
					var n int
					if err := tx.QueryRow(ctx, `SELECT count(*) FROM policy.projects`).Scan(&n); err != nil {
						return nil, err
					}
					if n > 0 {
						return nil, core.Errorf(core.Conflict, "there is one already")
					}
					time.Sleep(5 * time.Millisecond)
					return add("only")(ctx, tx)
				})
				if err == nil {
					made.Add(1)
				} else if !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "already") {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if made.Load() != 1 {
			t.Fatalf("round %d: %d changes were made", round, made.Load())
		}
	}
}

func setupLike(w *world) *Guard {
	return &Guard{Pool: w.Pool, Snapshots: w.Snapshots, Audit: w.Audit, Fresh: w.Fresh, Now: w.Now, times: w.times}
}

// Changes of the policy that wait must leave connections for everybody else, and must not wait for ever.
func TestChangesQueue(t *testing.T) {
	t.Parallel()
	w := setup(t)
	block := make(chan struct{})
	inside := make(chan struct{}, 20)
	slow := func(ctx context.Context, tx pgx.Tx) (any, error) {
		inside <- struct{}{}
		<-block
		return nil, nil
	}
	policy := bigness
	policy.Policy = true
	var wg sync.WaitGroup
	var busy atomic.Int32
	run := func(c Change) {
		wg.Go(func() {
			if err := w.Change(t.Context(), w.session(alice), c, slow); err != nil {
				if !core.Is(err, core.Unavailable) || core.Public(err).RetryAfter <= 0 {
					t.Error(err)
				}
				busy.Add(1)
			}
		})
	}
	for range 10 {
		run(policy)
	}
	<-inside
	for range 20 {
		if n := w.Pool.Stat().AcquiredConns(); n != 1 {
			t.Errorf("changes of the policy hold %d connections while they wait", n)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for range 10 {
		run(bigness)
	}
	for range changesAtOnce - 1 {
		<-inside // others go on beside the one of the policy
	}
	for end := time.Now().Add(5 * time.Second); busy.Load() < 20-changesAtOnce && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	if n := w.Pool.Stat().AcquiredConns(); n > changesAtOnce {
		t.Errorf("%d connections are in use", n)
	}
	close(block)
	wg.Wait()
	if n := busy.Load(); n != 20-changesAtOnce {
		t.Errorf("%d changes were turned away, not %d", n, 20-changesAtOnce)
	}
	// Somebody who goes away while waiting leaves at once.
	hold := make(chan struct{})
	entered := make(chan struct{})
	wg.Go(func() {
		_ = w.Change(t.Context(), w.session(alice), policy, func(context.Context, pgx.Tx) (any, error) { close(entered); <-hold; return nil, nil })
	})
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := w.Change(ctx, w.session(alice), policy, slow); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	close(hold)
	wg.Wait()
}

// Whoever gives up while waiting for the second of two places gives the first one back.
func TestGivingUpLeavesNothing(t *testing.T) {
	t.Parallel()
	w := setup(t)
	policy := bigness
	policy.Policy = true
	block, inside := make(chan struct{}), make(chan struct{}, changesAtOnce)
	var wg sync.WaitGroup
	for range changesAtOnce {
		wg.Go(func() {
			_ = w.Change(t.Context(), w.session(alice), bigness, func(context.Context, pgx.Tx) (any, error) {
				inside <- struct{}{}
				<-block
				return nil, nil
			})
		})
	}
	for range changesAtOnce {
		<-inside
	}
	if err := w.Change(t.Context(), w.session(alice), policy, add("late")); !core.Is(err, core.Unavailable) {
		t.Errorf("waited too long: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := w.Change(ctx, w.session(alice), policy, add("gone")); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("went away: %v", err)
	}
	close(block)
	wg.Wait()
	if err := w.Change(t.Context(), w.session(alice), policy, add("next")); err != nil {
		t.Errorf("afterwards: %v", err)
	}
}

// With no connection to be had, the caller hears of it after a while.
func TestNoConnection(t *testing.T) {
	t.Parallel()
	w := setup(t)
	for range w.Pool.Config().MaxConns {
		c, err := w.Pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Release()
	}
	ctx, id := w.request()
	if err := w.Change(ctx, w.session(alice), bigness, add("x")); !core.Is(err, core.Unavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	got, _ := w.events(id, 2)
	same(t, "no connection", got, []string{"started allow allowed", "failed allow unavailable"})
}

// A replica that dies in the middle must not keep the others from changing the policy.
func TestDatabaseEndsAbandonedChange(t *testing.T) {
	t.Parallel()
	w := setup(t)
	policy := bigness
	policy.Policy = true
	err := w.Change(t.Context(), w.session(alice), policy, func(ctx context.Context, tx pgx.Tx) (any, error) {
		var limit string
		err := tx.QueryRow(ctx, `SHOW transaction_timeout`).Scan(&limit)
		if limit != "3s" {
			t.Errorf("the database ends the transaction after %s", limit)
		}
		return nil, err
	})
	if err != nil {
		t.Fatal(err)
	}
	var limit string
	if err := w.Pool.QueryRow(t.Context(), `SHOW transaction_timeout`).Scan(&limit); err != nil || limit != "0" {
		t.Errorf("the limit outlives the change: %s %v", limit, err)
	}
}
