package access

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
)

func id(n int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("0193c000-0000-7000-8000-%012x", n))
}

var (
	alice = id(1) // the administrator
	bob   = id(2) // a member
	carol = id(3) // manages access everywhere, and may use the tools for files
	dave  = id(4) // manages access in the project one
	erin  = id(5) // an auditor
	frank = id(6) // nothing at all

	eng = id(11) // a group that is managed here
	ops = id(12) // a group of the provider

	helper = id(21) // acts for people
	robot  = id(22) // headless

	p1 = id(31)
	p2 = id(32)

	roleLead    = id(41)
	roleFiles   = id(42)
	roleEvery   = id(43) // every tool
	roleNoFiles = id(44) // refuses one tool for files
	roleOfOne   = id(45) // of the project one
	roleBroken  = id(46)
	roleOneLead = id(47)
)

const (
	grantFiles   = `[{"action":"tool:call","resource":"tool/files_*"}]`
	grantEvery   = `[{"action":"tool:call","resource":"tool/**"}]`
	grantNoFiles = `[{"action":"tool:call","resource":"tool/files_write","effect":"deny"}]`
	grantBroken  = `[{"action":"tool:call","resource":"tool/files_read","since":"2020"}]`
)

// recorder keeps what the audit log is told.
type recorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recorder) Log(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *recorder) LogSync(ctx context.Context, e audit.Event) error { return r.Log(ctx, e) }

func (r *recorder) last() audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		return audit.Event{}
	}
	return r.events[len(r.events)-1]
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func (r *recorder) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, _ := json.Marshal(r.events)
	return string(b)
}

type sessions struct{ w *world }

func (s sessions) List(ctx context.Context, user uuid.UUID) ([]authn.Session, error) {
	rows, err := s.w.d.Pool.Query(ctx, `SELECT id, issuer, created_at, seen_at, expires_at FROM iam.sessions WHERE user_id = $1 ORDER BY id`, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (x authn.Session, err error) {
		return x, r.Scan(&x.ID, &x.Issuer, &x.CreatedAt, &x.SeenAt, &x.ExpiresAt)
	})
}

type events map[uuid.UUID]audit.Entry

// reader is admin.AuditLog as far as its rules go: an event that the caller may not read is not there.
type reader struct{ w *world }

func (r reader) Event(_ context.Context, p *core.Principal, id uuid.UUID) (*admin.AuditEvent, error) {
	if x, ok := r.w.events[id]; ok && r.w.guard.Can(p, core.AuditRead, "audit", x.Project) {
		return &admin.AuditEvent{Entry: x}, nil
	}
	return nil, core.Missing("audit event")
}

type world struct {
	*Service
	t      testing.TB
	d      *testdb.DB
	log    *recorder
	events events
	cat    *catalog.Catalog

	mu     sync.Mutex
	clock  time.Time
	pinned *snapshot.Snapshot // an old p1, as a replica has it that is behind
}

func (w *world) Now() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.clock
}

func (w *world) pass(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.clock = w.clock.Add(d)
}

// Get makes a snapshot of what is stored now, on its own way.
func (w *world) Get() (*snapshot.Snapshot, error) {
	if w.pinned != nil {
		return w.pinned, nil
	}
	return w.load(context.Background())
}

func (w *world) load(ctx context.Context) (*snapshot.Snapshot, error) {
	out := &snapshot.Snapshot{Catalog: w.cat, Users: map[uuid.UUID]snapshot.User{}, Agents: map[uuid.UUID]snapshot.Agent{}, Projects: map[uuid.UUID]snapshot.Project{}}
	src := &authz.Source{}
	each := func(q string, into []any, f func()) error {
		rows, err := w.d.Pool.Query(ctx, q)
		if err != nil {
			return err
		}
		_, err = pgx.ForEachRow(rows, into, func() error { f(); return nil })
		return err
	}
	var a, b, c uuid.UUID
	var text, more string
	var yes, no bool
	var raw []byte
	var at *time.Time
	for _, x := range []struct {
		q    string
		into []any
		f    func()
	}{
		{`SELECT version FROM ops.state`, []any{&src.Version}, func() {}},
		{`SELECT id, display_name, status <> 'active' FROM iam.users`, []any{&a, &text, &yes}, func() {
			src.Users = append(src.Users, authz.Subject{ID: a, Name: text, Disabled: yes})
		}},
		{`SELECT id, name FROM iam.groups`, []any{&a, &text}, func() { src.Groups = append(src.Groups, authz.Subject{ID: a, Name: text}) }},
		{`SELECT group_id, user_id FROM iam.memberships`, []any{&a, &b}, func() { src.Members = append(src.Members, authz.Member{Group: a, User: b}) }},
		{`SELECT id, slug, name, status = 'active', headless FROM iam.agents`, []any{&a, &text, &more, &yes, &no}, func() {
			src.Agents = append(src.Agents, authz.Subject{ID: a, Name: text, Disabled: !yes, Headless: no})
			out.Agents[a] = snapshot.Agent{ID: a, Slug: text, Name: more, Active: yes, Headless: no}
		}},
		{`SELECT id, slug, name FROM policy.projects`, []any{&a, &text, &more}, func() { out.Projects[a] = snapshot.Project{ID: a, Slug: text, Name: more} }},
		{`SELECT id, name, grants FROM policy.roles`, []any{&a, &text, &raw}, func() {
			src.Roles = append(src.Roles, authz.Role{ID: a, Name: text, Grants: slices.Clone(raw)})
		}},
		{
			`SELECT id, role_id, CASE WHEN user_id IS NOT NULL THEN 'user' WHEN group_id IS NOT NULL THEN 'group' ELSE 'agent' END, coalesce(user_id, group_id, agent_id),
			coalesce(project_id::text, ''), nullif(expires_at, 'infinity') FROM policy.bindings`, []any{&a, &b, &text, &c, &more, &at}, func() {
				x := authz.Binding{ID: a, Role: b, Kind: authz.SubjectKind(text), Subject: c, ExpiresAt: timeOf(at)}
				if more != "" {
					x.Project = uuid.MustParse(more)
				}
				src.Bindings = append(src.Bindings, x)
			},
		},
	} {
		if err := each(x.q, x.into, x.f); err != nil {
			return nil, err
		}
	}
	for _, t := range w.cat.All() {
		src.Tools = append(src.Tools, authz.Tool{Name: t.Name, Project: t.Project, Global: t.Family == catalog.System, Scopes: t.Scopes})
	}
	p, err := authz.Compile(src)
	out.Policy, out.Version = p, src.Version
	return out, err
}

type anything struct{}

func (anything) Decode(raw json.RawMessage) (out map[string]any, err error) {
	if err = json.Unmarshal(raw, &out); err != nil {
		return nil, core.Errorf(core.Invalid, "not an object")
	}
	if _, bad := out["bad"]; bad {
		return nil, &core.Error{Kind: core.Invalid, Field: "/bad", Message: "is not known"}
	}
	return out, nil
}

func tools(t testing.TB) *catalog.Catalog {
	t.Helper()
	list := []*catalog.Tool{
		{Name: "whoami", Family: catalog.System, Scopes: []string{core.ScopeMCP}},

		{Name: "files_read", Family: catalog.Files, Scopes: []string{core.ScopeFilesRead}, Input: anything{}},
		{Name: "files_write", Family: catalog.Files, Scopes: []string{core.ScopeFilesWrite}, Mutates: true},
		{Name: "repo_search", Family: catalog.Repo, Scopes: []string{core.ScopeRepoRead}},
		{Name: "tickets_create", Family: catalog.API, Project: p1, Scopes: []string{core.ScopeAPICall}, Mutates: true, OpenWorld: true},
		{Name: catalog.SearchTool, Family: catalog.System, Scopes: []string{core.ScopeMCP}},
		{Name: catalog.DescribeTool, Family: catalog.System, Scopes: []string{core.ScopeMCP}},
		{Name: catalog.InvokeTool, Family: catalog.System, Mutates: true, Destructive: true, OpenWorld: true, Scopes: []string{core.ScopeMCP}},
	}
	list[1].Target = func(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
		switch args["workspace"] {
		case "one":
			return p1, map[string]any{"workspace": "one", "path": strings.ToLower(fmt.Sprint(args["path"]))}, nil
		case "two", "merger-with-acme":
			return p2, nil, nil
		}
		return uuid.UUID{}, nil, core.Missing("workspace")
	}
	c, problems := catalog.New(1, list)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return c
}

// many is a catalogue of nothing but bulk.
func many(t testing.TB, n int) *catalog.Catalog {
	t.Helper()
	list := make([]*catalog.Tool, n)
	for i := range list {
		list[i] = &catalog.Tool{Name: fmt.Sprintf("bulk_%03d", i), Family: catalog.Files, Scopes: []string{core.ScopeFilesRead}}
	}
	c, problems := catalog.New(2, list)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return c
}

func setup(t testing.TB) *world {
	t.Helper()
	w := &world{t: t, d: testdb.New(t), log: &recorder{}, events: events{}, cat: tools(t), clock: time.Now().UTC().Truncate(time.Second)}
	w.exec(`INSERT INTO iam.users (id, display_name, email) VALUES ($1, 'Alice', 'alice@example.com'), ($2, 'Bob', 'bob@example.com'), ($3, 'Carol', NULL), ($4, 'Dave', NULL),
		($5, 'Erin', 'erin@example.com'), ($6, 'Frank', NULL)`, alice, bob, carol, dave, erin, frank)
	w.exec(`INSERT INTO iam.identities (issuer, subject, user_id) SELECT 'https://login.example.com', lower(display_name), id FROM iam.users`)
	w.exec(`INSERT INTO iam.groups (id, name) VALUES ($1, 'engineering')`, eng)
	w.exec(`INSERT INTO iam.groups (id, name, issuer, claim_value) VALUES ($1, 'operations', 'https://login.example.com', 'ops')`, ops)
	w.exec(`INSERT INTO iam.agents (id, slug, name, headless) VALUES ($1, 'helper', 'Helper', false), ($2, 'robot', 'Robot', true)`, helper, robot)
	w.exec(`INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'one', 'One'), ($2, 'two', 'Two')`, p1, p2)
	w.role(roleLead, "lead", nil, `[{"action":"admin:access","resource":"**"},{"action":"admin:tokens","resource":"tokens"},{"action":"tool:call","resource":"tool/files_*"}]`)
	w.role(roleFiles, "files", nil, grantFiles)
	w.role(roleEvery, "every-tool", nil, grantEvery)
	w.role(roleNoFiles, "no-files", nil, grantNoFiles)
	w.role(roleOfOne, "readers", &p1, grantFiles)
	w.role(roleBroken, "broken", nil, grantBroken)
	w.role(roleOneLead, "project-lead", nil, `[{"action":"admin:access","resource":"**"},{"action":"tool:call","resource":"tool/files_*"}]`)
	w.bind(authz.UserSubject, alice, w.builtIn(administrator), nil, time.Time{})
	w.bind(authz.UserSubject, bob, w.builtIn("member"), nil, time.Time{})
	w.bind(authz.UserSubject, carol, roleLead, nil, time.Time{})
	w.bind(authz.UserSubject, dave, roleOneLead, &p1, time.Time{})
	w.bind(authz.UserSubject, erin, w.builtIn("auditor"), nil, time.Time{})
	var err error
	w.Service, err = New(Options{
		Guard: &admin.Guard{
			Pool: w.d.Pool, Snapshots: w, Audit: w.log, Fresh: 15 * time.Minute, Log: slog.New(slog.DiscardHandler), Now: w.Now,
		},
		Sessions: sessions{w}, Events: reader{w}, TokenMax: 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.d.Pool.Exec(context.Background(), q, args...); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
}

func (w *world) text(q string, args ...any) (out string) {
	w.t.Helper()
	if err := w.d.Pool.QueryRow(context.Background(), `SELECT coalesce((`+q+`)::text, 'null')`, args...).Scan(&out); err != nil {
		w.t.Fatalf("%s: %v", q, err)
	}
	return out
}

// The edits of whoever has just read what they change.

func (w *world) editGroup(ctx context.Context, p *core.Principal, id uuid.UUID, name, description string) error {
	_, err := w.UpdateGroup(ctx, p, id, admin.GroupEdit{Name: name, Description: description, Revision: w.revision("iam.groups", "id::text", id.String())})
	return err
}

func (w *world) editAgent(ctx context.Context, p *core.Principal, e admin.AgentEdit) error {
	e.Revision = w.revision("iam.agents", "slug", e.Slug)
	_, err := w.UpdateAgent(ctx, p, e)
	return err
}

func (w *world) editProject(ctx context.Context, p *core.Principal, e admin.Project) error {
	e.Revision = w.revision("policy.projects", "slug", e.Slug)
	_, err := w.UpdateProject(ctx, p, e)
	return err
}

func (w *world) revision(table, column, key string) int {
	n, err := strconv.Atoi(w.text(`SELECT coalesce(max(revision), 0) FROM `+table+` WHERE `+column+` = $1`, key))
	if err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) builtIn(name string) uuid.UUID {
	w.t.Helper()
	return uuid.MustParse(w.text(`SELECT id FROM policy.roles WHERE built_in AND name = $1`, name))
}

func (w *world) role(id uuid.UUID, name string, project *uuid.UUID, grants string) {
	w.t.Helper()
	w.exec(`INSERT INTO policy.roles (id, name, project_id, grants) VALUES ($1, $2, $3, $4)`, id, name, project, []byte(grants))
}

func (w *world) bind(kind authz.SubjectKind, subject, role uuid.UUID, project *uuid.UUID, until time.Time) uuid.UUID {
	w.t.Helper()
	id := uuid.NewV7()
	w.exec(`INSERT INTO policy.bindings (id, role_id, project_id, `+string(kind)+`_id, expires_at) VALUES ($1, $2, $3, $4, $5)`, id, role, project, subject, moment(until))
	return id
}

func (w *world) join(group, user uuid.UUID) {
	w.t.Helper()
	w.exec(`INSERT INTO iam.memberships (group_id, user_id) VALUES ($1, $2)`, group, user)
}

// as is somebody at a browser who signed in a minute ago.
func (w *world) as(user uuid.UUID) *core.Principal {
	return &core.Principal{UserID: user, Credential: core.Session, CredentialID: id(0x500), SignedInAt: w.Now().Add(-time.Minute)}
}

// state is everything that this package can change.
func (w *world) state() string {
	w.t.Helper()
	var out []string
	for _, table := range []string{
		"iam.users", "iam.groups", "iam.memberships", "iam.agents", "iam.sessions", "iam.api_tokens", "policy.projects", "policy.roles", "policy.bindings", "oauth.grants",
	} {
		out = append(out, table, w.text(`SELECT string_agg(t::text, E'\n' ORDER BY t::text) FROM `+table+` t`))
	}
	return strings.Join(out, "\n")
}

// refused runs a call that must fail with a kind of error and change nothing.
func (w *world) refused(what string, kind core.Kind, call func() error) *core.Error {
	w.t.Helper()
	before := w.state()
	err := call()
	if err == nil {
		w.t.Errorf("%s: allowed", what)
		return &core.Error{}
	}
	e := core.Public(err)
	if e.Kind != kind {
		w.t.Errorf("%s: %v, want %s", what, err, kind)
	}
	if after := w.state(); after != before {
		w.t.Errorf("%s: refused, and changed something all the same", what)
	}
	return e
}

func (w *world) done(what string, err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatalf("%s: %v", what, err)
	}
	if e := w.log.last(); e.Status != audit.OK || !e.Concludes {
		w.t.Errorf("%s: the audit log says %+v", what, e)
	}
}

// meanwhile makes a change of its own after the call has looked at the policy, and before the call gets the lock.
func (w *world) meanwhile(call func() error, q string, args ...any) error {
	w.t.Helper()
	ctx := w.t.Context()
	tx, err := w.d.Pool.Begin(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, q, args...); err != nil {
		w.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.policy', 0))`); err != nil {
		w.t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- call() }()
	for w.text(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`) == "0" {
		select {
		case err := <-result:
			w.t.Fatalf("the call did not wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := tx.Commit(ctx); err != nil {
		w.t.Fatal(err)
	}
	return <-result
}

func parse(t testing.TB, text string) []authz.Grant {
	t.Helper()
	list, err := authz.ParseGrants([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func names[T any](list []T, name func(T) string) string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = name(x)
	}
	return strings.Join(out, " ")
}

func connect(t testing.TB, addr string) (*pgx.Conn, error) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), addr)
	if err == nil {
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
	}
	return conn, err
}
