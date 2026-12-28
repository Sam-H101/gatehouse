package connector

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/testutil/authserver"
	"example.com/gatehouse/internal/testutil/testdb"
)

const redirect = "https://gatehouse.example.com/auth/connector/0123456789abcdef0123456789abcdef"

// events is an audit log.
type events struct {
	mu  sync.Mutex
	all []audit.Event
}

func (l *events) Log(_ context.Context, e audit.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, e)
	return nil
}
func (l *events) LogSync(ctx context.Context, e audit.Event) error { return l.Log(ctx, e) }
func (l *events) seen() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.all)
}

// account is a connector with an MCP server where people sign in, and the gateways that use it.
type account struct {
	*authserver.Site
	d      *testdb.DB
	log    *events
	s      *Settings
	worlds []*world
}

func (a *account) exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := a.d.Pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// browser are the settings for a server where a person signs in.
func browser(t testing.TB, site *authserver.Site, change ...func(*Settings)) *Settings {
	t.Helper()
	return settings(t, "", append([]func(*Settings){func(s *Settings) {
		s.Kind, s.Name, s.Slug, s.BaseURL, s.CA, s.Auth = MCP, "Song server", "songs", site.Address(), site.CA, Auth{Kind: Browser}
	}}, change...)...)
}

// newAccount stores the connector with one tool. Nobody has signed in yet.
func newAccount(t testing.TB, change ...func(*authserver.Site)) *account {
	t.Helper()
	a := &account{Site: authserver.New(t, change...), d: testdb.New(t), log: &events{}}
	a.s = browser(t, a.Site)
	a.s.Project = uuid.MustParse("00000000-0000-7000-8000-0000000000f1")
	a.exec(t, `INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'shop', 'Shop')`, a.s.Project)
	a.exec(t, `INSERT INTO tools.connectors (id, project_id, kind, slug, name, base_url, auth, ca_pem, allow_networks, timeout_ms) VALUES
		($1, $2, 'mcp', 'songs', 'Song server', $3, '{"kind":"browser"}', $4, '{127.0.0.0/8}', 20000)`, a.s.ID, a.s.Project, a.Address(), a.CA)
	a.exec(t, `INSERT INTO tools.operations (connector_id, slug, description, method, path, remote_name, input_schema, params, mutates, enabled) VALUES
		($1, 'who', 'Who am I?', '', '', 'who', $2, '{}', false, true)`, a.s.ID, anyArguments)
	return a
}

// gateway is one more process on the same database.
func (a *account) gateway(t testing.TB, change ...func(*Options)) *world {
	t.Helper()
	w := newWorld(t, append([]func(*Options){func(o *Options) { o.SignIns, o.Audit = NewSignIns(a.d.Pool), a.log }}, change...)...)
	a.worlds = append(a.worlds, w)
	return w
}

// received signs somebody in, with every step but the pages.
func (a *account) received(t testing.TB, w *world, rights ...string) *Received {
	t.Helper()
	way, err := w.FindSignIn(t.Context(), a.s)
	if err != nil {
		t.Fatal(err)
	}
	client, err := w.Register(t.Context(), a.s, way, redirect, rights)
	if err != nil {
		t.Fatal(err)
	}
	begun := Begin(way, client, redirect, rights)
	back := a.SignIn(t, begun.Address("the-state"))
	if back.Query().Get("state") != "the-state" {
		t.Fatalf("%s", back)
	}
	got, err := w.Exchange(t.Context(), a.s, begun, back.Query().Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// signIn puts a sign-in in the place of the one before, like the pages do.
func (a *account) signIn(t testing.TB, w *world, rights ...string) *Received {
	t.Helper()
	if rights == nil {
		rights = []string{"songs:read", Lasting}
	}
	got := a.received(t, w, rights...)
	a.keep(t, w, got)
	return got
}

func (a *account) keep(t testing.TB, w *world, got *Received) {
	t.Helper()
	id := uuid.NewV7()
	sealed, err := got.Grant.Seal(t.Context(), w.box, id)
	if err != nil {
		t.Fatal(err)
	}
	var life *float64
	if got.Life > 0 {
		life = new(got.Life.Seconds())
	}
	a.exec(t, `DELETE FROM tools.sign_ins`)
	a.exec(t, `INSERT INTO tools.sign_ins (connector_id, id, sealed, issuer, scopes, asked, expires_at) VALUES ($1, $2, $3, $4, $5, $5, clock_timestamp() + make_interval(secs => $6))`,
		a.s.ID, id, sealed, got.Grant.Issuer, got.Rights, life)
	a.s.SignIn = id
}

// tool loads the catalogue of a gateway anew.
func (a *account) tool(t testing.TB, w *world) *catalog.Tool {
	t.Helper()
	var out []*catalog.Tool
	if err := pgx.BeginTxFunc(t.Context(), a.d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		out, err = w.Tools(t.Context(), tx, slog.New(slog.NewTextHandler(w.log, nil)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("%d tools: %s", len(out), w.log)
	}
	return out[0]
}

// later lets time pass, for the database and for every gateway.
func (a *account) later(t testing.TB, d time.Duration) {
	t.Helper()
	a.exec(t, `UPDATE tools.sign_ins SET expires_at = expires_at - $1::interval, refreshed_at = refreshed_at - $1::interval, leased_until = leased_until - $1::interval`, d)
	for _, w := range a.worlds {
		w.clock.add(d)
	}
}

type signInRow struct {
	generation int64
	state      string
	reason     *string
	leased     bool
}

func (a *account) row(t testing.TB) (r signInRow) {
	t.Helper()
	if err := a.d.Pool.QueryRow(t.Context(), `SELECT generation, state, ended_reason, leased_until IS NOT NULL FROM tools.sign_ins`).Scan(&r.generation, &r.state, &r.reason, &r.leased); err != nil {
		t.Fatal(err)
	}
	return r
}

// settled waits until no renewal is on its way.
func (w *world) settled(t testing.TB) {
	t.Helper()
	done := make(chan struct{})
	go func() { w.renewals.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("a renewal does not end")
	}
}

func says(t testing.TB, tool *catalog.Tool) string {
	t.Helper()
	return must(t, tool, `{}`).Text
}

// fails calls a tool that cannot work, and returns what the caller hears.
func fails(t testing.TB, tool *catalog.Tool) string {
	t.Helper()
	r, err := run(t.Context(), tool, `{}`)
	if err == nil {
		t.Fatalf("it worked: %+v", r)
	}
	return string(kindOf(err)) + ": " + err.Error()
}

// only answers one path in another way.
func only(path string, h http.HandlerFunc) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, path) {
			return false
		}
		h(w, r)
		return true
	}
}

// sprint prints something in every way that a careless log line could.
func sprint(v any) string { return fmt.Sprintf("%v %+v %#v %s %d %x", v, v, v, v, v, v) }
