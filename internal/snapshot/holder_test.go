package snapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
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

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/testdb"
)

func id(n byte) uuid.UUID { return uuid.UUID{0: 1, 6: 0x70, 8: 0x80, 15: n} }

var alice, bob, helper, bot, team, red, reader, writer = id(1), id(2), id(3), id(4), id(5), id(6), id(7), id(8)

func exec(t testing.TB, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// seed makes two people, a group with Bob, two agents, a project and roles.
func seed(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	exec(t, pool, `INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice'), ($2, 'Bob')`, alice, bob)
	exec(t, pool, `INSERT INTO iam.groups (id, name) VALUES ($1, 'engineering')`, team)
	exec(t, pool, `INSERT INTO iam.memberships VALUES ($1, $2)`, team, bob)
	exec(t, pool, `INSERT INTO iam.agents (id, slug, name, headless, tool_mode) VALUES ($1, 'helper', 'Helper', false, 'direct'), ($2, 'bot', 'Bot', true, 'discovery')`, helper, bot)
	exec(t, pool, `INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'red', 'Red')`, red)
	exec(t, pool, `INSERT INTO policy.roles (id, name, grants) VALUES
		($1, 'reader', '[{"action": "tool:call", "resource": "tool/files_read"}]'), ($2, 'writer', '[{"action": "tool:call", "resource": "tool/**"}]')`, reader, writer)
	exec(t, pool, `INSERT INTO policy.bindings (role_id, user_id) VALUES ($1, $2)`, reader, alice)
	exec(t, pool, `INSERT INTO policy.bindings (role_id, group_id, project_id) VALUES ($1, $2, $3)`, writer, team, red)
	exec(t, pool, `INSERT INTO policy.bindings (role_id, agent_id) VALUES ($1, $2), ($1, $3)`, writer, helper, bot)
}

func tools(ts ...*catalog.Tool) Provider {
	return func(context.Context, pgx.Tx, *slog.Logger) ([]*catalog.Tool, error) { return ts, nil }
}

var builtIn = tools(
	&catalog.Tool{Name: "whoami"},
	&catalog.Tool{Name: "files_read", Scopes: []string{core.ScopeFilesRead}, Target: noTarget},
	&catalog.Tool{Name: "files_write", Scopes: []string{core.ScopeFilesWrite}, Target: noTarget},
)

func noTarget(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
	return core.NoProject, args, nil
}

func options(t testing.TB, pool *pgxpool.Pool, listen string) Options {
	return Options{
		Pool: pool, ListenURL: listen, Poll: time.Second, MaxStale: 5 * time.Second, AccessToken: 10 * time.Minute, Providers: []Provider{builtIn},
		Log: slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn})),
	}
}

func newHolder(t testing.TB, o Options) *Holder {
	t.Helper()
	h, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// start runs a holder until the test ends and waits until it is ready.
func start(t testing.TB, h *Holder) *Holder {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not end")
		}
	})
	eventually(t, 5*time.Second, "the first load", func() bool { return h.Ready() == nil })
	if h.listen != nil {
		eventually(t, 5*time.Second, "LISTEN", h.listening.Load)
	}
	return h
}

// A call that has begun goes on for as long as nobody takes back what it began with.
func TestValid(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	exec(t, db.Pool, `INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes, redirect_uris) VALUES ('program', 'registered', 'Program', $1, '{mcp}', '{https://client.example.com/callback}')`, helper)
	exec(t, db.Pool, `INSERT INTO oauth.grants (id, client_id) VALUES ('live', 'program'), ('gone', 'program')`)
	h := newHolder(t, options(t, db.Pool, ""))
	signedIn := &core.Principal{UserID: alice, AgentID: helper, Credential: core.AccessToken, GrantID: "live", ClientID: "program"}
	if h.Valid(signedIn) {
		t.Error("nothing is known yet, and it says yes")
	}
	refresh(t, h)
	exec(t, db.Pool, `UPDATE oauth.grants SET revoked_at = now() WHERE id = 'gone'`)
	refresh(t, h)
	with := func(change func(*core.Principal)) *core.Principal { p := *signedIn; change(&p); return &p }
	for name, c := range map[string]struct {
		p    *core.Principal
		want bool
	}{
		"a grant":                     {signedIn, true},
		"a grant, after its token":    {with(func(p *core.Principal) { p.ExpiresAt = time.Now().Add(-time.Second) }), true},
		"a revoked grant":             {with(func(p *core.Principal) { p.GrantID = "gone" }), false},
		"no client":                   {with(func(p *core.Principal) { p.ClientID = "nobody" }), false},
		"a client of another agent":   {with(func(p *core.Principal) { p.AgentID = bot }), false},
		"a session":                   {&core.Principal{UserID: alice, Credential: core.Session}, true},
		"a server that is not ours":   {with(func(p *core.Principal) { p.Credential = core.ExternalToken }), true},
		"an API token without a name": {&core.Principal{UserID: alice, Credential: core.APIToken, ExpiresAt: time.Now().Add(time.Hour)}, false},
	} {
		if got := h.Valid(c.p); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	exec(t, db.Pool, `UPDATE oauth.clients SET status = 'blocked' WHERE client_id = 'program'`)
	refresh(t, h)
	if h.Valid(signedIn) {
		t.Error("the client is blocked, and its call goes on")
	}
}

func eventually(t testing.TB, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting for %s after %v", what, limit)
		}
	}
}

func refresh(t testing.TB, h *Holder) {
	t.Helper()
	if err := h.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func get(t testing.TB, h *Holder) *Snapshot {
	t.Helper()
	s, err := h.Get()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func version(t testing.TB, pool *pgxpool.Pool) (v int64) {
	t.Helper()
	if err := pool.QueryRow(t.Context(), "SELECT version FROM ops.state").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func hash(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func addToken(t testing.TB, pool *pgxpool.Pool, text string, expires time.Time) (tid uuid.UUID) {
	t.Helper()
	h := hash(text)
	err := pool.QueryRow(t.Context(), `INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, user_id, scopes, networks, expires_at)
		VALUES ('t', $1, 'abcd', $2, $3, '{mcp}', '{192.0.2.0/24}', $4) RETURNING id`, h[:], helper, alice, expires).Scan(&tid)
	if err != nil {
		t.Fatal(err)
	}
	return tid
}

func TestSnapshotHoldsEverything(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	exec(t, db.Pool, `INSERT INTO oauth.clients (client_id, kind, name, agent_id, status, scopes) VALUES
		('https://client.example.com/id', 'metadata', 'Client', $1, 'approved', '{mcp}'), ('old', 'registered', 'Old', $1, 'blocked', '{}')`, helper)
	exec(t, db.Pool, `INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id) VALUES ('https://as.example.com', 'old', 'registered', 'Theirs', $1)`, bot)
	exec(t, db.Pool, `INSERT INTO ops.settings (name, value) VALUES ('banner', '"hello"')`)
	exec(t, db.Pool, `UPDATE iam.users SET status = 'disabled' WHERE id = $1`, alice)
	h := newHolder(t, options(t, db.Pool, ""))
	if _, err := h.Get(); !core.Is(err, core.Unavailable) || h.Ready() == nil || !h.GrantRevoked("x") {
		t.Fatalf("before the first load: %v", err)
	}
	refresh(t, h)
	s := get(t, h)
	if s.Version != version(t, db.Pool) || s.Policy.Version() != s.Version || s.Catalog.Version() != s.Version || s.BuiltAt.IsZero() {
		t.Errorf("versions: %+v", s)
	}
	if s.Users[alice] != (User{ID: alice, Name: "Alice"}) || s.Users[bob] != (User{ID: bob, Name: "Bob", Active: true}) || len(s.Users) != 2 {
		t.Errorf("users: %+v", s.Users)
	}
	if s.Agents[bot] != (Agent{ID: bot, Slug: "bot", Name: "Bot", Active: true, Headless: true, Discovery: true}) || s.Agents[helper].Headless || s.Agents[helper].Discovery {
		t.Errorf("agents: %+v", s.Agents)
	}
	if s.Projects[red] != (Project{ID: red, Slug: "red", Name: "Red"}) || string(s.Settings["banner"]) != `"hello"` {
		t.Errorf("projects %+v, settings %+v", s.Projects, s.Settings)
	}
	c := s.Clients[ClientKey{ClientID: "https://client.example.com/id"}]
	if c.Agent != helper || !c.Approved || !slices.Equal(c.Scopes, []string{"mcp"}) || c.Name != "Client" || s.Clients[ClientKey{ClientID: "old"}].Approved {
		t.Errorf("clients: %+v", s.Clients)
	}
	// The same id at another authorization server is another client.
	if c := s.Clients[ClientKey{"https://as.example.com", "old"}]; c.Agent != bot || !c.Approved || c.Issuer != "https://as.example.com" || len(s.Clients) != 3 {
		t.Errorf("clients: %+v", s.Clients)
	}
	now := time.Now()
	who := func(user, agent uuid.UUID) *core.Principal {
		return &core.Principal{UserID: user, AgentID: agent, AgentOnly: user == uuid.UUID{}, Credential: core.Session} // a session has every scope
	}
	for _, c := range []struct {
		user, agent uuid.UUID
		tools       []string
	}{
		{alice, uuid.UUID{}, nil},                                 // disabled
		{bob, uuid.UUID{}, []string{"files_read", "files_write"}}, // his role is only for one project, so not whoami
		{bob, helper, []string{"files_read", "files_write"}},
		{uuid.UUID{}, bot, []string{"files_read", "files_write", "whoami"}}, // headless
		{uuid.UUID{}, helper, nil},
	} {
		if got := s.Policy.VisibleTools(who(c.user, c.agent), now); !slices.Equal(got, c.tools) {
			t.Errorf("%v/%v sees %v, want %v", c.user, c.agent, got, c.tools)
		}
	}
	q := authz.Query{Action: core.ToolCall, Resource: "tool/files_write", Project: red, Now: now}
	if d := s.Policy.Decide(who(bob, helper), &q); !d.Allowed || d.PolicyVersion != s.Version {
		t.Errorf("Bob in his project: %+v", d)
	}
	q.Project = core.NoProject
	if d := s.Policy.Decide(who(bob, helper), &q); d.Allowed {
		t.Errorf("Bob outside his project: %+v", d)
	}
}

// The binding of a role must follow the role and not its position in a list.
func TestDeletedRoleMovesNobody(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	h := newHolder(t, options(t, db.Pool, ""))
	p := &core.Principal{UserID: alice, Credential: core.Session}
	for _, del := range []string{"", "administrator", "auditor", "member"} {
		exec(t, db.Pool, `DELETE FROM policy.roles WHERE name = $1`, del)
		refresh(t, h)
		if got := get(t, h).Policy.VisibleTools(p, time.Now()); !slices.Equal(got, []string{"files_read"}) {
			t.Fatalf("after deleting %q Alice sees %v", del, got)
		}
	}
}

// Rows that only manual SQL can make must not stop the service.
func TestOddRows(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	exec(t, db.Pool, `UPDATE policy.bindings SET expires_at = 'infinity' WHERE user_id = $1`, alice)
	exec(t, db.Pool, `UPDATE policy.bindings SET expires_at = '-infinity' WHERE group_id = $1`, team)
	exec(t, db.Pool, `UPDATE policy.bindings SET expires_at = '0001-01-01 00:00:00+00' WHERE agent_id = $1`, bot)
	addToken(t, db.Pool, "forever", time.Now().Add(time.Hour))
	exec(t, db.Pool, `UPDATE iam.api_tokens SET expires_at = 'infinity'`)
	exec(t, db.Pool, `INSERT INTO oauth.grants (id, client_id, revoked_at) VALUES ('g', 'c', 'infinity')`)
	h := newHolder(t, options(t, db.Pool, ""))
	refresh(t, h)
	s := get(t, h)
	see := func(user, agent uuid.UUID) int {
		return len(s.Policy.VisibleTools(&core.Principal{UserID: user, AgentID: agent, Credential: core.Session}, time.Now()))
	}
	if see(alice, uuid.UUID{}) != 1 || see(bob, uuid.UUID{}) != 0 || see(uuid.UUID{}, bot) != 0 {
		t.Errorf("Alice sees %d, Bob %d, the bot %d", see(alice, uuid.UUID{}), see(bob, uuid.UUID{}), see(uuid.UUID{}, bot))
	}
	if _, ok := h.Token(hash("forever")); ok {
		t.Error("a token without an end was accepted")
	}
	if !h.GrantRevoked("g") {
		t.Error("the grant is not revoked")
	}
}

func TestTokens(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	clock := &fakeClock{at: time.Now()}
	o := options(t, db.Pool, "")
	o.Now = clock.now
	h := newHolder(t, o)
	end := time.Now().Add(time.Hour).Truncate(time.Microsecond)
	first := addToken(t, db.Pool, "first", end)
	refresh(t, h)
	tok, ok := h.Token(hash("first"))
	if !ok || tok.ID != first || tok.Agent != helper || tok.User != alice || !tok.ExpiresAt.Equal(end) || !slices.Equal(tok.Scopes, []string{"mcp"}) ||
		!slices.Equal(tok.Networks, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Fatalf("%+v, %v", tok, ok)
	}
	if _, ok := h.Token(hash("other")); ok {
		t.Error("an unknown token was found")
	}
	clock.add(end.Sub(clock.now()))
	if _, ok := h.Token(hash("first")); ok {
		t.Error("an expired token was accepted, although nothing changed in the database")
	}
	clock.add(-30 * time.Minute)
	loads := h.loads.Load()
	second := addToken(t, db.Pool, "second", end)
	refresh(t, h)
	for _, s := range []string{"first", "second"} {
		if _, ok := h.Token(hash(s)); !ok {
			t.Errorf("%s is missing", s)
		}
	}
	exec(t, db.Pool, `UPDATE iam.api_tokens SET user_id = NULL WHERE id = $1`, second)
	exec(t, db.Pool, `UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1`, first)
	refresh(t, h)
	if _, ok := h.Token(hash("first")); ok {
		t.Error("a revoked token was accepted")
	}
	if tok, ok := h.Token(hash("second")); !ok || tok.User != (uuid.UUID{}) {
		t.Errorf("second: %+v, %v", tok, ok)
	}
	for tid, want := range map[uuid.UUID]bool{first: false, second: true, uuid.NewV7(): false} { // for calls that have begun with them
		if h.Valid(&core.Principal{Credential: core.APIToken, CredentialID: tid, ExpiresAt: end}) != want || h.Valid(&core.Principal{Credential: core.APIToken, CredentialID: tid, ExpiresAt: clock.now()}) {
			t.Errorf("a call that has begun with token %s goes on: want %v, and never after the end of the token", tid, want)
		}
	}
	if h.loads.Load() != loads {
		t.Error("a change of a token made a new policy")
	}
	// A deleted agent takes its tokens along.
	exec(t, db.Pool, `DELETE FROM iam.agents WHERE id = $1`, helper)
	refresh(t, h)
	if _, ok := h.Token(hash("second")); ok || h.Stats().Tokens != 0 {
		t.Error("the token outlived its agent")
	}
}

type fakeClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *fakeClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.at }
func (c *fakeClock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.at = c.at.Add(d) }

func TestRevokedGrants(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	exec(t, db.Pool, `INSERT INTO oauth.grants (id, client_id, revoked_at) VALUES ('live', 'c', NULL), ('before', 'c', now() - interval '1 hour'),
		('long ago', 'c', now() - interval '40 days')`)
	h := newHolder(t, options(t, db.Pool, ""))
	refresh(t, h)
	check := func(want map[string]bool) {
		t.Helper()
		for g, revoked := range want {
			if h.GrantRevoked(g) != revoked {
				t.Errorf("%s: revoked is %v", g, !revoked)
			}
		}
	}
	check(map[string]bool{"live": false, "before": true, "long ago": false}) // no token of the last one can be alive
	exec(t, db.Pool, `UPDATE oauth.grants SET revoked_at = now() WHERE id = 'live'`)
	refresh(t, h)
	check(map[string]bool{"live": true, "before": true})
	// The memory does not grow for ever.
	old := h.cur.Load()
	old.creds.revoked["before"] = time.Now().Add(-h.remember() - time.Minute)
	exec(t, db.Pool, `INSERT INTO oauth.grants (id, client_id) VALUES ('new', 'c')`)
	exec(t, db.Pool, `UPDATE oauth.grants SET revoked_at = now() WHERE id = 'new'`)
	refresh(t, h)
	check(map[string]bool{"live": true, "new": true, "before": false})
}

// Get must refuse when the last good check is too old, and its age counts from the moment the check was sent.
func TestStale(t *testing.T) {
	db := testdb.New(t)
	clock := &fakeClock{at: time.Now()}
	o := options(t, db.Pool, "")
	o.Now = clock.now
	h := newHolder(t, o)
	refresh(t, h)
	clock.add(o.MaxStale)
	if _, err := h.Get(); err != nil || h.Ready() != nil {
		t.Errorf("at the limit: %v", err)
	}
	clock.add(time.Nanosecond)
	_, err := h.Get()
	if e := core.Public(err); e.Kind != core.Unavailable || e.RetryAfter < time.Second || h.Ready() == nil {
		t.Errorf("past the limit: %+v", err)
	}
	refresh(t, h)
	if _, err := h.Get(); err != nil {
		t.Errorf("after a good check: %v", err)
	}

	slow := newProxy(t, hostOf(t, db.App))
	pool := openThrough(t, slow, db.App, 2)
	h = newHolder(t, options(t, pool, ""))
	refresh(t, h)
	slow.delay.Store(int64(300 * time.Millisecond))
	refresh(t, h)
	if age := h.Age(); age < 300*time.Millisecond {
		t.Errorf("the answer took 300 ms, but the snapshot counts as checked %v ago", age)
	}
}

func TestStandbyIsRefused(t *testing.T) {
	db := testdb.New(t)
	admin := connect(t, db.Admin)
	// A real standby would need a second server. This makes the function say what it says there.
	for _, q := range []string{
		"CREATE SCHEMA fake", "GRANT USAGE ON SCHEMA fake TO gatehouse_app", "CREATE TABLE fake.is (standby boolean)", "INSERT INTO fake.is VALUES (false)",
		"GRANT SELECT ON fake.is TO gatehouse_app", "CREATE FUNCTION fake.pg_is_in_recovery() RETURNS boolean LANGUAGE sql AS 'SELECT standby FROM fake.is'",
		"GRANT EXECUTE ON FUNCTION fake.pg_is_in_recovery() TO gatehouse_app",
	} {
		if _, err := admin.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	pool, err := store.Open(t.Context(), db.App+"&search_path=fake,pg_catalog", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	h := newHolder(t, options(t, pool, ""))
	refresh(t, h)
	before := h.checked.Load()
	if _, err := admin.Exec(t.Context(), "UPDATE fake.is SET standby = true"); err != nil {
		t.Fatal(err)
	}
	if err := h.refresh(t.Context()); !errors.Is(err, errStandby) || h.checked.Load() != before {
		t.Errorf("a standby was believed: %v", err)
	}
	// The pool can give the load another server than the check had.
	if _, err := h.load(t.Context(), nil); !errors.Is(err, errStandby) {
		t.Errorf("loaded from a standby: %v", err)
	}
}

func connect(t testing.TB, dsn string) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

// A failover can lose the last commits. The same version and the same feed number then stand for other content.
func TestFailoverThatLostCommits(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	addToken(t, db.Pool, "a", time.Now().Add(time.Hour))
	addToken(t, db.Pool, "b", time.Now().Add(time.Hour))
	h := newHolder(t, options(t, db.Pool, ""))
	refresh(t, h)
	admin := connect(t, db.Admin)
	do := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(t.Context(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	read := func(q string) (v int64) {
		t.Helper()
		if err := admin.QueryRow(t.Context(), q).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	// Policy: the holder sees a change, the new primary does not have it, and another change gets its number.
	exec(t, db.Pool, `UPDATE iam.users SET display_name = 'Lost' WHERE id = $1`, alice)
	refresh(t, h)
	seen := get(t, h)
	do(`UPDATE ops.state SET version = version - 1, change_id = gen_random_uuid()`)
	exec(t, db.Pool, `UPDATE iam.users SET display_name = 'Kept' WHERE id = $1`, alice)
	if read("SELECT version FROM ops.state") != seen.Version {
		t.Fatal("the test did not give the same number twice")
	}
	refresh(t, h)
	if s := get(t, h); s.Users[alice].Name != "Kept" || s.Version != seen.Version {
		t.Errorf("still serving %+v", s.Users[alice])
	}

	// Credentials: the revocation of a is lost, and that of b gets its number.
	exec(t, db.Pool, `UPDATE iam.api_tokens SET revoked_at = now() WHERE secret_hash = sha256('a')`)
	refresh(t, h)
	last := read("SELECT feed_seq FROM ops.state")
	do(`SET session_replication_role = replica`)
	do(`UPDATE iam.api_tokens SET revoked_at = NULL`)
	do(`DELETE FROM ops.feed WHERE seq = $1`, last)
	do(`UPDATE ops.state SET feed_seq = $1::bigint - 1, feed_change_id = (SELECT change_id FROM ops.feed WHERE seq = $1::bigint - 1)`, last)
	do(`RESET session_replication_role`)
	exec(t, db.Pool, `UPDATE iam.api_tokens SET revoked_at = now() WHERE secret_hash = sha256('b')`)
	if read("SELECT feed_seq FROM ops.state") != last {
		t.Fatal("the test did not give the same number twice")
	}
	refresh(t, h)
	if _, ok := h.Token(hash("b")); ok {
		t.Error("the revocation that got a used number was not seen")
	}
	if _, ok := h.Token(hash("a")); !ok {
		t.Error("the state is not that of the new primary")
	}

	// The same, but more happened since: the numbers went on beyond what the holder knows.
	addToken(t, db.Pool, "c", time.Now().Add(time.Hour))
	refresh(t, h)
	last = read("SELECT feed_seq FROM ops.state")
	do(`UPDATE ops.feed SET change_id = gen_random_uuid(), ref = (SELECT id::text FROM iam.api_tokens WHERE secret_hash = sha256('a')) WHERE seq = $1`, last)
	do(`SET session_replication_role = replica`)
	do(`UPDATE iam.api_tokens SET revoked_at = now() WHERE secret_hash = sha256('a')`)
	do(`RESET session_replication_role`)
	addToken(t, db.Pool, "d", time.Now().Add(time.Hour))
	refresh(t, h)
	if _, ok := h.Token(hash("a")); ok {
		t.Error("a change before the known end of the feed was missed")
	}
	if _, ok := h.Token(hash("d")); !ok {
		t.Error("the newest token is missing")
	}
}

func TestFeedCleaning(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	h, late := newHolder(t, options(t, db.Pool, "")), newHolder(t, options(t, db.Pool, ""))
	first := addToken(t, db.Pool, "first", time.Now().Add(time.Hour))
	refresh(t, h)
	refresh(t, late)
	admin := connect(t, db.Admin)
	age := func(d string) {
		t.Helper()
		if _, err := admin.Exec(t.Context(), `UPDATE ops.feed SET added_at = now() - $1::text::interval`, d); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() (n int) {
		if err := admin.QueryRow(t.Context(), "SELECT count(*) FROM ops.feed").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	clean := func(want int64) {
		t.Helper()
		if n, err := h.cleanFeed(t.Context()); n != want || err != nil {
			t.Fatalf("removed %d rows, %v; want %d", n, err, want)
		}
	}
	age("2 hours")
	clean(0) // the newest row stays, so that a quiet night does not cost a full load
	exec(t, db.Pool, `UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1`, first)
	addToken(t, db.Pool, "second", time.Now().Add(time.Hour))
	age("59 minutes")
	clean(0)
	if rows() != 3 {
		t.Fatalf("%d rows", rows())
	}
	age("61 minutes")
	// One replica at a time. Another one that holds the lock is not waited for.
	tx, err := admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "SELECT pg_advisory_xact_lock(hashtextextended('gatehouse feed cleaning', 0))"); err != nil {
		t.Fatal(err)
	}
	clean(0)
	tx.Rollback(t.Context())
	clean(2)
	// A replica that was away for so long finds a hole and reads everything.
	refresh(t, late)
	if _, ok := late.Token(hash("first")); ok {
		t.Error("the revocation was in a row that is gone, and it was missed")
	}
	if _, ok := late.Token(hash("second")); !ok {
		t.Error("the second token is missing")
	}
	// A long transaction adds a row that is old from the beginning. It can vanish between two that stay.
	exec(t, db.Pool, `UPDATE iam.api_tokens SET revoked_at = now() WHERE secret_hash = sha256('second')`)
	age("61 minutes")
	addToken(t, db.Pool, "third", time.Now().Add(time.Hour))
	if _, err := admin.Exec(t.Context(), `UPDATE ops.feed SET added_at = now() WHERE seq = (SELECT min(seq) FROM ops.feed)`); err != nil {
		t.Fatal(err)
	}
	clean(1)
	refresh(t, late)
	if _, ok := late.Token(hash("second")); ok {
		t.Error("a hole in the feed was not noticed")
	}
}

// A role that cannot be read stops those who have it. Everybody else goes on, and the log says it once.
func TestBrokenRoleAndTools(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	exec(t, db.Pool, `UPDATE policy.roles SET grants = '[{"action": "tool:call", "resource": "tool/**", "wher": {}}]' WHERE id = $1`, reader)
	var log bytes.Buffer
	o := options(t, db.Pool, "")
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	o.Providers = append(o.Providers, tools(&catalog.Tool{Name: "whoami"}, &catalog.Tool{Name: "Bad Name"}, &catalog.Tool{Name: "extra"}))
	h := newHolder(t, o)
	refresh(t, h)
	s := get(t, h)
	q := &authz.Query{Action: core.ToolCall, Resource: "tool/extra", Now: time.Now()}
	if d := s.Policy.Decide(&core.Principal{UserID: alice, Credential: core.Session}, q); d.Reason != authz.BrokenRole {
		t.Errorf("Alice: %+v", d)
	}
	if d := s.Policy.Decide(&core.Principal{AgentID: bot, AgentOnly: true, Credential: core.Session}, q); !d.Allowed {
		t.Errorf("the bot: %+v", d)
	}
	if s.Catalog.Get("whoami") != nil || s.Catalog.Get("extra") == nil {
		t.Error("two tools with one name must both be left out, and only these")
	}
	for range 3 {
		exec(t, db.Pool, `UPDATE iam.users SET display_name = display_name || 'x'`)
		refresh(t, h)
	}
	for _, what := range []string{"role reader", `unknown field \"wher\"`, "Bad Name", `two tools are called \"whoami\"`} {
		if n := strings.Count(log.String(), what); n != 1 {
			t.Errorf("%q is in the log %d times:\n%s", what, n, log.String())
		}
	}
}

// When the tools cannot be read, the old snapshot stays but runs out. A panic must not end the process.
func TestProviderThatFails(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	clock := &fakeClock{at: time.Now()}
	var fail atomic.Int32
	o := options(t, db.Pool, "")
	o.Log, o.Now = slog.New(slog.DiscardHandler), clock.now
	o.Providers = []Provider{func(ctx context.Context, tx pgx.Tx, _ *slog.Logger) ([]*catalog.Tool, error) {
		switch fail.Load() {
		case 1:
			_, err := tx.Exec(ctx, "SELECT 1/0")
			return nil, err
		case 2:
			panic("broken")
		case 3:
			_, err := tx.Exec(ctx, "UPDATE ops.settings SET name = name")
			return nil, err
		}
		var n int // what the provider reads belongs to the same moment as the policy
		err := tx.QueryRow(ctx, "SELECT count(*) FROM iam.users").Scan(&n)
		return []*catalog.Tool{{Name: fmt.Sprintf("users_%d", n)}}, err
	}}
	h := newHolder(t, o)
	refresh(t, h)
	if get(t, h).Catalog.Get("users_2") == nil {
		t.Fatal("the tool of the provider is missing")
	}
	exec(t, db.Pool, `UPDATE iam.users SET status = 'disabled' WHERE id = $1`, alice)
	for f := range int32(3) {
		fail.Store(f + 1)
		if err := h.refresh(t.Context()); err == nil {
			t.Errorf("failure %d was ignored", f+1)
		}
	}
	if !get(t, h).Users[alice].Active {
		t.Error("half a snapshot is served")
	}
	clock.add(o.MaxStale + 1)
	if _, err := h.Get(); !core.Is(err, core.Unavailable) {
		t.Errorf("a change that cannot be loaded must stop the replica: %v", err)
	}
	fail.Store(0)
	refresh(t, h)
	if get(t, h).Users[alice].Active {
		t.Error("the change is missing")
	}
}

func TestSubscribe(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	h := newHolder(t, options(t, db.Pool, ""))
	var a, b int
	var seen int64
	cancel := h.Subscribe(func() {
		a++
		if s, err := h.Get(); err == nil {
			seen = s.Version
		}
	})
	h.Subscribe(func() { b++ })
	refresh(t, h)
	refresh(t, h) // nothing changed
	if a != 1 || b != 1 || seen != version(t, db.Pool) {
		t.Fatalf("after the first load: %d and %d calls, version %d", a, b, seen)
	}
	before := get(t, h)
	addToken(t, db.Pool, "x", time.Now().Add(time.Hour))
	refresh(t, h)
	if a != 2 || get(t, h) != before {
		t.Errorf("after a new token: %d calls; the snapshot must stay the same one", a)
	}
	cancel()
	cancel()
	exec(t, db.Pool, `UPDATE iam.users SET status = 'disabled' WHERE id = $1`, alice)
	refresh(t, h)
	if a != 2 || b != 3 {
		t.Errorf("after cancel: %d and %d calls", a, b)
	}
}

// Whoever has just changed something and goes on finds their change, without waiting for the next look at the database.
func TestCatchUp(t *testing.T) {
	d := testdb.New(t)
	seed(t, d.Pool)
	o := options(t, d.Pool, "") // nobody listens, and the next look is an hour away
	o.Poll, o.MaxStale = time.Hour, 2*time.Hour
	h := start(t, newHolder(t, o))
	for i := range 20 {
		exec(t, d.Pool, `INSERT INTO policy.projects (slug, name) VALUES ($1, 'New')`, fmt.Sprintf("new-%d", i))
		want := version(t, d.Pool)
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				if err := h.CatchUp(t.Context()); err != nil {
					t.Error(err)
				}
				if got := get(t, h).Version; got < want {
					t.Errorf("version %d after catching up with %d", got, want)
				}
			})
		}
		wg.Wait()
	}
	before := h.loads.Load()
	if err := h.CatchUp(t.Context()); err != nil || h.loads.Load() != before {
		t.Errorf("without anything new: %v, %d loads", err, h.loads.Load()-before)
	}

	// Nobody waits for longer than they want to, not for a loop that does not run either.
	still := newHolder(t, o)
	refresh(t, still)
	exec(t, d.Pool, `INSERT INTO policy.projects (slug, name) VALUES ('late', 'Late')`)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := still.CatchUp(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("without a loop: %v", err)
	}
	if n := len(still.subs); n != 0 {
		t.Errorf("%d subscriptions are left", n)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.CatchUp(gone); !errors.Is(err, context.Canceled) {
		t.Errorf("a request that is over: %v", err)
	}
}

func TestOptions(t *testing.T) {
	db := testdb.New(t)
	for name, change := range map[string]func(*Options){
		"no pool": func(o *Options) { o.Pool = nil }, "no log": func(o *Options) { o.Log = nil }, "no poll": func(o *Options) { o.Poll = 0 },
		"stale before the next poll": func(o *Options) { o.MaxStale = o.Poll }, "bad address": func(o *Options) { o.ListenURL = "postgres://u:secret@[" },
		"no token life": func(o *Options) { o.AccessToken = 0 },
	} {
		o := options(t, db.Pool, db.App)
		change(&o)
		if _, err := New(o); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	h := start(t, newHolder(t, options(t, db.Pool, db.App)))
	if err := h.Run(t.Context()); err == nil {
		t.Error("Run twice")
	}
}

// ---- With everything running ----

// openThrough makes a pool whose connections go through px, and cuts them at the end: closing a silent one takes 15 seconds.
func openThrough(t testing.TB, px *proxy, dsn string, conns int32) *pgxpool.Pool {
	t.Helper()
	pool, err := store.Open(t.Context(), px.through(t, dsn), conns)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		px.frozen.Store(false)
		px.cut()
		pool.Close()
	})
	return pool
}

// percentiles describes how long things took.
func percentiles(v []time.Duration) string {
	if len(v) == 0 {
		return "nothing"
	}
	slices.Sort(v)
	at := func(p float64) time.Duration { return v[int(p*float64(len(v)-1))].Round(100 * time.Microsecond) }
	return fmt.Sprintf("n=%d p50=%v p99=%v max=%v", len(v), at(.5), at(.99), at(1))
}

// Five replicas, many writers. Every change must reach all of them, long before the poll would find it.
func TestFiveReplicas(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	var hs []*Holder
	for range 5 {
		pool, err := store.Open(t.Context(), db.App, 3)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		o := options(t, pool, db.App+"&pool_max_conns=4") // as in an address that is shared with the pool
		o.Poll, o.MaxStale = 3*time.Second, 9*time.Second
		hs = append(hs, start(t, newHolder(t, o)))
	}
	time.Sleep(50 * time.Millisecond) // the first poke of each listener
	loads := hs[0].loads.Load()

	t.Run("revocations", func(t *testing.T) {
		const writers, each = 8, 25
		type item struct {
			text, grant string
			at          atomic.Int64 // when the revocation was committed
		}
		items := make([]*item, writers*each)
		begin := time.Now()
		for i := range items {
			items[i] = &item{text: fmt.Sprintf("token %d", i), grant: fmt.Sprintf("grant-%d", i)}
			addToken(t, db.Pool, items[i].text, time.Now().Add(time.Hour))
		}
		exec(t, db.Pool, `INSERT INTO oauth.grants (id, client_id) SELECT 'grant-' || i, 'c' FROM generate_series(0, $1) i`, len(items)-1)
		for _, h := range hs {
			eventually(t, 2*time.Second, "all tokens", func() bool { return h.Stats().Tokens == len(items) })
		}
		var mu sync.Mutex
		var took []time.Duration
		var watch sync.WaitGroup
		for _, h := range hs {
			watch.Go(func() {
				left := slices.Clone(items)
				var mine []time.Duration
				for end := time.Now().Add(20 * time.Second); len(left) > 0 && time.Now().Before(end); time.Sleep(200 * time.Microsecond) {
					left = slices.DeleteFunc(left, func(it *item) bool {
						_, live := h.Token(hash(it.text))
						if live || !h.GrantRevoked(it.grant) {
							return false
						}
						seen := time.Since(begin)
						for it.at.Load() == 0 { // the writer has its answer a moment later than we had the notice
							time.Sleep(10 * time.Microsecond)
						}
						mine = append(mine, max(0, seen-time.Duration(it.at.Load())))
						return true
					})
				}
				mu.Lock()
				defer mu.Unlock()
				took = append(took, mine...)
				if len(left) > 0 {
					t.Errorf("a replica never saw %d revocations", len(left))
				}
			})
		}
		var write sync.WaitGroup
		for w := range writers {
			write.Go(func() {
				for _, it := range items[w*each : (w+1)*each] {
					err := pgx.BeginFunc(t.Context(), db.Pool, func(tx pgx.Tx) error {
						if _, err := tx.Exec(t.Context(), `UPDATE iam.api_tokens SET revoked_at = now() WHERE secret_hash = sha256($1)`, []byte(it.text)); err != nil {
							return err
						}
						_, err := tx.Exec(t.Context(), `UPDATE oauth.grants SET revoked_at = now() WHERE id = $1`, it.grant)
						return err
					})
					if err != nil {
						t.Error(err)
					}
					it.at.Store(int64(time.Since(begin)))
					time.Sleep(rand.N(20 * time.Millisecond))
				}
			})
		}
		write.Wait()
		watch.Wait()
		t.Logf("from the commit of a revocation until it is active on five replicas: %s", percentiles(took))
		if len(took) > 0 && took[len(took)*99/100] > time.Second {
			t.Error("revocations wait for the poll")
		}
		if n := hs[0].loads.Load() - loads; n != 0 {
			t.Errorf("revocations made %d new policies", n)
		}
	})

	t.Run("burst", func(t *testing.T) {
		const writers, each = 6, 60
		before := hs[0].loads.Load()
		var wg sync.WaitGroup
		for w := range writers {
			wg.Go(func() {
				for i := range each {
					if _, err := db.Pool.Exec(t.Context(), `INSERT INTO ops.settings (name, value) VALUES ($1, to_jsonb($2::int))
						ON CONFLICT (name) DO UPDATE SET value = excluded.value`, fmt.Sprintf("w%d", w), i); err != nil {
						t.Error(err)
					}
				}
			})
		}
		wg.Wait()
		done, last := time.Now(), version(t, db.Pool)
		for i, h := range hs {
			eventually(t, time.Second, "the last version", func() bool { return h.Stats().Version == last })
			s := get(t, h)
			for w := range writers {
				if got := string(s.Settings[fmt.Sprintf("w%d", w)]); got != fmt.Sprint(each-1) {
					t.Errorf("replica %d has %s from writer %d", i, got, w)
				}
			}
		}
		n := hs[0].loads.Load() - before
		t.Logf("%d changes became %d loads; all replicas had the last one %v after it", writers*each, n, time.Since(done).Round(time.Millisecond))
		if n >= writers*each {
			t.Error("the changes were not loaded together")
		}
	})
}

// Get is called all the time while snapshots are swapped as fast as possible. Every snapshot must be of one piece: the change
// below touches four tables in one transaction.
func TestGetDuringSwaps(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	exec(t, db.Pool, `INSERT INTO ops.settings (name, value) VALUES ('generation', '0')`)
	exec(t, db.Pool, `UPDATE iam.users SET display_name = '0'`)
	exec(t, db.Pool, `UPDATE policy.projects SET name = '0'`)
	h := start(t, newHolder(t, options(t, db.Pool, db.App)))
	cancelAll := h.Subscribe(func() {})
	defer cancelAll()
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	var wg sync.WaitGroup
	var reads atomic.Int64
	for range 6 {
		wg.Go(func() {
			last := int64(0)
			p := &core.Principal{UserID: alice, Credential: core.Session}
			for ctx.Err() == nil {
				s, err := h.Get()
				if err != nil {
					t.Error(err)
					return
				}
				g := string(s.Settings["generation"])
				if s.Users[alice].Name != g || s.Projects[red].Name != g || s.Policy.Version() != s.Version || s.Catalog.Version() != s.Version {
					t.Errorf("a mixed snapshot: setting %s, user %s, project %s", g, s.Users[alice].Name, s.Projects[red].Name)
					return
				}
				if s.Version < last {
					t.Errorf("version %d after %d", s.Version, last)
					return
				}
				last = s.Version
				s.Policy.VisibleTools(p, time.Now())
				h.Token(hash("x"))
				h.GrantRevoked("x")
				h.Stats()
				h.Subscribe(func() {})()
				reads.Add(1)
			}
		})
	}
	n := 0
	for ; ctx.Err() == nil; n++ {
		err := pgx.BeginFunc(t.Context(), db.Pool, func(tx pgx.Tx) error {
			for _, q := range []string{
				`UPDATE iam.users SET display_name = $1::int::text`, `UPDATE policy.projects SET name = $1::int::text`, `UPDATE ops.settings SET value = to_jsonb($1::int)`,
			} {
				if _, err := tx.Exec(t.Context(), q, n+1); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	t.Logf("%d changes, %d loads, %d reads", n, h.loads.Load(), reads.Load())
	if h.loads.Load() < 10 {
		t.Error("there were hardly any swaps")
	}
}

func TestBadNetwork(t *testing.T) {
	db := testdb.New(t)
	seed(t, db.Pool)
	px := newProxy(t, hostOf(t, db.App))
	pool := openThrough(t, px, db.App, 8)
	o := options(t, pool, px.through(t, db.App))
	o.Log = slog.New(slog.DiscardHandler)
	o.Poll, o.MaxStale = 500*time.Millisecond, 2*time.Second
	h := newHolder(t, o)
	h.idle = 200 * time.Millisecond
	start(t, h)
	generation := 0
	change := func() (active func() bool) {
		t.Helper()
		generation++
		want := fmt.Sprint(generation)
		exec(t, db.Pool, `INSERT INTO ops.settings (name, value) VALUES ('n', to_jsonb($1::int)) ON CONFLICT (name) DO UPDATE SET value = excluded.value`, generation)
		return func() bool {
			s, err := h.Get()
			return err == nil && string(s.Settings["n"]) == want
		}
	}
	quick := func(what string) {
		t.Helper()
		eventually(t, 5*time.Second, "LISTEN "+what, h.listening.Load)
		time.Sleep(50 * time.Millisecond)
		began := time.Now()
		eventually(t, 5*time.Second, "a change "+what, change())
		t.Logf("%s a change was active after %v", what, time.Since(began).Round(time.Millisecond))
	}
	quick("at first")

	// The listener probes its quiet connection every 200 ms here. That must not make it deaf.
	time.Sleep(time.Second)
	if !h.listening.Load() {
		t.Error("the probe ended a good connection")
	}
	quick("after a quiet second")

	// Every connection breaks. Nothing may be lost, and nobody may notice.
	px.cut()
	for range 5 {
		eventually(t, 2*time.Second, "a change after the connections were cut", change())
	}
	quick("after the connections were cut")

	// Silence: no error, no close. The replica must refuse before the change that it cannot see is older than MaxStale.
	px.frozen.Store(true)
	began := time.Now()
	active := change()
	committed := time.Now()
	eventually(t, 5*time.Second, "the refusal", func() bool { _, err := h.Get(); return core.Is(err, core.Unavailable) })
	if late := time.Since(committed); late > o.MaxStale {
		t.Errorf("it went on for %v after a change that it could not see", late)
	}
	t.Logf("frozen network: refused after %v", time.Since(began).Round(time.Millisecond))
	eventually(t, 5*time.Second, "the listener to notice the silence", func() bool { return !h.listening.Load() })
	px.frozen.Store(false)
	began = time.Now()
	eventually(t, 5*time.Second, "service after the silence", active)
	t.Logf("network back: serving after %v", time.Since(began).Round(time.Millisecond))
	quick("after the silence")

	// The server lost its power and another one took over: old connections never answer, new ones work. The pool must not try
	// its idle connections one by one.
	conns := pool.AcquireAllIdle(t.Context())
	for len(conns) < 8 {
		c, err := pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		c.Release()
	}
	n := px.strand()
	began = time.Now()
	eventually(t, 4*time.Second, "service after a failover", change())
	t.Logf("%d connections stranded: a change was active after %v", n, time.Since(began).Round(time.Millisecond))
}

// Run must end soon after its context, also when no packet gets through any more.
func TestRunEndsWhileFrozen(t *testing.T) {
	db := testdb.New(t)
	px := newProxy(t, hostOf(t, db.App))
	pool := openThrough(t, px, db.App, 4)
	h := newHolder(t, options(t, pool, px.through(t, db.App)))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	eventually(t, 5*time.Second, "LISTEN", func() bool { return h.Ready() == nil && h.listening.Load() })
	px.frozen.Store(true)
	time.Sleep(1200 * time.Millisecond) // a check is under way now
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("Run did not end")
	}
}

// BenchmarkLoad reads and compiles the size the platform is planned for: 1,000 users, 200 groups, 100 agents, 500 roles,
// 5,000 bindings, 2,000 tools.
func BenchmarkLoad(b *testing.B) {
	db := testdb.New(b)
	for _, q := range []string{
		`INSERT INTO iam.users (display_name) SELECT 'user' || i FROM generate_series(1, 1000) i`,
		`INSERT INTO iam.groups (name) SELECT 'group' || i FROM generate_series(1, 200) i`,
		`INSERT INTO iam.memberships SELECT g.id, u.id FROM iam.users u CROSS JOIN LATERAL (SELECT id FROM iam.groups WHERE u.id IS NOT NULL ORDER BY random() LIMIT 5) g`,
		`INSERT INTO iam.agents (slug, name) SELECT 'agent' || i, 'Agent' FROM generate_series(1, 100) i`,
		`INSERT INTO policy.projects (slug, name) SELECT 'project' || i, 'Project' FROM generate_series(1, 20) i`,
		`INSERT INTO policy.roles (name, grants) SELECT 'role' || i, jsonb_build_array(
			jsonb_build_object('action', 'tool:call', 'resource', 'tool/api_app' || i % 60 || '_*'),
			jsonb_build_object('action', 'tool:call', 'resource', 'tool/api_*_get' || i, 'where', jsonb_build_object('path', 'team' || i || '/**')),
			jsonb_build_object('action', 'workspace:read', 'resource', 'workspace/w' || i || '/**'),
			jsonb_build_object('action', 'tool:call', 'resource', 'tool/api_app7_x' || i, 'effect', 'deny')) FROM generate_series(1, 497) i`,
		`INSERT INTO policy.bindings (role_id, user_id, group_id, agent_id, project_id)
			SELECT r.id, CASE WHEN n % 5 < 2 THEN u.id END, CASE WHEN n % 5 IN (2, 3) THEN g.id END, CASE WHEN n % 5 = 4 THEN a.id END, CASE WHEN n % 3 > 0 THEN p.id END
			FROM generate_series(1, 5000) n
			CROSS JOIN LATERAL (SELECT id FROM policy.roles OFFSET n * 7 % 500 LIMIT 1) r CROSS JOIN LATERAL (SELECT id FROM iam.users OFFSET n * 13 % 1000 LIMIT 1) u
			CROSS JOIN LATERAL (SELECT id FROM iam.groups OFFSET n % 200 LIMIT 1) g CROSS JOIN LATERAL (SELECT id FROM iam.agents OFFSET n % 100 LIMIT 1) a
			CROSS JOIN LATERAL (SELECT id FROM policy.projects OFFSET n % 20 LIMIT 1) p ON CONFLICT DO NOTHING`,
	} {
		exec(b, db.Pool, q)
	}
	var many []*catalog.Tool
	for i := range 2000 {
		many = append(many, &catalog.Tool{Name: fmt.Sprintf("api_app%d_get%d", i%60, i)})
	}
	o := options(b, db.Pool, "")
	o.Providers = []Provider{tools(many...)}
	h := newHolder(b, o)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := h.load(b.Context(), nil); err != nil {
			b.Fatal(err)
		}
	}
}

type allows struct{ authz.Authorizer }

func (allows) VisibleTools(*core.Principal, time.Time) []string {
	return []string{"files_read", "files_trash", "whoami", "withdrawn"}
}

// What only pages use is no tool that an app could be told of, or counted for.
func TestListed(t *testing.T) {
	c, faults := catalog.New(1, []*catalog.Tool{{Name: "files_read"}, {Name: "files_trash", Hidden: true}, {Name: "whoami"}})
	if len(faults) > 0 {
		t.Fatal(faults)
	}
	if got := (&Snapshot{Policy: allows{}, Catalog: c}).Listed(&core.Principal{}, time.Now()); !slices.Equal(got, []string{"files_read", "whoami"}) {
		t.Error(got)
	}
}
