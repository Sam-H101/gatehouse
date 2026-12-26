package store_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/testutil/testdb"
)

type state struct{ version, feed int64 }

func read(t *testing.T, db *testdb.DB) (s state) {
	t.Helper()
	if err := db.Pool.QueryRow(t.Context(), "SELECT version, feed_seq FROM ops.state").Scan(&s.version, &s.feed); err != nil {
		t.Fatal(err)
	}
	return s
}

func exec(t *testing.T, db *testdb.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Pool.Exec(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

const (
	user  = "00000000-0000-7000-8000-000000000001"
	agent = "00000000-0000-7000-8000-000000000002"
	group = "00000000-0000-7000-8000-000000000003"
	token = "00000000-0000-7000-8000-000000000004"
	other = "00000000-0000-7000-8000-000000000005"
)

func seed(t *testing.T, db *testdb.DB) {
	t.Helper()
	exec(t, db, "INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice')", user)
	exec(t, db, "INSERT INTO iam.agents (id, slug, name) VALUES ($1, 'helper', 'Helper')", agent)
	exec(t, db, "INSERT INTO iam.groups (id, name) VALUES ($1, 'engineering')", group)
}

// A change of policy data must reach the replicas, and a statement without any effect must not.
func TestVersionCountsRealChangesOnly(t *testing.T) {
	db := testdb.New(t)
	before := read(t, db)
	seed(t, db)
	if got := read(t, db); got.version != before.version+3 || got.feed != before.feed {
		t.Fatalf("after three changes: %+v, before %+v", got, before)
	}
	member := "INSERT INTO iam.memberships VALUES ($1, $2) ON CONFLICT DO NOTHING"
	exec(t, db, member, group, user)
	mid := read(t, db)
	exec(t, db, member, group, user)
	exec(t, db, "UPDATE iam.users SET status = 'disabled' WHERE false")
	exec(t, db, "DELETE FROM policy.bindings")
	if got := read(t, db); got != mid {
		t.Fatalf("statements without effect moved the version: %+v to %+v", mid, got)
	}
	exec(t, db, "DELETE FROM iam.memberships")
	if got := read(t, db); got.version != mid.version+1 {
		t.Fatalf("delete: %+v to %+v", mid, got)
	}
}

func TestCredentialFeed(t *testing.T) {
	db := testdb.New(t)
	seed(t, db)
	before := read(t, db)
	exec(t, db, `INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, scopes, expires_at)
		VALUES ($1, 'ci', sha256('x'), 'abcd', $2, '{mcp}', now() + interval '1 day')`, token, agent)
	exec(t, db, "UPDATE iam.api_tokens SET revoked_at = now() WHERE id = $1", token)
	exec(t, db, "INSERT INTO oauth.grants (id, client_id, user_id) VALUES ('g1', 'c', $1), ('g2', 'c', $1)", user)
	exec(t, db, "UPDATE oauth.grants SET used_at = now()")                        // not news
	exec(t, db, "UPDATE oauth.grants SET revoked_at = now() WHERE id = 'g1'")     // news
	exec(t, db, "UPDATE oauth.grants SET revoked_at = now() WHERE client_id='c'") // g2 is news, g1 was revoked before
	if got := read(t, db); got.version != before.version || got.feed != before.feed+4 {
		t.Fatalf("%+v to %+v", before, got)
	}
	rows, _ := db.Pool.Query(t.Context(), "SELECT kind || ' ' || ref FROM ops.feed ORDER BY seq")
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if want := "api_token " + token + ",api_token " + token + ",grant g1,grant g2"; err != nil || strings.Join(got, ",") != want {
		t.Fatalf("feed %v, %v", got, err)
	}
}

func TestPublishedVersionNeverChanges(t *testing.T) {
	db := testdb.New(t)
	exec(t, db, "INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'p', 'P')", group)
	exec(t, db, "INSERT INTO code.collections (id, project_id, slug, name) VALUES ($1, $1, 'ops', 'Ops')", group)
	exec(t, db, "INSERT INTO code.items (id, collection_id, slug, kind) VALUES ($1, $1, 'greet', 'tool')", group)
	exec(t, db, `INSERT INTO code.versions (id, item_id, collection_id, number, name, code, manifest, content_hash)
		VALUES ($1, $1, $1, 1, 'greet', 'a', '{}', sha256('a'))`, group)
	before := read(t, db)
	exec(t, db, "UPDATE code.versions SET code = 'b'")
	if got := read(t, db); got != before {
		t.Fatal("saving a draft must not make every replica load a new snapshot")
	}
	exec(t, db, "UPDATE code.collections SET require_review = false")
	before = read(t, db)
	refused(t, db, "a draft is published", "UPDATE code.versions SET status = 'published'"+signed)
	exec(t, db, "UPDATE code.versions SET status = 'review'")
	refused(t, db, "published without a signature", "UPDATE code.versions SET status = 'published'")
	if got := read(t, db); got.version != before.version {
		t.Fatal("a review must not make every replica load a new snapshot")
	}
	exec(t, db, "UPDATE code.versions SET status = 'published', current = true"+signed)
	if got := read(t, db); got.version != before.version+1 {
		t.Fatalf("publishing: %+v to %+v", before, got)
	}
	for _, q := range []string{
		"code = 'c'", `manifest = '{"description": "other"}'`, "content_hash = sha256('c')", "number = 2", "signature = NULL",
		"status = 'draft'", "status = 'review'", "status = 'rejected'",
	} {
		refused(t, db, "a published version is changed", "UPDATE code.versions SET "+q)
	}
	exec(t, db, "UPDATE code.versions SET status = 'deprecated'")
	exec(t, db, "UPDATE code.versions SET status = 'published'")
	refused(t, db, "a revoked version that callers get", "UPDATE code.versions SET status = 'revoked'")
	exec(t, db, "UPDATE code.versions SET status = 'revoked', current = false")
	for _, status := range []string{"draft", "review", "published", "deprecated", "rejected"} {
		refused(t, db, "a revoked version comes back", "UPDATE code.versions SET status = $1", status)
	}
}

const signed = `, signature = '\x01', signing_key = 'k'`

func refused(t *testing.T, db *testdb.DB, what, query string, args ...any) {
	t.Helper()
	_, err := db.Pool.Exec(t.Context(), query, args...)
	var refusal *pgconn.PgError
	if !errors.As(err, &refusal) || refusal.Code != "23001" && refusal.Code != "23514" && refusal.Code != "42501" { // a trigger, a check, a missing right
		t.Errorf("%s: %s: %v", what, query, err)
	}
}

// The review is a rule of the service. The database keeps the heart of it as well: nobody approves what they have written, an approval counts for the
// content that was looked at and nothing else, and nobody writes history anew.
func TestDatabaseKeepsTheReview(t *testing.T) {
	db := testdb.New(t)
	exec(t, db, "INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'p', 'P')", group)
	exec(t, db, "INSERT INTO iam.users (id, display_name) VALUES ($1, 'Anna'), ($2, 'Rita')", user, other)
	exec(t, db, "INSERT INTO code.collections (id, project_id, slug, name) VALUES ($1, $1, 'ops', 'Ops')", group)
	exec(t, db, "INSERT INTO code.items (id, collection_id, slug, kind) VALUES ($1, $1, 'greet', 'tool')", group)
	add := "INSERT INTO code.versions (id, item_id, collection_id, number, name, code, manifest, content_hash, status) VALUES ($1, $1, $1, 1, 'greet', 'a', '{}', sha256('a'), $2)"
	refused(t, db, "a version that was never a draft", add, group, "review")
	exec(t, db, add, group, "draft")
	const (
		author  = "INSERT INTO code.authors (version_id, user_id) SELECT id, $1::uuid FROM code.versions"
		approve = "INSERT INTO code.history (version_id, step, user_id, content_hash) SELECT id, 'approve', $1::uuid, content_hash FROM code.versions"
		stale   = "INSERT INTO code.history (version_id, step, user_id, content_hash) SELECT id, 'approve', $1::uuid, sha256('x') FROM code.versions"
		publish = "UPDATE code.versions SET status = 'published'" + signed
	)
	exec(t, db, author, user)

	refused(t, db, "a draft is approved", approve, other)
	exec(t, db, "UPDATE code.versions SET status = 'review'")
	refused(t, db, "nobody has approved it", publish)
	refused(t, db, "an author approves", approve, user)
	refused(t, db, "nobody approves", approve, nil)
	refused(t, db, "an approval of another content", stale, other)
	exec(t, db, approve, other)

	exec(t, db, "UPDATE code.versions SET status = 'draft'")
	exec(t, db, "UPDATE code.versions SET code = 'b', content_hash = sha256('b')")
	exec(t, db, "UPDATE code.versions SET status = 'review'")
	refused(t, db, "the approval is of what it was before", publish)

	exec(t, db, approve, other)
	exec(t, db, author, other)
	refused(t, db, "the one who approved it has written in it since", publish)

	for _, q := range []string{"UPDATE code.history SET user_id = NULL", "DELETE FROM code.history", "DELETE FROM code.authors", "UPDATE code.authors SET since = now()"} {
		refused(t, db, "the past is changed", q)
	}
	exec(t, db, "UPDATE code.collections SET require_review = false")
	exec(t, db, publish)
}

func TestReservedAndInvalidSlugs(t *testing.T) {
	db := testdb.New(t)
	exec(t, db, "INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'p', 'P')", group)
	for _, slug := range []string{"api", "files", "repo", "tool", "code", "Ops", "a b", "", "a-b"} {
		if _, err := db.Pool.Exec(t.Context(), "INSERT INTO code.collections (project_id, slug, name) VALUES ($1, $2, 'x')", group, slug); err == nil {
			t.Errorf("collection slug %q was accepted", slug)
		}
	}
}

func TestMigrateTwice(t *testing.T) {
	db := testdb.New(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if n, err := store.Migrate(ctx, db.MigrateURL); n != 0 || err != nil {
		t.Fatalf("second run applied %d, %v", n, err)
	}
	if _, err := store.Migrate(ctx, db.App); err == nil {
		t.Fatal("the application role could migrate")
	}
}

// The application role must not be able to touch the schema, the audit log or the migration records.
func TestApplicationRoleIsLimited(t *testing.T) {
	db := testdb.New(t)
	for _, q := range []string{
		"CREATE TABLE ops.x (a int)", "CREATE TABLE public.x (a int)", "CREATE TEMP TABLE x (a int)", "CREATE SCHEMA x",
		"UPDATE ops.state SET version = 1", "INSERT INTO ops.feed VALUES (1, gen_random_uuid(), 'grant', 'x')",
		"SELECT ops.feed_add('grant', '{x}')", "SET ROLE gatehouse_owner", "UPDATE migrations.applied SET name = 'x'",
		"DELETE FROM audit.events", "UPDATE audit.events SET action = 'x'", "TRUNCATE audit.events", "SELECT audit.drop_day('2020-01-01')",
		"ALTER TABLE iam.users DISABLE TRIGGER ALL", "SET session_replication_role = replica",
	} {
		if _, err := db.Pool.Exec(t.Context(), q); err == nil {
			t.Errorf("allowed: %s", q)
		}
	}
}

// The gateway asks at its start, signed in as the application role.
func TestCheck(t *testing.T) {
	db := testdb.New(t)
	if err := store.Check(t.Context(), db.Pool); err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(t.Context(), db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	change := func(q string) {
		t.Helper()
		if _, err := admin.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	change("INSERT INTO migrations.applied (version, name, sha256) VALUES (9999, 'later', 'x')")
	if err := store.Check(t.Context(), db.Pool); err != nil {
		t.Errorf("a newer schema was refused: %v", err)
	}
	change("UPDATE migrations.applied SET sha256 = 'x' WHERE version = 1")
	if err := store.Check(t.Context(), db.Pool); err == nil || errors.Is(err, store.ErrBehind) {
		t.Errorf("a changed migration: %v", err)
	}
	for _, q := range []string{
		"DELETE FROM migrations.applied WHERE version = 1", "REVOKE SELECT ON migrations.applied FROM gatehouse_app",
		"DROP TABLE migrations.applied", "DROP SCHEMA migrations",
	} {
		change(q)
		if err := store.Check(t.Context(), db.Pool); !errors.Is(err, store.ErrBehind) {
			t.Errorf("%s: %v", q, err)
		}
	}
}

// PostgreSQL compiles statements that it takes for expensive, and that costs more than they do: the count of the usage took seconds of
// processor time every ten seconds.
func TestNothingIsCompiled(t *testing.T) {
	db := testdb.New(t)
	pool, err := store.Open(t.Context(), db.App, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var jit string
	if err := pool.QueryRow(t.Context(), "SHOW jit").Scan(&jit); err != nil || jit != "off" {
		t.Errorf("jit is %q, %v", jit, err)
	}
}

// 0014 on a database in use: a consent counts for the agent that the client had when the person agreed, or for none. And what the sessions tell
// about the last sign-in is kept.
func TestStandingOfOlderConsents(t *testing.T) {
	db := testdb.New(t)
	seed(t, db)
	admin, err := pgx.Connect(t.Context(), db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	run := func(q string) {
		t.Helper()
		if _, err := admin.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	run(`ALTER TABLE oauth.consents DROP COLUMN agent_id; DROP TABLE iam.last_sign_ins; DROP TABLE iam.left_out`)
	client := "INSERT INTO oauth.clients (issuer, client_id, kind, name, agent_id, created_at) VALUES ($1, $2, 'metadata', 'C', $3, now() - $4::text::interval)"
	exec(t, db, client, "", "stays", agent, "3 days")
	exec(t, db, client, "", "came-back", agent, "1 hour")                         // it was deleted after the person had agreed
	exec(t, db, client, "https://login.example.com", "another", agent, "30 days") // of another server: no consent is about it
	for _, id := range []string{"stays", "came-back", "another", "gone"} {
		exec(t, db, "INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash, granted_at) VALUES ($1, $2, 'r', '{mcp}', '', now() - interval '1 day')", user, id)
	}
	session := `INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, created_at, expires_at) VALUES (sha256($1::text::bytea), $2, 'i', 's', $3, now() + interval '1 hour')`
	latest := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	exec(t, db, session, "one", user, latest.Add(-time.Hour))
	exec(t, db, session, "two", user, latest)
	text, err := fs.ReadFile(store.Migrations(), "0014_standing.sql")
	if err != nil {
		t.Fatal(err)
	}
	run(string(text))
	var consents string
	var at time.Time
	if err := db.Pool.QueryRow(t.Context(), `SELECT (SELECT string_agg(client_id || '=' || agent_id, ',') FROM oauth.consents), (SELECT at FROM iam.last_sign_ins WHERE user_id = $1)`, user).
		Scan(&consents, &at); err != nil {
		t.Fatal(err)
	}
	if consents != "stays="+agent || !at.Equal(latest) {
		t.Errorf("consents: %s; last sign-in: %s, want %s", consents, at, latest)
	}
	exec(t, db, "DELETE FROM iam.agents WHERE id = $1", agent)
	if err := db.Pool.QueryRow(t.Context(), `SELECT count(*)::text FROM oauth.consents`).Scan(&consents); err != nil || consents != "0" {
		t.Errorf("%s consents outlived the agent, %v", consents, err)
	}
}

// 0009 on a database in use: it marks what the configuration made, and nothing that a person did.
func TestOriginOfOlderBindings(t *testing.T) {
	db := testdb.New(t)
	seed(t, db)
	admin, err := pgx.Connect(t.Context(), db.Admin)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	run := func(q string) {
		t.Helper()
		if _, err := admin.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	run(`ALTER TABLE oauth.clients DROP COLUMN issuer, ADD CONSTRAINT clients_client_id_key UNIQUE (client_id);
		ALTER TABLE policy.bindings DROP COLUMN configured, ADD CONSTRAINT bindings_role_id_project_id_user_id_group_id_agent_id_key
			UNIQUE NULLS NOT DISTINCT (role_id, project_id, user_id, group_id, agent_id)`)
	const role = "INSERT INTO policy.bindings (role_id, user_id, group_id, agent_id, created_by) SELECT id, $1, $2, $3, $4 FROM policy.roles WHERE built_in AND name = $5"
	exec(t, db, role, user, nil, nil, nil, "administrator")
	exec(t, db, role, nil, group, nil, user, "administrator") // by a person
	exec(t, db, role, nil, nil, agent, nil, "administrator")
	exec(t, db, role, user, nil, nil, nil, "member")
	exec(t, db, "INSERT INTO oauth.clients (client_id, kind, name, agent_id) VALUES ('c', 'registered', 'C', $1)", agent)
	text, err := fs.ReadFile(store.Migrations(), "0009_origin.sql")
	if err != nil {
		t.Fatal(err)
	}
	run(string(text))
	var marked, clients string
	if err := admin.QueryRow(t.Context(), `SELECT (SELECT string_agg(r.name || ' ' || coalesce(b.user_id::text, 'nobody'), ',') FROM policy.bindings b
		JOIN policy.roles r ON r.id = b.role_id WHERE b.configured), (SELECT string_agg(client_id || '=' || issuer, ',') FROM oauth.clients)`).Scan(&marked, &clients); err != nil {
		t.Fatal(err)
	}
	if marked != "administrator "+user || clients != "c=" {
		t.Errorf("marked: %s; clients: %s", marked, clients)
	}
}

// Roles can name an action that is gone. The migration takes it out and leaves everything else as it was, in its order.
func TestActionThatIsGone(t *testing.T) {
	db := testdb.New(t)
	exec(t, db, `INSERT INTO policy.roles (name, grants) VALUES
		('mixed', '[{"action": "tool:call", "resource": "tool/a"}, {"action": "workspace:write", "resource": "workspace/**"}, {"action": "repo:read", "resource": "repo/**"}]'),
		('only',  '[{"effect": "deny", "action": "workspace:write", "resource": "workspace/**"}]'),
		('other', '[{"action": "workspace:read", "resource": "workspace/**"}]')`)
	text, err := fs.ReadFile(store.Migrations(), "0020_resources.sql")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(text), "UPDATE policy.roles")
	if i < 0 {
		t.Fatal("0020 does not change roles")
	}
	exec(t, db, string(text[i:]))
	var got string
	if err := db.Pool.QueryRow(t.Context(), `SELECT string_agg(name || ' ' || (SELECT coalesce(string_agg(g ->> 'action', ','), 'nothing') FROM jsonb_array_elements(grants) AS g), '; ' ORDER BY name)
		FROM policy.roles WHERE NOT built_in`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "mixed tool:call,repo:read; only nothing; other workspace:read"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// What a model reads about an operation is text of somebody else until a person has looked at it.
func TestNewOperationIsNoTool(t *testing.T) {
	db := testdb.New(t)
	exec(t, db, `INSERT INTO policy.projects (slug, name) VALUES ('shop', 'Shop')`)
	exec(t, db, `INSERT INTO tools.connectors (project_id, slug, name, base_url) SELECT id, 'crm', 'CRM', 'https://crm.example.com' FROM policy.projects WHERE slug = 'shop'`)
	var on bool
	if err := db.Pool.QueryRow(t.Context(), `INSERT INTO tools.operations (connector_id, slug, description, method, path, input_schema, params, mutates)
		SELECT id, 'find', 'Finds.', 'GET', '/customers', '{}', '{}', false FROM tools.connectors RETURNING enabled`).Scan(&on); err != nil {
		t.Fatal(err)
	}
	if on {
		t.Error("an operation is a tool before anybody has said so")
	}
}
