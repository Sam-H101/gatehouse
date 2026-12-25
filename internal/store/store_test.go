package store_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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
	exec(t, db, "UPDATE code.versions SET status = 'published', current = true")
	if got := read(t, db); got.version != before.version+1 {
		t.Fatalf("publishing: %+v to %+v", before, got)
	}
	for _, q := range []string{"code = 'c'", `manifest = '{"description": "other"}'`, "content_hash = sha256('c')", "number = 2"} {
		if _, err := db.Pool.Exec(t.Context(), "UPDATE code.versions SET "+q); err == nil {
			t.Errorf("a published version was changed: %s", q)
		}
	}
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
