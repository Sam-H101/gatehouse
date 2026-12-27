// Package testdb gives each test its own PostgreSQL database with the real schema and the real roles.
package testdb

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/store"
)

// DB holds the addresses of one test database, one per role.
type DB struct {
	App, MigrateURL, Retention, Admin string
	Pool                              *pgxpool.Pool // signed in as gatehouse_app
}

var (
	once     sync.Once
	template string
	owner    *pgx.Conn // stays open until the process ends, which is how others see that it lives; the variable keeps it from the collector
	setupErr error
)

// New makes a database for this test and drops it afterwards. The test is skipped when no server is configured:
// run scripts/test-env.sh up first.
func New(t testing.TB) *DB {
	t.Helper()
	admin := os.Getenv("GATEHOUSE_TEST_ADMIN_DB")
	if admin == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("GATEHOUSE_TEST_ADMIN_DB is not set")
		}
		t.Skip("GATEHOUSE_TEST_ADMIN_DB is not set: run scripts/test-env.sh up")
	}
	ctx := context.Background()
	once.Do(func() { template, setupErr = makeTemplate(ctx, admin) })
	if setupErr != nil {
		t.Fatalf("test database template: %v", setupErr)
	}
	name := template + "_" + strings.ToLower(rand.Text())
	run(t, admin, fmt.Sprintf(`CREATE DATABASE %q TEMPLATE %q`, name, template))
	grant(t, admin, name)
	db := &DB{
		App: as(admin, name, "gatehouse_app", "test-app"), MigrateURL: as(admin, name, "gatehouse_migrate", "test-migrate"),
		Retention: as(admin, name, "gatehouse_retention", "test-retention"), Admin: as(admin, name, "", ""),
	}
	// A copy of a database is another one, and no gateway starts with it. This one is nobody's copy.
	run(t, db.Admin, `UPDATE ops.lineage SET system_id = (SELECT n.system_id FROM ops.lineage_now() n)`)
	pool, err := store.Open(ctx, db.App, 16)
	if err != nil {
		t.Fatal(err)
	}
	db.Pool = pool
	t.Cleanup(func() {
		pool.Close()
		run(t, admin, fmt.Sprintf(`DROP DATABASE IF EXISTS %q WITH (FORCE)`, name))
	})
	return db
}

// makeTemplate migrates one database per test process. The tests copy it, which takes a few milliseconds.
func makeTemplate(ctx context.Context, admin string) (string, error) {
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		return "", err
	}
	name := "test_" + strings.ToLower(rand.Text())
	cfg.RuntimeParams["application_name"] = name
	if owner, err = pgx.ConnectConfig(ctx, cfg); err != nil {
		return "", err
	}
	if err := sweep(ctx, owner); err != nil {
		return "", err
	}
	for _, q := range append([]string{fmt.Sprintf(`CREATE DATABASE %q`, name)}, grants(name)...) {
		if _, err := owner.Exec(ctx, q); err != nil {
			return "", err
		}
	}
	if _, err := store.Migrate(ctx, as(admin, name, "gatehouse_migrate", "test-migrate")); err != nil {
		return "", err
	}
	return name, nil
}

// sweep drops what processes that have ended left behind: always their template, because nothing runs after the last test, and
// more if they were killed. A server that collects some hundred databases runs out of shared memory, and then any test can fail.
func sweep(ctx context.Context, conn *pgx.Conn) error {
	var first bool // one process at a time is enough, and the others need not wait for it
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext('testdb sweep'))`).Scan(&first); err != nil || !first {
		return err
	}
	rows, err := conn.Query(ctx, `SELECT d.datname FROM pg_database d WHERE d.datname ~ '^test_[a-z0-9]{26}(_|$)'
		AND NOT EXISTS (SELECT FROM pg_stat_activity a WHERE a.application_name = left(d.datname, 31))`)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range names {
		if _, err := conn.Exec(ctx, fmt.Sprintf(`DROP DATABASE IF EXISTS %q WITH (FORCE)`, name)); err != nil {
			return err
		}
	}
	_, err = conn.Exec(ctx, `SELECT pg_advisory_unlock(hashtext('testdb sweep'))`)
	return err
}

func grants(name string) []string {
	return []string{
		fmt.Sprintf(`REVOKE ALL ON DATABASE %q FROM PUBLIC`, name),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE %q TO gatehouse_migrate, gatehouse_app, gatehouse_retention`, name),
		fmt.Sprintf(`GRANT CREATE ON DATABASE %q TO gatehouse_owner`, name),
	}
}

func grant(t testing.TB, admin, name string) {
	t.Helper()
	for _, q := range grants(name) {
		run(t, admin, q)
	}
}

func run(t testing.TB, addr, q string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func as(admin, db, user, password string) string {
	u, err := url.Parse(admin)
	if err != nil {
		return admin
	}
	u.Path = "/" + db
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}
