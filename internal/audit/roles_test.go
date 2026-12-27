package audit

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// The application role adds to the log and can do nothing else to it. The gateway signs in with this role, so this list is what somebody can
// not do who has taken over a gateway.
func TestApplicationRoleOnlyInserts(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	shut(t, w)
	f.checkpoint(t, f.keeper(t))
	part := "audit.events_" + today().Format("20060102")
	const names = `logged_at, writer_id, seq, event_id, occurred_at, request_id, action, decision, policy_version, status, bytes_in, bytes_out, duration_us, hash_version, hash`
	further := strings.Replace(names, " seq,", " seq + 1000,", 1)
	statements := []string{
		`UPDATE audit.events SET status = 'x'`,
		`DELETE FROM audit.events`,
		`TRUNCATE audit.events`,
		`DELETE FROM ` + part,
		`SELECT 1 FROM ` + part,
		`INSERT INTO ` + part + ` (` + names + `) SELECT ` + further + ` FROM audit.events LIMIT 1`,
		`TRUNCATE ` + part,
		`MERGE INTO audit.events e USING (SELECT 1) s ON true WHEN MATCHED THEN DELETE`,
		`SELECT 1 FROM audit.events FOR UPDATE`,
		`LOCK TABLE audit.events IN SHARE MODE`,
		`INSERT INTO audit.events (` + names + `, db_time) SELECT ` + further + `, now() - interval '1 day' FROM audit.events LIMIT 1`,
		`INSERT INTO audit.events (` + names + `) SELECT ` + names + ` FROM audit.events LIMIT 1 ON CONFLICT (writer_id, seq, logged_at) DO UPDATE SET status = 'x'`,
		`UPDATE audit.writers SET genesis = genesis`,
		`INSERT INTO audit.writers (replica, boot_id, lane, genesis, started_at) VALUES ('x', gen_random_uuid(), 0, sha256('x'), now() - interval '9 days')`,
		`DELETE FROM audit.checkpoints`,
		`INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature, db_time) VALUES (1, '', '', '', now() - interval '9 days')`,
		`UPDATE audit.seals SET body = ''`,
		`DELETE FROM audit.dropped`,
		`INSERT INTO audit.dropped (day, dropped_by) VALUES ('2020-01-01', 'x')`,
		`INSERT INTO audit.exports (day, seal_no, location, sha256) VALUES (current_date, 1, 'x', sha256('x'))`,
		`UPDATE audit.settings SET min_retention = '1 day'`,
		`DELETE FROM audit.cursors`,
		`INSERT INTO audit.copies (checkpoint_no, stored_at) VALUES (1, now())`,
		`SELECT audit.copied(1, now())`,
		`DELETE FROM ops.lineage`,
		`UPDATE audit.streams SET since = now() + interval '1 day'`,
		`UPDATE audit.streams SET leased_until = '-infinity'`,
		`INSERT INTO audit.streams (name, holder, leased_until) VALUES ('x', gen_random_uuid(), now())`,
		`UPDATE audit.cursors SET finished = true`,
		`UPDATE audit.cursors SET seq = seq + 1`,
		`INSERT INTO audit.cursors (stream, writer_id, seq, finished) VALUES ('x', 1, 1, true)`,
		`ALTER TABLE audit.events DETACH PARTITION ` + part,
		`DROP TABLE ` + part,
		`DROP TABLE audit.events`,
		`ALTER TABLE audit.events ADD COLUMN x int`,
		`ALTER TABLE audit.events OWNER TO gatehouse_app`,
		`CREATE TRIGGER x BEFORE INSERT ON audit.events FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger()`,
		`CREATE RULE x AS ON INSERT TO audit.events DO INSTEAD NOTHING`,
		`CREATE TABLE audit.x (i int)`,
		`CREATE TABLE public.x (i int)`,
		`CREATE TEMP TABLE events (i int)`,
		`CREATE SCHEMA x`,
		`CREATE TABLE x (i int) INHERITS (audit.events)`,
		`REINDEX TABLE audit.events`,
		`CLUSTER audit.events USING events_pkey`,
		`SET ROLE gatehouse_owner`,
		`SET ROLE gatehouse_retention`,
		`SET SESSION AUTHORIZATION admin`,
		`SET session_replication_role = replica`,
		`ALTER SYSTEM SET fsync = off`,
		`SELECT audit.drop_day(current_date - 40)`,
		`SELECT audit.close_day(current_date - 1)`,
		`SELECT audit.ensure_partitions(current_date - 30, 5)`,
	}
	for _, q := range statements {
		run := func() error { _, err := f.Pool.Exec(t.Context(), q); return err }
		if !strings.HasPrefix(q, "ALTER SYSTEM") {
			run = func() error {
				tx, err := f.Pool.Begin(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(t.Context())
				_, err = tx.Exec(t.Context(), q)
				return err
			}
		}
		// It has to be the missing right that stops it, and not some mistake in the statement.
		var pe *pgconn.PgError
		if err := run(); !errors.As(err, &pe) || pe.Code != "42501" && !strings.Contains(q, "ensure_partitions") {
			t.Errorf("%s: %v", q, err)
		}
	}
	// These two only warn when the right is missing, so look at the effect.
	f.Pool.Exec(t.Context(), `VACUUM FULL audit.events`)
	f.Pool.Exec(t.Context(), `GRANT DELETE ON audit.events TO gatehouse_app`)
	for _, right := range []string{"UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"} {
		if one[bool](t, f.Pool, `SELECT has_table_privilege('audit.events', $1)`, right) {
			t.Errorf("the application role has %s", right)
		}
	}
	r := f.day(t, today())
	noFindings(t, r)
	if r.Rows != 3 {
		t.Errorf("%d events", r.Rows)
	}
}

// The retention role can close and drop, in this order and not too early. It cannot change what is logged.
func TestRetentionRoleIsLimited(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	old := today().AddDate(0, 0, -40)
	f.oldDay(t, old)
	ret := f.as(t, f.Retention)
	for _, q := range []string{
		`INSERT INTO audit.writers (replica, boot_id, lane, genesis) VALUES ('x', gen_random_uuid(), 0, sha256('x'))`,
		`DELETE FROM audit.events`, `UPDATE audit.events SET status = 'x'`, `DROP TABLE audit.events_` + old.Format("20060102"),
		`INSERT INTO audit.seals (day, body, key_id, signature) VALUES (current_date, '{}', 'k1', 'x')`, `DELETE FROM audit.checkpoints`,
		`UPDATE audit.settings SET min_retention = '1 day'`, `INSERT INTO audit.dropped (day, dropped_by) VALUES ('2020-01-01', 'x')`,
		`SELECT audit.close_day(current_date)`, `INSERT INTO audit.copies (checkpoint_no, stored_at) VALUES (1, now())`, `UPDATE audit.copies SET stored_at = now()`,
		`SELECT audit.skip_chains(5)`, `SELECT * FROM ops.lineage`, `SELECT * FROM ops.keys`, `SELECT * FROM iam.users`, `SET ROLE gatehouse_owner`,
	} {
		if _, err := ret.Exec(t.Context(), q); err == nil {
			t.Errorf("allowed: %s", q)
		}
	}
	drop := func(want string) {
		t.Helper()
		if _, err := ret.Exec(t.Context(), `SELECT audit.drop_day($1)`, old); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	drop("is not closed")
	exec(t, ret, `SELECT audit.close_day($1)`, old)
	drop("not sealed and exported")
	if _, err := ret.Exec(t.Context(), `INSERT INTO audit.exports (day, seal_no, location, sha256) VALUES ($1, 1, 'x', sha256('x'))`, old); err == nil {
		t.Error("an export without a seal was confirmed")
	}
	exec(t, f.admin, `UPDATE audit.settings SET min_retention = '60 days'`)
	drop("minimum retention")
	if _, err := f.Pool.Exec(t.Context(), forged(`$3::timestamptz, writer_id, 100`), f.onlyChain(t), 1, old.Add(time.Hour)); err == nil {
		t.Error("an event was added to a closed day")
	}
}
