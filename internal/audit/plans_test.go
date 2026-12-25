package audit

import (
	"context"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/store"
)

// Whoever reads chain by chain must find each one by the primary key. By the index of the time, or with none, each look at a chain would read
// a whole day of the log.
func TestChainsAreReadByTheirKey(t *testing.T) {
	f := setup(t)
	yesterday, before := today().AddDate(0, 0, -1), today().AddDate(0, 0, -5)
	const each = 3000
	for replica, day := range map[string]time.Time{"old": before, "new": yesterday} {
		f.oldDay(t, day)
		exec(t, f.admin, `INSERT INTO audit.writers (boot_id, lane, genesis, replica, started_at)
			SELECT gen_random_uuid(), 0, decode(repeat('00', 32), 'hex'), $1, $2::timestamptz + n * interval '1 hour' FROM generate_series(1, 6) n`, replica, day)
	}
	exec(t, f.admin, `INSERT INTO audit.events (logged_at, writer_id, seq, event_id, occurred_at, request_id, action, decision, policy_version, status, bytes_in, bytes_out, duration_us, hash_version, hash)
		SELECT w.started_at + n * interval '1 ms', w.writer_id, n, gen_random_uuid(), now(), gen_random_uuid(), 'x', 'allow', 1, 'ok', 1, 1, 1, 1, w.genesis FROM audit.writers w, generate_series(1, $1) n`, each)
	exec(t, f.admin, `ANALYZE audit.events`)
	exec(t, f.admin, `INSERT INTO audit.streams (name, since, holder, leased_until) VALUES ('stdout', $1, gen_random_uuid(), '-infinity')`, before)
	// A connection chooses this plan by itself after some calls, when it looks cheaper.
	exec(t, f.admin, `DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET plan_cache_mode = force_generic_plan', current_database()); END $$`)

	reads := func(what string, most int64, do func(*pgxpool.Pool) error) {
		t.Helper()
		const sum = `SELECT coalesce(sum(CASE WHEN indexrelname LIKE '%_pkey' THEN 0 ELSE idx_tup_read END), 0)::bigint + (SELECT coalesce(sum(seq_tup_read), 0) FROM pg_stat_user_tables WHERE relname LIKE 'events_2%')::bigint
			FROM pg_stat_user_indexes WHERE relname LIKE 'events_2%'`
		exec(t, f.admin, `SELECT pg_stat_reset()`)
		pool := f.as(t, f.App)
		if err := do(pool); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		pool.Close() // which hands in what it has counted
		var n int64
		for range 20 {
			if n = one[int64](t, f.admin, sum); n > most {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n > most {
			t.Errorf("%s reads %d rows without the primary key, of %d", what, n, 12*each)
		}
	}
	streamer := func(pool *pgxpool.Pool) *Streamer {
		s, err := NewStreamer(pool, f.keys, StreamOptions{To: "stdout", Stdout: io.Discard, Batch: 500, Metrics: f.m, Log: testLog(t)})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	reads("the age of the stream", 0, func(p *pgxpool.Pool) error { _, err := streamer(p).Behind(t.Context()); return err })
	reads("a turn of the stream", 0, func(p *pgxpool.Pool) error { _, err := streamer(p).turn(t.Context()); return err })
	reads("the end of old chains", 0, func(p *pgxpool.Pool) error {
		s := streamer(p)
		if _, err := s.turn(t.Context()); err != nil {
			return err
		}
		_, err := p.Exec(t.Context(), `SELECT audit.move_cursors('stdout', (SELECT holder FROM audit.streams), ARRAY[w.writer_id], ARRAY[$1::bigint], ARRAY[replica = 'old']) FROM audit.writers w`, each)
		return err
	})
	var cursor string
	reads("the first look", 200, func(p *pgxpool.Pool) error { // the newest page comes by the time
		page, err := (&Reader{DB: p}).Follow(t.Context(), Filter{}, "", 50)
		if err == nil {
			cursor = page.Next
		}
		return err
	})
	m, err := parseMarks(cursor)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.chains {
		m.chains[i].seq -= 2000
	}
	reads("a look at what is new", 0, func(p *pgxpool.Pool) error {
		page, err := (&Reader{DB: p}).Follow(context.Background(), Filter{}, m.String(), 50)
		if err == nil && len(page.Events) != 50 {
			t.Errorf("%d events", len(page.Events))
		}
		return err
	})
}

// The migration that adds the index for projects must not block writers of a log in use: it leaves out the days that have events. The days
// that come later have the index.
func TestProjectIndexOnALogInUse(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	indexed := func() (days []time.Time) {
		t.Helper()
		for d := today(); one[bool](t, f.admin, `SELECT to_regclass($1) IS NOT NULL`, "audit.events_"+d.Format("20060102")); d = d.AddDate(0, 0, 1) {
			if one[bool](t, f.admin, `SELECT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE i.indrelid = $1::regclass AND i.indisvalid
				AND pg_get_indexdef(i.indexrelid) LIKE '%(project_id, logged_at DESC) WHERE (project_id IS NOT NULL)')`, "audit.events_"+d.Format("20060102")) {
				days = append(days, d)
			}
		}
		return days
	}
	if n := len(indexed()); n != partitionsAhead+1 {
		t.Fatalf("%d days of a new installation have the index", n)
	}
	all, err := fs.ReadFile(store.Migrations(), "0011_ops.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, step, _ := strings.Cut(string(all), "CREATE INDEX events_project ")
	step, _, _ = strings.Cut(step, "\n\n")
	exec(t, f.admin, `DROP INDEX audit.events_project`)
	last := today().AddDate(0, 0, partitionsAhead)
	exec(t, f.admin, `DROP TABLE audit.events_`+last.Format("20060102"))
	tx, err := f.admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	exec(t, tx, `SET LOCAL ROLE gatehouse_owner`)
	exec(t, tx, `CREATE INDEX events_project `+step)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if days := indexed(); len(days) != partitionsAhead-1 || days[0].Equal(today()) {
		t.Errorf("the index is on %v", days)
	}
	if err := f.keeper(t).partitions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if days := indexed(); len(days) != partitionsAhead || !days[len(days)-1].Equal(last) {
		t.Errorf("a new day has no index: %v", days)
	}
	fill(t, w, 3) // and the log goes on
}
