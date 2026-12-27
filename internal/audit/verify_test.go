package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
)

// What the owner of the database can do to the events of a day. Every change is found by the hashes alone, or by the
// signed heads when the end is missing.
func TestTamperingWithEvents(t *testing.T) {
	const copied = `INSERT INTO audit.events SELECT logged_at, writer_id, $2::bigint, gen_random_uuid(), occurred_at, request_id, trace_id, project_id, person_id, agent_id,
		token_id, source_ip, action, tool, resource, decision, reason, policy_version, status, bytes_in, bytes_out, duration_us, detail, hash_version, hash, db_time
		FROM audit.events WHERE writer_id = $1 AND seq = 60`
	for _, c := range []struct {
		name, sql string
		args      []any
		want      string // "" : nothing is found
	}{
		{"nothing", `SELECT $1::bigint`, nil, ""},
		{"changed value", `UPDATE audit.events SET decision = 'deny' WHERE writer_id = $1 AND seq = 60`, nil, "hash"},
		{"changed spaces in JSON", `UPDATE audit.events SET detail = (detail::jsonb)::json WHERE writer_id = $1 AND seq = 60`, nil, "hash"},
		{"NULL to empty", `UPDATE audit.events SET reason = '' WHERE writer_id = $1 AND seq = 60`, nil, "hash"},
		{"changed hash", `UPDATE audit.events SET hash = sha256('x') WHERE writer_id = $1 AND seq = 60`, nil, "hash"},
		{"another version", `UPDATE audit.events SET hash_version = 2 WHERE writer_id = $1 AND seq = 60`, nil, "version"},
		{"deleted event", `DELETE FROM audit.events WHERE writer_id = $1 AND seq = 60`, nil, "jump"},
		{"deleted beginning", `DELETE FROM audit.events WHERE writer_id = $1 AND seq < 10`, nil, "jump"},
		{"deleted end", `DELETE FROM audit.events WHERE writer_id = $1 AND seq > 90`, nil, "a checkpoint signed"},
		{"deleted chain", `DELETE FROM audit.events WHERE writer_id = $1`, nil, "a checkpoint signed"},
		{"deleted chain with its registration", `WITH x AS (DELETE FROM audit.writers WHERE writer_id = $1) DELETE FROM audit.events WHERE writer_id = $1`, nil, "a checkpoint signed"},
		{"event added at the end", copied, []any{101}, "hash"},
		{"event added far behind the end", copied, []any{5000}, "jump"},
		{"event added at the beginning of time", `UPDATE audit.events SET logged_at = date_trunc('day', now(), 'UTC') WHERE writer_id = $1 AND seq = 60`, nil, "backwards"},
		{"second event with the same number", strings.Replace(copied, "SELECT logged_at,", "SELECT logged_at + interval '1 microsecond',", 1), []any{60}, "jump"},
		{"exchanged events", `UPDATE audit.events SET seq = 1000 WHERE writer_id = $1 AND seq = 60;
			UPDATE audit.events SET seq = 60 WHERE writer_id = $1 AND seq = 61;
			UPDATE audit.events SET seq = 61 WHERE writer_id = $1 AND seq = 1000`, nil, "hash"},
		{"event moved to a chain that nobody opened", `UPDATE audit.events SET writer_id = 999 WHERE writer_id = $1 AND seq = 100`, nil, "not opened"},
		{"changed registration", `UPDATE audit.writers SET genesis = sha256('x') WHERE writer_id = $1`, nil, "not opened"},
		{"event with an endless time", `UPDATE audit.events SET occurred_at = 'infinity' WHERE writer_id = $1 AND seq = 60`, nil, "hash"},
		{"event with a network as its source", `UPDATE audit.events SET source_ip = '198.51.100.0/24' WHERE writer_id = $1 AND seq = 60`, nil, "hash"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			w := f.writer(t, f.Pool, Options{})
			fill(t, w, 100)
			shut(t, w)
			f.checkpoint(t, f.keeper(t))
			chain := f.onlyChain(t)
			for _, sql := range strings.Split(c.sql, ";") {
				exec(t, f.admin, sql, append([]any{chain}, c.args...)...)
			}
			r := f.day(t, today())
			if c.want == "" {
				noFindings(t, r)
				return
			}
			if !slices.ContainsFunc(r.Findings, func(x Finding) bool { return strings.Contains(x.What, c.want) }) {
				t.Errorf("want a finding with %q, got %v", c.want, r.Findings)
			}
			// The page of the log must still open.
			if _, err := (&Reader{DB: f.Pool}).List(t.Context(), Filter{}, "", 500); err != nil {
				t.Error(err)
			}
		})
	}
}

// rewrite changes an event and calculates all hashes again, which needs no key.
func rewrite(t *testing.T, f *fixture, chain int64) {
	t.Helper()
	exec(t, f.admin, `UPDATE audit.events SET decision = 'deny' WHERE writer_id = $1 AND seq = 40`, chain)
	starts, err := chainStarts(t.Context(), db.New(f.admin))
	if err != nil {
		t.Fatal(err)
	}
	before := starts[chain].genesis
	b := &pgx.Batch{}
	for _, r := range f.records(t, chain) {
		before, _ = r.chainHash(nil, before)
		b.Queue(`UPDATE audit.events SET hash = $3 WHERE writer_id = $1 AND seq = $2`, chain, r.seq, before[:])
	}
	if err := f.admin.SendBatch(t.Context(), b).Close(); err != nil {
		t.Fatal(err)
	}
}

// The checkpoints must show a deletion or a new history also after any number of later checkpoints. What the owner of the
// database removes together with the newest checkpoints is shown by a running replica and by a copy outside.
func TestTamperingStaysVisible(t *testing.T) {
	for _, c := range []struct{ name, sql string }{
		{"nothing", `SELECT $1::bigint`},
		{"deleted end", `DELETE FROM audit.events WHERE writer_id = $1 AND seq > 90`},
		{"deleted chain", `DELETE FROM audit.events WHERE writer_id = $1`},
		{"history rewritten", ``},
		{"end and newest checkpoints deleted", `WITH x AS (DELETE FROM audit.checkpoints WHERE checkpoint_no > 1) DELETE FROM audit.events WHERE writer_id = $1 AND seq > 50`},
		{"chain and all checkpoints deleted", `WITH x AS (DELETE FROM audit.checkpoints) DELETE FROM audit.events WHERE writer_id = $1`},
		{"a checkpoint in the middle deleted", `DELETE FROM audit.checkpoints WHERE checkpoint_no = 2 AND $1 > 0`},
	} {
		for _, restart := range []bool{false, true} { // true: no replica remembers a checkpoint
			t.Run(fmt.Sprintf("%s, restart %v", c.name, restart), func(t *testing.T) {
				t.Parallel()
				f := setup(t)
				w := f.writer(t, f.Pool, Options{})
				k := f.keeper(t)
				fill(t, w, 50)
				f.checkpoint(t, k)
				fill(t, w, 25)
				f.checkpoint(t, k)
				fill(t, w, 25)
				shut(t, w)
				f.checkpoint(t, k)
				outside := *k.seen
				chain := f.onlyChain(t)
				if c.sql == "" {
					rewrite(t, f, chain)
				} else {
					exec(t, f.admin, c.sql, chain)
				}
				if restart {
					k = f.keeper(t)
				}
				for i := range 3 { // each one has something new to sign
					o := f.writer(t, f.Pool, Options{})
					fill(t, o, i+1)
					shut(t, o)
					f.checkpoint(t, k)
				}
				inside, err := f.verifier().Checkpoints(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				with, err := f.verifier().Checkpoints(t.Context(), &outside)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("inside: %v", inside.Findings)
				tampered := c.name != "nothing"
				if (len(with.Findings) > 0) != tampered {
					t.Errorf("with the copy outside: %v", with.Findings)
				}
				if !restart && (len(inside.Findings) > 0) != tampered {
					t.Errorf("without it: %v", inside.Findings)
				}
				// In the middle there is no head to miss, so only the verification sees it. All else is an alarm at once.
				alarms := f.metric(t, "alarms_total", "checkpoint")
				if !restart && (alarms > 0) != (tampered && !strings.Contains(c.name, "middle")) {
					t.Errorf("%v alarms", alarms)
				}
			})
		}
	}
}

// Rows that the application role adds must neither stop nor steer the real checkpoints.
func TestFalseCheckpoints(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	k := f.keeper(t)
	for i := range 3 {
		fill(t, w, i+1)
		f.checkpoint(t, k)
	}
	add := `INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature) `
	exec(t, f.Pool, add+`VALUES (4, '{}', 'k1', 'x'), (9223372036854775807, '{}', 'k1', 'x'), (-9223372036854775808, '{}', 'nobody', 'x')`)
	exec(t, f.Pool, add+`SELECT 9223372036854775806 - i, '{}', 'k1', 'x' FROM generate_series(1, 450) i`) // more than one page
	exec(t, f.Pool, add+`SELECT checkpoint_no, body, key_id, signature FROM audit.checkpoints WHERE checkpoint_no = 1`)
	exec(t, f.Pool, add+`SELECT 1000, body, key_id, signature FROM audit.checkpoints WHERE checkpoint_no = 2`) // an old one as the newest
	k2 := f.keeper(t)                                                                                          // a replica without a memory
	for i := range 2 {
		fill(t, w, i+1)
		f.checkpoint(t, k)
		fill(t, w, i+1)
		f.checkpoint(t, k2)
	}
	if k2.seen.No != 7 {
		t.Errorf("the newest checkpoint has number %d, want 7", k2.seen.No)
	}
	if n := f.metric(t, "alarms_total", "checkpoint"); n != 0 {
		t.Errorf("%v false alarms", n)
	}
	r, err := f.verifier().Checkpoints(t.Context(), k.seen)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 3+450+1+1 {
		t.Errorf("%d findings, want exactly the added rows: %.500v", len(r.Findings), r.Findings)
	}
	for _, x := range r.Findings {
		if strings.Contains(x.What, "follow") || strings.Contains(x.What, "alarm") || strings.Contains(x.What, "missing") {
			t.Error(x)
		}
	}
}

// A signature counts for what it was made for, and only there.
func TestSignedBodiesAreNotInterchangeable(t *testing.T) {
	f := setup(t)
	day := today().AddDate(0, 0, -3)
	other := day.AddDate(0, 0, 1)
	f.oldDay(t, day)
	f.oldDay(t, other)
	ret := f.as(t, f.Retention)
	exec(t, ret, `SELECT audit.close_day($1), audit.close_day($2)`, day, other)
	if err := f.keeper(t).seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	q := db.New(f.Pool)
	tr := newTrust(f.keys.Verifiers(keys.AuditSigning))
	seal, row, err := tr.findSeal(t.Context(), q, day)
	if err != nil || seal == nil {
		t.Fatal(err)
	}
	if _, ok := tr.openSeal(other, row.KeyID, row.Body, row.Signature); ok {
		t.Error("the seal of one day was accepted for another")
	}
	if _, ok := tr.openCheckpoint(&db.AuditCheckpoint{Body: row.Body, KeyID: row.KeyID, Signature: row.Signature}); ok {
		t.Error("a seal was accepted as a checkpoint")
	}
	if _, ok := tr.openSeal(day, "k2", row.Body, row.Signature); ok {
		t.Error("an unknown key was accepted")
	}
	if _, ok := tr.openSeal(day, row.KeyID, row.Body+" ", row.Signature); ok {
		t.Error("a changed body was accepted")
	}
	if tr.signed("k1", row.Body, ed25519.Sign(f.keys.keys["k1"], []byte(row.Body))) {
		t.Error("a signature without our domain was accepted")
	}
}

func TestCheckpointCadence(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	a, b := f.keeper(t), f.keeper(t)
	a.o.Every, b.o.Every = time.Hour, time.Hour
	fill(t, w, 5)
	f.checkpoint(t, a)
	fill(t, w, 5)
	f.checkpoint(t, b) // another replica has just done it
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.checkpoints`); n != 1 || b.seen == nil || *b.seen != *a.seen {
		t.Errorf("%d checkpoints, seen %v and %v", n, a.seen, b.seen)
	}
	b.o.Every = time.Nanosecond
	f.checkpoint(t, b)
	f.checkpoint(t, b) // nothing has happened since
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.checkpoints`); n != 2 {
		t.Errorf("%d checkpoints, want 2", n)
	}
	exec(t, f.admin, `UPDATE audit.checkpoints SET db_time = db_time - interval '2 minutes'`)
	f.checkpoint(t, b) // but it must not look dead
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.checkpoints`); n != 3 {
		t.Errorf("%d checkpoints, want 3", n)
	}
	// One replica at a time.
	tx, err := f.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if ok, err := db.New(tx).TryLock(t.Context(), "gatehouse.audit.checkpoint"); !ok || err != nil {
		t.Fatal(err)
	}
	fill(t, w, 5)
	f.checkpoint(t, a)
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.checkpoints`); n != 3 {
		t.Error("a checkpoint was written without the lock")
	}
	if age := f.metric(t, "checkpoint_age_seconds"); age < 0 || age > 60 {
		t.Errorf("age %v", age)
	}
}

// Checkpoints and seals of a retired key stay valid, because later checkpoints vouch for it. A key that nobody vouches for does not count.
func TestKeyRotation(t *testing.T) {
	f := setup(t)
	f.keys = newRing("k1", "k2", "k3", "stranger")
	w := f.writer(t, f.Pool, Options{})
	k := f.keeper(t)
	stranger := f.keys.keys["stranger"]
	delete(f.keys.keys, "stranger")
	sign := func(active string, retired ...string) {
		t.Helper()
		f.keys.mu.Lock()
		f.keys.active = active
		for _, id := range retired {
			delete(f.keys.keys, id)
		}
		f.keys.mu.Unlock()
		fill(t, w, 3)
		f.checkpoint(t, k)
	}
	sign("k1")
	sign("k2")
	sign("k2", "k1")
	sign("k3")
	sign("k3", "k2")
	k = f.keeper(t)
	sign("k3")
	r, err := f.verifier().Checkpoints(t.Context(), k.seen)
	if err != nil {
		t.Fatal(err)
	}
	noFindings(t, r)
	if k.seen.No != 6 || r.Rows != 6 {
		t.Errorf("number %d, %d rows", k.seen.No, r.Rows)
	}
	f.keys.mu.Lock()
	f.keys.active, f.keys.keys = "stranger", map[string]ed25519.PrivateKey{"stranger": stranger}
	f.keys.mu.Unlock()
	r, err = f.verifier().Checkpoints(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 7 {
		t.Errorf("%v", r.Findings)
	}
}

func TestNoCheckpointWithoutKey(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	k := f.keeper(t)
	f.keys.active = ""
	if err := k.checkpoint(t.Context()); err == nil || k.seen != nil {
		t.Errorf("%v %v", err, k.seen)
	}
	if n := one[int](t, f.admin, `SELECT count(*) FROM audit.checkpoints`); n != 0 {
		t.Error("an unsigned checkpoint was written")
	}
}

func TestLogWithoutCheckpointsIsSuspicious(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	f.checkpoint(t, f.keeper(t))
	exec(t, f.admin, `UPDATE audit.writers SET started_at = started_at - interval '2 hours'`)
	exec(t, f.admin, `DELETE FROM audit.checkpoints`)
	f.checkpoint(t, f.keeper(t)) // after a restart
	if n := f.metric(t, "alarms_total", "checkpoint"); n != 1 {
		t.Errorf("%v alarms", n)
	}
}

// The log of the process is the only copy outside the database when no stream is configured. Whatever a checkpoint covers must be safe from
// the moment on at which it is written, so each one with something new is named there, by the replica that wrote it.
func TestEveryCheckpointLeavesTheDatabase(t *testing.T) {
	f := setup(t)
	var log strings.Builder
	keeper := func() *Keeper {
		return NewKeeper(f.Pool, f.keys, KeeperOptions{Every: time.Nanosecond, Metrics: f.m, Log: slog.New(slog.NewTextHandler(&log, nil))})
	}
	named := func() (out []Anchor) {
		for _, m := range regexp.MustCompile(`msg="audit checkpoint" anchor=(\S+)`).FindAllStringSubmatch(log.String(), -1) {
			a, err := ParseAnchor(m[1])
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, a)
		}
		return out
	}
	w := f.writer(t, f.Pool, Options{})
	k, other := keeper(), keeper()
	for i := range 3 {
		fill(t, w, 2)
		f.checkpoint(t, k)
		if got := named(); len(got) != i+1 || got[i] != *k.seen || got[i].No != int64(i+1) {
			t.Fatalf("after checkpoint %d the log names %v", i+1, got)
		}
	}
	// One without anything new, which only shows that the keeper lives, is worth no line.
	exec(t, f.admin, `UPDATE audit.checkpoints SET db_time = db_time - interval '5 minutes'`)
	f.checkpoint(t, k)
	if got := named(); k.seen.No != 4 || len(got) != 3 {
		t.Errorf("checkpoint %d is quiet, and the log names %v", k.seen.No, got)
	}
	f.checkpoint(t, other) // names the newest one that it finds, once
	f.checkpoint(t, other)
	if got := named(); len(got) != 4 || got[3] != *k.seen {
		t.Errorf("another replica: %v", got)
	}

	// The owner of the database removes the last events and every checkpoint that covers them, while no replica runs.
	got := named()
	exec(t, f.admin, `DELETE FROM audit.events WHERE seq > 4`)
	exec(t, f.admin, `DELETE FROM audit.checkpoints WHERE checkpoint_no > 2`)
	if r, err := f.verifier().Checkpoints(t.Context(), nil); err != nil || len(r.Findings) > 0 {
		t.Fatalf("this test removes too little or too much: %v, %v", r, err)
	}
	if r, err := f.verifier().Checkpoints(t.Context(), &got[2]); err != nil || len(r.Findings) == 0 {
		t.Errorf("the removal does not show with the newest line of the log: %v", err)
	}
}

func TestVerifyUnknownDay(t *testing.T) {
	f := setup(t)
	if _, err := f.verifier().Day(t.Context(), today().AddDate(0, 0, -10)); !core.Is(err, core.NotFound) {
		t.Error(err)
	}
}

func TestFindingsAreBounded(t *testing.T) {
	var f findings
	for i := range 3 * maxFindings {
		f.add(1, int64(i), "x")
	}
	if len(f.list) != maxFindings || f.more != 2*maxFindings {
		t.Errorf("%d and %d", len(f.list), f.more)
	}
}

func TestAnchorText(t *testing.T) {
	a := anchorOf(12, "body")
	b, err := ParseAnchor(a.String())
	if err != nil || a != b {
		t.Error(b, err)
	}
	for _, s := range []string{"", "12", "12:", "0:" + hex.EncodeToString(a.Hash[:]), "x:" + hex.EncodeToString(a.Hash[:]), a.String() + "00"} {
		if _, err := ParseAnchor(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

// Nobody can replace a key by having another one vouched for under its name.
func TestKnownKeysAreNotReplaced(t *testing.T) {
	mine, other := newTrust(newRing("k1").Verifiers(keys.AuditSigning)), newTrust(newRing("k1", "k2").Verifiers(keys.AuditSigning))
	before := string(mine["k1"])
	if !mine.learn(other.names()) || string(mine["k1"]) != before || len(mine) != 2 {
		t.Errorf("%v", mine.names())
	}
	if mine.learn(map[string]string{"k3": "x", "k4": "AAAA"}) || mine.learn(nil) {
		t.Error("something that is not a key was taken")
	}
}

// Every chain counts, not only the one that a checkpoint names last.
func TestEveryChainIsCompared(t *testing.T) {
	f := setup(t)
	k := f.keeper(t)
	for range 3 {
		w := f.writer(t, f.Pool, Options{})
		fill(t, w, 10)
		shut(t, w)
	}
	f.checkpoint(t, k)
	for chain := range int64(3) {
		tx, err := f.admin.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		exec(t, tx, `DELETE FROM audit.events WHERE writer_id = $1 AND seq = 10`, chain+1)
		v := &Verifier{DB: tx, Keys: f.keys}
		day, err := v.Day(t.Context(), today())
		if err != nil {
			t.Fatal(err)
		}
		all, err := v.Checkpoints(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []*Report{day, all} {
			if len(r.Findings) != 1 || r.Findings[0].Chain != chain+1 || r.Findings[0].Seq != 10 {
				t.Errorf("chain %d: %v", chain+1, r.Findings)
			}
		}
		tx.Rollback(t.Context())
	}
}
