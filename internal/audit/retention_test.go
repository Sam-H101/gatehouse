package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
)

// history is a log with some old days, each with events and three checkpoints, as if the gateway had run all the time.
type history struct {
	*fixture
	k    *Keeper
	dir  string
	last *Anchor
}

func newHistory(t testing.TB) *history {
	t.Helper()
	f := setup(t)
	return &history{fixture: f, k: f.keeper(t), dir: t.TempDir()}
}

func (h *history) add(t testing.TB, day time.Time, n int) {
	t.Helper()
	h.oldDay(t, day)
	now := newClock(day.Add(20 * time.Hour))
	w := h.writer(t, h.Pool, Options{Now: now.now})
	for i := range 3 { // the last events are signed by no checkpoint of that day
		h.sign(t, day, now.now())
		fill(t, w, n/3)
		now.set(day.Add(time.Duration(21+i) * time.Hour))
	}
	shut(t, w)
}

// sign writes a checkpoint of an old day. The keeper cannot do it, because it looks at the time of the database.
func (h *history) sign(t testing.TB, day, at time.Time) {
	t.Helper()
	rows, err := h.admin.Query(t.Context(), `SELECT DISTINCT ON (writer_id) writer_id, seq, logged_at, encode(hash, 'hex') FROM audit.events
		WHERE logged_at >= $1 AND logged_at < $1::timestamptz + interval '1 day' ORDER BY writer_id, seq DESC`, day)
	if err != nil {
		t.Fatal(err)
	}
	b := checkpointBody{Type: checkpointType, No: 1, Prev: noHash, Time: at.UTC(), Keys: newTrust(h.keys.Verifiers(keys.AuditSigning)).names()}
	for rows.Next() {
		var x head
		var logged time.Time
		if err := rows.Scan(&x.Chain, &x.Seq, &logged, &x.Hash); err != nil {
			t.Fatal(err)
		}
		x.At = logged.UnixMicro()
		b.Heads = append(b.Heads, x)
	}
	if h.last != nil {
		b.No, b.Prev = h.last.No+1, hex.EncodeToString(h.last.Hash[:])
	}
	body, err := encode(b)
	if err != nil {
		t.Fatal(err)
	}
	id, sig, err := sign(h.keys, body)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, h.admin, `INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature, db_time) VALUES ($1, $2, $3, $4, $5)`, b.No, string(body), id, sig, at)
	h.last = ptr(anchorOf(b.No, string(body)))
}

func (h *history) options(t testing.TB) RetentionOptions {
	return RetentionOptions{URL: h.Retention, Dir: h.dir, Keep: 35 * 24 * time.Hour, SealWait: time.Millisecond, Log: testLog(t)}
}

// retain runs the job once to close the days, lets the gateway seal them, and runs it again.
func (h *history) retain(t testing.TB, change func(*RetentionOptions)) (*RetentionReport, error) {
	t.Helper()
	o := h.options(t)
	if change != nil {
		change(&o)
	}
	if _, err := Retain(t.Context(), o); err != nil {
		t.Logf("first run: %v", err)
	}
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	return Retain(t.Context(), o)
}

func ago(days int) time.Time { return today().AddDate(0, 0, -days) }

func (h *history) export(day time.Time) string { return filepath.Join(h.dir, exportName(day)) }

func (h *history) checkpoints(t testing.TB) *Report {
	t.Helper()
	r, err := h.verifier().Checkpoints(context.Background(), h.last)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The whole life of some days, with the roles of the product.
func TestRetention(t *testing.T) {
	h := newHistory(t)
	for i, d := range []int{41, 40, 39, 3} {
		h.add(t, ago(d), 30+3*i)
	}
	noFindings(t, h.checkpoints(t))
	// False rows by the application role stand next to the real ones.
	exec(t, h.Pool, `INSERT INTO audit.seals (day, body, key_id, signature) VALUES ($1, '{}', 'k1', 'x')`, ago(40))

	rep, err := Retain(t.Context(), h.options(t))
	if err == nil || len(rep.Closed) != 4 || len(rep.Unsealed) != 4 || len(rep.Exported)+len(rep.Dropped) != 0 {
		t.Fatalf("without a gateway: %+v, %v", rep, err)
	}
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := h.metric(t, "unsealed_days"); n != 0 {
		t.Errorf("%v unsealed days", n)
	}
	rep, err = Retain(t.Context(), h.options(t))
	if err != nil || len(rep.Exported) != 4 || len(rep.Dropped) != 3 || len(rep.WithFindings) != 0 {
		t.Fatalf("%+v, %v", rep, err)
	}
	if n := one[int](t, h.admin, `SELECT count(*) FROM audit.events`); n != 39 {
		t.Errorf("%d events are left, want those of the newest day", n)
	}
	// What is left verifies although its predecessors are gone.
	r := h.day(t, ago(3))
	noFindings(t, r)
	if r.Rows != 39 || !r.Sealed {
		t.Errorf("%+v", r)
	}
	c := h.checkpoints(t)
	noFindings(t, c)
	if c.Rows != 3 {
		t.Errorf("%d checkpoints are left", c.Rows)
	}
	// The files verify without the database.
	for i, d := range []int{41, 40, 39, 3} {
		file, err := os.ReadFile(h.export(ago(d)))
		if err != nil {
			t.Fatal(err)
		}
		r, err := VerifyExport(bytes.NewReader(file), h.keys.Verifiers(keys.AuditSigning))
		if err != nil {
			t.Fatal(err)
		}
		noFindings(t, r)
		if r.Rows != int64(30+3*i) || !r.Day.Equal(ago(d)) {
			t.Errorf("%+v", r)
		}
		sum, _ := os.ReadFile(h.export(ago(d)) + ".sha256")
		if want := one[string](t, h.admin, `SELECT encode(sha256, 'hex') FROM audit.exports WHERE day = $1`, ago(d)); !strings.HasPrefix(string(sum), want+"  audit-") {
			t.Errorf("checksum %s, want %s", sum, want)
		}
	}
	// A run with nothing to do.
	if rep, err := Retain(t.Context(), h.options(t)); err != nil || len(rep.Closed)+len(rep.Exported)+len(rep.Dropped) != 0 {
		t.Errorf("%+v, %v", rep, err)
	}
	if left, _ := filepath.Glob(filepath.Join(h.dir, ".audit-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// After a pause of weeks, in which retention has dropped every checkpoint, the numbers go on.
func TestCheckpointsGoOnAfterEverythingWasDropped(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(41), 30)
	if _, err := h.retain(t, nil); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, h.admin, `SELECT count(*) FROM audit.checkpoints`); n != 0 {
		t.Fatalf("%d checkpoints", n)
	}
	w := h.writer(t, h.Pool, Options{})
	fill(t, w, 3)
	k := h.keeper(t)
	h.checkpoint(t, k)
	if k.seen.No != h.last.No+1 || h.metric(t, "alarms_total", "checkpoint") != 0 {
		t.Errorf("number %d, %v alarms", k.seen.No, h.metric(t, "alarms_total", "checkpoint"))
	}
	noFindings(t, h.checkpoints(t))
}

// A day with findings is sealed and exported, and stays until a person has accepted it.
func TestDayWithFindingsIsKept(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(41), 30)
	h.add(t, ago(40), 30)
	exec(t, h.Pool, forged(`logged_at + interval '1 minute', writer_id, 31`), one[int64](t, h.admin, `SELECT min(writer_id) FROM audit.events`), 30)
	rep, err := h.retain(t, nil)
	if err != nil || len(rep.WithFindings) != 1 || !rep.WithFindings[0].Equal(ago(41)) || len(rep.Dropped) != 1 {
		t.Fatalf("%+v, %v", rep, err)
	}
	if n := h.metric(t, "alarms_total", "seal"); n != 1 {
		t.Errorf("%v alarms", n)
	}
	file, _ := os.ReadFile(h.export(ago(41)))
	if r, err := VerifyExport(bytes.NewReader(file), h.keys.Verifiers(keys.AuditSigning)); err != nil || len(r.Findings) != 1 {
		t.Errorf("%+v, %v", r, err)
	}
	o := h.options(t)
	o.Accept = []time.Time{ago(41)}
	if rep, err := Retain(t.Context(), o); err != nil || len(rep.Dropped) != 1 {
		t.Errorf("%+v, %v", rep, err)
	}
}

// Somebody who verifies a year must not hear of damage because the installation is younger than that, or because old days were dropped as they should be. A
// hole that nobody can explain is something else, and so is a day that was dropped with a false seal.
func TestWhyADayIsMissing(t *testing.T) {
	h := newHistory(t)
	for _, d := range []int{43, 42, 41, 3} {
		h.add(t, ago(d), 30)
	}
	exec(t, h.Pool, forged(`logged_at + interval '1 minute', writer_id, 31`), one[int64](t, h.admin, `SELECT min(writer_id) FROM audit.events`), 30)
	if rep, err := h.retain(t, nil); err != nil || len(rep.WithFindings) != 1 || len(rep.Dropped) != 2 {
		t.Fatalf("%+v, %v", rep, err)
	}
	exec(t, h.admin, `WITH s AS (INSERT INTO audit.seals (day, body, key_id, signature) VALUES ($1, '{}', 'k1', 'x') RETURNING day, seal_no)
		INSERT INTO audit.exports (day, seal_no, location, sha256) SELECT day, seal_no, 'x', sha256('') FROM s`, ago(20))
	exec(t, h.admin, `INSERT INTO audit.dropped (day, dropped_by) VALUES ($1, 'gatehouse_retention')`, ago(20))
	for _, c := range []struct {
		day  time.Time
		want Absence
	}{
		{ago(400), Earlier},
		{ago(44), Earlier}, // the day 43 has a finding, so it is still there
		{ago(42), Dropped},
		{ago(41), Dropped},
		{ago(40), Unexplained},
		{ago(20), Unexplained},
		{ago(-30), Unexplained},
	} {
		if _, err := h.verifier().Day(t.Context(), c.day); !core.Is(err, core.NotFound) {
			t.Errorf("%s: %v", c.day.Format(time.DateOnly), err)
		}
		if got, err := h.verifier().Absent(t.Context(), c.day.Add(time.Hour)); err != nil || got != c.want {
			t.Errorf("%s: %v, %v, want %v", c.day.Format(time.DateOnly), got, err, c.want)
		}
	}
	noFindings(t, h.checkpoints(t))
}

// Whoever changes a day after it was sealed cannot get the change exported and confirmed.
func TestChangeAfterTheSeal(t *testing.T) {
	for name, sql := range map[string]string{
		"changed":             `UPDATE audit.events SET decision = 'deny' WHERE seq = 5`,
		"end deleted":         `DELETE FROM audit.events WHERE seq > 25`,
		"beginning deleted":   `DELETE FROM audit.events WHERE seq = 1`,
		"all deleted":         `DELETE FROM audit.events`,
		"everything deleted":  `WITH x AS (DELETE FROM audit.checkpoints) DELETE FROM audit.events`,
		"checkpoints deleted": `DELETE FROM audit.checkpoints WHERE checkpoint_no = 3`,
		"checkpoint changed":  `UPDATE audit.checkpoints SET body = replace(body, '"no":2', '"no":7') WHERE checkpoint_no = 2`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHistory(t)
			h.add(t, ago(41), 30)
			if _, err := Retain(t.Context(), h.options(t)); err == nil {
				t.Fatal("sealed by whom?")
			}
			if err := h.k.seal(t.Context()); err != nil {
				t.Fatal(err)
			}
			part := "ALTER TABLE audit.events_" + ago(41).Format("20060102")
			exec(t, h.admin, part+" DROP CONSTRAINT day_closed") // it also stops a careless owner
			exec(t, h.admin, sql)
			exec(t, h.admin, part+" ADD CONSTRAINT day_closed CHECK (false) NOT VALID")
			rep, err := Retain(t.Context(), h.options(t))
			if err == nil || len(rep.Exported)+len(rep.Dropped) > 0 {
				t.Errorf("%+v, %v", rep, err)
			}
			if files, _ := filepath.Glob(filepath.Join(h.dir, "*audit-2*")); len(files) > 0 {
				t.Errorf("a file was left: %v", files)
			}
			if r := h.day(t, ago(41)); len(r.Findings) == 0 {
				t.Error("the verification of the day finds nothing")
			}
		})
	}
}

// The export was confirmed weeks ago. Before the log loses the day, the file has to be there and whole.
func TestExportIsCheckedBeforeTheDrop(t *testing.T) {
	for _, damage := range []string{"missing", "cut", "one bit", "another day"} {
		t.Run(damage, func(t *testing.T) {
			h := newHistory(t)
			h.add(t, ago(41), 30)
			h.add(t, ago(40), 30)
			long := func(o *RetentionOptions) { o.Keep = 1000 * 24 * time.Hour }
			if rep, err := h.retain(t, long); err != nil || len(rep.Exported) != 2 || len(rep.Dropped) != 0 {
				t.Fatalf("%+v, %v", rep, err)
			}
			name := h.export(ago(41))
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			switch damage {
			case "missing":
				err = os.Remove(name)
			case "cut":
				err = os.WriteFile(name, b[:len(b)/2], 0o600)
			case "one bit":
				b[len(b)/2] ^= 1
				err = os.WriteFile(name, b, 0o600)
			case "another day":
				b, _ = os.ReadFile(h.export(ago(40)))
				err = os.WriteFile(name, b, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Retain(t.Context(), h.options(t))
			if err != nil || len(rep.Dropped) != 2 || len(rep.Exported) != 1 {
				t.Fatalf("%+v, %v", rep, err)
			}
			f, err := os.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if r, err := VerifyExport(f, h.keys.Verifiers(keys.AuditSigning)); err != nil || !r.Day.Equal(ago(41)) {
				t.Errorf("%+v, %v", r, err)
			}
		})
	}
}

func TestRetentionKeepsYoungDays(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(28), 30)
	h.add(t, ago(33), 30)
	rep, err := h.retain(t, func(o *RetentionOptions) { o.Keep = time.Hour }) // the floor in the database is 30 days
	if err != nil || len(rep.Exported) != 2 || !slices.EqualFunc(rep.Dropped, []time.Time{ago(33)}, time.Time.Equal) {
		t.Errorf("%+v, %v", rep, err)
	}
	if one[int](t, h.admin, `SELECT count(*) FROM pg_constraint WHERE conname = 'day_closed'`) != 1 {
		t.Error("today was closed")
	}
}

// Inserts wait behind a drop that waits for a reader, so it has to give up quickly.
func TestDropGivesWayToReaders(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(41), 30)
	if _, err := h.retain(t, func(o *RetentionOptions) { o.Keep = 1000 * 24 * time.Hour }); err != nil {
		t.Fatal(err)
	}
	tx, err := h.admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	exec(t, tx, `SELECT count(*) FROM audit.events`)
	start := time.Now()
	_, err = h.as(t, h.Retention).Exec(t.Context(), `SELECT audit.drop_day($1)`, ago(41))
	if took := time.Since(start); err == nil || took > 2*time.Second {
		t.Errorf("%v after %v", err, took)
	}
	read := make(chan struct{})
	time.AfterFunc(time.Second, func() { tx.Rollback(context.Background()); close(read) })
	defer func() { <-read }()
	if rep, err := Retain(t.Context(), h.options(t)); err != nil || len(rep.Dropped) != 1 {
		t.Errorf("the job did not try again: %+v, %v", rep, err)
	}
}

func TestOneRunAtATime(t *testing.T) {
	h := newHistory(t)
	conn := h.as(t, h.Retention)
	c, err := conn.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	exec(t, c, `SELECT pg_advisory_lock(hashtextextended('gatehouse.audit.retention', 0))`)
	if _, err := Retain(t.Context(), h.options(t)); err == nil || !strings.Contains(err.Error(), "another run") {
		t.Error(err)
	}
}

func TestRetentionOptionsAreChecked(t *testing.T) {
	if _, err := Retain(t.Context(), RetentionOptions{URL: "postgres://gatehouse_retention@192.0.2.1/x"}); err == nil {
		t.Error("no directory")
	}
	_, err := Retain(t.Context(), RetentionOptions{URL: "postgres://gatehouse_retention:hunter2@[::1", Dir: t.TempDir()})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("%v", err)
	}
}

// The job believes the first keys it meets, and later only what those keys have signed for.
func TestRetentionTrust(t *testing.T) {
	h := newHistory(t)
	h.keys = newRing("k1", "k2")
	h.k = h.keeper(t)
	h.add(t, ago(43), 30)
	if rep, err := h.retain(t, nil); err != nil || len(rep.Dropped) != 1 {
		t.Fatalf("%+v, %v", rep, err)
	}
	// k2 was named by k1. A day later it signs, and k1 is gone.
	h.keys.active = "k2"
	delete(h.keys.keys, "k1")
	h.add(t, ago(42), 30)
	if rep, err := h.retain(t, nil); err != nil || len(rep.Dropped) != 1 {
		t.Fatalf("after a rotation: %+v, %v", rep, err)
	}
	// Somebody with the application role makes a key and signs everything with it.
	h.keys = newRing("forged")
	h.k = h.keeper(t)
	h.add(t, ago(41), 30)
	rep, err := h.retain(t, nil)
	if err == nil || len(rep.Exported)+len(rep.Dropped) != 0 || len(rep.Unsealed) != 1 {
		t.Fatalf("a key from nowhere was trusted: %+v, %v", rep, err)
	}
	// An operator who names the key himself overrides that.
	o := h.options(t)
	o.Keys = h.keys.Verifiers(keys.AuditSigning)
	if rep, err := Retain(t.Context(), o); err != nil || len(rep.Dropped) != 1 {
		t.Errorf("%+v, %v", rep, err)
	}
}

// Every change of an exported file is found, without the database.
func TestTamperingWithAnExport(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(41), 30)
	if _, err := h.retain(t, nil); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(h.export(ago(41)))
	if err != nil {
		t.Fatal(err)
	}
	known := h.keys.Verifiers(keys.AuditSigning)
	z, err := gzip.NewReader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.SplitAfter(strings.TrimSuffix(string(plain), "\n"), "\n")
	if len(all) != 1+1+3+30+1 {
		t.Fatalf("%d lines", len(all))
	}
	check := func(lines []string) error {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		io.WriteString(z, strings.Join(lines, ""))
		z.Close()
		_, err := VerifyExport(&b, known)
		return err
	}
	if err := check(all); err != nil {
		t.Fatal(err)
	}
	last := len(all) - 1
	for name, change := range map[string]func([]string) []string{
		"an event changed": func(l []string) []string { l[9] = strings.Replace(l[9], `"allow"`, `"deny"`, 1); return l },
		"a detail changed": func(l []string) []string { l[9] = strings.Replace(l[9], `"b":1`, `"b":2`, 1); return l },
		"a field added":    func(l []string) []string { l[9] = strings.Replace(l[9], `{`, `{"note":"x",`, 1); return l },
		"an event removed": func(l []string) []string { return slices.Delete(l, 9, 10) },
		"an event twice":   func(l []string) []string { return slices.Insert(l, 9, l[9]) },
		"events exchanged": func(l []string) []string { l[9], l[10] = l[10], l[9]; return l },
		"the last removed": func(l []string) []string { return slices.Delete(l, last-1, last) },
		"with a matching end": func(l []string) []string {
			l = slices.Delete(l, last-1, last)
			l[last-1] = `{"type":"end","events":29}`
			return l
		},
		"the end removed":       func(l []string) []string { return l[:last] },
		"something after it":    func(l []string) []string { return append(l, "\n", l[9]) },
		"the seal changed":      func(l []string) []string { l[0] = strings.Replace(l[0], `\"rows\":30`, `\"rows\":29`, 1); return l },
		"the head removed":      func(l []string) []string { return l[1:] },
		"a chain renamed":       func(l []string) []string { l[1] = strings.Replace(l[1], `"lane":0`, `"lane":1`, 1); return l },
		"a chain removed":       func(l []string) []string { return slices.Delete(l, 1, 2) },
		"a checkpoint removed":  func(l []string) []string { return slices.Delete(l, 3, 4) },
		"a checkpoint changed":  func(l []string) []string { l[3] = strings.Replace(l[3], `\"no\":2`, `\"no\":3`, 1); return l },
		"an unknown line":       func(l []string) []string { return slices.Insert(l, 5, "{\"type\":\"note\"}\n") },
		"not JSON":              func(l []string) []string { return slices.Insert(l, 5, "x\n") },
		"nothing":               func([]string) []string { return nil },
		"all events are absent": func(l []string) []string { return append(l[:5], `{"type":"end","events":0}`) },
	} {
		if err := check(change(slices.Clone(all))); err == nil {
			t.Errorf("%s: not noticed", name)
		}
	}
	if _, err := VerifyExport(bytes.NewReader(file), newRing("k1").Verifiers(keys.AuditSigning)); err == nil {
		t.Error("a file that another key signed was accepted")
	}
}

func FuzzReadExport(f *testing.F) {
	pub, key, _ := ed25519.GenerateKey(nil)
	seal, _ := encode(sealBody{Type: sealType, Day: "2026-01-02"})
	sig := ed25519.Sign(key, message(seal))
	head, _ := encode(exportHead{"head", 1, "2026-01-02", string(seal), "k", sig})
	r := sample()
	event, _ := encode(r.line())
	f.Add(string(head) + "\n" + `{"type":"end","events":0}`)
	f.Add(string(head) + "\n" + string(event) + "\n" + `{"type":"end","events":1}`)
	f.Add(string(head) + "\n" + `{"type":"checkpoint","no":1,"body":"{}","key_id":"k","signature":""}`)
	f.Add(`{"type":"event"}`)
	f.Fuzz(func(t *testing.T, s string) {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		io.WriteString(z, s)
		z.Close()
		if r, err := VerifyExport(&b, map[string]crypto.PublicKey{"k": pub}); err == nil && (r.Rows != 0 || r.Chains != 0) {
			t.Fatalf("a file that was never exported verifies: %+v", r)
		}
	})
}

func TestSealNeedsAClosedDay(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(41), 30)
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, h.admin, `SELECT count(*) FROM audit.seals`); n != 0 || h.metric(t, "unsealed_days") != 1 {
		t.Errorf("%d seals, %v unsealed days", n, h.metric(t, "unsealed_days"))
	}
	tx, err := h.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	known := newTrust(h.keys.Verifiers(keys.AuditSigning))
	if _, err := sealDay(t.Context(), tx, ago(41), h.keys, known); !errors.Is(err, errOpen) {
		t.Error(err)
	}
	// A replica that comes second takes the seal of the first.
	exec(t, h.as(t, h.Retention), `SELECT audit.close_day($1)`, ago(41))
	for range 2 {
		if b, err := sealDay(t.Context(), tx, ago(41), h.keys, known); err != nil || b == nil || b.Rows != 30 {
			t.Errorf("%+v, %v", b, err)
		}
	}
	if n := one[int](t, tx, `SELECT count(*) FROM audit.seals`); n != 1 {
		t.Errorf("%d seals", n)
	}
}

// A replayed seal of another day and a false one do not count, and two replicas write one seal.
func TestFalseSeals(t *testing.T) {
	h := newHistory(t)
	h.add(t, ago(41), 30)
	h.add(t, ago(40), 30)
	ret := h.as(t, h.Retention)
	exec(t, ret, `SELECT audit.close_day($1)`, ago(41))
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	exec(t, h.Pool, `INSERT INTO audit.seals (day, body, key_id, signature) SELECT $1, body, key_id, signature FROM audit.seals`, ago(40))
	exec(t, ret, `SELECT audit.close_day($1)`, ago(40))
	done := make(chan error)
	for range 2 {
		go func() { done <- h.keeper(t).seal(context.Background()) }()
	}
	if err := errors.Join(<-done, <-done); err != nil {
		t.Fatal(err)
	}
	if n := one[int](t, h.admin, `SELECT count(*) FROM audit.seals WHERE day = $1`, ago(40)); n != 2 {
		t.Errorf("%d seals, want the false one and a real one", n)
	}
	r := h.day(t, ago(40))
	if !r.Sealed || len(r.Findings) != 1 || !strings.Contains(r.Findings[0].What, "not genuine") {
		t.Errorf("%+v", r)
	}
	seals, _, err := newTrust(h.keys.Verifiers(keys.AuditSigning)).findSeal(t.Context(), db.New(h.Pool), ago(40))
	if err != nil || seals == nil || seals.Checkpoints == nil || seals.Checkpoints.First != 4 || seals.Checkpoints.Last != 6 {
		t.Errorf("%+v, %v", seals, err)
	}
}

func TestPartitionsAhead(t *testing.T) {
	f := setup(t)
	k := f.keeper(t)
	if err := k.partitions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := f.metric(t, "partitions_left"); n != partitionsAhead {
		t.Errorf("%v partitions left", n)
	}
	// When creating them fails, the number still falls and can raise an alert.
	for d := 3; d <= partitionsAhead; d++ {
		exec(t, f.admin, fmt.Sprintf(`DROP TABLE audit.events_%s`, today().AddDate(0, 0, d).Format("20060102")))
	}
	exec(t, f.admin, `REVOKE EXECUTE ON FUNCTION audit.ensure_partitions(date, int) FROM gatehouse_app`)
	if err := k.partitions(t.Context()); err == nil {
		t.Error("no error")
	}
	if n := f.metric(t, "partitions_left"); n != 2 {
		t.Errorf("%v partitions left, want 2", n)
	}
}

// New partitions are added while somebody reads the log for a long time, and events must not wait for that.
func TestNewPartitionDoesNotBlockEvents(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	exec(t, f.admin, fmt.Sprintf(`DROP TABLE audit.events_%s`, today().AddDate(0, 0, partitionsAhead).Format("20060102")))
	tx, err := f.admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	exec(t, tx, `SELECT count(*) FROM audit.events`)
	done := make(chan error)
	go func() { done <- f.keeper(t).partitions(context.Background()) }()
	start := time.Now()
	for time.Since(start) < 300*time.Millisecond {
		begin := time.Now()
		if err := w.LogSync(t.Context(), ev(1)); err != nil || time.Since(begin) > 250*time.Millisecond {
			t.Errorf("an event waited %v: %v", time.Since(begin), err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the new partition waits for the reader")
	}
}

func TestKeeperRunsAndEnds(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	day := ago(3)
	f.oldDay(t, day)
	exec(t, f.as(t, f.Retention), `SELECT audit.close_day($1)`, day)
	k := f.keeper(t)
	k.o.Every = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { k.Run(ctx); close(done) }()
	for start := time.Now(); one[int](t, f.admin, `SELECT count(*) FROM audit.seals`) == 0 || one[int](t, f.admin, `SELECT count(*) FROM audit.checkpoints`) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("no seal or no checkpoint")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run does not end")
	}
}
