package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// keeping runs Keep with the login of the retention job until the function that it returns is called.
func (h *history) keeping(t testing.TB, change func(*KeepOptions)) (stop func()) {
	t.Helper()
	o := KeepOptions{RetentionOptions: h.options(t), Every: time.Hour, CopyEvery: 10 * time.Millisecond}
	if change != nil {
		change(&o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Keep(ctx, o) }()
	stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(20 * time.Second):
			t.Error("Keep does not end")
		}
	})
	t.Cleanup(stop)
	return stop
}

func (h *history) copied(t testing.TB) Anchor {
	t.Helper()
	a, err := newestAnchor(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (h *history) more(t testing.TB, n int) {
	t.Helper()
	w := h.writer(t, h.Pool, Options{})
	fill(t, w, n)
	shut(t, w)
	h.checkpoint(t, h.k)
}

// The file with the checkpoints follows the log, also after a stop in the middle of a line, and the gateways know how old it is.
func TestCheckpointsAreCopied(t *testing.T) {
	t.Parallel()
	h := newHistory(t)
	h.k.outside(t.Context())
	if age := h.metric(t, "outside_copy_age_seconds"); age < 1e300 {
		t.Errorf("without a copy the age is %v", age)
	}
	h.more(t, 5)
	stop := h.keeping(t, nil)
	eventually(t, "the first checkpoint is copied", func() bool { return h.copied(t) == *h.k.seen })
	h.more(t, 5)
	eventually(t, "the next one is copied", func() bool { return h.copied(t) == *h.k.seen })
	eventually(t, "the copy is confirmed", func() bool {
		h.k.outside(t.Context())
		return h.metric(t, "outside_copy_age_seconds") < 600 && one[int64](t, h.admin, `SELECT checkpoint_no FROM audit.copies`) == h.k.seen.No
	})
	stop()

	name := filepath.Join(h.dir, anchorFile(one[time.Time](t, h.admin, `SELECT max(db_time) FROM audit.checkpoints`).UTC()))
	if err := appendTo(name, `{"time":"2026-01-0`); err != nil {
		t.Fatal(err)
	}
	h.more(t, 5)
	h.keeping(t, nil)
	eventually(t, "the copy goes on after half a line", func() bool { return h.copied(t) == *h.k.seen })
	in, err := OpenCopy(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	r, err := h.verifier().Copy(t.Context(), in, nil)
	if err != nil || r.Anchors != h.k.seen.No || r.Newest != *h.k.seen || r.Behind() || len(r.Findings) != 0 || r.Unread != 0 {
		t.Errorf("%+v, %v; newest %v", r, err, h.k.seen)
	}
}

// A log that has lost its end gets no newer lines, until somebody has looked: they would hide what is missing.
func TestCopyStopsAtALogWithoutItsEnd(t *testing.T) {
	t.Parallel()
	h := newHistory(t)
	h.more(t, 5)
	h.more(t, 5)
	stop := h.keeping(t, nil)
	eventually(t, "the checkpoints are copied", func() bool { return h.copied(t) == *h.k.seen })
	stop()
	before := h.copied(t)
	exec(t, h.admin, `DELETE FROM audit.checkpoints WHERE checkpoint_no = $1`, before.No)
	h.k = h.keeper(t) // nobody remembers it
	h.more(t, 5)
	c := &copier{KeepOptions: KeepOptions{RetentionOptions: h.options(t)}}
	defer c.close(context.Background())
	for range 2 {
		if err := c.turn(t.Context()); err == nil || !strings.Contains(err.Error(), before.String()) {
			t.Errorf("the copy goes on: %v", err)
		}
		c.close(t.Context())
	}
	if h.copied(t) != before {
		t.Error("something was written")
	}
	files, _ := filepath.Glob(filepath.Join(h.dir, anchorFiles))
	for _, f := range files {
		if err := os.Rename(f, filepath.Join(t.TempDir(), filepath.Base(f))); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.turn(t.Context()); err != nil || h.copied(t) != *h.k.seen {
		t.Errorf("after the files were moved: %v, %v", h.copied(t), err)
	}
}

// Rows that no gateway signed are not copied, and one process copies at a time.
func TestOnlyGenuineCheckpointsAreCopied(t *testing.T) {
	t.Parallel()
	h := newHistory(t)
	h.more(t, 5)
	exec(t, h.Pool, `INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature) VALUES (77, '{}', 'k1', 'x')`)
	c, other := &copier{KeepOptions: KeepOptions{RetentionOptions: h.options(t)}}, &copier{KeepOptions: KeepOptions{RetentionOptions: h.options(t)}}
	defer c.close(context.Background())
	defer other.close(context.Background())
	if err := c.turn(t.Context()); err != nil || h.copied(t) != *h.k.seen {
		t.Errorf("%v, %v", h.copied(t), err)
	}
	if err := other.turn(t.Context()); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Errorf("two at once: %v", err)
	}
	// Files that are older than the log go away.
	old, young := filepath.Join(h.dir, anchorFile(ago(38))), filepath.Join(h.dir, anchorFile(ago(36)))
	for _, name := range []string{old, young} {
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.removeOld()
	if _, err := os.Stat(old); err == nil {
		t.Error("the old file is still there")
	}
	if _, err := os.Stat(young); err != nil {
		t.Error(err)
	}
}

// The job runs beside the copy, and a failure does not end it.
func TestKeepRunsTheJob(t *testing.T) {
	t.Parallel()
	h := newHistory(t)
	h.add(t, ago(41), 30)
	type result struct {
		r   *RetentionReport
		err error
	}
	results := make(chan result, 100)
	stop := h.keeping(t, func(o *KeepOptions) {
		o.Every = 20 * time.Millisecond
		o.Report = func(r *RetentionReport, err error) {
			select {
			case results <- result{r, err}:
			default:
			}
		}
	})
	if first := <-results; first.err == nil || len(first.r.Unsealed) != 1 {
		t.Errorf("nobody has sealed the day: %+v", first)
	}
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := h.metric(t, "overdue_days"); n != 0 { // the keeper does not know the setting
		t.Errorf("%v overdue days", n)
	}
	for dropped := false; !dropped; {
		select {
		case x := <-results:
			dropped = x.err == nil && len(x.r.Dropped) == 1
		case <-time.After(20 * time.Second):
			t.Fatal("the day is not dropped")
		}
	}
	stop()
	if err := Keep(t.Context(), KeepOptions{}); err == nil {
		t.Error("no directory, and no error")
	}
}

// Days that should be gone, and days with findings, are figures that somebody can be woken by.
func TestDaysThatNeedAPerson(t *testing.T) {
	t.Parallel()
	h := newHistory(t)
	h.add(t, ago(41), 30)
	h.add(t, ago(36), 30)
	exec(t, h.Pool, forged(`logged_at + interval '1 minute', writer_id, 31`), one[int64](t, h.admin, `SELECT min(writer_id) FROM audit.events`), 30)
	h.k = NewKeeper(h.Pool, h.keys, KeeperOptions{Every: time.Nanosecond, Retention: 35 * 24 * time.Hour, Metrics: h.m, Log: testLog(t)})
	if _, err := Retain(t.Context(), h.options(t)); err == nil {
		t.Fatal("nobody has sealed the days")
	}
	for range 2 { // the second time from memory
		if err := h.k.seal(t.Context()); err != nil {
			t.Fatal(err)
		}
		if damaged, overdue := h.metric(t, "damaged_days"), h.metric(t, "overdue_days"); damaged != 1 || overdue != 1 {
			t.Errorf("%v damaged days, %v overdue", damaged, overdue)
		}
	}
	o := h.options(t)
	o.Accept = []time.Time{ago(41)}
	if _, err := Retain(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if damaged, overdue := h.metric(t, "damaged_days"), h.metric(t, "overdue_days"); damaged != 0 || overdue != 0 {
		t.Errorf("after the drop: %v damaged days, %v overdue", damaged, overdue)
	}
	// What the setting says is no reason to complain when the owner of the database wants to keep more.
	h.add(t, ago(42), 30)
	exec(t, h.admin, `UPDATE audit.settings SET min_retention = '60 days'`)
	if err := h.k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if overdue := h.metric(t, "overdue_days"); overdue != 0 {
		t.Errorf("%v overdue days below the minimum", overdue)
	}
}

// A standby that took over without the last commits has less than this process was told to be stored.
func TestWhole(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sql   string
		whole bool
	}{
		"nothing happened":     {`SELECT $1::bigint`, true},
		"the end is gone":      {`DELETE FROM audit.events WHERE writer_id = $1 AND seq = 40`, false},
		"a gap":                {`DELETE FROM audit.events WHERE writer_id = $1 AND seq = 20`, false},
		"the chain is gone":    {`DELETE FROM audit.events WHERE writer_id = $1`, false},
		"others lost an event": {`INSERT INTO audit.writers (replica, boot_id, lane, genesis) SELECT 'x', gen_random_uuid(), 0, sha256('x') WHERE $1 > 0`, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			w := f.writer(t, f.Pool, Options{})
			if whole, err := w.Whole(t.Context()); !whole || err != nil {
				t.Errorf("before the first event: %v, %v", whole, err)
			}
			fill(t, w, 40)
			exec(t, f.admin, c.sql, f.onlyChain(t))
			if whole, err := w.Whole(t.Context()); whole != c.whole || err != nil {
				t.Errorf("%v, %v", whole, err)
			}
		})
	}
}
