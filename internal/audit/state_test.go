package audit

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestState(t *testing.T) {
	f := setup(t)
	i := NewInspector(f.Pool, f.keys)
	state := func() *State {
		t.Helper()
		s, err := i.State(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := state(); s.Written || !s.Checkpoint.IsZero() || len(s.Open)+len(s.Unsealed)+len(s.Damaged)+s.Alarms+s.Foreign > 0 {
		t.Errorf("an empty log: %+v", s)
	}
	// Not yesterday, which cannot be closed in the first minutes of a day.
	later, before := today().AddDate(0, 0, -2), today().AddDate(0, 0, -3)
	f.oldDay(t, before)
	f.oldDay(t, later)
	for _, d := range []time.Time{before, later} {
		at := newClock(d.Add(time.Hour))
		w := f.writer(t, f.Pool, Options{Now: at.now})
		fill(t, w, 3)
		shut(t, w)
	}
	k := f.keeper(t)
	f.checkpoint(t, k)
	s := state()
	if !s.Written || time.Since(s.Checkpoint) > time.Minute || s.DaysAhead != partitionsAhead || !slices.Equal(s.Open, []time.Time{before, later}) {
		t.Errorf("two days that nobody has closed: %+v", s)
	}
	close := func(d time.Time) { exec(t, f.as(t, f.Retention), `SELECT audit.close_day($1)`, d) }
	close(before)
	if s = state(); !slices.Equal(s.Unsealed, []time.Time{before}) || !slices.Equal(s.Open, []time.Time{later}) {
		t.Errorf("a closed day: %+v", s)
	}
	// A seal that nobody signed counts for nothing.
	exec(t, f.Pool, `INSERT INTO audit.seals (day, body, key_id, signature) VALUES ($1, '{}', 'k1', 'x')`, before)
	if s = state(); len(s.Unsealed) != 1 {
		t.Errorf("a false seal: %+v", s)
	}
	if err := k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s = state(); len(s.Unsealed)+len(s.Damaged) > 0 {
		t.Errorf("a sealed day: %+v", s)
	}
	exec(t, f.admin, `UPDATE audit.events SET tool = 'other' WHERE logged_at >= $1 AND seq = 2`, later)
	close(later)
	if err := k.seal(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time from memory
		if s = state(); !slices.Equal(s.Damaged, []time.Time{later}) || len(s.Open)+len(s.Unsealed) > 0 {
			t.Errorf("a day that was changed: %+v", s)
		}
	}
	if s.Alarms > 0 {
		t.Errorf("%d alarms", s.Alarms)
	}
	// A checkpoint looks at the last two days, so this needs events of today.
	w := f.writer(t, f.Pool, Options{})
	fill(t, w, 3)
	shut(t, w)
	f.checkpoint(t, k)
	exec(t, f.admin, `DELETE FROM audit.events WHERE seq = 3`)
	f.checkpoint(t, k)
	exec(t, f.Pool, `INSERT INTO audit.checkpoints (checkpoint_no, body, key_id, signature) VALUES (99, '{"alarms":[]}', 'k1', 'x')`)
	if s = state(); s.Alarms != 1 || time.Since(s.Alarmed) > time.Minute || s.Foreign != 1 {
		t.Errorf("events were removed: %+v", s)
	}
	exec(t, f.admin, `DELETE FROM audit.checkpoints`)
	if s = state(); !s.Checkpoint.IsZero() || !s.Written {
		t.Errorf("no checkpoint: %+v", s)
	}
}

func TestWatch(t *testing.T) {
	f := setup(t)
	w := f.writer(t, f.Pool, Options{FlushSize: 5000, Buffer: 2 * progressEvery})
	fill(t, w, progressEvery+10)
	shut(t, w)
	var told []int64
	r, err := f.verifier().Watch(t.Context(), today(), func(n int64) { told = append(told, n) })
	if err != nil || r.Rows != progressEvery+10 || !slices.Equal(told, []int64{progressEvery}) {
		t.Errorf("%+v, %v, %v", r, told, err)
	}
}
