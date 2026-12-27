package ops

import (
	"cmp"
	"context"
	"math"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/ops/db"
)

const (
	countEvery   = 10 * time.Second
	countTimeout = time.Minute
	// countChains and countEach bound one turn. A chain has one writer, so a turn takes much more than comes in meanwhile.
	countChains = 50
	countEach   = 20_000
	// countSince is how old a chain may be. It belongs to one UTC day, and a batch that could not be stored is tried for another one, so older
	// chains get no events any more.
	countSince = 72 * time.Hour
	keepHours  = 72 * time.Hour
	forgetEach = time.Hour
	leaseKept  = 7 * 24 * time.Hour
)

// Run keeps the figures of the dashboard and the values of the audit log's filters up to date, until ctx ends. Every replica runs it, and an
// advisory lock makes sure that one at a time works.
func (s *Service) Run(ctx context.Context) {
	failures, forgot := 0, time.Time{}
	for {
		more, err := s.count(ctx)
		if err == nil && time.Since(forgot) > forgetEach {
			if err = s.forget(ctx); err == nil {
				forgot = time.Now()
			}
		}
		if ctx.Err() != nil {
			return
		}
		wait := countEvery + rand.N(countEvery/10) //nolint:gosec // G404: jitter
		switch {
		case err != nil:
			if failures++; failures == 1 || failures%30 == 0 {
				s.log().ErrorContext(ctx, "the figures about calls could not be updated; they are made up for later", "failures", failures, "error", err)
			}
		case more:
			failures, wait = 0, 0
		default:
			failures = 0
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
	}
}

// count adds what was logged since the last turn. The cursors of the chains move in the same transaction as the figures, so an event counts
// once, whatever happens in between. more says that the chains had more than fits into a turn.
func (s *Service) count(ctx context.Context) (more bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, countTimeout)
	defer cancel()
	err = pgx.BeginFunc(ctx, s.guard.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if got, err := q.TryLock(ctx, "gatehouse.usage"); err != nil || !got {
			return err
		}
		// store.Open says why. Behind a pooler a transaction can get a connection that has not heard of it, and this runs every ten seconds.
		if _, err := tx.Exec(ctx, "SET LOCAL jit = off"); err != nil {
			return err
		}
		now, err := q.Now(ctx)
		if err != nil {
			return err
		}
		n, err := q.Count(ctx, db.CountParams{Since: now.Add(-countSince), Chains: countChains, Each: countEach})
		if err != nil {
			return err
		}
		more = n.More || n.Chains >= countChains && n.Events > 0
		if more || n.Chains >= countChains {
			return nil
		}
		return q.SetAsOf(ctx, now) // read before the events were: what was stored by then is counted
	})
	return more, err
}

// forget removes what nobody looks at any more. Cursors stay a day longer than their chains are looked at, or a clock that is set back would
// count a chain again.
func (s *Service) forget(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, countTimeout)
	defer cancel()
	now, err := s.q.Now(ctx)
	if err != nil {
		return err
	}
	for _, step := range []struct {
		f      func(context.Context, time.Time) error
		before time.Time
	}{
		{s.q.ForgetHours, now.Add(-keepHours)},
		{s.q.ForgetCursors, now.Add(-countSince - 24*time.Hour)},
		{s.q.ForgetLeases, now.Add(-leaseKept)},
		{s.q.ForgetValues, now.Add(-s.o.Config.Audit.Retention - 48*time.Hour)}, // no event has them any more
	} {
		if err := step.f(ctx, step.before); err != nil {
			return err
		}
	}
	return nil
}

// took is the upper end of a class in ops.call_hours. The classes are 19% wide.
func took(class int16) time.Duration {
	return time.Duration(float64(100*time.Microsecond) * math.Pow(2, float64(class)/4))
}

// hoursOf fills the hours without calls. The last one is the hour of now.
func hoursOf(rows []db.HoursRow, now time.Time) []admin.Hour {
	out := make([]admin.Hour, 24)
	first := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour)
	for i := range out {
		out[i].Start = first.Add(time.Duration(i) * time.Hour)
	}
	for _, r := range rows {
		if i := int(r.Hour.Sub(first) / time.Hour); i >= 0 && i < len(out) && !r.Hour.Before(first) {
			out[i].Calls, out[i].Denied, out[i].Refused, out[i].Failed = r.Calls, r.Denied, r.Refused, r.Failed
		}
	}
	return out
}

// toolsOf makes the list of the tools that were used most, the most used first. Refused calls count as calls and have no part in the time, because they
// did not run.
func toolsOf(rows []db.TopToolsRow) []admin.ToolUse {
	out := []admin.ToolUse{}
	for start := 0; start < len(rows); {
		end, ran := start, int64(0)
		u := admin.ToolUse{Tool: rows[start].Tool}
		for ; end < len(rows) && rows[end].Tool == u.Tool; end++ {
			r := &rows[end]
			u.Calls += r.Calls
			if r.Result == "failed" {
				u.Failed += r.Calls
			}
			if r.Result != "refused" {
				ran += r.Calls
			}
		}
		for i, sum := start, int64(0); i < end; i++ { // from fast to slow
			if rows[i].Result == "refused" {
				continue
			}
			if sum += rows[i].Calls; sum*100 >= ran*95 {
				u.P95 = took(rows[i].Took)
				break
			}
		}
		out, start = append(out, u), end
	}
	slices.SortStableFunc(out, func(a, b admin.ToolUse) int { return cmp.Compare(b.Calls, a.Calls) }) // they come by name
	return out
}
