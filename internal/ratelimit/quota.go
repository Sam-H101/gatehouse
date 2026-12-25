package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/ratelimit/db"
	"example.com/gatehouse/internal/store"
)

// Daily quotas live in three places. Valkey has the count that decides. The database has the sum of what every replica wrote.
// Each replica holds what it admitted since its last write. A count that is missing in Valkey is therefore the database's sum
// plus at most a few seconds of the other replicas, and raise() repairs even that after they have written.

const (
	writeEvery = 2 * time.Second
	writeBatch = 1000
	keepDays   = 90
	pruneEvery = 6 * time.Hour
)

type usage struct {
	counter
	used int64
}

type quotaStore interface {
	use(ctx context.Context, day int64, counters []string) (map[string]int64, error)
	// add adds to the counters and returns their new totals.
	add(ctx context.Context, batch []usage) ([]usage, error)
	prune(ctx context.Context, before int64) error
}

func (l *Limits) tooManyPending() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.pending) >= maxPending
}

// totals returns what is known of today's counts: the database and this replica's own calls that are not in it yet.
func (l *Limits) totals(ctx context.Context, day int64, keys []string) ([]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := l.gate.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer l.gate.Release(1)
	used, err := l.store.use(ctx, day, keys)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]int64, len(keys))
	for i, k := range keys {
		out[i] = used[k] + l.pending[counter{day, k}]
	}
	return out, nil
}

func (l *Limits) writeLoop(ctx context.Context) {
	t := time.NewTicker(writeEvery)
	defer t.Stop()
	failing := false
	var pruned time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-l.wake:
		}
		err := l.write(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			l.met.writeFailures.Inc()
			if !failing {
				l.log.Error("daily counts cannot be written", "error", err)
			}
		case failing:
			l.log.Info("daily counts are written again")
		}
		failing = err != nil
		if l.Shared() {
			if err := l.raise(ctx); err != nil && ctx.Err() == nil {
				l.valkeyFailed(err)
			}
		}
		if now := l.now(); err == nil && now.Sub(pruned) >= pruneEvery {
			pruned = now
			if err := l.store.prune(ctx, now.Unix()/86400-keepDays); err != nil && ctx.Err() == nil {
				l.log.Warn("old daily counts could not be removed", "error", err)
			}
		}
	}
}

// write moves pending counts to the database. When the outcome of a batch is unknown (the connection broke while it was
// committed) the batch is written again: a quota may then end a little early, but never late.
func (l *Limits) write(ctx context.Context) error {
	for {
		done, err := l.writeOne(ctx)
		if err != nil || done {
			return err
		}
	}
}

func (l *Limits) writeOne(ctx context.Context) (done bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := l.gate.Acquire(ctx, loads); err != nil {
		return false, err
	}
	defer l.gate.Release(loads)
	l.mu.Lock()
	batch := make([]usage, 0, min(len(l.pending), writeBatch))
	for c, n := range l.pending {
		if len(batch) == writeBatch {
			break
		}
		batch = append(batch, usage{c, n})
		delete(l.pending, c)
	}
	l.mu.Unlock()
	if len(batch) == 0 {
		return true, nil
	}
	sums, err := l.store.add(ctx, batch)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		for _, u := range batch {
			l.pending[u.counter] += u.used
		}
		return false, err
	}
	if l.valkey != nil {
		for _, u := range sums {
			l.behind[u.counter] = max(l.behind[u.counter], u.used)
		}
	}
	return len(batch) < writeBatch, nil
}

// raise tells Valkey the totals of the database, for counters that this replica wrote.
func (l *Limits) raise(ctx context.Context) error {
	l.mu.Lock()
	today := int64(0)
	for c := range l.behind {
		today = max(today, c.day)
	}
	var batch []usage
	for c, n := range l.behind {
		if c.day == today {
			batch = append(batch, usage{c, n + l.pending[c]})
		}
	}
	clear(l.behind)
	l.mu.Unlock()
	for i := 0; i < len(batch); i += scriptBatch {
		if err := l.valkey.raise(ctx, today, batch[i:min(i+scriptBatch, len(batch))]); err != nil {
			l.mu.Lock()
			for _, u := range batch[i:] {
				l.behind[u.counter] = max(l.behind[u.counter], u.used)
			}
			l.mu.Unlock()
			return err
		}
	}
	return nil
}

type pgQuota struct{ pool *pgxpool.Pool }

func pgDay(day int64) pgtype.Date {
	return pgtype.Date{Time: time.Unix(day*86400, 0).UTC(), Valid: true}
}

func (p *pgQuota) use(ctx context.Context, day int64, counters []string) (map[string]int64, error) {
	rows, err := db.New(p.pool).QuotaUse(ctx, db.QuotaUseParams{Day: pgDay(day), Counters: counters})
	if err != nil {
		return nil, fmt.Errorf("read daily counts: %w", err)
	}
	out := make(map[string]int64, len(rows))
	for _, r := range rows {
		out[r.Counter] = r.Used
	}
	return out, nil
}

func (p *pgQuota) add(ctx context.Context, batch []usage) ([]usage, error) {
	arg := db.AddQuotaUseParams{
		Days: make([]pgtype.Date, len(batch)), Counters: make([]string, len(batch)), Uses: make([]int64, len(batch)),
	}
	for i, u := range batch {
		arg.Days[i], arg.Counters[i], arg.Uses[i] = pgDay(u.day), u.key, u.used
	}
	rows, err := db.New(p.pool).AddQuotaUse(ctx, arg)
	if err != nil {
		return nil, fmt.Errorf("write daily counts: %w", err)
	}
	out := make([]usage, len(rows))
	for i, r := range rows {
		out[i] = usage{counter{r.Day.Time.Unix() / 86400, r.Counter}, r.Used}
	}
	return out, nil
}

func (p *pgQuota) prune(ctx context.Context, before int64) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return store.Tx(ctx, p.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if mine, err := q.LockQuotaPrune(ctx); err != nil || !mine {
			return err
		}
		_, err := q.DeleteOldQuotaUse(ctx, pgDay(before))
		return err
	})
}

// noStore forgets everything.
type noStore struct{}

func (noStore) use(context.Context, int64, []string) (map[string]int64, error) { return nil, nil }
func (noStore) add(context.Context, []usage) ([]usage, error)                  { return nil, nil }
func (noStore) prune(context.Context, int64) error                             { return nil }
