package audit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/keys"
)

const (
	partitionsEvery = time.Hour
	sealEvery       = time.Minute
	sealTimeout     = 30 * time.Minute // a day of 26 million events takes about a minute
	partitionsLow   = 3
	// overdueAfter is how long the daily run of the retention job may take to come and drop a day that is old enough.
	overdueAfter = 48 * time.Hour
	// quietFor is how long a checkpoint may stay the newest one while nothing happens.
	quietFor = time.Minute
	// Every checkpoint that covers new events is named in the log of the process that wrote it. Logs are usually shipped somewhere else, and
	// there the line is a proof against whoever owns the database. Whatever happened after the last line can vanish unseen, so none is left
	// out. anchorEvery is how often every replica also names the newest one that it knows, when it wrote none itself or nothing happens.
	anchorEvery = 10 * time.Minute
	// anchorLine is the text of that line. Copy finds it in a log.
	anchorLine = "audit checkpoint"
)

// KeeperOptions configure a Keeper.
type KeeperOptions struct {
	Every     time.Duration // between two checkpoints of the installation, default 5 s
	Retention time.Duration // audit.retention. The keeper drops nothing, it only shows which days should be gone; 0: none
	Metrics   *Metrics
	Log       *slog.Logger
}

// Keeper does the regular work on the log: partitions for the next days, signed checkpoints, seals for closed days. Every replica
// runs one, and advisory locks make sure that one at a time works.
type Keeper struct {
	pool *pgxpool.Pool
	q    *db.Queries
	keys Keys
	o    KeeperOptions

	// seen is the newest checkpoint that this process knows of. It outlives a deletion in the database.
	seen   *Anchor
	named  time.Time          // when a checkpoint was last written to the process log
	sealed map[time.Time]bool // days whose seal was checked already; false: with findings
}

func NewKeeper(pool *pgxpool.Pool, k Keys, o KeeperOptions) *Keeper {
	o.Every = either(o.Every, 5*time.Second)
	if o.Metrics == nil {
		o.Metrics = NewMetrics(nil)
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Keeper{pool: pool, q: db.New(pool), keys: k, o: o, sealed: map[time.Time]bool{}}
}

// Run works until ctx ends. It returns after the work in progress has ended.
func (k *Keeper) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { k.repeat(ctx, "partitions", partitionsEvery, 30*time.Second, k.partitions) })
	wg.Go(func() { k.repeat(ctx, "checkpoint", k.o.Every, 20*time.Second, k.checkpoint) })
	wg.Go(func() { k.repeat(ctx, "seal", sealEvery, sealTimeout, k.seal) })
	wg.Wait()
}

func (k *Keeper) repeat(ctx context.Context, step string, every, timeout time.Duration, f func(context.Context) error) {
	failures := 0
	for {
		turn, cancel := context.WithTimeout(ctx, timeout)
		err := f(turn)
		cancel()
		if ctx.Err() != nil {
			return
		}
		next := every
		if err != nil {
			k.o.Metrics.fail(step)
			if failures++; failures == 1 || failures%20 == 0 {
				k.o.Log.Error("audit maintenance failed", "step", step, "failures", failures, "error", err)
			}
			next = min(every, 10*time.Second)
		} else {
			failures = 0
		}
		select { // up to a tenth less, so that replicas that started together do not stay in step
		case <-time.After(next - rand.N(next/10+1)): //nolint:gosec // G404: jitter
		case <-ctx.Done():
			return
		}
	}
}

func (k *Keeper) partitions(ctx context.Context) error {
	_, err := k.q.EnsurePartitions(ctx, partitionsAhead+1)
	days, derr := listDays(ctx, k.q) // also when creating them failed: that is when the number matters
	now, nerr := k.q.Now(ctx)
	if derr != nil || nerr != nil {
		return errors.Join(err, derr, nerr)
	}
	left := 0
	for d := startOf(now).AddDate(0, 0, 1); slices.ContainsFunc(days, is(d)); d = d.AddDate(0, 0, 1) {
		left++
	}
	k.o.Metrics.partitions.Set(float64(left))
	if left < partitionsLow {
		k.o.Log.Error("the audit log will soon have no partition, and then every call fails", "days_left", left)
	}
	return err
}

// checkpoint signs the current end of every chain, unless another replica has just done so. Before that it compares the log
// with the heads of the checkpoint before, and signs the differences as alarms: otherwise the next checkpoint would simply confirm what a
// deletion left behind.
func (k *Keeper) checkpoint(ctx context.Context) error {
	var now outcome
	err := pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) (err error) {
		now, err = k.writeCheckpoint(ctx, tx)
		return err
	})
	if err != nil || now.No == 0 {
		return err
	}
	// Only now is it committed, so only now may this process insist on it.
	k.seen = &now.Anchor
	k.o.Metrics.checkpoint.Store(now.stored.UnixMicro())
	for _, a := range now.alarms {
		k.o.Metrics.alarms.WithLabelValues("checkpoint").Inc()
		k.o.Log.Error("the audit log was changed", "finding", a.String(), "checkpoint", now.No)
	}
	if now.news || time.Since(k.named) > anchorEvery {
		k.named = time.Now()
		k.o.Log.Info(anchorLine, "anchor", now.String())
	}
	return nil
}

// outcome is the newest checkpoint after a turn. alarms and news are set only when this turn wrote it.
type outcome struct {
	Anchor
	stored time.Time
	alarms []Finding
	news   bool // it says something that no checkpoint before it did
}

// writeCheckpoint returns the zero value when another replica is at work.
func (k *Keeper) writeCheckpoint(ctx context.Context, tx pgx.Tx) (n outcome, err error) {
	q := db.New(tx)
	if got, err := q.TryLock(ctx, "gatehouse.audit.checkpoint"); err != nil || !got {
		return n, err
	}
	t := newTrust(k.keys.Verifiers(keys.AuditSigning))
	last, err := t.findNewest(ctx, q)
	if err != nil {
		return n, err
	}
	var f findings
	if k.seen != nil {
		ok, err := q.CheckpointExists(ctx, db.CheckpointExistsParams{CheckpointNo: k.seen.No, Hash: k.seen.Hash[:]})
		if err != nil {
			return n, err
		}
		if !ok {
			f.add(0, k.seen.No, "it existed and is gone")
		}
	}
	at, err := q.Now(ctx)
	if err != nil {
		return n, err
	}
	b := checkpointBody{Type: checkpointType, No: 1, Prev: noHash, Time: at.UTC()}
	if last != nil {
		if len(f.list) == 0 && at.Sub(last.stored) < k.o.Every*8/10 {
			return outcome{Anchor: last.Anchor, stored: last.stored}, nil
		}
		t.learn(last.body.Keys)
		b.No, b.Prev = last.No+1, hex.EncodeToString(last.Hash[:])
		if err := missingHeads(ctx, tx, &f, last.body.Heads); err != nil {
			return n, err
		}
	} else if err := k.afterLongPause(ctx, q, t, &b, &f); err != nil {
		return n, err
	}
	if k.seen != nil {
		b.No = max(b.No, k.seen.No+1) // never give a number twice
	}
	if b.Heads, err = heads(ctx, tx, startOf(at).AddDate(0, 0, -1)); err != nil {
		return n, err
	}
	n.news = last == nil || len(f.list) > 0 || !slices.Equal(b.Heads, last.body.Heads)
	if !n.news && at.Sub(last.stored) < quietFor {
		return outcome{Anchor: last.Anchor, stored: last.stored}, nil
	}
	b.Alarms, b.Keys = f.list, t.names()
	body, err := encode(b)
	if err != nil {
		return n, err
	}
	id, sig, err := sign(k.keys, body)
	if err != nil {
		return n, err
	}
	n.Anchor, n.alarms = anchorOf(b.No, string(body)), b.Alarms
	n.stored, err = q.AddCheckpoint(ctx, db.AddCheckpointParams{CheckpointNo: b.No, Body: string(body), KeyID: id, Signature: sig})
	return n, err
}

// afterLongPause continues the numbers when there is no checkpoint at all: either the log is new, or retention has dropped the last
// day on which one was written, and then the seal of that day names it.
func (k *Keeper) afterLongPause(ctx context.Context, q *db.Queries, t trust, b *checkpointBody, f *findings) error {
	dropped, err := droppedRanges(ctx, q, t)
	if err != nil {
		return err
	}
	for _, r := range dropped {
		if r.Last >= b.No {
			b.No, b.Prev = r.Last+1, r.LastHash
		}
	}
	if len(dropped) > 0 {
		return nil
	}
	old, err := q.OlderChainExists(ctx)
	if old {
		f.add(0, 0, "the log is older than an hour, and there is no genuine checkpoint")
	}
	return err
}

// heads returns the newest event of every chain since a day.
func heads(ctx context.Context, tx pgx.Tx, since time.Time) ([]head, error) {
	rows, err := tx.Query(ctx, `SELECT w.writer_id, e.seq, e.logged_at, e.hash FROM audit.writers w CROSS JOIN LATERAL (
			SELECT e.seq, e.logged_at, e.hash FROM audit.events e WHERE e.writer_id = w.writer_id AND e.logged_at >= $1
			ORDER BY e.seq DESC, e.logged_at DESC LIMIT 1) e
		WHERE w.started_at >= $1 - interval '1 day' ORDER BY w.writer_id`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (h head, err error) {
		var at time.Time
		var hash []byte
		err = r.Scan(&h.Chain, &h.Seq, &at, &hash)
		h.At, h.Hash = at.UnixMicro(), hex.EncodeToString(hash)
		return h, err
	})
}

// seal verifies and signs every closed day that has no genuine seal yet. The retention job closes days and waits for this,
// because it has no signing key.
func (k *Keeper) seal(ctx context.Context) error {
	days, err := listDays(ctx, k.q)
	if err != nil {
		return err
	}
	now, err := k.q.Now(ctx)
	if err != nil {
		return err
	}
	t, _, err := (&Verifier{DB: k.pool, Keys: k.keys}).trust(ctx, k.q)
	if err != nil {
		return err
	}
	k.outside(ctx)
	keep, err := k.keepFor(ctx)
	if err != nil {
		return err
	}
	open, damaged, overdue := 0, 0, 0
	var errs []error
	for _, d := range days {
		if !d.Day.Before(startOf(now)) {
			continue
		}
		if keep > 0 && d.Day.AddDate(0, 0, 1).Add(keep+overdueAfter).Before(now) {
			overdue++
		}
		if clean, known := k.sealed[d.Day]; known {
			if !clean {
				damaged++
			}
			continue
		}
		b, _, err := t.findSeal(ctx, k.q, d.Day)
		if err == nil && b == nil && d.Closed {
			err = pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) (err error) {
				b, err = sealDay(ctx, tx, d.Day, k.keys, t)
				return err
			})
			if err == nil && b != nil {
				k.reportSeal(b)
			}
		}
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("day %s: %w", d.Day.Format(time.DateOnly), err))
			open++
		case b == nil:
			open++
		default:
			if k.sealed[d.Day] = b.clean(); !b.clean() {
				damaged++
			}
		}
	}
	k.o.Metrics.unsealed.Set(float64(open))
	k.o.Metrics.damaged.Set(float64(damaged))
	k.o.Metrics.overdue.Set(float64(overdue))
	return errors.Join(errs...)
}

// keepFor is how long a day stays: the setting, or the floor that only the owner of the database can lower. 0: not known.
func (k *Keeper) keepFor(ctx context.Context) (time.Duration, error) {
	if k.o.Retention <= 0 {
		return 0, nil
	}
	seconds, err := k.q.MinRetention(ctx)
	return max(k.o.Retention, time.Duration(seconds)*time.Second), err
}

// outside finds out when somebody outside of the database last confirmed a checkpoint. Nobody can confirm that the log of a process is kept
// somewhere, so that way does not count here.
func (k *Keeper) outside(ctx context.Context) {
	r, err := k.q.OutsideCopy(ctx)
	if err != nil {
		k.o.Metrics.fail("copy")
		return // the age goes on growing
	}
	if r.Newest.Unix() > 0 {
		k.o.Metrics.outside.Store(time.Now().Add(-r.Now.Sub(r.Newest)).UnixMicro())
	}
}

func (k *Keeper) reportSeal(b *sealBody) {
	k.o.Log.Info("audit day sealed", "day", b.Day, "events", b.Rows, "chains", len(b.Chains))
	if !b.clean() {
		k.o.Metrics.alarms.WithLabelValues("seal").Inc()
		k.o.Log.Error("an audit day was sealed with findings, so it will not be dropped automatically", "day", b.Day,
			"findings", len(b.Findings)+len(b.Signed)+b.More)
	}
}

// sealDay verifies a closed day and signs what it found. It does not refuse a day with findings: whoever has the application role can
// insert one false event, and a refusal would then stop retention for ever. nil: another replica is at work.
func sealDay(ctx context.Context, tx pgx.Tx, day time.Time, k Keys, t trust) (*sealBody, error) {
	q := db.New(tx)
	if got, err := q.TryLock(ctx, "gatehouse.audit.seal"); err != nil || !got {
		return nil, err
	}
	if b, _, err := t.findSeal(ctx, q, day); err != nil || b != nil {
		return b, err // another replica was faster
	}
	days, err := listDays(ctx, q)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(days, is(day)); i < 0 || !days[i].Closed {
		return nil, errOpen // events could still be added behind the seal
	}
	d, err := readDay(ctx, tx, day, t, func(int64) {})
	if err != nil {
		return nil, err
	}
	b := &sealBody{
		Type: sealType, Day: day.Format(time.DateOnly), Rows: d.rows, Chains: d.chains, Checkpoints: d.checkpoints,
		Findings: d.events.list, Signed: d.signed.list, More: d.events.more + d.signed.more, Keys: t.names(),
	}
	body, err := encode(b)
	if err != nil {
		return nil, err
	}
	id, sig, err := sign(k, body)
	if err != nil {
		return nil, err
	}
	_, err = q.AddSeal(ctx, db.AddSealParams{Day: date(day), Body: string(body), KeyID: id, Signature: sig})
	return b, err
}

var errOpen = errors.New("audit: the day is not closed")
