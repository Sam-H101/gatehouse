package app

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/app/db"
	"example.com/gatehouse/internal/telemetry"
)

const (
	beatEvery = 5 * time.Second
	beatStale = 3 * beatEvery // a replica that was not seen for this long does not count
	// clockApart is how much the clock of this machine may differ from the one of the database. Replicas compare times that others wrote: with
	// clocks a minute apart they refuse the access tokens of each other.
	clockApart = time.Second
)

// replicas tells the others that this process is alive and knows how many there are. While Valkey is down, every replica
// allows its share of a limit, so the number has to be at hand without a query.
type replicas struct {
	q     *db.Queries
	boot  uuid.UUID
	name  string
	ver   string
	log   *slog.Logger
	count atomic.Int64
	clock atomic.Int64       // how far the clock of this machine is behind the one of the database, in nanoseconds; negative: ahead
	bad   bool               // the last beat failed; for logging changes only
	apart telemetry.Reminder // the clocks differed at the last beat
	now   func() time.Time
}

func newReplicas(pool *pgxpool.Pool, name, version string, log *slog.Logger) *replicas {
	r := &replicas{q: db.New(pool), boot: uuid.NewV7(), name: name, ver: version, log: log, now: time.Now}
	r.count.Store(1)
	return r
}

// alive is the last number that could be read, and never less than one.
func (r *replicas) alive() int { return int(r.count.Load()) }

// beat makes one sign of life. After a failure the old number stays: a database that is away says nothing about the others.
func (r *replicas) beat(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, beatEvery)
	defer cancel()
	asked := r.now()
	theirs, err := r.q.Beat(ctx, db.BeatParams{BootID: r.boot, Name: r.name, Version: r.ver})
	if err != nil {
		return err
	}
	r.compare(ctx, asked, r.now(), theirs)
	n, err := r.q.CountReplicas(ctx, beatStale.Seconds())
	if err != nil {
		return err
	}
	r.count.Store(max(n, 1))
	return nil
}

// compare warns when the clocks of this machine and of the database are apart. The database read its clock at some moment between asked and
// answered, which are times of the clock here. So a slow answer is no difference, and neither is it when the clock here is set forward or back in between.
func (r *replicas) compare(ctx context.Context, asked, answered, theirs time.Time) {
	first, last := asked.Round(0), answered.Round(0) // as the clock shows them: the monotonic time does not know that it was set
	if last.Before(first) {
		first, last = last, first
	}
	var behind time.Duration // negative: this machine is ahead
	if theirs.After(last) {
		behind = theirs.Sub(last)
	} else if theirs.Before(first) {
		behind = theirs.Sub(first)
	}
	r.clock.Store(int64(behind))
	if behind.Abs() <= clockApart {
		if r.apart.Over() {
			r.log.InfoContext(ctx, "the clock of this machine agrees with the one of the database again")
		}
	} else if r.apart.Due(asked) {
		r.log.WarnContext(ctx, "the clock of this machine differs from the one of the database; synchronise the clocks of all machines, or replicas refuse each other's access tokens",
			"behind", behind.Round(time.Millisecond).String())
	}
}

// run beats until ctx ends and then takes this replica off the list, so that the others count right at once.
func (r *replicas) run(ctx context.Context) {
	for {
		if err := r.beat(ctx); ctx.Err() == nil && (err != nil) != r.bad {
			if r.bad = err != nil; r.bad {
				r.log.WarnContext(ctx, "this replica cannot report that it is alive", "error", err)
			} else {
				r.log.InfoContext(ctx, "this replica reports again that it is alive", "replicas", r.alive())
			}
		}
		if !sleep(ctx, beatEvery) {
			break
		}
	}
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := r.q.Leave(last, r.boot); err != nil {
		r.log.WarnContext(ctx, "this replica could not take itself off the list; it counts for a few more seconds", "error", err)
	}
}
