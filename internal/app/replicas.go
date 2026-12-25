package app

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/app/db"
)

const (
	beatEvery = 5 * time.Second
	beatStale = 3 * beatEvery // a replica that was not seen for this long does not count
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
	bad   bool // the last beat failed; for logging changes only
}

func newReplicas(pool *pgxpool.Pool, name, version string, log *slog.Logger) *replicas {
	r := &replicas{q: db.New(pool), boot: uuid.NewV7(), name: name, ver: version, log: log}
	r.count.Store(1)
	return r
}

// alive is the last number that could be read, and never less than one.
func (r *replicas) alive() int { return int(r.count.Load()) }

// beat makes one sign of life. After a failure the old number stays: a database that is away says nothing about the others.
func (r *replicas) beat(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, beatEvery)
	defer cancel()
	if err := r.q.Beat(ctx, db.BeatParams{BootID: r.boot, Name: r.name, Version: r.ver}); err != nil {
		return err
	}
	n, err := r.q.CountReplicas(ctx, beatStale.Seconds())
	if err != nil {
		return err
	}
	r.count.Store(max(n, 1))
	return nil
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
