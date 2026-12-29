package app

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"runtime/debug"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/app/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/store"
)

// keepApprovals is how long a decided or expired call stays readable, and a standing permission that is over. The audit log keeps the decision itself.
const keepApprovals = 30 * 24 * time.Hour

// job is work that one replica does for all of them.
type job struct {
	name  string
	every time.Duration
	most  time.Duration // one run
	// run returns how many rows it removed.
	run func(ctx context.Context) (int64, error)
}

type jobMetrics struct {
	runs    *prometheus.CounterVec
	removed *prometheus.CounterVec
	success *prometheus.GaugeVec
}

func newJobMetrics(r prometheus.Registerer) *jobMetrics {
	m := &jobMetrics{
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_job_runs_total", Help: "Runs of scheduled jobs. \"skipped\" means that another replica was at it.",
		}, []string{"job", "result"}),
		removed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_job_removed_rows_total", Help: "Rows that scheduled jobs removed.",
		}, []string{"job"}),
		success: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatehouse_job_last_success_timestamp_seconds", Help: "When a scheduled job of this replica last succeeded.",
		}, []string{"job"}),
	}
	r.MustRegister(m.runs, m.removed, m.success)
	return m
}

type jobs struct {
	pool    *pgxpool.Pool
	log     *slog.Logger
	metrics *jobMetrics
	list    []job
}

func newJobs(pool *pgxpool.Pool, log *slog.Logger, m *jobMetrics, waiting *approvals.DB, keys *invoke.Keys) *jobs {
	q := db.New(pool)
	return &jobs{pool: pool, log: log, metrics: m, list: []job{
		{"approvals", 10 * time.Minute, 2 * time.Minute, func(ctx context.Context) (int64, error) { return waiting.Clean(ctx, keepApprovals) }},
		{"idempotency", 5 * time.Minute, 2 * time.Minute, keys.Clean},
		{"oauth", 10 * time.Minute, 5 * time.Minute, func(ctx context.Context) (int64, error) {
			return cleanAll(ctx, q.CleanTransactions, q.CleanCodes, q.CleanRefreshTokens, q.CleanAccessTokens, q.CleanUsedValues, q.CleanDocuments)
		}},
		{"replicas", time.Hour, time.Minute, q.CleanReplicas},
	}}
}

// cleanAll repeats each statement until it finds nothing. One that fails does not keep the others from running.
func cleanAll(ctx context.Context, statements ...func(context.Context) (int64, error)) (total int64, err error) {
	for _, f := range statements {
		for {
			n, e := f(ctx)
			total += n
			if e != nil {
				err = errors.Join(err, e)
			}
			if e != nil || n == 0 {
				break
			}
		}
	}
	return total, err
}

// run does every job on its own schedule until ctx ends, but never two at the same time: each holds a connection for its lock and
// takes another one for its work, so in a small pool a few of them together would wait for each other, and every call with them.
func (j *jobs) run(ctx context.Context) {
	next := func(one job) time.Time {
		// Replicas that start together would otherwise all come at the same moment.
		return time.Now().Add(one.every/2 + rand.N(one.every)) //nolint:gosec // G404: no secret depends on it
	}
	due := make([]time.Time, len(j.list))
	for i, one := range j.list {
		due[i] = next(one)
	}
	for {
		first := 0
		for i := range due {
			if due[i].Before(due[first]) {
				first = i
			}
		}
		if !sleep(ctx, time.Until(due[first])) {
			return
		}
		j.once(ctx, j.list[first])
		due[first] = next(j.list[first])
	}
}

// once runs a job unless another replica is at it. The lock belongs to a transaction, so it is gone when this process or its
// connection is, and it also works through a pooler.
func (j *jobs) once(ctx context.Context, one job) {
	ctx, cancel := context.WithTimeout(ctx, one.most)
	defer cancel()
	result, removed := "ok", int64(0)
	err := store.Tx(ctx, j.pool, func(tx pgx.Tx) (err error) {
		got, err := db.New(tx).TryJobLock(ctx, one.name)
		if err != nil {
			return err
		}
		if !got {
			result = "skipped"
			return nil
		}
		defer func() {
			if v := recover(); v != nil {
				j.log.ErrorContext(ctx, "a scheduled job panicked", "job", one.name, "panic", v, "stack", string(debug.Stack()))
				err = errors.New("panic")
			}
		}()
		removed, err = one.run(ctx)
		return err
	})
	j.metrics.removed.WithLabelValues(one.name).Add(float64(removed))
	switch {
	case err != nil && errors.Is(context.Cause(ctx), context.Canceled): // the process stops
		return
	case err != nil:
		result = "failed"
		j.log.WarnContext(ctx, "a scheduled job failed", "job", one.name, "error", err)
	case result == "ok":
		j.metrics.success.WithLabelValues(one.name).SetToCurrentTime()
		if removed > 0 {
			j.log.InfoContext(ctx, "a scheduled job removed old rows", "job", one.name, "rows", removed)
		}
	}
	j.metrics.runs.WithLabelValues(one.name, result).Inc()
}
