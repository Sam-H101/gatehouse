// Package recovery notices that the database went back in time, and puts the installation in order afterwards.
//
// A backup that was restored, and a standby that took over without the last commits, look like a database in good order. But what was taken away
// since then is back: a revoked token, a disabled person, a version of a tool that nobody should call any more. The database cannot tell, so
// the gateways compare the history of the server with the one that they worked with last (Watcher), and a person ends the matter with
// `gatehouse restore finish` (Finish). Nothing here ever gives anybody a right back.
package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/recovery/db"
	"example.com/gatehouse/internal/store"
)

const (
	watchEvery = 5 * time.Second
	askTimeout = 4 * time.Second
	// farBack is how much a failover may lose until it is treated like a restore. A standby that is a minute behind was no standby to fail over to.
	farBack = time.Minute
)

// ErrOtherHistory ends a gateway. Its text tells the operator what to do.
var ErrOtherHistory = errors.New("this database has another history than the one that Gatehouse has worked with: it was restored from a backup, " +
	"a standby took over while no gateway ran, or it was moved to another server. What was taken away since may be valid again, so nothing is served. " +
	"Look with \"gatehouse restore check\", and then run \"gatehouse restore finish\"")

// Lineage names a history of a PostgreSQL server.
type Lineage struct {
	System   string `json:"system"` // and which database there: see ops.lineage_now
	Timeline int64  `json:"timeline"`
}

func (l Lineage) String() string { return fmt.Sprintf("%s, timeline %d", l.System, l.Timeline) }

// State is what the database says about its history.
type State struct {
	Now     Lineage   // of the server
	Known   Lineage   // that Gatehouse has worked with
	SeenAt  time.Time // when a gateway last found both the same
	Doubt   string    // set: commits were lost, and nobody has looked into it yet
	DoubtAt time.Time
}

// Same reports whether the server still has the history that Gatehouse knows.
func (s *State) Same() bool { return s.Now == s.Known }

// Read asks the database.
func Read(ctx context.Context, d db.DBTX) (*State, error) {
	var s State
	var err error
	if s.Now, err = lineage(ctx, d); err != nil {
		return nil, err
	}
	r, err := db.New(d).Lineage(ctx)
	if err != nil {
		return nil, fmt.Errorf("history of the database: %w", err)
	}
	s.Known, s.SeenAt, s.Doubt = Lineage{r.SystemID, r.Timeline}, r.SeenAt.UTC(), r.Doubt
	if s.Doubt != "" {
		s.DoubtAt = r.DoubtAt.UTC()
	}
	return &s, nil
}

func lineage(ctx context.Context, d db.DBTX) (l Lineage, err error) {
	// sqlc does not know functions with several results.
	if err := d.QueryRow(ctx, `SELECT n.system_id, n.timeline FROM ops.lineage_now() n`).Scan(&l.System, &l.Timeline); err != nil {
		return l, fmt.Errorf("history of the database: %w", err)
	}
	return l, nil
}

// WatchOptions configure a Watcher.
type WatchOptions struct {
	Pool *pgxpool.Pool
	// Whole reports whether the database still has what this process stored in it last: audit.Writer.Whole.
	Whole   func(context.Context) (bool, error)
	Audit   audit.Recorder
	Log     *slog.Logger
	Metrics prometheus.Registerer
	Every   time.Duration // default 5 s
}

// Watcher compares the history of the database with the one that this process has worked with.
type Watcher struct {
	o     WatchOptions
	q     *db.Queries
	known State // as of the last look at which all was well
	doubt atomic.Pointer[string]
	slow  atomic.Pointer[standbys]
	bad   bool // the last look failed; for logging changes only
	// adopting is the history that this process has tried to write down, until it knows what became of that.
	adopting Lineage
	// untold are failovers that the audit log does not have yet. It takes no events at the moment of one, because the database was away until then.
	untold []audit.Event
}

// Open returns when the database has the history that Gatehouse has worked with. When it has another one, this process knows nothing about what is
// missing. Another replica that has run all the time may know, so as long as one is alive Open waits for its verdict, until ctx ends. Then, or when there is
// none, it returns ErrOtherHistory.
func Open(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) (*State, error) {
	for told := false; ; {
		s, err := Read(ctx, pool)
		if err != nil {
			return nil, err
		}
		if s.Same() {
			return s, nil
		}
		if !told {
			told = true
			log.WarnContext(ctx, "the database has another history than before", "history", s.Now.String(), "before", s.Known.String(), "last_seen", s.SeenAt)
		}
		alive, err := db.New(pool).AliveGateways(ctx)
		if err != nil {
			return nil, err
		}
		if alive == 0 {
			return nil, ErrOtherHistory
		}
		select {
		case <-ctx.Done():
			return nil, ErrOtherHistory
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// NewWatcher goes on from what Open has found.
func NewWatcher(o WatchOptions, from *State) *Watcher {
	if o.Every <= 0 {
		o.Every = watchEvery
	}
	w := &Watcher{o: o, q: db.New(o.Pool), known: *from}
	w.doubt.Store(&from.Doubt)
	if o.Metrics != nil {
		o.Metrics.MustRegister(w)
	}
	return w
}

type standbys struct{ connected, behind *int64 }

var (
	doubtDesc = prometheus.NewDesc("gatehouse_database_doubt",
		"1 after a failover that lost commits, until somebody has run gatehouse restore finish. What was taken away in the last moments before it may be valid again.", nil, nil)
	standbysDesc = prometheus.NewDesc("gatehouse_database_standbys", "Standbys that are connected to the database. Missing: gatehouse_owner is no member of pg_read_all_stats.", nil, nil)
	behindDesc   = prometheus.NewDesc("gatehouse_database_standby_lag_bytes", "What the slowest standby still has to apply. A failover to it would lose that. Missing: there is none.", nil, nil)
)

// Describe is part of prometheus.Collector.
func (w *Watcher) Describe(ch chan<- *prometheus.Desc) {
	ch <- doubtDesc
	ch <- standbysDesc
	ch <- behindDesc
}

// Collect is part of prometheus.Collector.
func (w *Watcher) Collect(ch chan<- prometheus.Metric) {
	doubt := 0.0
	if w.Doubt() != "" {
		doubt = 1
	}
	ch <- prometheus.MustNewConstMetric(doubtDesc, prometheus.GaugeValue, doubt)
	if s := w.slow.Load(); s != nil && s.connected != nil {
		ch <- prometheus.MustNewConstMetric(standbysDesc, prometheus.GaugeValue, float64(*s.connected))
		if s.behind != nil {
			ch <- prometheus.MustNewConstMetric(behindDesc, prometheus.GaugeValue, float64(*s.behind))
		}
	}
}

// Doubt says what is wrong, for the notices to administrators. Empty: nothing.
func (w *Watcher) Doubt() string { return *w.doubt.Load() }

// Run looks every few seconds until ctx ends. It returns ErrOtherHistory when the database went back so far that this process must not go on.
func (w *Watcher) Run(ctx context.Context) error {
	t := time.NewTicker(w.o.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		err := w.look(ctx)
		if errors.Is(err, ErrOtherHistory) {
			return err
		}
		if ctx.Err() == nil && (err != nil) != w.bad { // the snapshot of the policy refuses calls when the database is really away
			if w.bad = err != nil; w.bad {
				w.o.Log.WarnContext(ctx, "the history of the database cannot be compared", "error", err)
			} else {
				w.o.Log.InfoContext(ctx, "the history of the database can be compared again")
			}
		}
	}
}

func (w *Watcher) look(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	s, err := Read(ctx, w.o.Pool)
	if err != nil {
		return err
	}
	var slow standbys
	if err := w.o.Pool.QueryRow(ctx, `SELECT s.connected, s.behind FROM ops.standbys() s`).Scan(&slow.connected, &slow.behind); err != nil {
		return err
	}
	w.slow.Store(&slow)
	if s.Now == w.known.Now {
		// The same server with older content: a dump was loaded into it, or somebody put back a copy of its disk.
		if !s.Same() || w.known.SeenAt.Sub(s.SeenAt) > 0 {
			return w.stop(ctx, s)
		}
		w.doubt.Store(&s.Doubt)
		w.known = *s
		seen, err := w.q.Seen(ctx, db.SeenParams{SystemID: s.Now.System, Timeline: s.Now.Timeline})
		if err == nil {
			w.known.SeenAt = seen.UTC()
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return w.tell(ctx)
	}

	// Another server. Whoever adopted it already has decided how far it went back, but only this process knows whether its own events are there.
	back := w.known.SeenAt.Sub(s.SeenAt)
	if !s.Same() && back > farBack {
		return w.stop(ctx, s)
	}
	whole, err := w.o.Whole(ctx)
	if err != nil {
		return err
	}
	var doubt *string
	if !whole || back > 0 {
		text := fmt.Sprintf("a failover on %s UTC lost the last commits before it", time.Now().UTC().Format("2006-01-02 15:04"))
		doubt = &text
	}
	// A database that has only just come back can store this and lose the answer. The next look then finds it done, as if another replica had done it. Without this
	// memory nobody would tell. When it really was another one, the audit log has the event twice.
	again := w.adopting == s.Now
	w.adopting = s.Now
	adopted, err := w.q.Adopt(ctx, db.AdoptParams{SystemID: s.Now.System, Timeline: s.Now.Timeline, Doubt: doubt})
	if err == nil && adopted == 0 && doubt != nil {
		adopted, err = w.q.SetDoubt(ctx, *doubt)
	}
	if err != nil {
		return err
	}
	from := w.known.Now
	if s, err = Read(ctx, w.o.Pool); err != nil {
		return err
	}
	w.known = *s
	w.doubt.Store(&s.Doubt)
	if doubt != nil {
		w.o.Log.ErrorContext(ctx, "a failover of the database lost commits: what was taken away in the last moments before it may be valid again; see \"gatehouse restore check\"",
			"history", s.Now.String(), "before", from.String())
	} else {
		w.o.Log.WarnContext(ctx, "another database server took over; everything that this replica stored is there", "history", s.Now.String(), "before", from.String())
	}
	if adopted > 0 || again {
		e, err := failover(from, s.Now, doubt != nil)
		if err != nil {
			return err
		}
		w.untold = append(w.untold, e)
	}
	w.adopting = Lineage{}
	return w.tell(ctx)
}

func (w *Watcher) stop(ctx context.Context, s *State) error {
	w.o.Log.ErrorContext(ctx, "the database went back in time, so this replica stops", "history", s.Now.String(), "before", w.known.Now.String(),
		"seen_there", s.SeenAt, "seen_here", w.known.SeenAt)
	if s.Same() { // and so the next gateway would find nothing wrong: this one, when it is started again
		if err := w.q.Distrust(ctx, db.DistrustParams{SystemID: s.Now.System, Timeline: s.Now.Timeline}); err != nil {
			w.o.Log.ErrorContext(ctx, "the database could not be marked, so a gateway that starts now trusts it: stop them all, and run \"gatehouse restore finish\"", "error", err)
		}
	}
	return ErrOtherHistory
}

// EventFailover and EventRestore are the actions of this package in the audit log.
const (
	EventFailover = "system.failover"
	EventRestore  = "system.restore"
)

const resource = "maintenance"

func failover(from, to Lineage, lost bool) (audit.Event, error) {
	detail, err := json.Marshal(map[string]any{"from": from, "to": to, "lost": lost})
	return audit.Event{
		OccurredAt: time.Now(), RequestID: uuid.NewV7(), Action: EventFailover, Resource: resource, Decision: audit.Allow, Status: audit.OK, Detail: detail,
	}, err
}

// tell writes what the audit log does not have yet. After an error the next look tries again.
func (w *Watcher) tell(ctx context.Context) error {
	for len(w.untold) > 0 {
		if err := w.o.Audit.Log(ctx, w.untold[0]); err != nil {
			return err
		}
		w.untold = w.untold[1:]
	}
	return nil
}

// inTx runs f in a transaction with a deadline.
func inTx(ctx context.Context, pool *pgxpool.Pool, f func(context.Context, pgx.Tx, *db.Queries) error) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return store.Tx(ctx, pool, func(tx pgx.Tx) error { return f(ctx, tx, db.New(tx)) })
}
