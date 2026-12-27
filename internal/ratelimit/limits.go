package ratelimit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/semaphore"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/telemetry"
)

const (
	maxPending = 100_000 // daily counters that wait to be written
	maxOrphans = 10_000
	loads      = 8 // reads of daily counts at once
)

// Options of a limiter.
type Options struct {
	// Valkey without addresses keeps every limit in memory. That is right for exactly one replica.
	Valkey config.Valkey
	// DB keeps the daily counts, so that a restart, of Gatehouse or of Valkey, does not start the day again.
	DB *pgxpool.Pool
	// Replicas returns how many replicas are alive. It is asked for every call while Valkey is down, so it must answer from
	// memory. When it cannot know, it should go on with the last number that it knew. nil: 1.
	Replicas func() int
	Log      *slog.Logger
	Metrics  prometheus.Registerer // nil: none
}

// Limits is the Limiter of a process. Run must run for as long as it is used.
type Limits struct {
	log      *slog.Logger
	now      func() time.Time
	replicas func() int
	store    quotaStore
	valkey   *valkeyConn // nil: everything in memory
	met      *metrics

	away, unwritten telemetry.Reminder // Valkey does not answer; the daily counts cannot be written

	// gate lets reads of daily counts run side by side, but never beside a write: what is just being written is neither in
	// the database nor in pending for certain, and would be counted twice or not at all.
	gate *semaphore.Weighted

	mu        sync.Mutex
	closed    bool
	callers   *table
	strangers *table              // see Rate.Stranger
	running   map[string]int      // calls of this replica per slot key, however they were admitted
	leases    map[string][]string // the same by lease id, for the renewal
	orphans   map[string][]string // leases that may still be in Valkey although their call has ended
	pending   map[counter]int64   // calls per daily counter that are not in the database yet
	behind    map[counter]int64   // totals in the database that Valkey may not know
	shares    map[string]*share   // what this replica may hand out of a daily quota without Valkey
	shareDay  int64
	wake      chan struct{} // pending is large
}

// counter is a daily quota on one day, in days since 1970.
type counter struct {
	day int64
	key string
}

// share is this replica's part of what was left of a quota when it began to decide alone.
type share struct{ used, taken int64 }

var _ Limiter = (*Limits)(nil)

// New makes the limiter that opts describe. A Valkey that cannot be reached is no error: the limits then come from memory
// until it answers.
func New(opts Options) (*Limits, error) {
	if opts.DB == nil {
		return nil, errors.New("rate limits need a database for the daily counts")
	}
	l := newLimits(&pgQuota{pool: opts.DB}, time.Now)
	if opts.Log != nil {
		l.log = opts.Log
	}
	if opts.Replicas != nil {
		l.replicas = opts.Replicas
	}
	if len(opts.Valkey.Addresses) > 0 {
		v, err := newValkeyConn(opts.Valkey)
		if err != nil {
			return nil, err
		}
		l.valkey = v
	}
	if err := l.met.register(opts.Metrics, l); err != nil {
		return nil, err
	}
	if l.valkey != nil {
		if err := l.valkey.connect(); err != nil {
			l.valkey.trip()
			l.away.Due(l.now())
			l.log.Error("Valkey cannot be reached: every replica applies its share of the limits from memory", "error", err)
		}
	}
	return l, nil
}

// NewMemory makes a limiter that keeps everything in memory and forgets it, for tests and tools.
func NewMemory(now func() time.Time) *Limits { return newLimits(noStore{}, now) }

func newLimits(s quotaStore, now func() time.Time) *Limits {
	return &Limits{
		log: slog.New(slog.DiscardHandler), now: now, replicas: func() int { return 1 }, store: s, met: newMetrics(),
		gate: semaphore.NewWeighted(loads), wake: make(chan struct{}, 1),
		callers: newTable(), strangers: newTable(), running: map[string]int{}, leases: map[string][]string{}, orphans: map[string][]string{},
		pending: map[counter]int64{}, behind: map[counter]int64{}, shares: map[string]*share{},
	}
}

// Shared reports whether the limits are shared through Valkey at this moment. A limiter without Valkey never shares.
func (l *Limits) Shared() bool { return l.valkey != nil && !l.valkey.open.Load() }

// Admit implements Limiter.
func (l *Limits) Admit(ctx context.Context, rates []Rate, slots []Slot, quotas []Quota) (func(), error) {
	q, err := newRequest(rates, slots, quotas)
	if err != nil {
		return func() {}, err
	}
	if len(q.rates)+len(q.slots)+len(q.quotas) == 0 {
		return func() {}, nil
	}
	if len(q.quotas) > 0 && l.tooManyPending() {
		return func() {}, l.fail("too many daily counts wait to be written", nil)
	}
	id := rand.Text()
	if l.Shared() {
		if decided, err := l.admitShared(ctx, id, q); decided {
			if err != nil {
				return func() {}, err
			}
			return l.releaser(context.WithoutCancel(ctx), id, q), nil
		}
	}
	if err := l.admitLocal(ctx, id, q); err != nil {
		if l.valkey != nil {
			l.orphan(id, q) // Valkey may have admitted the call and only the answer was lost
		}
		return func() {}, err
	}
	return l.releaser(context.WithoutCancel(ctx), id, q), nil
}

func (l *Limits) fail(why string, cause error) *core.Error {
	l.met.decided("memory", byFailure)
	return unavailable(why, cause)
}

func unavailable(why string, cause error) *core.Error {
	e := &core.Error{Kind: core.Unavailable, Message: "limits cannot be checked at the moment", RetryAfter: time.Second}
	return e.Because(errors.Join(errors.New(why), cause))
}

// admitShared asks Valkey. decided is false when it did not answer: then this replica decides alone.
func (l *Limits) admitShared(ctx context.Context, id string, q request) (decided bool, err error) {
	var day int64
	var seeds []int64
	for range 3 {
		a, err := l.valkey.decide(ctx, id, q, day, seeds)
		if err != nil {
			if ctx.Err() != nil { // the caller gave up, which says nothing about Valkey
				l.orphan(id, q)
				return true, fmt.Errorf("rate limit: %w", ctx.Err())
			}
			l.valkeyFailed(err)
			return false, nil
		}
		l.valkey.answered()
		switch a.status {
		case answerAdmitted:
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.closed {
				return true, l.fail("the limiter was shut down", nil)
			}
			l.holdLocked(id, q, a.day)
			l.met.decided("valkey", admitted)
			return true, nil
		case answerRefused:
			k, e := q.refusal(a.key, a.wait)
			l.met.decided("valkey", k)
			return true, e
		}
		// The first call of the day, or Valkey was emptied: the database knows.
		day = a.day
		if seeds, err = l.totals(ctx, day, q.quotaKeys()); err != nil {
			return true, l.fail("read the daily counts", err)
		}
	}
	return true, l.fail("Valkey asks for the daily counts again and again", nil)
}

// admitLocal decides from memory: everything when there is no Valkey, else this replica's share of each limit.
func (l *Limits) admitLocal(ctx context.Context, id string, q request) error {
	n := 1
	if l.valkey != nil {
		n = max(l.replicas(), 1)
	}
	for range 3 {
		now := l.now()
		day := now.Unix() / 86400
		k, refused, unknown := l.takeLocal(id, q, now, day, n)
		if !unknown {
			if refused != nil {
				if k != byFailure { // counted already
					l.met.decided("memory", k)
				}
				return refused
			}
			l.met.decided("memory", admitted)
			return nil
		}
		used, err := l.totals(ctx, day, q.quotaKeys())
		if err != nil {
			return l.fail("read the daily counts", err)
		}
		l.mu.Lock()
		l.shareDayLocked(day)
		for i, d := range q.quotas {
			if l.shares[d.Key] == nil { // another call may have been faster, and this replica has used some of it since
				l.shares[d.Key] = &share{used: used[i]}
			}
		}
		l.mu.Unlock()
	}
	return l.fail("the daily counts changed again and again", nil)
}

// takeLocal takes from every limit or from none. unknown: a daily count has to be read first.
func (l *Limits) takeLocal(id string, q request, now time.Time, day int64, n int) (k kind, refused error, unknown bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return byFailure, l.fail("the limiter was shut down", nil), false
	}
	next := make([]time.Time, len(q.rates))
	for i, r := range q.rates {
		step := time.Duration(r.step()) * time.Microsecond * time.Duration(n)
		burst := max(int(math.Ceil(float64(r.Burst)/float64(n))), 1)
		t := l.tableOf(r)
		tat, known := t.tats[r.Key]
		if !known && !t.room(now) { // which says nothing about this caller, so it is not reported as the caller's limit
			return byFull, unavailable("no room for another rate", nil), false
		}
		if tat.Before(now) {
			tat = now
		}
		if wait := tat.Add(-time.Duration(burst-1) * step).Sub(now); wait > 0 {
			k, e := q.refusal(i, wait)
			return k, e, false
		}
		next[i] = tat.Add(step)
	}
	for i, s := range q.slots {
		if l.running[s.Key] >= max(s.Max/n, 1) {
			k, e := q.refusal(len(q.rates)+i, 0)
			return k, e, false
		}
	}
	l.shareDayLocked(day)
	for i, d := range q.quotas {
		s := l.shares[d.Key]
		if s == nil {
			return "", nil, true
		}
		left := d.Max - s.used
		if left > 0 {
			left = max(left/int64(n), 1)
		}
		if s.taken >= left {
			k, e := q.refusal(len(q.rates)+len(q.slots)+i, time.Unix((day+1)*86400, 0).Sub(now))
			return k, e, false
		}
	}
	for i, r := range q.rates {
		l.tableOf(r).tats[r.Key] = next[i]
	}
	for _, d := range q.quotas {
		l.shares[d.Key].taken++
	}
	l.holdLocked(id, q, day)
	return admitted, nil, false
}

// shareDayLocked forgets the shares of another day.
func (l *Limits) shareDayLocked(day int64) {
	if l.shareDay != day {
		clear(l.shares)
		l.shareDay = day
	}
}

func (l *Limits) tableOf(r Rate) *table {
	if r.Stranger {
		return l.strangers
	}
	return l.callers
}

// holdLocked notes an admitted call.
func (l *Limits) holdLocked(id string, q request, day int64) {
	if len(q.slots) > 0 {
		keys := q.slotKeys()
		l.leases[id] = keys
		for _, k := range keys {
			l.running[k]++
		}
	}
	for _, d := range q.quotas {
		l.pending[counter{day, d.Key}]++
	}
	if len(l.pending) >= writeBatch {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
}

// releaser gives the slots back; ctx must not end with the call. It waits for Valkey, for at most the timeout of one question: a
// caller with a limit of one that makes its calls one after the other must not find its own last call still there.
func (l *Limits) releaser(ctx context.Context, id string, q request) func() {
	if len(q.slots) == 0 {
		return func() {}
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		keys := l.leases[id]
		delete(l.leases, id)
		for _, k := range keys {
			if l.running[k]--; l.running[k] <= 0 {
				delete(l.running, k)
			}
		}
		closed := l.closed
		l.mu.Unlock()
		if l.valkey == nil || closed || keys == nil {
			return
		}
		if l.valkey.open.Load() {
			l.orphan(id, q)
			return
		}
		if err := l.valkey.free(ctx, map[string][]string{id: keys}); err != nil {
			l.orphan(id, q)
			l.valkeyFailed(err)
		}
	})
}

// orphan remembers a lease that could not be removed. The renewal loop tries again; without it the lease runs out by itself.
func (l *Limits) orphan(id string, q request) {
	if len(q.slots) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.orphans) < maxOrphans {
		l.orphans[id] = q.slotKeys()
	}
}

// valkeyFailed counts a failure. After three in a row nobody asks Valkey any more until the loop reached it again.
func (l *Limits) valkeyFailed(err error) {
	l.met.failures.Inc()
	n := l.valkey.failures.Add(1)
	if n == 1 { // what this replica knew about today's counts is from an earlier outage
		l.mu.Lock()
		clear(l.shares)
		l.mu.Unlock()
	}
	if n >= maxFailures && l.valkey.trip() {
		l.away.Due(l.now())
		l.log.Error("Valkey does not answer: every replica applies its share of the limits from memory", "error", err)
	}
}

// Run writes daily counts, renews leases and looks for a lost Valkey until ctx ends. End it after the last call was released:
// it then writes what is left and closes the connection.
func (l *Limits) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { l.writeLoop(ctx) })
	if l.valkey != nil {
		wg.Go(func() { l.valkeyLoop(ctx) })
	}
	wg.Wait()

	l.mu.Lock()
	l.closed = true
	left := l.leases
	l.leases = map[string][]string{}
	l.mu.Unlock()
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := l.write(end); err != nil {
		l.log.Error("the last daily counts could not be written", "error", err)
	}
	if l.valkey != nil {
		if l.Shared() && len(left) > 0 { // calls that did not end in time: their slots should not wait for the leases
			if err := l.valkey.free(end, left); err != nil {
				l.log.Warn("slots could not be given back at shutdown", "error", err)
			}
		}
		l.valkey.close()
	}
}
