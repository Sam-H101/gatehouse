package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit/db"
	"example.com/gatehouse/internal/core"
)

// Why an event was not accepted or not confirmed. The errors that callers get are *core.Error and wrap one of these.
var (
	ErrFull        = errors.New("audit: the buffer is full")
	ErrUnavailable = errors.New("audit: the database does not confirm events")
	ErrClosed      = errors.New("audit: the writer is closed")
	// ErrUnconfirmed comes from LogSync together with the reason why it stopped waiting. The event was accepted, and the writer goes on
	// trying to store it.
	ErrUnconfirmed = errors.New("audit: the event was accepted and is not confirmed yet")
)

const (
	// partitionsAhead days are created in advance: a week in which nobody has to notice that it stopped working.
	partitionsAhead = 7
	// callTimeout bounds each call to the database. A commit that takes longer is asked about, not assumed lost.
	callTimeout = 2 * time.Second
	// maxBatchBytes and maxQueuedBytes bound the memory, because the number of events alone does not.
	maxBatchBytes  = 4 << 20
	maxQueuedBytes = 64 << 20
	// Room on top of Options.Buffer that only events with Concludes may use: for every call that runs, which are 2,000 by default
	// (limits.concurrent_total), and for those whose start waits in vain at the beginning of an outage. Their events are small.
	concludingEvents = 10_000
	concludingBytes  = 16 << 20
)

// Options configure a Writer. Zero values mean the defaults.
type Options struct {
	Replica    string        // name of this process, for people who read audit.writers
	Lanes      int           // hash chains side by side, default 2. With more than one, the last is for Log and the others for LogSync
	Buffer     int           // accepted events that are not committed yet, default 10000. There is more room for ends of calls
	FlushEvery time.Duration // default 50 ms; a synchronous event does not wait for it
	FlushSize  int           // events in one batch, default 500
	// RetryFor is how long a batch may stay unconfirmed until waiting callers get an error and new events are refused, except
	// those with Concludes. The batch itself is tried until it is stored. Default 5 s.
	RetryFor time.Duration
	Metrics  *Metrics
	Log      *slog.Logger
	Now      func() time.Time

	afterSend func(lane, attempt int, err error) error // tests lose answers with it
}

func (o *Options) defaults() {
	o.Lanes, o.Buffer, o.FlushSize = either(o.Lanes, 2), either(o.Buffer, 10000), either(o.FlushSize, 500)
	o.FlushEvery, o.RetryFor = either(o.FlushEvery, 50*time.Millisecond), either(o.RetryFor, 5*time.Second)
	if o.Metrics == nil {
		o.Metrics = NewMetrics(nil)
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

func either[T int | time.Duration](v, otherwise T) T {
	if v > 0 {
		return v
	}
	return otherwise
}

type item struct {
	record
	size      int
	concludes bool
	done      chan error // for one answer; nil for asynchronous events
}

// queue feeds one or more lanes. Several lanes on one queue share the work: whichever is free takes the next event.
type queue struct {
	in    chan item
	lanes int32
	stuck atomic.Int32 // lanes whose batch has been unconfirmed for longer than RetryFor
}

// Writer is the Recorder that stores events in PostgreSQL.
type Writer struct {
	pool *pgxpool.Pool
	q    *db.Queries
	o    Options

	sync, async *queue // the same one when there is only one lane
	count       atomic.Int64
	bytes       atomic.Int64

	mu     sync.RWMutex // read: an event enters a queue. write: Close. So nothing enters after the last lane has looked.
	closed bool
	stop   chan struct{}
	quit   context.Context // ends when Close gives up
	giveUp context.CancelFunc
	lanes  sync.WaitGroup
	lost   atomic.Int64
	all    []*lane // never changes after Open
}

var _ Recorder = (*Writer)(nil)

// Open makes sure that there are partitions and starts one goroutine per lane. Close ends them. A lane opens its chain with its first
// batch: a process that fails while it starts, again and again, must not leave a row for each time.
func Open(ctx context.Context, pool *pgxpool.Pool, o Options) (*Writer, error) {
	o.defaults()
	w := &Writer{pool: pool, q: db.New(pool), o: o, stop: make(chan struct{})}
	w.quit, w.giveUp = context.WithCancel(context.WithoutCancel(ctx))
	room := o.Buffer + concludingEvents
	w.async = &queue{in: make(chan item, room), lanes: 1}
	w.sync = w.async
	if o.Lanes > 1 {
		w.sync = &queue{in: make(chan item, room), lanes: int32(o.Lanes - 1)} //nolint:gosec // G115: a handful
	}
	if err := w.ensurePartitions(ctx); err != nil {
		w.giveUp()
		return nil, fmt.Errorf("audit partitions: %w", err)
	}
	w.all = make([]*lane, o.Lanes)
	for i := range w.all {
		w.all[i] = &lane{w: w, q: w.sync, no: i}
		if i == o.Lanes-1 {
			w.all[i].q = w.async
		}
	}
	o.Metrics.capacity.Set(float64(o.Buffer))
	for _, l := range w.all {
		w.lanes.Go(l.run)
	}
	return w, nil
}

func (w *Writer) ensurePartitions(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*callTimeout)
	defer cancel()
	_, err := w.q.EnsurePartitions(ctx, partitionsAhead+1)
	return err
}

func (w *Writer) enqueue(q *queue, it item) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	refuse := func(reason string, err error) error {
		w.o.Metrics.refused.WithLabelValues(reason).Inc()
		return unavailable(err)
	}
	events, size := int64(w.o.Buffer), int64(maxQueuedBytes)
	switch {
	case w.closed:
		return refuse("closed", ErrClosed)
	case it.concludes:
		events, size = events+concludingEvents, size+concludingBytes
	case q.stuck.Load() == q.lanes:
		return refuse("unavailable", ErrUnavailable)
	}
	n, b := w.count.Add(1), w.bytes.Add(int64(it.size))
	if n > events || b > size {
		w.count.Add(-1)
		w.bytes.Add(-int64(it.size))
		return refuse("full", ErrFull)
	}
	w.o.Metrics.buffered.Set(float64(n))
	q.in <- it // never blocks: the channel holds as many events as count ever allows
	return nil
}

func unavailable(cause error) error {
	e := core.Errorf(core.Unavailable, "the audit log does not take events at the moment, so the call was not made").Because(cause)
	e.RetryAfter = time.Second
	return e
}

func (w *Writer) item(e *Event) item {
	r := newRecord(e, w.o.Now())
	return item{record: r, size: r.size(), concludes: e.Concludes}
}

// Log queues an event and never blocks. It also takes events of a cancelled call, so ctx has no influence.
func (w *Writer) Log(_ context.Context, e Event) error { return w.enqueue(w.async, w.item(&e)) }

// LogSync returns nil only when the event is committed. After an error that wraps ErrUnconfirmed the event may still be stored later, after
// any other it is not.
func (w *Writer) LogSync(ctx context.Context, e Event) error {
	start := time.Now()
	it := w.item(&e)
	it.done = make(chan error, 1)
	if err := w.enqueue(w.sync, it); err != nil {
		return err
	}
	late := time.NewTimer(w.o.RetryFor) // for events that are still in the queue behind a stuck batch
	defer late.Stop()
	select {
	case err := <-it.done:
		if err != nil {
			return unavailable(fmt.Errorf("%w: %w", ErrUnconfirmed, err))
		}
		w.o.Metrics.sync.Observe(time.Since(start).Seconds())
		return nil
	case <-late.C:
		return unavailable(fmt.Errorf("%w: %w", ErrUnconfirmed, ErrUnavailable))
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrUnconfirmed, ctx.Err())
	}
}

// Close stores what is waiting and ends the lanes. When ctx ends first it gives up and returns the number of accepted
// events that were not confirmed. Calls that were already answered may be among them, so the caller must report it.
func (w *Writer) Close(ctx context.Context) (lost int) {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.stop)
	}
	w.mu.Unlock()
	ended := make(chan struct{})
	go func() { w.lanes.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-ctx.Done():
		w.giveUp()
		<-ended // every call of a lane depends on quit, so this does not take long
	}
	w.giveUp()
	lost = int(w.lost.Load())
	if lost > 0 {
		w.o.Log.Error("audit events were lost at shutdown", "events", lost)
	}
	return lost
}

// chain is the end of a hash chain. It moves forward only when the database has confirmed a batch.
type chain struct {
	id   int64
	seq  int64
	head [32]byte
	last int64 // logged_at of the newest event, in microseconds
	day  time.Time
}

// lane is one goroutine with one chain at a time.
type lane struct {
	w     *Writer
	q     *queue
	no    int
	chain chain
	buf   []byte
	known atomic.Pointer[chain] // as far as the database has confirmed it, for others to read
}

func (l *lane) openChain(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	boot := uuid.New()
	no := int16(l.no) //nolint:gosec // G115: a handful
	day := startOf(l.w.o.Now())
	c := chain{head: genesis(boot, no), day: day, last: day.UnixMicro()} // its events never lie before that day
	id, err := l.w.q.OpenChain(ctx, db.OpenChainParams{Replica: text(l.w.o.Replica, 200), BootID: boot, Lane: no, Genesis: c.head[:]})
	if err != nil {
		return err
	}
	c.id = id
	l.chain = c
	return nil
}

func (l *lane) run() {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for {
		batch := make([]item, 0, 64)
		select {
		case it := <-l.q.in:
			batch = append(batch, it)
		case <-l.w.stop:
			select { // nothing can enter any more: store what is left
			case it := <-l.q.in:
				batch = append(batch, it)
			default:
				return
			}
		}
		size := batch[0].size
		urgent := batch[0].done != nil
		timer.Reset(l.w.o.FlushEvery)
	fill:
		for len(batch) < l.w.o.FlushSize && size < maxBatchBytes {
			if urgent { // take what is there, but do not wait for more
				select {
				case it := <-l.q.in:
					batch, size = append(batch, it), size+it.size
					continue
				default:
					break fill
				}
			}
			select {
			case it := <-l.q.in:
				batch, size = append(batch, it), size+it.size
				urgent = it.done != nil
			case <-timer.C:
				break fill
			case <-l.w.stop:
				urgent = true
			}
		}
		timer.Stop()
		l.store(batch)
		n := l.w.count.Add(-int64(len(batch)))
		l.w.bytes.Add(-int64(size))
		l.w.o.Metrics.buffered.Set(float64(n))
	}
}

// number gives the batch its place in the chain and returns where the chain ends after it. A chain never goes back in
// time, so its events lie in one partition and in order.
func (l *lane) number(batch []item, now time.Time) chain {
	c := l.chain
	c.last = max(c.last, now.UnixMicro())
	for i := range batch {
		r := &batch[i].record
		c.seq++
		r.chain, r.seq, r.logged = c.id, c.seq, c.last
		r.hash, l.buf = r.chainHash(l.buf, c.head)
		c.head = r.hash
	}
	return c
}

// store does not return before the batch is committed or Close has given up. An accepted event is never thrown away:
// read-only calls have long been answered when the database goes away, and nobody else knows about them.
func (l *lane) store(batch []item) {
	start := time.Now()
	m := l.w.o.Metrics
	waiting := true
	answer := func(err error) {
		for i := range batch {
			if waiting && batch[i].done != nil {
				batch[i].done <- err
			}
		}
		waiting = false
	}
	s := storing{lane: l, batch: batch}
	wait := 10 * time.Millisecond
	stuck, failures := false, 0
	for {
		err := s.try()
		if err == nil {
			break
		}
		if failures++; l.w.quit.Err() == nil && (failures == 1 || failures%60 == 0) {
			l.w.o.Log.Warn("an audit batch is not stored yet", "events", len(batch), "failures", failures, "error", err)
		}
		if !stuck && time.Since(start) > l.w.o.RetryFor {
			stuck = true
			l.q.stuck.Add(1)
			answer(fmt.Errorf("%w: %w", ErrUnavailable, err))
		}
		select {
		case <-time.After(wait + rand.N(wait/4+1)): //nolint:gosec // G404: jitter
		case <-l.w.quit.Done():
			answer(ErrClosed)
			l.w.lost.Add(int64(len(batch)))
			return
		}
		wait = min(wait*2, 500*time.Millisecond)
	}
	if stuck {
		l.q.stuck.Add(-1)
	}
	confirmed := l.chain
	l.known.Store(&confirmed)
	answer(nil)
	m.commit.Observe(time.Since(start).Seconds())
	m.batches.Inc()
	synchronous := 0
	for i := range batch {
		if batch[i].done != nil {
			synchronous++
		}
	}
	m.events.WithLabelValues("sync").Add(float64(synchronous))
	m.events.WithLabelValues("async").Add(float64(len(batch) - synchronous))
}

// storing is one batch on its way into the database.
type storing struct {
	*lane
	batch    []item
	attempt  int
	numbered bool  // the batch has numbers under which it may have been stored already
	end      chain // the chain after this batch
	hardened int
}

// try makes one attempt. nil means that the batch is in the database exactly once.
func (s *storing) try() error {
	w := s.w
	now := w.o.Now()
	if s.numbered && time.UnixMicro(s.end.last).Before(now.Add(-24*time.Hour)) {
		// Its day counts as finished by now. The first attempt may have been stored in time; if not, it gets a new chain.
		if s.checkStored(false) {
			s.chain = s.end
			return nil
		}
		if s.numbered {
			return ErrUnavailable
		}
	}
	if !s.numbered {
		if s.chain.id == 0 || startOf(now).After(s.chain.day) {
			if err := s.openChain(w.quit); err != nil {
				w.o.Metrics.fail("chain")
				return fmt.Errorf("open a chain: %w", err)
			}
		}
		s.end, s.numbered = s.number(s.batch, now), true
	}
	err := s.send()
	if w.o.afterSend != nil {
		err = w.o.afterSend(s.no, s.attempt, err)
	}
	s.attempt++
	if err == nil {
		s.chain = s.end
		return nil
	}
	w.o.Metrics.fail("store")
	if s.look(err) {
		s.chain = s.end
		return nil
	}
	return err
}

func (s *storing) send() error {
	ctx, cancel := context.WithTimeout(s.w.quit, callTimeout)
	defer cancel()
	n, err := s.w.pool.CopyFrom(ctx, pgx.Identifier{"audit", "events"}, columns,
		pgx.CopyFromSlice(len(s.batch), func(i int) ([]any, error) { return s.batch[i].values(), nil }))
	if err == nil && n != int64(len(s.batch)) {
		return fmt.Errorf("%d of %d events were stored", n, len(s.batch))
	}
	return err
}

// look finds out what an error means for the batch. It reports true when the batch is stored after all. Otherwise the
// next attempt uses the same numbers, unless it is certain that nothing was stored under them.
func (s *storing) look(err error) (stored bool) {
	w := s.w
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return false // the answer may just have been lost, so the numbers stay
	}
	switch {
	case pe.Code == "23505":
		// Either an earlier attempt was committed and its answer lost, or somebody else wrote into this chain.
		return s.checkStored(true)
	case pe.Code == "23514" && pe.ConstraintName == "day_closed":
		// The CHECK fires before the unique index, so an earlier attempt may have been stored here as well.
		return s.checkStored(false)
	case pe.Code == "23514" && strings.HasPrefix(pe.Message, "no partition"):
		if e := w.ensurePartitions(w.quit); e != nil {
			w.o.Metrics.fail("partitions")
			w.o.Log.Error("audit partitions cannot be created", "error", e)
		}
		s.numbered = false
	case strings.HasPrefix(pe.Code, "22"), strings.HasPrefix(pe.Code, "54"), pe.Code == "23514", pe.Code == "23502":
		// One value that PostgreSQL does not take must not cost the others of the batch. Nothing was stored.
		w.o.Metrics.fail("refused_value")
		if s.hardened < 2 {
			s.hardened++
			for i := range s.batch {
				s.batch[i].harden(s.hardened)
			}
			w.o.Log.Error("PostgreSQL refused a value of an audit event; the batch is stored in a reduced form", "code", pe.Code, "level", s.hardened)
		}
		s.numbered = false
	}
	return false
}

// checkStored compares the last hash of the batch with the one in the database. A batch is stored as a whole, so one
// event stands for all of them. If it is not there, the numbers are given up together with the chain.
func (s *storing) checkStored(alarm bool) bool {
	ctx, cancel := context.WithTimeout(s.w.quit, callTimeout)
	defer cancel()
	last := &s.batch[len(s.batch)-1].record
	hash, err := s.w.q.StoredHash(ctx, db.StoredHashParams{WriterID: last.chain, Seq: last.seq, LoggedAt: time.UnixMicro(last.logged)})
	switch {
	case err == nil && [32]byte(hash) == last.hash:
		return true
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return false // not known yet: ask again after the next attempt
	}
	if alarm {
		s.w.o.Metrics.alarms.WithLabelValues("foreign_row").Inc()
		s.w.o.Log.Error("somebody else wrote into an audit chain of this process", "chain", last.chain, "seq", last.seq)
	}
	s.numbered, s.chain = false, chain{}
	return false
}
