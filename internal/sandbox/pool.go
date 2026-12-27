package sandbox

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"example.com/gatehouse/internal/telemetry"
)

// Options configure a Pool.
type Options struct {
	Worker string // path of gatehouse-worker
	Slots  int    // pieces of work at once; one more is refused
	Memory int64  // of one run, in bytes, beside the few MiB of an idle process
	Time   time.Duration
	Log    *slog.Logger
}

const (
	// documentMemory is what reading a document takes. It counts as several places, so that the memory of all children together stays what the
	// operator has planned.
	documentMemory = 512 << 20
	documentTime   = time.Minute

	startTime  = 10 * time.Second // for a process to come up; it takes a few milliseconds
	findTime   = 2 * time.Second  // to wait for a process that is being started
	retryAfter = 500 * time.Millisecond
)

// Pool keeps as many idle processes ready as there are places, already locked in, so that a run begins at once. Run has to run for that.
type Pool struct {
	o     Options
	slots *semaphore.Weighted
	idle  chan *child
	want  chan struct{} // one for each process that is missing

	taken  atomic.Int64
	broken atomic.Pointer[error] // why the last process did not start; nil: it did, or none was started yet
	known  chan struct{}         // closed after the first try
	once   sync.Once

	trouble telemetry.Reminder // the same as broken, for the log
}

// NewPool makes a pool. It starts nothing, so that a container whose worker program is missing says so in its health check and does not
// restart for ever.
func NewPool(o Options) *Pool {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	p := &Pool{
		o: o, slots: semaphore.NewWeighted(int64(o.Slots)), idle: make(chan *child, o.Slots), want: make(chan struct{}, o.Slots), known: make(chan struct{}),
	}
	for range o.Slots {
		p.want <- struct{}{}
	}
	return p
}

// Run keeps the pool filled until ctx ends. Then it ends all idle processes. Those that work end with the context of their work.
func (p *Pool) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	// More would only take the processors away from the programs that run.
	for range min(p.o.Slots, max(2, runtime.GOMAXPROCS(0))) {
		wg.Go(func() { p.fill(ctx) })
	}
	wg.Wait()
	for {
		select {
		case c := <-p.idle:
			c.end()
		default:
			return nil
		}
	}
}

func (p *Pool) fill(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.want:
		}
		c, err := p.start(ctx, p.o.Memory, p.o.Time)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.missing() // never blocks: this one was just taken out
			select {
			case <-ctx.Done():
				return
			case <-time.After(retryAfter):
			}
			continue
		}
		p.idle <- c // has room for all that can be wanted
	}
}

func (p *Pool) missing() {
	select {
	case p.want <- struct{}{}:
	default:
	}
}

// start starts a process and remembers whether that works.
func (p *Pool) start(ctx context.Context, memory int64, longest time.Duration) (*child, error) {
	c, err := startChild(ctx, p.o.Worker, memory, longest)
	if err != nil && ctx.Err() != nil {
		return nil, err // says nothing about the program
	}
	if err == nil {
		if p.broken.Swap(nil) != nil {
			p.trouble.Over()
			p.o.Log.InfoContext(ctx, "processes for stored code can be started again")
		}
	} else {
		p.broken.Store(&err)
		if p.trouble.Due(time.Now()) {
			p.o.Log.ErrorContext(ctx, "a process for stored code cannot be started", "error", err)
		}
	}
	p.once.Do(func() { close(p.known) })
	return c, err
}

// Ready says whether work can be done here. It waits for the first process.
func (p *Pool) Ready(ctx context.Context) error {
	select {
	case <-p.known:
	case <-ctx.Done():
		return errors.New("no process for stored code has been started yet")
	}
	if err := p.broken.Load(); err != nil {
		return *err
	}
	return nil
}

// Stats are for the metrics.
type Stats struct{ Places, Taken, Idle int }

// Stats counts.
func (p *Pool) Stats() Stats {
	return Stats{Places: p.o.Slots, Taken: int(p.taken.Load()), Idle: len(p.idle)}
}

// enter takes n places or returns ErrBusy. There is no queue: the gateway asks another replica, and its caller hears how long to wait.
func (p *Pool) enter(n int) (leave func(), err error) {
	if !p.slots.TryAcquire(int64(n)) {
		return nil, ErrBusy
	}
	p.taken.Add(int64(n))
	return func() { p.taken.Add(-int64(n)); p.slots.Release(int64(n)) }, nil
}

// take gets an idle process. The caller has a place.
func (p *Pool) take(ctx context.Context) (*child, error) {
	ctx, cancel := context.WithTimeout(ctx, findTime)
	defer cancel()
	for {
		select {
		case c := <-p.idle:
			p.missing()
			if c.alive() {
				return c, nil
			}
			c.end() // it died while it waited: the kernel prefers these when memory is short. That is not the fault of this program
		case <-ctx.Done():
			if p.broken.Load() != nil {
				return nil, ErrStart
			}
			return nil, ErrBusy
		}
	}
}

// documentPlaces is how many places reading a document takes, and how much memory it gets.
func (p *Pool) documentPlaces() (places int, memory int64) {
	places = int(min(int64(p.o.Slots), (documentMemory+p.o.Memory-1)/p.o.Memory))
	return places, min(documentMemory, int64(places)*p.o.Memory)
}
