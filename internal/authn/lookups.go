package authn

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

const (
	lookupTurn     = time.Second // how long a request waits for its turn
	waitPerSource  = 100         // more get no turn
	waitAltogether = 1000
)

var errBusy = errors.New("too many session look-ups at once")

// lookups limits how many session look-ups use the database at the same time. Anybody can send an invented cookie, and only the database
// knows that it is one. The same connections serve the audit log and the policy check, so without a limit strangers could stop
// every call by taking all of them.
//
// Wrong cookies are not counted against an address: behind a shared one, the expired sessions of some would lock out the others.
type lookups struct {
	all       chan struct{}
	perSource int
	busy      atomic.Int64 // refused since the last line in the log
	logged    atomic.Int64 // when that was, in Unix nanoseconds

	mu      sync.Mutex
	inside  int
	sources map[string]*visitor // only those with a look-up now
}

type visitor struct {
	turns  chan struct{}
	inside int // looking up or waiting
}

// newLookups leaves three quarters of the pool to everything else, and half of the rest to other sources than the busiest.
func newLookups(maxConns int32) *lookups {
	all := max(1, int(maxConns)/4)
	return &lookups{all: make(chan struct{}, all), perSource: max(1, all/2), sources: map[string]*visitor{}}
}

// enter waits for a turn. Its error wraps errBusy or is the one of ctx.
func (l *lookups) enter(ctx context.Context, source string) (leave func(), err error) {
	l.mu.Lock()
	v := l.sources[source]
	if v == nil {
		v = &visitor{turns: make(chan struct{}, l.perSource)}
	}
	if v.inside >= l.perSource+waitPerSource || l.inside >= cap(l.all)+waitAltogether {
		l.mu.Unlock()
		// Neither at once nor all together: a flood would come back all the faster and take the processor instead. The open requests of a
		// connection are limited.
		if !sleep(ctx, lookupTurn+rand.N(2*lookupTurn)) { //nolint:gosec // no secret depends on it
			return nil, context.Cause(ctx)
		}
		return nil, errBusy
	}
	l.sources[source] = v
	v.inside++
	l.inside++
	l.mu.Unlock()
	gone := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.inside--
		if v.inside--; v.inside == 0 {
			delete(l.sources, source)
		}
	}

	turn, cancel := context.WithTimeoutCause(ctx, lookupTurn, errBusy)
	defer cancel()
	// First among one's own, so that only as many of one source as may run at all compete with the others.
	select {
	case v.turns <- struct{}{}:
	case <-turn.Done():
		gone()
		return nil, context.Cause(turn)
	}
	select {
	case l.all <- struct{}{}:
	case <-turn.Done():
		<-v.turns
		gone()
		return nil, context.Cause(turn)
	}
	return func() { <-l.all; <-v.turns; gone() }, nil
}

// refused counts a request that got no turn. Once a minute it returns how many there were, and otherwise 0: a flood must not fill the
// log as well.
func (l *lookups) refused(now time.Time) int64 {
	l.busy.Add(1)
	last := l.logged.Load()
	if now.UnixNano()-last < int64(time.Minute) || !l.logged.CompareAndSwap(last, now.UnixNano()) {
		return 0
	}
	return l.busy.Swap(0)
}
