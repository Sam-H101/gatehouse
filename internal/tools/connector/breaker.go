package connector

import (
	"sync"
	"time"
)

const (
	trips       = 5 // failures in a row that pause an API
	firstPause  = 10 * time.Second
	longPause   = 2 * time.Minute
	betweenTest = time.Second // what a call hears that comes while another one tries whether the API is back
)

// outcome of a call, as far as the health of the API is concerned.
type outcome int

const (
	unclear outcome = iota // the caller went away, or it was refused before it was sent
	worked                 // the API answered, whatever it said
	failed                 // it could not be reached, did not answer in time, or something in front of it said so
)

// breaker stops calls to an API that does not answer, so that they fail at once and do not all wait for their deadline. After a pause one call tries
// again; when it fails too, the next pause is twice as long.
type breaker struct {
	now    func() time.Time
	change func(paused bool) // for the metric; called with the lock

	mu       sync.Mutex
	failures int
	pause    time.Duration // the current one; zero: calls go through
	until    time.Time
	trying   bool // one call is on its way to find out
}

// enter asks for a call. When it is refused, wait says how long. Otherwise done must be called exactly once.
func (b *breaker) enter() (done func(outcome), wait time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	trial := false
	if b.pause > 0 {
		if left := b.until.Sub(b.now()); left > 0 {
			return nil, left
		}
		if b.trying {
			return nil, betweenTest
		}
		trial, b.trying = true, true
	}
	return func(o outcome) { b.leave(o, trial) }, 0
}

func (b *breaker) leave(o outcome, trial bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if trial {
		b.trying = false
	}
	switch o {
	case worked: // also from a call that began before the pause: the API is there
		b.reset()
	case failed:
		if b.pause > 0 && !trial {
			return // it began before the pause and says nothing new
		}
		if b.failures++; trial || b.failures >= trips {
			b.pause = min(max(2*b.pause, firstPause), longPause)
			b.until = b.now().Add(b.pause)
			b.change(true)
		}
	}
}

// reset needs the lock.
func (b *breaker) reset() {
	b.failures, b.pause, b.until = 0, 0, time.Time{}
	b.change(false)
}

// recovered is for a test by a person that reached the API.
func (b *breaker) recovered() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reset()
}

func (b *breaker) health() Health {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := Health{State: Working, Failures: b.failures}
	switch {
	case b.pause > 0 && b.now().Before(b.until):
		h.State, h.RetryAt = Paused, b.until
	case b.pause > 0:
		h.State = Trying
	case b.failures > 0:
		h.State = Failing
	}
	return h
}
