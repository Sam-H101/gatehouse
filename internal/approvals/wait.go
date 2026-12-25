package approvals

import (
	"context"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

const (
	firstPoll = 200 * time.Millisecond
	slowPoll  = 2 * time.Second
	pollTime  = 5 * time.Second // of one query
)

// watch looks at one record for everybody in this process who waits for it.
type watch struct {
	waiters int
	stop    context.CancelFunc
	done    chan struct{} // closed when the record is no longer pending
	status  Status        // set before done is closed
}

func (s *DB) Wait(ctx context.Context, p *core.Principal, id uuid.UUID, max time.Duration) (Status, error) {
	r, err := s.look(ctx, p, id)
	if err != nil {
		return "", err
	}
	if st := s.status(r.Status, r.ExpiresAt); st != Pending || max <= 0 {
		return st, nil
	}
	return s.await(ctx, id, max)
}

func (s *DB) await(ctx context.Context, id uuid.UUID, max time.Duration) (Status, error) {
	w := s.join(ctx, id)
	defer s.leave(id, w)
	t := time.NewTimer(max)
	defer t.Stop()
	select {
	case <-w.done:
		return w.status, nil
	case <-t.C:
		return Pending, nil
	case <-ctx.Done():
		return Pending, ctx.Err()
	}
}

func (s *DB) join(ctx context.Context, id uuid.UUID) *watch {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.watches[id]
	if w == nil {
		w = &watch{done: make(chan struct{})}
		// Not the context of this caller alone: others may wait longer. The last one that leaves stops it.
		var watching context.Context
		watching, w.stop = context.WithCancel(context.WithoutCancel(ctx))
		s.watches[id] = w
		go s.watch(watching, id, w)
	}
	w.waiters++
	return w
}

func (s *DB) leave(id uuid.UUID, w *watch) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w.waiters--; w.waiters == 0 {
		w.stop()
		if s.watches[id] == w {
			delete(s.watches, id)
		}
	}
}

// watch polls, because LISTEN does not work through the pool. A failed query is no news: whoever waits comes back, and then
// learns from the first look that the database is away.
func (s *DB) watch(ctx context.Context, id uuid.UUID, w *watch) {
	t := time.NewTimer(firstPoll)
	defer t.Stop()
	for delay := firstPoll; ; {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		qctx, cancel := context.WithTimeout(ctx, pollTime)
		st, err := s.poll(qctx, id)
		cancel()
		if err == nil && st != Pending {
			w.status = st
			close(w.done)
			return
		}
		delay = min(delay*3/2, slowPoll)
		t.Reset(delay)
	}
}
