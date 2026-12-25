package audit

import (
	"context"
	"sync/atomic"
	"time"

	"example.com/gatehouse/internal/core"
)

const (
	searchWait   = 3 * time.Second
	exportWait   = partTimeout // nobody looks at the screen, and an export that breaks off has to begin again
	waitForPlace = 20          // for each place
)

// Gate lets a limited number of readers of the log work at the same time. A search for something rare in a long time takes up to readTimeout,
// and a part of an export longer. Without a limit a few auditors, or one with many tabs, would hold all connections to the database, and every call
// of a tool waits for one. Exports have places of their own, so that no search waits for them.
type Gate struct{ searches, exports places }

type places struct {
	taken   chan struct{}
	waiting atomic.Int64
}

// NewGate makes the Gate for a pool of this size. A quarter of the connections is for searches and an eighth for exports.
func NewGate(connections int32) *Gate {
	return &Gate{searches: places{taken: make(chan struct{}, max(connections/4, 1))}, exports: places{taken: make(chan struct{}, max(connections/8, 1))}}
}

// search and export wait for a place, for a moment and for a while. Without a Gate there is room for everybody.
func (r *Reader) search(ctx context.Context) (leave func(), err error) {
	if r.Gate == nil {
		return func() {}, nil
	}
	return r.Gate.searches.enter(ctx, searchWait)
}

func (r *Reader) export(ctx context.Context) (leave func(), err error) {
	if r.Gate == nil {
		return func() {}, nil
	}
	return r.Gate.exports.enter(ctx, exportWait)
}

func (p *places) enter(ctx context.Context, wait time.Duration) (leave func(), err error) {
	leave = func() { <-p.taken }
	select {
	case p.taken <- struct{}{}:
		return leave, nil
	default:
	}
	defer p.waiting.Add(-1)
	if p.waiting.Add(1) <= int64(cap(p.taken))*waitForPlace {
		late := time.NewTimer(wait)
		defer late.Stop()
		select {
		case p.taken <- struct{}{}:
			return leave, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-late.C:
		}
	}
	e := core.Errorf(core.Unavailable, "too many others read the audit log at the moment; try again in a few seconds")
	e.RetryAfter = 5 * time.Second
	return nil, e
}
