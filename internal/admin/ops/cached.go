package ops

import (
	"context"
	"sync"
	"time"
)

// cached keeps a value that takes time to make. However many ask, it is made once, by the first of them.
type cached[T any] struct {
	mu     sync.Mutex
	value  T
	err    error
	until  time.Time
	making chan struct{} // closed when the value is there; nil: nobody makes one
}

// get returns a value that is at most life old. The one who makes it does so to the end, also when their caller has gone, because others wait
// for it; limit is the most that it can take. An error is kept for a second, so that a database in trouble is not asked by everybody.
func (c *cached[T]) get(ctx context.Context, life, limit time.Duration, makeOne func(context.Context) (T, error)) (T, error) {
	for {
		c.mu.Lock()
		if time.Now().Before(c.until) {
			defer c.mu.Unlock()
			return c.value, c.err
		}
		if c.making == nil {
			break
		}
		wait := c.making
		c.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			var none T
			return none, ctx.Err()
		}
	}
	done := make(chan struct{})
	c.making = done
	c.mu.Unlock()

	var value T
	err := context.Canceled // for the others, if makeOne panics
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.value, c.err, c.making, c.until = value, err, nil, time.Now().Add(life)
		if err != nil {
			c.until = time.Now().Add(time.Second)
		}
		close(done)
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	value, err = makeOne(ctx)
	return value, err
}
