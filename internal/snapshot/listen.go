package snapshot

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/snapshot/db"
)

// listenLoop makes changes active at once. It only shortens the wait: whatever it misses, the poll finds.
func (h *Holder) listenLoop(ctx context.Context) {
	wait := firstRetry
	for ctx.Err() == nil {
		began := h.o.Now()
		err := h.listenOnce(ctx)
		if h.listening.Swap(false) {
			wait = firstRetry
		}
		if ctx.Err() != nil {
			return
		}
		h.log.WarnContext(ctx, "the connection for change notices ended; until it is back, changes wait for the poll",
			"error", err, "after", h.o.Now().Sub(began).Round(time.Millisecond), "retry_in", wait)
		h.pause(ctx, wait+rand.N(wait), nil) //nolint:gosec // jitter needs no secrecy
		wait = min(2*wait, 5*time.Second)
	}
}

// listenOnce uses a connection of its own. One from the pool would keep the LISTEN when it goes back, and the pool may go
// through a pooler.
func (h *Holder) listenOnce(ctx context.Context) error {
	connecting, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(connecting, h.listen.Copy())
	if err != nil {
		return err
	}
	defer func() {
		closing, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = conn.Close(closing)
	}()
	if _, err := conn.Exec(connecting, "LISTEN gatehouse_state"); err != nil {
		return err
	}
	h.listening.Store(true)
	h.poke() // something may have changed while nobody listened
	for {
		quiet, cancel := context.WithTimeout(ctx, h.idle)
		_, err := conn.WaitForNotification(quiet)
		silent := quiet.Err() != nil
		cancel()
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil:
			h.poke()
		case !silent:
			return err
		default:
			// A connection that died without a word looks like one on which nothing happens.
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := conn.Ping(probe)
			cancel()
			if err != nil {
				return err
			}
		}
	}
}

func (h *Holder) poke() {
	select {
	case h.wake <- struct{}{}:
	default: // a check is due already, and it will see this change too
	}
}

// cleanLoop removes old rows of the feed. Every replica tries, one at a time does it.
func (h *Holder) cleanLoop(ctx context.Context) {
	for {
		h.pause(ctx, 5*time.Minute+rand.N(10*time.Minute), nil) //nolint:gosec // jitter needs no secrecy
		if ctx.Err() != nil {
			return
		}
		n, err := h.cleanFeed(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			h.log.WarnContext(ctx, "old rows of the credential feed could not be removed", "error", err)
		case n > 0:
			h.log.DebugContext(ctx, "removed old rows of the credential feed", "rows", n)
		}
	}
}

func (h *Holder) cleanFeed(ctx context.Context) (removed int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = pgx.BeginFunc(ctx, h.o.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		mine, err := q.LockFeedCleaning(ctx)
		if err != nil || !mine {
			return err
		}
		removed, err = q.CleanFeed(ctx)
		return err
	})
	return removed, err
}
