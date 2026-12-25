package approvals

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"uuid"
)

func TestPollingIsSharedAndSlowsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var polls atomic.Int64
		var approved atomic.Bool
		s := New(nil, Options{})
		s.poll = func(context.Context, uuid.UUID) (Status, error) {
			if polls.Add(1) == 3 {
				return "", errors.New("connection lost") // no reason to stop
			}
			if approved.Load() {
				return Approved, nil
			}
			return Pending, nil
		}
		id := uuid.NewV7()
		var wg sync.WaitGroup
		for i := range 100 {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if i == 0 { // the one that started the polling leaves early
				time.AfterFunc(time.Second, cancel)
			}
			wg.Go(func() {
				st, err := s.await(ctx, id, time.Hour)
				if i == 0 && !errors.Is(err, context.Canceled) || i > 0 && (st != Approved || err != nil) {
					t.Errorf("waiter %d: %s, %v", i, st, err)
				}
			})
		}
		time.Sleep(60 * time.Second)
		if n := polls.Load(); n < 20 || n > 40 {
			t.Errorf("%d queries in a minute for one record", n)
		}
		approved.Store(true)
		wg.Wait()
		if len(s.watches) != 0 {
			t.Errorf("%d watches are left", len(s.watches))
		}
	}) // fails when a goroutine is still running
}

func TestPollingStopsWithTheLastWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var polls atomic.Int64
		s := New(nil, Options{})
		s.poll = func(context.Context, uuid.UUID) (Status, error) { polls.Add(1); return Pending, nil }
		if st, err := s.await(t.Context(), uuid.NewV7(), 5*time.Second); st != Pending || err != nil {
			t.Errorf("%s, %v", st, err)
		}
		synctest.Wait()
		n := polls.Load()
		time.Sleep(time.Minute)
		if polls.Load() != n {
			t.Error("polling goes on although nobody waits")
		}
	})
}
