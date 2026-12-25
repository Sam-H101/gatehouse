package audit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/core"
)

// Many auditors with searches that take long leave most connections to everybody else, and exports do not take the places of searches.
func TestManyReadersLeaveConnections(t *testing.T) {
	f := setup(t)
	f.oldDay(t, today())
	c, err := pgxpool.ParseConfig(f.App)
	if err != nil {
		t.Fatal(err)
	}
	c.MaxConns = 8 // so 2 are for searches and 1 is for exports
	pool, err := pgxpool.NewWithConfig(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	r := &Reader{DB: pool, Gate: NewGate(c.MaxConns)}

	slow, err := f.admin.Begin(t.Context()) // while it runs, every search takes its time
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = slow.Rollback(context.Background()) }()
	if _, err := slow.Exec(t.Context(), `LOCK TABLE audit.events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var refused, answered, exported atomic.Int64
	for i := range 30 {
		wg.Go(func() {
			var err error
			switch i % 3 {
			case 0:
				_, err = r.List(t.Context(), Filter{Tool: "rare"}, "", 0)
			case 1:
				_, err = r.Get(t.Context(), uuid.New())
			case 2:
				_, err = r.Follow(t.Context(), Filter{}, "", 0)
			}
			switch {
			case core.Is(err, core.Unavailable) && core.Public(err).RetryAfter > 0:
				refused.Add(1)
			case err == nil || core.Is(err, core.NotFound):
				answered.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	for range 3 {
		wg.Go(func() {
			if _, err := r.Each(t.Context(), Filter{}, 10, nil, func(Part) error { return nil }); err != nil {
				t.Error(err)
			} else {
				exported.Add(1)
			}
		})
	}
	deadline := time.Now().Add(8 * time.Second) // less than readTimeout
	for most := int32(0); refused.Load() < 28; time.Sleep(5 * time.Millisecond) {
		if most = max(most, pool.Stat().AcquiredConns()); most > 3 {
			t.Fatalf("readers hold %d of %d connections", most, c.MaxConns)
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d searches were refused", refused.Load())
		}
	}
	if err := slow.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if answered.Load() != 2 || exported.Load() != 3 {
		t.Errorf("%d searches and %d exports came to an end", answered.Load(), exported.Load())
	}

	// Too many do not even wait, and whoever goes away waits no longer.
	p := &places{taken: make(chan struct{}, 1)}
	if _, err := p.enter(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	for range waitForPlace {
		wg.Go(func() {
			if _, err := p.enter(ctx, time.Minute); !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		})
	}
	for p.waiting.Load() < waitForPlace {
		time.Sleep(time.Millisecond)
	}
	if _, err := p.enter(t.Context(), time.Minute); !core.Is(err, core.Unavailable) {
		t.Error(err)
	}
	cancel()
	wg.Wait()
	if n := p.waiting.Load(); n != 0 {
		t.Errorf("%d still wait", n)
	}
}
