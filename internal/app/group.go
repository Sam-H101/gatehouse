package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

// group is a set of background tasks that end together. The process ends one group after the other, so that nothing that still
// works loses what it works with.
type group struct {
	ctx  context.Context
	end  context.CancelFunc
	wg   sync.WaitGroup
	log  *slog.Logger
	fail func(error)

	mu    sync.Mutex
	names []string // of the tasks that run
}

func newGroup(log *slog.Logger, fail func(error)) *group {
	ctx, end := context.WithCancel(context.Background())
	return &group{ctx: ctx, end: end, log: log, fail: fail}
}

// Go starts a task. A task that returns before the group ends, or panics, stops the process in order: a gateway without its
// policy feed or without its clean-up looks healthy and is not.
func (g *group) Go(name string, f func(context.Context) error) {
	g.mu.Lock()
	g.names = append(g.names, name)
	g.mu.Unlock()
	g.wg.Go(func() {
		defer func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			i := slices.Index(g.names, name)
			g.names = slices.Delete(g.names, i, i+1)
		}()
		defer func() {
			if v := recover(); v != nil {
				g.log.Error("a background task panicked", "task", name, "panic", v, "stack", string(debug.Stack()))
				g.fail(fmt.Errorf("%s: panic", name))
			}
		}()
		err := f(g.ctx)
		if g.ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("ended by itself")
		}
		g.fail(fmt.Errorf("%s: %w", name, err))
	})
}

// forever fits a Run without an error to Go.
func forever(run func(context.Context)) func(context.Context) error {
	return func(ctx context.Context) error { run(ctx); return nil }
}

// running names the tasks that have not ended, sorted.
func (g *group) running() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Sorted(slices.Values(g.names))
}

// stop ends the tasks and waits for them until ctx ends. One that hangs then is left behind: the process is about to end, and what
// comes after this must still have its turn.
func (g *group) stop(ctx context.Context) {
	g.end()
	if !within(ctx, g.wg.Wait) {
		g.log.WarnContext(ctx, "background tasks did not end in time", "tasks", g.running())
	}
}

// within calls f and reports whether it returned before ctx ended.
func within(ctx context.Context, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

// together calls all of them at the same time and waits for them.
func together(ctx context.Context, all ...func(context.Context)) {
	var wg sync.WaitGroup
	for _, f := range all {
		wg.Go(func() { f(ctx) })
	}
	wg.Wait()
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
