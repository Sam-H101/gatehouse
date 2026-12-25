package ops

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

// checks runs the check of the audit log after the answer to the form was sent. A day with many events takes minutes, and no browser and no
// proxy waits that long. One goroutine does it, the one that calls run, so there is never more than one check from here.
type checks struct {
	system System
	log    *slog.Logger
	now    func() time.Time
	jobs   chan job

	mu     sync.Mutex
	failed *failedCheck
}

type job struct {
	ctx  context.Context // that of the request without its end: it has the request id for the audit log
	p    *core.Principal
	day  time.Time
	done chan error // has room for the answer, so that nobody has to wait for it
}

// failedCheck is the last check from here that ended without a result. The service remembers only results.
type failedCheck struct {
	Day, At time.Time
	Text    string
}

const (
	// handOver is how long the form waits until the goroutine takes the job. It is idle, or a check runs and the service knows.
	handOver = 2 * time.Second
	// quick is how long the form waits for the end. A small day is ready by then, and so is a refusal.
	quick = 2 * time.Second
)

func newChecks(system System, log *slog.Logger, now func() time.Time) *checks {
	return &checks{system: system, log: log, now: now, jobs: make(chan job)}
}

func (c *checks) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-c.jobs:
			j.done <- c.check(ctx, j)
		}
	}
}

func (c *checks) check(ctx context.Context, j job) (err error) {
	inner, cancel := context.WithCancel(j.ctx)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	defer func() {
		if x := recover(); x != nil {
			c.log.ErrorContext(inner, "a check of the audit log broke", "error", fmt.Sprint(x), "stack", string(debug.Stack()))
			err = fmt.Errorf("a check of the audit log broke")
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.failed = nil
		if err != nil && !core.Is(err, core.Conflict) { // with a Conflict another check runs, and the page shows that one
			c.failed = &failedCheck{Day: j.day, At: c.now(), Text: sentence(core.Public(err).Message)}
			c.log.WarnContext(inner, "a check of the audit log ended without a result", "day", j.day.Format(time.DateOnly), "error", err)
		}
	}()
	_, err = c.system.VerifyAudit(inner, j.p, j.day)
	return err
}

// start hands a check over. ended is false when it goes on, and then the page of the check says how far it is.
func (c *checks) start(ctx context.Context, p *core.Principal, day time.Time) (ended bool, err error) {
	j := job{ctx: context.WithoutCancel(ctx), p: p, day: day, done: make(chan error, 1)}
	wait := time.NewTimer(handOver)
	defer wait.Stop()
	select {
	case c.jobs <- j:
	case <-ctx.Done():
		return false, ctx.Err()
	case <-wait.C:
		return false, core.Errorf(core.Conflict, "another check of the audit log is running; wait until it has ended")
	}
	wait.Reset(quick)
	select {
	case err := <-j.done:
		return true, err
	case <-wait.C:
		return false, nil
	case <-ctx.Done(): // the person went away, and the check goes on
		return false, ctx.Err()
	}
}

// last returns the check that failed, unless a later one gave a result.
func (c *checks) last(result *admin.Verification) *failedCheck {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed == nil || result != nil && result.FinishedAt.After(c.failed.At) {
		return nil
	}
	f := *c.failed
	return &f
}
