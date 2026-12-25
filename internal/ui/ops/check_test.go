package ops_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui/ops"
)

const checkPage = "/system/audit"

var yesterday = time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)

type verification struct {
	*admin.Verification
	err error
}

// slow makes checks wait for an answer of the test. stopped says why one ended without it.
func slow(w *world) (answers chan verification, stopped *atomic.Value) {
	answers, stopped = make(chan verification), new(atomic.Value)
	w.verify = func(ctx context.Context, _ time.Time) (*admin.Verification, error) {
		select {
		case a := <-answers:
			return a.Verification, a.err
		case <-ctx.Done():
			stopped.Store(context.Cause(ctx))
			return nil, core.Errorf(core.Unavailable, "the check was stopped")
		}
	}
	return answers, stopped
}

func good(events int64) verification {
	return verification{Verification: &admin.Verification{Day: yesterday, Events: events, FinishedAt: noon.Add(time.Minute)}}
}

func bubble(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, f)
}

func TestCheckOfASmallDay(t *testing.T) {
	bubble(t, func(t *testing.T) {
		a, v := start(t)
		var asked time.Time
		a.set(func() {
			a.checking.Last = nil
			a.verify = func(_ context.Context, day time.Time) (*admin.Verification, error) {
				asked = day
				return good(1200).Verification, nil
			}
		})
		v.get(checkPage).is(200, "Nobody has checked the log here yet.").has(`value="2026-05-03"`)
		v.post(checkPage, "day", "2026-05-01").is(200, "The log of 3 May 2026 is as it was written", "1 200 events were checked").not("The check has begun")
		if !asked.Equal(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s was checked", asked)
		}
		a.set(func() {
			a.verify = func(context.Context, time.Time) (*admin.Verification, error) {
				x := good(3)
				x.Findings, x.More = []string{"Event 7/2 was changed.", "Event 7/3 is \u202emissing"}, 40
				return x.Verification, nil
			}
		})
		v.post(checkPage, "day", "2026-05-03").is(200, "is not as it was written", "Event 7/2 was changed.", `\u202emissing`, "And 40 more")

		for day, says := range map[string]string{"": "Day: this is needed.", "2026-05-05": "This day has not begun yet.", "soon": ""} {
			asked = time.Time{}
			v.post(checkPage, "day", day).is(400, says).has(`class="fault"`)
			if !asked.IsZero() {
				t.Errorf("%q was checked", day)
			}
		}
	})
}

// A day with many events takes longer than anybody waits for a page.
func TestCheckThatTakesLong(t *testing.T) {
	bubble(t, func(t *testing.T) {
		a, v := start(t)
		answers, _ := slow(a.world)
		began := time.Now()
		page := v.post(checkPage, "day", "2026-05-03")
		page.is(200, "The check has begun. You can leave this page, and it goes on.", "The check of 3 May 2026 is running", "Started just now").hasNot("<form method=\"post\" action=\"" + checkPage)
		if waited := time.Since(began); waited > 5*time.Second {
			t.Errorf("the form was answered after %s", waited)
		}
		a.set(func() { a.checking.Events, a.checking.About = 600, 1200 })
		v.part(checkPage).has("600 of about 1", "data-poll")

		// There is one check at a time.
		v.post(checkPage, "day", "2026-05-02").is(409, "Another check of the audit log is running", "The check of 3 May 2026 is running")

		answers <- good(1200)
		synctest.Wait()
		v.part(checkPage).has("is as it was written").hasNot("data-poll", "without a result")
	})
}

func TestCheckThatFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		a, v := start(t)
		answers, _ := slow(a.world)
		v.post(checkPage, "day", "2026-05-03").is(200, "The check has begun.")
		answers <- verification{err: core.Errorf(core.Unavailable, "the database does not answer")}
		synctest.Wait()
		v.get(checkPage).is(200, "The check of 3 May 2026 ended without a result", "The database does not answer.").has(`action="` + checkPage + `"`)

		// Nobody learns what broke inside, and the next check works all the same.
		for range 2 {
			v.post(checkPage, "day", "2026-05-03").is(200, "The check has begun.")
			answers <- verification{err: errors.New("connection to 192.0.2.1 lost")}
			synctest.Wait()
			v.get(checkPage).is(200, "ended without a result").hasNot("192.0.2.1")
		}
		a.set(func() {
			a.verify = func(context.Context, time.Time) (*admin.Verification, error) { panic("192.0.2.1") }
		})
		v.post(checkPage, "day", "2026-05-03").is(500).hasNot("192.0.2.1")
		v.get(checkPage).is(200, "ended without a result")

		a.set(func() {
			a.verify = func(context.Context, time.Time) (*admin.Verification, error) { return good(5).Verification, nil }
		})
		v.post(checkPage, "day", "2026-05-03").is(200, "is as it was written").not("without a result")

		// What another replica does is no failure of this one.
		a.set(func() {
			a.verify = func(context.Context, time.Time) (*admin.Verification, error) {
				return nil, core.Errorf(core.Conflict, "another check of the audit log is running; wait until it has ended")
			}
		})
		v.post(checkPage, "day", "2026-05-03").is(409, "Another check of the audit log is running").not("without a result")
		if text, _ := a.screens.FailedCheck(nil); text != "" {
			t.Errorf("remembered as a failure: %s", text)
		}
	})
}

// A check outlives the person who asked for it, and nothing outlives the process.
func TestCheckEndsWithTheProcess(t *testing.T) {
	var stopped *atomic.Value
	bubble(t, func(t *testing.T) {
		a, v := start(t)
		_, stopped = slow(a.world)
		ctx, leave := context.WithCancel(t.Context())
		go func() { time.Sleep(time.Second); leave() }()
		(&visitor{t, a, v.jar}).leaving(ctx, checkPage, "day", "2026-05-03")
		synctest.Wait()
		if err := stopped.Load(); err != nil {
			t.Errorf("the check ended with the request: %v", err)
		}
		v.get(checkPage).is(200, "The check of 3 May 2026 is running")
	})
	if err := stopped.Load(); err != context.Canceled { //nolint:errorlint // it is this very value or nothing
		t.Errorf("the check goes on after the end of Run: %v", err)
	}
}

// Without the goroutine of Run a form is refused after a moment. It does not wait for ever.
func TestCheckWithoutRun(t *testing.T) {
	bubble(t, func(t *testing.T) {
		a, _ := start(t)
		synctest.Wait() // its own goroutine waits for work
		s, err := ops.New(ops.Options{UI: a.pages, Audit: a.world, Decisions: a.world, System: a.world, Account: a.world, Endpoint: endpoint, TokenMax: time.Hour, Now: a.now, Log: slog.New(slog.NewTextHandler(t.Output(), nil))})
		if err != nil {
			t.Fatal(err)
		}
		a.screens = s
		a.mount()
		a.visitor(t).post(checkPage, "day", "2026-05-03").is(409)
	})
}

func TestCheckNeedsTheRight(t *testing.T) {
	a, v := start(t, only(core.AdminRead))
	a.set(func() {
		a.verify = func(context.Context, time.Time) (*admin.Verification, error) {
			t.Error("checked")
			return good(1).Verification, nil
		}
	})
	if got := v.post(checkPage, "day", "2026-05-03"); got.code != 403 || strings.Contains(got.body, "is as it was written") {
		t.Errorf("%d %s", got.code, got.main)
	}
}
