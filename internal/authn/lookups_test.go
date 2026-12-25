package authn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLookups(20)
		enter := func(source string) func() {
			t.Helper()
			leave, err := l.enter(t.Context(), source)
			if err != nil {
				t.Fatalf("%s: %v", source, err)
			}
			return leave
		}
		refused := func(source string, atMost time.Duration) {
			t.Helper()
			begin := time.Now()
			if _, err := l.enter(t.Context(), source); !errors.Is(err, errBusy) || time.Since(begin) < lookupTurn || time.Since(begin) > atMost {
				t.Errorf("%s: %v after %s", source, err, time.Since(begin))
			}
		}
		a1, a2 := enter("a"), enter("a")
		refused("a", lookupTurn)
		b1, b2, c1 := enter("b"), enter("b"), enter("c")
		refused("c", lookupTurn) // everybody together
		time.AfterFunc(lookupTurn/2, a1)
		c2 := enter("c")

		// The caller goes away while it waits.
		ctx, cancel := context.WithTimeout(t.Context(), lookupTurn/2)
		defer cancel()
		if _, err := l.enter(ctx, "b"); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errBusy) {
			t.Errorf("gone: %v", err)
		}

		// The line of one source has an end, and so has the one of all.
		var wg sync.WaitGroup
		for range waitPerSource {
			wg.Go(func() { _, _ = l.enter(t.Context(), "b") })
		}
		synctest.Wait()
		if n := l.sources["b"].inside; n != l.perSource+waitPerSource {
			t.Errorf("%d of one source inside", n)
		}
		refused("b", 3*lookupTurn)
		wg.Wait()
		for i := range 2 * waitAltogether {
			wg.Go(func() { _, _ = l.enter(t.Context(), fmt.Sprint("many ", i)) })
		}
		synctest.Wait()
		if l.inside != cap(l.all)+waitAltogether {
			t.Errorf("%d inside", l.inside)
		}
		refused("d", 3*lookupTurn)
		wg.Wait()
		for _, leave := range []func(){a2, b1, b2, c1, c2} {
			leave()
		}
		if l.inside != 0 || len(l.sources) != 0 || len(l.all) != 0 {
			t.Errorf("left behind: %d inside, %d sources, %d turns", l.inside, len(l.sources), len(l.all))
		}
	})
	for conns, want := range map[int32][2]int{4: {1, 1}, 20: {5, 2}, 1000: {250, 125}} {
		if l := newLookups(conns); cap(l.all) != want[0] || l.perSource != want[1] {
			t.Errorf("%d connections: %d and %d", conns, cap(l.all), l.perSource)
		}
	}
}

// Strangers with invented cookies must not take the connections that the audit log and the policy check need.
func TestFloodOfUnknownCookies(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	pool := g.db.Pool
	l := g.sessions.lookups
	most := cap(l.all)
	var log strings.Builder
	g.sessions.o.Log = slog.New(slog.NewTextHandler(&log, nil))
	var sources atomic.Int64
	g.sessions.o.SourceIP = func(*http.Request) netip.Addr {
		return netip.AddrFrom4([4]byte{198, 51, 100, byte(sources.Add(1) % 200)})
	}

	// The slowest database there is: every look-up hangs until this transaction ends.
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), `LOCK TABLE iam.sessions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	h := g.sessions.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	var wg sync.WaitGroup
	var busy atomic.Int64
	flood, seen := int(pool.Config().MaxConns)+30, 0
	for i := range flood {
		wg.Go(func() {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("Cookie", fmt.Sprintf("%s=%040d", SessionCookie, i))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == http.StatusServiceUnavailable && w.Header().Get("Retry-After") != "" {
				busy.Add(1)
			}
		})
	}
	for deadline := time.Now().Add(5 * time.Second); len(l.all) < most; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the flood did not begin")
		}
	}
	for range 20 {
		// Counted by what they wait for, because sign-in has work of its own on this pool.
		var n int
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE relation = 'iam.sessions'::regclass AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&n); err != nil {
			t.Errorf("another query during the flood: %v", err)
		}
		cancel()
		if n > most {
			t.Fatalf("strangers use %d of %d connections", n, pool.Config().MaxConns)
		}
		seen = max(seen, n)
		time.Sleep(5 * time.Millisecond)
	}
	for deadline := time.Now().Add(5 * time.Second); int(busy.Load()) < flood-most; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d were told to come back later", busy.Load(), flood)
		}
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if seen == 0 {
		t.Error("no look-up was seen, so nothing was measured")
	}
	if n := strings.Count(log.String(), "session look-ups refused"); n != 1 {
		t.Errorf("%d lines in the log: %s", n, log.String())
	}
}
