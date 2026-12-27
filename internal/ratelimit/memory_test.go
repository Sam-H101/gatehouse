package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/core"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newClock() *clock { return &clock{t: time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)} }

// fakeStore is the table of daily counts.
type fakeStore struct {
	mu     sync.Mutex
	rows   map[counter]int64
	reads  int
	err    error
	adding func() // runs before a write
}

func newFakeStore() *fakeStore { return &fakeStore{rows: map[counter]int64{}} }

func (f *fakeStore) use(_ context.Context, day int64, keys []string) (map[string]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]int64{}
	for _, k := range keys {
		if n, ok := f.rows[counter{day, k}]; ok {
			out[k] = n
		}
	}
	return out, nil
}

func (f *fakeStore) add(_ context.Context, batch []usage) ([]usage, error) {
	if f.adding != nil {
		f.adding()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []usage
	for _, u := range batch {
		f.rows[u.counter] += u.used
		out = append(out, usage{u.counter, f.rows[u.counter]})
	}
	return out, nil
}
func (f *fakeStore) prune(context.Context, int64) error { return nil }

func (f *fakeStore) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeStore) all() map[counter]int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.rows)
}

func limited(t *testing.T, err error) *core.Error {
	t.Helper()
	var e *core.Error
	if !errors.As(err, &e) || e.Kind != core.Limited || e.RetryAfter <= 0 || e.Message == "" {
		t.Fatalf("want a limit with a retry time, got %v", err)
	}
	return e
}

func admit(t testing.TB, l *Limits, r []Rate, s []Slot, q []Quota) func() {
	t.Helper()
	release, err := l.Admit(t.Context(), r, s, q)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func TestRateInMemory(t *testing.T) {
	c := newClock()
	l := NewMemory(c.now)
	r := []Rate{{Key: "a", PerMinute: 60, Burst: 3}}
	for range 3 {
		admit(t, l, r, nil, nil)
	}
	_, err := l.Admit(t.Context(), r, nil, nil)
	if e := limited(t, err); e.RetryAfter != time.Second {
		t.Errorf("retry after %v", e.RetryAfter)
	}
	c.add(999 * time.Millisecond)
	if _, err := l.Admit(t.Context(), r, nil, nil); err == nil {
		t.Error("admitted before the time it named")
	}
	c.add(time.Millisecond)
	admit(t, l, r, nil, nil)
	if _, err := l.Admit(t.Context(), r, nil, nil); err == nil {
		t.Error("two calls for the time of one")
	}
	n := 0
	for range 600 { // a minute, asked ten times a second
		c.add(100 * time.Millisecond)
		if _, err := l.Admit(t.Context(), r, nil, nil); err == nil {
			n++
		}
	}
	if n < 59 || n > 61 {
		t.Errorf("%d calls in a minute with a limit of 60", n)
	}
}

func TestDefaultBurst(t *testing.T) {
	for _, c := range []struct{ perMinute, want int }{{1, 1}, {9, 1}, {10, 1}, {60, 6}, {600, 60}} {
		q, err := newRequest([]Rate{{Key: "k", PerMinute: c.perMinute}}, nil, nil)
		if err != nil || q.rates[0].Burst != c.want {
			t.Errorf("%d a minute: %+v %v", c.perMinute, q, err)
		}
	}
}

func TestBadLimitsAreErrors(t *testing.T) {
	l := NewMemory(time.Now)
	for name, f := range map[string]func() (func(), error){
		"rate of zero":  func() (func(), error) { return l.Admit(t.Context(), []Rate{{Key: "k"}}, nil, nil) },
		"negative rate": func() (func(), error) { return l.Admit(t.Context(), []Rate{{Key: "k", PerMinute: -1}}, nil, nil) },
		"negative burst": func() (func(), error) {
			return l.Admit(t.Context(), []Rate{{Key: "k", PerMinute: 1, Burst: -1}}, nil, nil)
		},
		"no slots":      func() (func(), error) { return l.Admit(t.Context(), nil, []Slot{{Key: "k"}}, nil) },
		"quota of zero": func() (func(), error) { return l.Admit(t.Context(), nil, nil, []Quota{{Key: "k"}}) },
		"no key":        func() (func(), error) { return l.Admit(t.Context(), nil, []Slot{{Max: 1}}, nil) },
		"NUL in a key":  func() (func(), error) { return l.Admit(t.Context(), nil, nil, []Quota{{Key: "a\x00b", Max: 1}}) },
		"broken UTF-8":  func() (func(), error) { return l.Admit(t.Context(), nil, nil, []Quota{{Key: "a\xff", Max: 1}}) },
		"very long key": func() (func(), error) {
			return l.Admit(t.Context(), nil, nil, []Quota{{Key: strings.Repeat("k", 300), Max: 1}})
		},
		"a hundred of them": func() (func(), error) { return l.Admit(t.Context(), nil, make([]Slot, 100), nil) },
	} {
		release, err := f()
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if core.Is(err, core.Limited) {
			t.Errorf("%s: looks like a limit that was reached: %v", name, err)
		}
		release() // never nil
	}
	for _, perMinute := range []int{1, 7, 59_999_999, 60_000_000, 1 << 40} {
		if s := (Rate{PerMinute: perMinute}).step(); s < 1 {
			t.Errorf("%d a minute has a step of %d", perMinute, s)
		}
	}
}

func TestNothingTakenWhenOneRefuses(t *testing.T) {
	c := newClock()
	l := NewMemory(c.now)
	testAllOrNothing(t, l, "")
}

// testAllOrNothing runs against memory and against Valkey.
func testAllOrNothing(t *testing.T, l *Limits, key string) {
	t.Helper()
	free := []Rate{{Key: key + "free", PerMinute: 1, Burst: 5}}
	freeSlot := []Slot{{Key: key + "free", Max: 5}}
	freeQuota := []Quota{{Key: key + "free", Max: 5}}
	for name, full := range map[string]struct {
		r []Rate
		s []Slot
		q []Quota
	}{
		"rate":  {r: []Rate{{Key: key + "full", PerMinute: 1, Burst: 1}}},
		"slot":  {s: []Slot{{Key: key + "full", Max: 1}}},
		"quota": {q: []Quota{{Key: key + "full", Max: 1}}},
	} {
		admit(t, l, full.r, full.s, full.q) // now it is full
		for range 10 {
			_, err := l.Admit(t.Context(), append(free, full.r...), append(freeSlot, full.s...), append(freeQuota, full.q...))
			limited(t, err)
			_, err = l.Admit(t.Context(), append(full.r, free...), append(full.s, freeSlot...), append(full.q, freeQuota...))
			if err == nil {
				t.Errorf("%s: admitted", name)
			}
		}
	}
	for i := range 5 { // the refusals took nothing from the others
		if _, err := l.Admit(t.Context(), free, freeSlot, freeQuota); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	for _, f := range []func() (func(), error){
		func() (func(), error) { return l.Admit(t.Context(), free, nil, nil) },
		func() (func(), error) { return l.Admit(t.Context(), nil, freeSlot, nil) },
		func() (func(), error) { return l.Admit(t.Context(), nil, nil, freeQuota) },
	} {
		_, err := f()
		limited(t, err)
	}
}

func TestSlotsInMemory(t *testing.T) {
	l := NewMemory(newClock().now)
	s := []Slot{{Key: "a", Max: 2}}
	a, b := admit(t, l, nil, s, nil), admit(t, l, nil, s, nil)
	_, err := l.Admit(t.Context(), nil, s, nil)
	limited(t, err)
	a()
	a()
	admit(t, l, nil, s, nil)
	if _, err := l.Admit(t.Context(), nil, s, nil); err == nil {
		t.Error("a second release gave a second slot")
	}
	b()
	if len(l.running) != 1 || l.running["a"] != 1 {
		t.Errorf("running %v", l.running)
	}
}

// The same counter twice in one call: the stricter limit holds, and a call is counted once.
func TestSameKeyTwice(t *testing.T) {
	l := NewMemory(newClock().now)
	s := []Slot{{Key: "a", Max: 5}, {Key: "a", Max: 2}, {Key: "a", Max: 9}}
	admit(t, l, nil, s, nil)
	r := admit(t, l, nil, s, nil)
	if _, err := l.Admit(t.Context(), nil, s, nil); err == nil {
		t.Error("the stricter limit was ignored")
	}
	r()
	admit(t, l, nil, s, nil)
	q := []Quota{{Key: "a", Max: 3}, {Key: "a", Max: 2}}
	admit(t, l, nil, nil, q)
	admit(t, l, nil, nil, q)
	if _, err := l.Admit(t.Context(), nil, nil, q); err == nil {
		t.Error("the stricter quota was ignored")
	}
}

func TestQuotaInMemory(t *testing.T) {
	c := newClock()
	st := newFakeStore()
	l := newLimits(st, c.now)
	q := []Quota{{Key: "a", Max: 3}}
	admit(t, l, nil, nil, q)
	admit(t, l, nil, nil, q)
	if err := l.write(t.Context()); err != nil {
		t.Fatal(err)
	}

	// A new process, before and after midnight.
	l = newLimits(st, c.now)
	admit(t, l, nil, nil, q)
	_, err := l.Admit(t.Context(), nil, nil, q)
	if e := limited(t, err); e.RetryAfter != 12*time.Hour {
		t.Errorf("retry after %v at noon", e.RetryAfter)
	}
	c.add(12 * time.Hour)
	for range 3 {
		admit(t, l, nil, nil, q)
	}
	if _, err := l.Admit(t.Context(), nil, nil, q); err == nil {
		t.Error("the new day has a larger quota")
	}
	if err := l.write(t.Context()); err != nil {
		t.Fatal(err)
	}
	day := c.now().Unix() / 86400
	if got := st.all(); got[counter{day - 1, "a"}] != 3 || got[counter{day, "a"}] != 3 || len(got) != 2 {
		t.Errorf("stored %v", got)
	}
}

func TestQuotaNeedsItsCount(t *testing.T) {
	st := newFakeStore()
	st.fail(errors.New("down"))
	l := newLimits(st, newClock().now)
	q := []Quota{{Key: "a", Max: 3}}
	if _, err := l.Admit(t.Context(), nil, nil, q); !core.Is(err, core.Unavailable) {
		t.Fatalf("admitted without knowing the count: %v", err)
	}
	st.fail(nil)
	admit(t, l, nil, nil, q)

	// Counts that cannot be written stay, and are written later exactly once.
	st.fail(errors.New("down"))
	if err := l.write(t.Context()); err == nil {
		t.Fatal("no error")
	}
	admit(t, l, nil, nil, q)
	st.fail(nil)
	for range 2 {
		if err := l.write(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for c, n := range st.all() {
		if c.key != "a" || n != 2 {
			t.Errorf("%v: %d", c, n)
		}
	}
}

// What is just being written is neither in the database nor waiting. Whoever needs the count then has to wait.
func TestCountDuringAWrite(t *testing.T) {
	st := newFakeStore()
	l := newLimits(st, newClock().now)
	q := []Quota{{Key: "a", Max: 4}}
	for range 3 {
		admit(t, l, nil, nil, q)
	}
	began, finish := make(chan struct{}), make(chan struct{})
	st.adding = func() { close(began); <-finish }
	written := make(chan error, 1)
	go func() { written <- l.write(context.Background()) }()
	<-began
	l.mu.Lock()
	clear(l.shares) // as after an outage
	l.mu.Unlock()
	fourth := make(chan error, 1)
	go func() { _, err := l.Admit(context.Background(), nil, nil, q); fourth <- err }()
	select {
	case err := <-fourth:
		t.Errorf("decided during the write: %v", err)
	case <-time.After(50 * time.Millisecond):
		close(finish)
		if err := <-fourth; err != nil {
			t.Error(err)
		}
	}
	_, err := l.Admit(t.Context(), nil, nil, q)
	limited(t, err)
	if err := <-written; err != nil {
		t.Error(err)
	}
}

func TestPendingIsBounded(t *testing.T) {
	l := newLimits(newFakeStore(), newClock().now)
	for i := range maxPending {
		l.pending[counter{1, fmt.Sprint(i)}] = 1
	}
	if _, err := l.Admit(t.Context(), nil, nil, []Quota{{Key: "a", Max: 3}}); !core.Is(err, core.Unavailable) {
		t.Errorf("%v", err)
	}
	admit(t, l, []Rate{{Key: "a", PerMinute: 1}}, nil, nil)
	if err := l.write(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(l.pending) != 0 {
		t.Errorf("%d left", len(l.pending))
	}
	admit(t, l, nil, nil, []Quota{{Key: "a", Max: 3}})
}

// The database does not take the counts for half an hour. An alert asks for the metric, and whoever looks later finds the reason in the log.
func TestCountsThatCannotBeWritten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		st, reg := newFakeStore(), prometheus.NewRegistry()
		l := newLimits(st, time.Now)
		l.log = slog.New(slog.NewTextHandler(&log, nil))
		if err := l.met.register(reg, l); err != nil {
			t.Fatal(err)
		}
		st.err = errors.New("no space left")
		l.pending[counter{time.Now().Unix() / 86400, "a"}] = 1
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); l.Run(ctx) }()
		time.Sleep(25*time.Minute + writeEvery/2)
		synctest.Wait()
		if n := gather(t, reg)["gatehouse_ratelimit_quota_write_failures_total"]; n != float64(25*time.Minute/writeEvery) {
			t.Errorf("%v failures in 25 minutes", n)
		}
		if n := strings.Count(log.String(), "daily counts cannot be written"); n != 3 {
			t.Errorf("the log says it %d times in 25 minutes:\n%s", n, log.String())
		}
		st.mu.Lock()
		st.err = nil
		st.mu.Unlock()
		time.Sleep(writeEvery)
		synctest.Wait()
		if !strings.Contains(log.String(), "daily counts are written again") {
			t.Error("the log does not say that it is over")
		}
		cancel()
		<-done
	})
}

func TestManyRates(t *testing.T) {
	c := newClock()
	l := NewMemory(c.now)
	for i := range 60_000 {
		c.add(time.Millisecond)
		admit(t, l, []Rate{{Key: fmt.Sprint(i), PerMinute: 60, Burst: 1}}, nil, nil)
	}
	if n := len(l.callers.tats); n > 25_000 {
		t.Errorf("%d counters kept, about 1,000 are in use", n)
	}
}

// A flood of addresses fills the table with rates that are in use. It is not the limit of whoever comes next, callers who are known do not
// notice it, and it is over as soon as those rates are.
func TestFullTable(t *testing.T) {
	for _, live := range []int{maxRates/2 + 10_000, maxRates} { // also when a clean-up before left more than half of the table
		t.Run(fmt.Sprint(live), func(t *testing.T) {
			c := newClock()
			l := NewMemory(c.now)
			reg := prometheus.NewRegistry()
			if err := l.met.register(reg, l); err != nil {
				t.Fatal(err)
			}
			from := func(key string) []Rate { return []Rate{{Key: key, PerMinute: 5, Burst: 5, Stranger: true}} } // in use for 12 s
			for i := range live {
				admit(t, l, from(fmt.Sprint("a", i)), nil, nil)
			}
			refused := 0
			for i := range maxRates - live + 1000 {
				if _, err := l.Admit(t.Context(), from(fmt.Sprint("b", i)), nil, nil); err != nil {
					refused++
					if e := core.Public(err); e.Kind != core.Unavailable || e.RetryAfter <= 0 {
						t.Fatalf("no room is reported as %v", err)
					}
				}
			}
			if refused != 1000 || len(l.strangers.tats) != maxRates {
				t.Errorf("%d of 1,000 above the bound were refused, %d are kept", refused, len(l.strangers.tats))
			}
			if got := gather(t, reg); got["gatehouse_ratelimit_decisions_total memory full"] != 1000 || got["gatehouse_ratelimit_rates strangers"] != maxRates {
				t.Errorf("metrics: %v", got)
			}
			admit(t, l, from("a0"), nil, nil) // one that is counted already goes on
			admit(t, l, []Rate{{Key: "calls/new", PerMinute: 600}}, nil, nil)
			admit(t, l, []Rate{{Key: "calls/new", PerMinute: 600}, from("a1")[0]}, nil, nil)

			c.add(time.Minute)
			for i := range 100 {
				admit(t, l, from(fmt.Sprint("c", i)), nil, nil)
			}
			if n := len(l.strangers.tats); n != 100 {
				t.Errorf("%d rates are kept, 100 are in use", n)
			}
		})
	}
}

// A clean-up looks at every rate, so whoever keeps the table full must not cause one with each request.
func TestFullTableIsNotSweptAllTheTime(t *testing.T) {
	c := newClock()
	table := newTable()
	for i := range maxRates {
		table.tats[fmt.Sprint(i)] = c.now().Add(time.Hour)
	}
	sweeps, last := 0, time.Time{}
	for range 5000 { // in 5 s
		if table.room(c.now()) {
			t.Fatal("no bound for rates in memory")
		}
		if table.swept != last {
			sweeps, last = sweeps+1, table.swept
		}
		c.add(time.Millisecond)
	}
	if sweeps != 5 {
		t.Errorf("%d clean-ups in 5 s", sweeps)
	}
	c.add(-time.Hour) // the clock is set back: that must not stop them
	if table.room(c.now()); table.swept != c.now() {
		t.Error("no clean-up after the clock was set back")
	}
}

// The share of a replica while Valkey is down.
func TestShareOfThree(t *testing.T) {
	c := newClock()
	st := newFakeStore()
	l := newLimits(st, c.now)
	l.valkey = &valkeyConn{tripped: make(chan struct{}, 1), seconds: func(time.Duration) {}}
	l.valkey.open.Store(true)
	l.replicas = func() int { return 3 }
	count := func(f func() error) (n int) {
		for f() == nil && n < 1000 {
			n++
		}
		return n
	}
	if n := count(func() error { _, err := l.Admit(t.Context(), nil, []Slot{{Key: "s", Max: 9}}, nil); return err }); n != 3 {
		t.Errorf("%d of 9 slots", n)
	}
	if n := count(func() error { _, err := l.Admit(t.Context(), nil, []Slot{{Key: "one", Max: 1}}, nil); return err }); n != 1 {
		t.Errorf("%d of 1 slot", n)
	}
	if n := count(func() error {
		_, err := l.Admit(t.Context(), []Rate{{Key: "r", PerMinute: 60, Burst: 30}}, nil, nil)
		return err
	}); n != 10 {
		t.Errorf("a burst of %d from 30", n)
	}
	c.add(3 * time.Second)
	if n := count(func() error {
		_, err := l.Admit(t.Context(), []Rate{{Key: "r", PerMinute: 60, Burst: 30}}, nil, nil)
		return err
	}); n != 1 {
		t.Errorf("%d calls in 3 s from 60 a minute", n)
	}
	st.rows[counter{c.now().Unix() / 86400, "q"}] = 40
	if n := count(func() error { _, err := l.Admit(t.Context(), nil, nil, []Quota{{Key: "q", Max: 100}}); return err }); n != 20 {
		t.Errorf("%d of a quota with 60 left", n)
	}
	st.rows[counter{c.now().Unix() / 86400, "full"}] = 100
	if n := count(func() error { _, err := l.Admit(t.Context(), nil, nil, []Quota{{Key: "full", Max: 100}}); return err }); n != 0 {
		t.Errorf("%d of a quota with nothing left", n)
	}
}

func TestConcurrentInMemory(t *testing.T) {
	st := newFakeStore()
	l := newLimits(st, time.Now)
	ctx, stop := context.WithCancel(t.Context())
	var run sync.WaitGroup
	run.Go(func() { l.Run(ctx) })
	var wg sync.WaitGroup
	var mu sync.Mutex
	admitted, most, now := 0, 0, 0
	for range 50 {
		wg.Go(func() {
			for range 40 {
				release, err := l.Admit(t.Context(), nil, []Slot{{Key: "s", Max: 7}}, []Quota{{Key: "q", Max: 100}})
				if err != nil {
					continue
				}
				mu.Lock()
				admitted++
				now++
				most = max(most, now)
				mu.Unlock()
				time.Sleep(time.Millisecond)
				mu.Lock()
				now--
				mu.Unlock()
				release()
			}
		})
	}
	wg.Wait()
	stop()
	run.Wait()
	if admitted != 100 || most > 7 {
		t.Errorf("%d admitted with a quota of 100, %d at once with 7 slots", admitted, most)
	}
	for c, n := range st.all() {
		if n != 100 {
			t.Errorf("%v: %d stored", c, n)
		}
	}
	if _, err := l.Admit(t.Context(), nil, []Slot{{Key: "s", Max: 7}}, nil); !core.Is(err, core.Unavailable) {
		t.Errorf("admitted after shutdown, when nothing counts it any more: %v", err)
	}
}

func TestAddrKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7": "192.0.2.7", "::ffff:192.0.2.7": "192.0.2.7", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1%eth0": "2001:db8:1:2::/64",
	} {
		if got := AddrKey(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if got := AddrKey(netip.Addr{}); got != "unknown" {
		t.Error(got)
	}
}

func TestMetrics(t *testing.T) {
	r := prometheus.NewRegistry()
	l := NewMemory(newClock().now)
	if err := l.met.register(r, l); err != nil {
		t.Fatal(err)
	}
	s := []Slot{{Key: "a", Max: 1}}
	admit(t, l, nil, s, nil)
	_, _ = l.Admit(t.Context(), nil, s, nil)
	for name, want := range map[string]float64{
		"gatehouse_ratelimit_decisions_total memory none": 1, "gatehouse_ratelimit_decisions_total memory slots": 1, "gatehouse_ratelimit_running": 1,
	} {
		if got := gather(t, r)[name]; got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// gather returns counters and gauges by "name label label".
func gather(t testing.TB, r *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := r.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			name := f.GetName()
			for _, l := range m.GetLabel() {
				name += " " + l.GetValue()
			}
			out[name] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return out
}

func BenchmarkMemory(b *testing.B) {
	l := NewMemory(time.Now)
	r, s := []Rate{{Key: "a", PerMinute: 50_000_000}}, []Slot{{Key: "a", Max: 1000}}
	for b.Loop() {
		release, err := l.Admit(b.Context(), r, s, nil)
		if err != nil {
			b.Fatal(err)
		}
		release()
	}
}
