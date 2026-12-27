package ratelimit

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/valkey-io/valkey-go"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/testdb"
)

func valkeyAddr(t testing.TB) string {
	t.Helper()
	a := os.Getenv("GATEHOUSE_TEST_VALKEY")
	if a == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("GATEHOUSE_TEST_VALKEY is not set")
		}
		t.Skip("GATEHOUSE_TEST_VALKEY is not set: run scripts/test-env.sh up")
	}
	return a
}

// replica is one gateway: a limiter that runs, with short leases so that tests need not wait long.
type replica struct {
	*Limits
	stop func() // like a clean shutdown
}

func start(t testing.TB, addr string, st quotaStore, change ...func(*Limits)) *replica {
	t.Helper()
	l := newLimits(st, time.Now)
	v, err := newValkeyConn(config.Valkey{Addresses: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	l.valkey = v
	v.lease, v.every, v.retry = 1500*time.Millisecond, 400*time.Millisecond, 100*time.Millisecond
	v.timeout = 2 * time.Second // a busy machine must not look like an outage; the tests of outages set the real value
	for _, f := range change {
		f(l)
	}
	if err := v.connect(); err != nil {
		v.trip()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.Run(ctx)
	}()
	r := &replica{l, func() { cancel(); <-done }}
	t.Cleanup(r.stop)
	return r
}

func newKey(t testing.TB) string { return t.Name() + "/" + rand.Text() + "/" }

// admin talks to Valkey directly.
func admin(t testing.TB) valkey.Client {
	t.Helper()
	c, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{valkeyAddr(t)}, DisableCache: true, ForceSingleClient: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func command(t testing.TB, c valkey.Client, words ...string) valkey.ValkeyResult {
	t.Helper()
	r := c.Do(context.Background(), c.B().Arbitrary(words...).Build())
	if err := r.Error(); err != nil && !valkey.IsValkeyNil(err) {
		t.Fatalf("%v: %v", words[0], err)
	}
	return r
}

// buffer is a log that is read while others write.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *buffer) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *buffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func eventually(t testing.TB, what string, within time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(within); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not within %v", what, within)
		}
	}
}

// valkeyClock reads the clock of Valkey in seconds. Rates and leases run on it, and somebody can set it while a test runs.
func valkeyClock(t testing.TB) func() float64 {
	t.Helper()
	c := admin(t)
	return func() float64 {
		v, err := command(t, c, "TIME").AsIntSlice()
		if err != nil || len(v) != 2 {
			t.Fatal(v, err)
		}
		return float64(v[0]) + float64(v[1])/1e6
	}
}

func isFree(l *Limits, s []Slot) bool {
	release, err := l.Admit(context.Background(), nil, s, nil)
	release()
	return err == nil
}

func TestValkeyNothingTakenWhenOneRefuses(t *testing.T) {
	r := start(t, valkeyAddr(t), newFakeStore())
	testAllOrNothing(t, r.Limits, newKey(t))
	if !r.Shared() {
		t.Error("this was not decided by Valkey")
	}
}

func TestRateAcrossReplicas(t *testing.T) {
	clock := valkeyClock(t)
	st := newFakeStore()
	rs := []*replica{start(t, valkeyAddr(t), st), start(t, valkeyAddr(t), st), start(t, valkeyAddr(t), st)}
	rate := []Rate{{Key: newKey(t), PerMinute: 6000, Burst: 50}} // 100 a second
	var ok atomic.Int64
	var wg sync.WaitGroup
	begin, server := time.Now(), clock()
	for i := range 12 {
		wg.Go(func() {
			for time.Since(begin) < 3*time.Second {
				_, err := rs[i%3].Admit(t.Context(), rate, nil, nil)
				if err == nil {
					ok.Add(1)
					continue
				}
				var e *core.Error
				if !errors.As(err, &e) || e.Kind != core.Limited {
					t.Error(err)
					return
				}
				time.Sleep(e.RetryAfter)
			}
		})
	}
	wg.Wait()
	// The limit runs on the clock of Valkey, which somebody can set while the test runs.
	has, server := time.Since(begin).Seconds(), clock()-server
	if n := float64(ok.Load()); n > 100*max(has, server)+50+1 || n < (100*min(has, server)+50)*0.9 {
		t.Errorf("%v calls in %.2f s (%.2f s for Valkey) with 100 a second and a burst of 50", n, has, server)
	}
	for _, r := range rs {
		if !r.Shared() {
			t.Error("a replica decided alone")
		}
	}
}

// Every replica counts in the database, and the sum is exact.
func TestQuotaAcrossReplicas(t *testing.T) {
	db := testdb.New(t)
	st := &pgQuota{pool: db.Pool}
	key := newKey(t)
	q := []Quota{{Key: key + "a", Max: 200}, {Key: key + "b", Max: 1000}}
	rs := []*replica{start(t, valkeyAddr(t), st), start(t, valkeyAddr(t), st), start(t, valkeyAddr(t), st)}
	var ok, refused atomic.Int64
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			for range 10 {
				switch _, err := rs[i%3].Admit(t.Context(), nil, nil, q); {
				case err == nil:
					ok.Add(1)
				case core.Is(err, core.Limited):
					refused.Add(1)
				default:
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if ok.Load() != 200 || refused.Load() != 400 {
		t.Errorf("%d admitted, %d refused, the quota is 200", ok.Load(), refused.Load())
	}
	for _, r := range rs {
		r.stop()
	}
	used, err := st.use(t.Context(), time.Now().Unix()/86400, []string{key + "a", key + "b"})
	if err != nil || used[key+"a"] != 200 || used[key+"b"] != 200 {
		t.Errorf("stored %v %v", used, err)
	}
}

// A process that is killed gives its slots back when its leases run out, and not before while it lives.
func TestKilledReplica(t *testing.T) {
	if key := os.Getenv("RATELIMIT_TEST_CHILD"); key != "" {
		r := start(t, valkeyAddr(t), newFakeStore())
		for range 5 {
			admit(t, r.Limits, nil, []Slot{{Key: key, Max: 5}}, nil)
		}
		if !r.Shared() {
			t.Fatal("not shared")
		}
		fmt.Println("HOLDING") //nolint:forbidigo // read by the parent
		time.Sleep(time.Hour)
	}
	r := start(t, valkeyAddr(t), newFakeStore())
	key := newKey(t)
	c := exec.Command(os.Args[0], "-test.run=^TestKilledReplica$", "-test.v")
	c.Env = append(os.Environ(), "RATELIMIT_TEST_CHILD="+key)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Process.Kill()
	seen, buf := "", make([]byte, 4096)
	for !strings.Contains(seen, "HOLDING") {
		n, err := out.Read(buf)
		if err != nil {
			t.Fatalf("%v: %s", err, seen)
		}
		seen += string(buf[:n])
	}
	s := []Slot{{Key: key, Max: 5}}
	clock := valkeyClock(t)
	begin, server := time.Now(), clock()
	for time.Since(begin) < 2500*time.Millisecond { // a whole period without a free slot
		if isFree(r.Limits, s) {
			if step := clock() - server - time.Since(begin).Seconds(); step < 0.5 {
				t.Fatal("a slot of a living replica was given away")
			}
			// Valkey's clock was set forward, which ends every lease until the next renewal. The period starts again.
			eventually(t, "the leases of the living replica", time.Second, func() bool { return !isFree(r.Limits, s) })
			begin, server = time.Now(), clock()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := c.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = c.Wait()
	begin = time.Now()
	eventually(t, "a free slot", 3*time.Second, func() bool { return isFree(r.Limits, s) })
	t.Logf("free %v after the kill, with leases of 1.5 s", time.Since(begin).Round(10*time.Millisecond))
}

func TestValkeyEmptied(t *testing.T) {
	db := testdb.New(t)
	st := &pgQuota{pool: db.Pool}
	c := admin(t)
	key := newKey(t)
	a, b := start(t, valkeyAddr(t), st), start(t, valkeyAddr(t), st)
	s, q := []Slot{{Key: key, Max: 2}}, []Quota{{Key: key, Max: 10}}
	for _, r := range []*replica{a, b} {
		admit(t, r.Limits, nil, s, q)
		for range 2 {
			admit(t, r.Limits, nil, nil, q)
		}
	}
	// The counts of a are in the database, those of b not yet.
	if err := a.write(t.Context()); err != nil {
		t.Fatal(err)
	}
	command(t, c, "DEL", prefix+"c:"+key, prefix+"q:"+key)
	command(t, c, "SCRIPT", "FLUSH")

	eventually(t, "the leases of running calls", 2*time.Second, func() bool {
		n, err := command(t, c, "ZCARD", prefix+"c:"+key).AsInt64()
		return err == nil && n == 2
	})
	_, err := a.Admit(t.Context(), nil, s, nil)
	limited(t, err)
	left := 0
	for range 20 {
		if _, err := b.Admit(t.Context(), nil, nil, q); err == nil {
			left++
		}
	}
	if left != 4 { // b knows its own 3 and reads a's 3
		t.Errorf("%d of a quota of 10 with 6 used", left)
	}
	if !a.Shared() || !b.Shared() {
		t.Error("a replica decided alone")
	}

	// The other way round: a starts the count again and cannot know what b has not written. b's write repairs it.
	admit(t, b.Limits, nil, nil, []Quota{{Key: key + "2", Max: 5}})
	admit(t, b.Limits, nil, nil, []Quota{{Key: key + "2", Max: 5}})
	command(t, c, "DEL", prefix+"q:"+key+"2")
	admit(t, a.Limits, nil, nil, []Quota{{Key: key + "2", Max: 5}})
	for _, r := range []*replica{a, b, a, b} {
		if err := errors.Join(r.write(t.Context()), r.raise(t.Context())); err != nil {
			t.Fatal(err)
		}
	}
	left = 0
	for range 10 {
		if _, err := a.Admit(t.Context(), nil, nil, []Quota{{Key: key + "2", Max: 5}}); err == nil {
			left++
		}
	}
	if left != 2 {
		t.Errorf("%d of a quota of 5 with 3 used", left)
	}
}

// A count of another day that is still there must not go on as today's.
func TestYesterdaysCount(t *testing.T) {
	c := admin(t)
	key := newKey(t)
	r := start(t, valkeyAddr(t), newFakeStore())
	day := time.Now().Unix() / 86400
	command(t, c, "SET", prefix+"q:"+key, fmt.Sprintf("%d:%d", day-1, 10), "EX", "60")
	admit(t, r.Limits, nil, nil, []Quota{{Key: key, Max: 10}})
	if v, err := command(t, c, "GET", prefix+"q:"+key).ToString(); err != nil || v != fmt.Sprintf("%d:1", day) {
		t.Errorf("%q %v", v, err)
	}
	if ttl, err := command(t, c, "TTL", prefix+"q:"+key).AsInt64(); err != nil || ttl < 1 || ttl > 86400+60 {
		t.Errorf("lives for %d s: %v", ttl, err)
	}
}

func TestReleaseInValkey(t *testing.T) {
	r := start(t, valkeyAddr(t), newFakeStore())
	s := []Slot{{Key: newKey(t), Max: 2}}
	a := admit(t, r.Limits, nil, s, nil)
	admit(t, r.Limits, nil, s, nil)
	a()
	a()
	admit(t, r.Limits, nil, s, nil)
	if _, err := r.Admit(t.Context(), nil, s, nil); err == nil {
		t.Error("a second release gave a second slot")
	}

	// One call after the other with one slot: the own last call is never in the way, on any replica.
	other := start(t, valkeyAddr(t), newFakeStore())
	one := []Slot{{Key: newKey(t), Max: 1}}
	for i := range 500 {
		release, err := []*replica{r, other}[i%2].Admit(t.Context(), nil, one, nil)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		release()
	}
}

func TestReleaseAfterShutdown(t *testing.T) {
	c := admin(t)
	r := start(t, valkeyAddr(t), newFakeStore())
	key := newKey(t)
	release := admit(t, r.Limits, nil, []Slot{{Key: key, Max: 1}}, []Quota{{Key: key, Max: 5}})
	r.stop()
	if n, err := command(t, c, "ZCARD", prefix+"c:"+key).AsInt64(); err != nil || n != 0 {
		t.Errorf("%d slots held after a clean shutdown: %v", n, err)
	}
	release()
	release()
	if _, err := r.Admit(t.Context(), nil, []Slot{{Key: key, Max: 1}}, nil); !core.Is(err, core.Unavailable) {
		t.Errorf("%v", err)
	}
	for _, n := range r.store.(*fakeStore).all() {
		if n != 1 {
			t.Errorf("stored %d", n)
		}
	}
}

// Calls that end while a renewal runs must not leave a lease behind.
func TestNoSlotStaysHeld(t *testing.T) {
	c := admin(t)
	r := start(t, valkeyAddr(t), newFakeStore(), func(l *Limits) { l.valkey.every, l.valkey.lease = 2*time.Millisecond, time.Minute })
	key := newKey(t)
	s := []Slot{{Key: key, Max: 100_000}}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 300 {
				release, err := r.Admit(t.Context(), nil, s, nil)
				if err != nil {
					t.Error(err)
					return
				}
				release()
			}
		})
	}
	wg.Wait()
	if !r.Shared() {
		t.Fatal("not shared")
	}
	eventually(t, "no slot held", time.Second, func() bool {
		n, err := command(t, c, "ZCARD", prefix+"c:"+key).AsInt64()
		return err == nil && n == 0
	})
}

func TestCallerGone(t *testing.T) {
	c := admin(t)
	r := start(t, valkeyAddr(t), newFakeStore())
	key := newKey(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 10 {
		release, err := r.Admit(ctx, nil, []Slot{{Key: key, Max: 1}}, nil)
		release()
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	if !r.Shared() || r.valkey.failures.Load() != 0 {
		t.Error("callers that hang up look like a failure of Valkey")
	}
	eventually(t, "no slot held", 2*time.Second, func() bool {
		n, err := command(t, c, "ZCARD", prefix+"c:"+key).AsInt64()
		return err == nil && n == 0
	})
}

// proxy is a way to Valkey that can break.
type proxy struct {
	addr   string
	frozen atomic.Bool // nothing passes, but nothing is closed
	down   atomic.Bool // new connections are refused
	mu     sync.Mutex
	conns  []net.Conn
}

func newProxy(t testing.TB, to string) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		p.frozen.Store(false)
		p.cut()
		wg.Wait()
	})
	pipe := func(dst, src net.Conn) {
		defer dst.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			for p.frozen.Load() {
				time.Sleep(time.Millisecond)
			}
			if n > 0 {
				if _, err := dst.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	wg.Go(func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			if p.down.Load() {
				a.Close()
				continue
			}
			b, err := net.Dial("tcp", to)
			if err != nil {
				a.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, a, b)
			p.mu.Unlock()
			wg.Go(func() { pipe(a, b) })
			wg.Go(func() { pipe(b, a) })
		}
	})
	return p
}

func (p *proxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

func TestOutage(t *testing.T) {
	for name, c := range map[string]struct{ begin, end func(*proxy) }{
		"frozen":  {func(p *proxy) { p.frozen.Store(true) }, func(p *proxy) { p.frozen.Store(false) }},
		"refused": {func(p *proxy) { p.down.Store(true); p.cut() }, func(p *proxy) { p.down.Store(false) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newProxy(t, valkeyAddr(t))
			st := newFakeStore()
			reg := prometheus.NewRegistry()
			r := start(t, p.addr, st, func(l *Limits) {
				l.replicas = func() int { return 3 }
				l.valkey.timeout = 50 * time.Millisecond
				if err := l.met.register(reg, l); err != nil {
					t.Fatal(err)
				}
			})
			healthy := start(t, valkeyAddr(t), st) // sees Valkey all the time
			key := newKey(t)
			slots, quota := []Slot{{Key: key, Max: 9}}, []Quota{{Key: key, Max: 100}}
			before := admit(t, r.Limits, nil, slots, quota)
			if err := r.write(t.Context()); err != nil {
				t.Fatal(err)
			}

			c.begin(p)
			var worst time.Duration
			var late int
			began := time.Now()
			ok := 0
			for range 200 {
				t0 := time.Now()
				_, err := r.Admit(t.Context(), []Rate{{Key: key, PerMinute: 60, Burst: 30}}, nil, nil)
				if err == nil {
					ok++
				} else {
					limited(t, err)
				}
				d := time.Since(t0)
				worst = max(worst, d)
				if d > 20*time.Millisecond {
					late++
				}
			}
			t.Logf("200 calls in %v, slowest %v, %d waited", time.Since(began).Round(time.Millisecond), worst.Round(time.Millisecond), late)
			if ok < 10 || ok > 12 {
				t.Errorf("%d calls admitted, a third of the burst is 10", ok)
			}
			if worst > 500*time.Millisecond || late > maxFailures {
				t.Errorf("%d calls waited for a dead Valkey, the slowest %v", late, worst)
			}
			if r.Shared() || gather(t, reg)["gatehouse_ratelimit_valkey_up"] != 0 {
				t.Error("nobody can see that Valkey is down")
			}
			during := 0 // the call from before counts: a third of 9 are 3
			for range 9 {
				if _, err := r.Admit(t.Context(), nil, slots, quota); err == nil {
					during++
				}
			}
			if during != 2 {
				t.Errorf("%d more calls at the same time, want 2", during)
			}
			before() // must not block

			c.end(p)
			eventually(t, "Valkey in use again", 5*time.Second, r.Shared)
			// Valkey now knows the calls that began and ended without it.
			free := 0
			for range 20 {
				if _, err := healthy.Admit(t.Context(), nil, slots, nil); err == nil {
					free++
				}
			}
			if free != 7 {
				t.Errorf("%d slots free on another replica, 2 of 9 are in use", free)
			}
			left := 0
			for range 200 {
				if _, err := healthy.Admit(t.Context(), nil, nil, quota); err == nil {
					left++
				}
			}
			if left != 97 {
				t.Errorf("%d left of the quota of 100 with 3 used", left)
			}
			if gather(t, reg)["gatehouse_ratelimit_valkey_up"] != 1 {
				t.Error("the metric did not come back")
			}
		})
	}
}

func TestStartWithoutValkey(t *testing.T) {
	p := newProxy(t, valkeyAddr(t))
	p.down.Store(true)
	r := start(t, p.addr, newFakeStore(), func(l *Limits) { l.replicas = func() int { return 2 } })
	if r.Shared() {
		t.Fatal("shared through nothing")
	}
	s := []Slot{{Key: newKey(t), Max: 4}}
	admit(t, r.Limits, nil, s, nil)
	admit(t, r.Limits, nil, s, nil)
	if _, err := r.Admit(t.Context(), nil, s, nil); err == nil {
		t.Error("more than the share")
	}
	p.down.Store(false)
	eventually(t, "Valkey in use", 5*time.Second, r.Shared)
	admit(t, r.Limits, nil, s, nil)
	admit(t, r.Limits, nil, s, nil)
	if _, err := r.Admit(t.Context(), nil, s, nil); err == nil {
		t.Error("the calls admitted from memory were forgotten")
	}
}

// Whoever hears of a dead Valkey half an hour later finds the reason among the newest lines of the log.
func TestValkeyThatStaysAway(t *testing.T) {
	p := newProxy(t, valkeyAddr(t))
	p.down.Store(true)
	var log buffer
	c := newClock()
	r := start(t, p.addr, newFakeStore(), func(l *Limits) { l.now, l.log = c.now, slog.New(slog.NewTextHandler(&log, nil)) })
	const away = "Valkey still does not answer"
	says := func(n int) func() bool { return func() bool { return strings.Count(log.String(), away) >= n } }
	eventually(t, "a line about it", 5*time.Second, says(1))
	c.add(11 * time.Minute)
	eventually(t, "another one eleven minutes later", 5*time.Second, says(2))
	p.down.Store(false)
	eventually(t, "Valkey in use", 5*time.Second, r.Shared)
	if n := strings.Count(log.String(), away); n != 2 {
		t.Errorf("%d lines in eleven minutes", n)
	}
}

// The login of the gateway needs only the commands that valkey.go names.
func TestRights(t *testing.T) {
	c := admin(t)
	src, err := os.ReadFile("valkey.go")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(src), "// The login of Gatehouse needs")
	_, list, _ = strings.Cut(list, "\n//\n")
	list, _, _ = strings.Cut(list, ", and for a cluster")
	user := "ratelimit-" + rand.Text()
	acl := []string{"ACL", "SETUSER", user, "on", ">pw", "~{gh}:*", "resetchannels", "-@all"}
	for w := range strings.FieldsSeq(strings.ReplaceAll(list, "//", "")) {
		acl = append(acl, "+"+w)
	}
	command(t, c, acl...)
	defer command(t, c, "ACL", "DELUSER", user)

	st := newFakeStore()
	r := start(t, valkeyAddr(t), st, func(l *Limits) { l.valkey.option.Username, l.valkey.option.Password = user, "pw" })
	key := newKey(t)
	s, q := []Slot{{Key: key, Max: 1}}, []Quota{{Key: key, Max: 5}}
	release := admit(t, r.Limits, []Rate{{Key: key, PerMinute: 60}}, s, q)
	command(t, c, "SCRIPT", "FLUSH")
	admit(t, r.Limits, []Rate{{Key: key + "2", PerMinute: 60}}, nil, q)
	if err := errors.Join(r.renewLeases(t.Context()), r.write(t.Context()), r.raise(t.Context())); err != nil {
		t.Error(err)
	}
	release()
	admit(t, r.Limits, nil, s, nil)
	if !r.Shared() || r.valkey.failures.Load() != 0 {
		t.Error("not decided by Valkey")
	}
	own := *r.valkey.client.Load()
	for _, words := range [][]string{{"CLIENT", "LIST"}, {"CLIENT", "PAUSE", "1"}, {"KEYS", "*"}, {"GET", "other"}, {"FLUSHDB"}} {
		if err := own.Do(t.Context(), own.B().Arbitrary(words...).Build()).Error(); err == nil || !strings.Contains(err.Error(), "NOPERM") {
			t.Errorf("%v: %v", words, err)
		}
	}
}

func TestNew(t *testing.T) {
	db := testdb.New(t)
	if _, err := New(Options{}); err == nil {
		t.Error("no database, no error")
	}
	for name, c := range map[string]config.Valkey{
		"CA without TLS": {Addresses: []string{"valkey.example.com:6379"}, CA: "ca.pem"},
		"no CA file":     {Addresses: []string{"valkey.example.com:6379"}, TLS: true, CA: "missing.pem"},
	} {
		if _, err := New(Options{DB: db.Pool, Valkey: c}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	reg := prometheus.NewRegistry()
	l, err := New(Options{
		DB: db.Pool, Valkey: config.Valkey{Addresses: []string{valkeyAddr(t)}}, Metrics: reg,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Replicas: func() int { return 2 },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	key := newKey(t)
	admit(t, l, []Rate{{Key: key, PerMinute: 5}}, []Slot{{Key: key, Max: 1}}, []Quota{{Key: key, Max: 5}})()
	if m := gather(t, reg); m["gatehouse_ratelimit_decisions_total valkey none"] != 1 || m["gatehouse_ratelimit_valkey_up"] != 1 {
		t.Errorf("%v", m)
	}
	cancel()
	<-done

	// Without Valkey a restart goes on with the day's count.
	for range 2 {
		l, err := New(Options{DB: db.Pool})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { l.Run(ctx); close(done) }()
		for range 2 {
			admit(t, l, nil, nil, []Quota{{Key: key, Max: 5}})
		}
		cancel()
		<-done
	}
	l, err = New(Options{DB: db.Pool})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Admit(t.Context(), nil, nil, []Quota{{Key: key, Max: 5}}); err == nil {
		t.Error("a sixth call: one through Valkey and four without were counted before")
	}
}

// Replicas write the same counters at the same time.
func TestWritersDoNotDeadlock(t *testing.T) {
	db := testdb.New(t)
	st := &pgQuota{pool: db.Pool}
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			for range 15 {
				var batch []usage
				for k := range 300 {
					batch = append(batch, usage{counter{20000, fmt.Sprintf("k%03d", k)}, 1})
				}
				if w%2 == 0 {
					slices.Reverse(batch)
				}
				if _, err := st.add(t.Context(), batch); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	used, err := st.use(t.Context(), 20000, []string{"k000", "k299"})
	if err != nil || used["k000"] != 90 || used["k299"] != 90 {
		t.Errorf("%v %v", used, err)
	}
	if err := st.prune(t.Context(), 20001); err != nil {
		t.Fatal(err)
	}
	if used, err := st.use(t.Context(), 20000, []string{"k000"}); err != nil || len(used) != 0 {
		t.Errorf("not removed: %v %v", used, err)
	}
}

func TestLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("load")
	}
	r := start(t, valkeyAddr(t), newFakeStore())
	key := newKey(t)
	const n, perSecond = 3000, 1000
	took := make([]time.Duration, n)
	var wg sync.WaitGroup
	begin := time.Now()
	for i := range n {
		time.Sleep(time.Until(begin.Add(time.Duration(i) * time.Second / perSecond)))
		wg.Go(func() {
			u := fmt.Sprint(key, i%500)
			t0 := time.Now()
			release, err := r.Admit(t.Context(), []Rate{{Key: u, PerMinute: 6000}, {Key: u + "g", PerMinute: 6000}},
				[]Slot{{Key: u, Max: 50}, {Key: key, Max: 5000}}, []Quota{{Key: u, Max: 1000}})
			took[i] = time.Since(t0)
			if err != nil {
				t.Error(err)
			}
			time.Sleep(5 * time.Millisecond)
			release()
		})
	}
	wg.Wait()
	slices.Sort(took)
	t.Logf("%d a second, 2 rates, 2 slots and a quota each, race detector on: p50 %v, p99 %v, max %v", perSecond, took[n/2], took[n*99/100], took[n-1])
}

// The server's clock was set back by a day: the stored times are far ahead.
func TestClockSetBack(t *testing.T) {
	c := admin(t)
	r := start(t, valkeyAddr(t), newFakeStore())
	key := newKey(t)
	command(t, c, "SET", prefix+"r:"+key, fmt.Sprint(time.Now().Add(24*time.Hour).UnixMicro()), "EX", "60")
	_, err := r.Admit(t.Context(), []Rate{{Key: key, PerMinute: 600, Burst: 5}}, nil, nil)
	if e := limited(t, err); e.RetryAfter > 100*time.Millisecond {
		t.Fatalf("refused for %v", e.RetryAfter)
	}
	time.Sleep(110 * time.Millisecond)
	admit(t, r.Limits, []Rate{{Key: key, PerMinute: 600, Burst: 5}}, nil, nil)

	slot := []Slot{{Key: newKey(t), Max: 1}}
	command(t, c, "ZADD", prefix+"c:"+slot[0].Key, fmt.Sprint(time.Now().Add(24*time.Hour).UnixMilli()), "a dead replica")
	command(t, c, "EXPIRE", prefix+"c:"+slot[0].Key, "60")
	admit(t, r.Limits, nil, slot, nil)
	if isFree(r.Limits, slot) {
		t.Error("the lease of a running call was removed")
	}
}

// The living replica keeps the key alive, so the lease of the dead one has to go by itself.
func TestDeadBesideLiving(t *testing.T) {
	c := admin(t)
	r := start(t, valkeyAddr(t), newFakeStore())
	slot := []Slot{{Key: newKey(t), Max: 2}}
	admit(t, r.Limits, nil, slot, nil)
	command(t, c, "ZADD", prefix+"c:"+slot[0].Key, fmt.Sprint(time.Now().Add(-time.Second).UnixMilli()), "a dead replica")
	admit(t, r.Limits, nil, slot, nil)
	if isFree(r.Limits, slot) {
		t.Error("three calls with a limit of two")
	}
}

// A call that ends after the renewal looked at the leases and before it wrote them.
func TestReleaseDuringRenewal(t *testing.T) {
	r := start(t, valkeyAddr(t), newFakeStore(), func(l *Limits) { l.valkey.every, l.valkey.lease = time.Minute, time.Minute })
	slot := []Slot{{Key: newKey(t), Max: 1}}
	release := admit(t, r.Limits, nil, slot, nil)
	r.mu.Lock()
	held := maps.Clone(r.leases)
	r.mu.Unlock()
	release()
	if err := r.renew(t.Context(), held, map[string][]string{}); err != nil {
		t.Fatal(err)
	}
	if !isFree(r.Limits, slot) {
		t.Error("the renewal put back the lease of a call that had ended")
	}
}
