package mcpserver

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/telemetry"
)

// Requests that never reach a tool count too: a caller without any grant could otherwise fill the audit log with refusals.
func TestRequestsPerMinute(t *testing.T) {
	g := start(t, func(d *Deps) { d.Limits.CallsPerMinute = 10 }) // 40 requests, 4 of them at once
	unknown := func() *message { return call(v2026, "nope", "{}") }
	for i := range 4 {
		if r := g.send(unknown()); r.status == http.StatusTooManyRequests {
			t.Fatalf("request %d: %d %s", i, r.status, r.raw)
		}
	}
	for _, m := range []*message{unknown(), msg(v2511, "tools/list", ""), msg(v2026, "server/discover", "")} {
		r := g.send(m)
		if r.status != http.StatusTooManyRequests || r.code() != codeLimited || r.header.Get("Retry-After") == "" {
			t.Errorf("%d %q %s", r.status, r.header.Get("Retry-After"), r.raw)
		}
	}
	if r := g.send(unknown().as("tok-weak")); r.status != http.StatusTooManyRequests {
		t.Errorf("same person and agent: %d", r.status)
	}
	if r := g.send(msg(v2026, "tools/list", "").as("tok-robot")); r.status != http.StatusOK {
		t.Errorf("another caller pays for it: %d %s", r.status, r.raw)
	}
}

// A limiter that cannot count says nothing about the caller, so the caller does not hear of a limit.
func TestPaceCannotBeChecked(t *testing.T) {
	g := start(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	g.s.pace.Run(ctx) // it has ended and takes no more requests
	if r := g.send(msg(v2026, "tools/list", "")); r.status != http.StatusServiceUnavailable || r.code() != codeUnavailable || r.header.Get("Retry-After") == "" {
		t.Errorf("%d %q %s", r.status, r.header.Get("Retry-After"), r.raw)
	}
}

func TestRequestsAtOnce(t *testing.T) {
	hold, began := make(chan struct{}), make(chan struct{}, 10)
	g := start(t, func(d *Deps) { d.Limits.Concurrent = 1 }) // 4 requests
	g.handle("files_read", func(ctx context.Context, _ invoke.Request) (*catalog.Result, error) {
		began <- struct{}{}
		select {
		case <-hold:
		case <-ctx.Done():
		}
		return &catalog.Result{Text: "done"}, nil
	})
	var wg sync.WaitGroup
	for range requestsPerCall {
		wg.Go(func() {
			if r := g.send(call(v2026, "files_read", "{}")); r.text() != "done" {
				t.Errorf("%d %s", r.status, r.raw)
			}
		})
	}
	for range requestsPerCall {
		<-began
	}
	if r := g.send(msg(v2026, "tools/list", "")); r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") != "1" {
		t.Errorf("one more: %d %s", r.status, r.raw)
	}
	if r := g.send(msg(v2026, "tools/list", "").as("tok-robot")); r.status != http.StatusOK {
		t.Errorf("another caller pays for it: %d %s", r.status, r.raw)
	}
	close(hold)
	wg.Wait()
	g.nothingHeld("the end")
	if r := g.send(msg(v2026, "tools/list", "")); r.status != http.StatusOK {
		t.Errorf("afterwards: %d %s", r.status, r.raw)
	}
}

// held returns the places that a caller has, and the memory that is set aside for all bodies.
func (g *gate) held(token string) (places int, bodies int64) {
	who := g.callers[token].Key()
	g.s.running.mu.Lock()
	defer g.s.running.mu.Unlock()
	g.s.bodies.mu.Lock()
	defer g.s.bodies.mu.Unlock()
	return g.s.running.n[who], g.s.bodies.used
}

func (g *gate) nothingHeld(after string) {
	g.t.Helper()
	eventually(g.t, "nothing to be held after "+after, func() bool {
		g.s.running.mu.Lock()
		defer g.s.running.mu.Unlock()
		g.s.bodies.mu.Lock()
		defer g.s.bodies.mu.Unlock()
		return len(g.s.running.n) == 0 && g.s.bodies.used == 0 && len(g.s.bodies.by) == 0
	})
}

// stalled sends a request whose body stops after its first byte, until finish. The size is announced, or not if it is 0.
func (g *gate) stalled(m *message, size int64) (finish func()) {
	g.t.Helper()
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(g.t.Context(), "POST", g.url, pr)
	if err != nil {
		g.t.Fatal(err)
	}
	req.Header, req.ContentLength = m.header.Clone(), size
	done := make(chan struct{})
	go func() {
		defer close(done)
		if res, err := g.hc.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}
	}()
	go func() { _, _ = pw.Write([]byte("{")) }()
	return func() {
		_ = pw.CloseWithError(io.ErrUnexpectedEOF)
		<-done
	}
}

// Requests that send their body slowly are requests, too: with one token, somebody could otherwise make the server hold as many
// bodies as fit into the time that a body may take.
func TestStalledBodiesCount(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startWith(t, newWorld(), proto, func(d *Deps) { d.Limits.Concurrent = 1 }) // 4 requests
		var finish []func()
		for i := range requestsPerCall {
			finish = append(finish, g.stalled(msg(v2026, "tools/list", ""), 1000))
			eventually(t, "a place to be taken", func() bool { n, _ := g.held("tok-alice"); return n == i+1 })
		}
		r := g.send(msg(v2026, "tools/list", ""))
		if r.status != http.StatusTooManyRequests || r.code() != codeLimited || r.header.Get("Retry-After") != "1" {
			t.Errorf("%s: one more: %d %s", proto, r.status, r.raw)
		}
		if r := g.send(msg(v2026, "tools/list", "").as("tok-robot")); r.status != http.StatusOK {
			t.Errorf("%s: another caller pays for it: %d %s", proto, r.status, r.raw)
		}
		for _, f := range finish {
			f()
		}
		g.nothingHeld("the bodies broke off")
		if r := g.send(msg(v2026, "tools/list", "")); r.status != http.StatusOK {
			t.Errorf("%s: afterwards: %d %s", proto, r.status, r.raw)
		}
	}
}

// The memory for bodies is set aside before they are read: a share for each caller, and an end for all together.
func TestMemoryOfBodies(t *testing.T) {
	const size = 2000
	g := start(t, func(d *Deps) { d.Config.MaxBody = 4 * size })
	if b := g.s.bodies; b.total != bodyMemory || b.share != bodyMemory/8 {
		t.Errorf("%d in total, %d for one caller", b.total, b.share)
	}
	if b := newBudget(64 << 20); b.total != 256<<20 || b.share != 64<<20 {
		t.Errorf("with large bodies: %d in total, %d for one caller", b.total, b.share)
	}
	g.s.bodies = &budget{total: 5 * size, share: 4 * size, by: map[string]int64{}}
	list := func(token string) *message { return msg(v2026, "tools/list", "").as(token) }

	// Without an announcement it is as much as a body may have.
	finish := g.stalled(list("tok-alice"), 0)
	eventually(t, "the largest size", func() bool { _, n := g.held("tok-alice"); return n == 4*size })
	r := g.send(list("tok-alice"))
	if r.status != http.StatusTooManyRequests || r.code() != codeLimited || r.header.Get("Retry-After") != "1" {
		t.Errorf("more than the share: %d %s", r.status, r.raw)
	}
	if r := g.send(list("tok-robot")); r.status != http.StatusOK {
		t.Errorf("another caller: %d %s", r.status, r.raw)
	}
	g2 := g.stalled(list("tok-robot"), size)
	eventually(t, "everything", func() bool { _, n := g.held("tok-robot"); return n == 5*size })
	r = g.send(list("tok-bob"))
	if r.status != http.StatusServiceUnavailable || r.code() != codeUnavailable || r.header.Get("Retry-After") != "1" {
		t.Errorf("more than there is: %d %s", r.status, r.raw)
	}
	finish()
	g2()
	g.nothingHeld("the bodies broke off")

	// While the request is worked on, only what it really has counts.
	hold, began := make(chan struct{}), make(chan struct{})
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) {
		close(began)
		<-hold
		return &catalog.Result{Text: "done"}, nil
	})
	m := call(v2026, "whoami", "{}")
	req, _ := http.NewRequest("POST", g.url, io.MultiReader(strings.NewReader(m.body))) // of unknown length
	req.Header = m.header
	var wg sync.WaitGroup
	wg.Go(func() {
		res, err := g.hc.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	})
	<-began
	if _, n := g.held("tok-alice"); n < int64(len(m.body)) || n >= 4*size {
		t.Errorf("%d bytes are set aside for a body of %d", n, len(m.body))
	}
	close(hold)
	wg.Wait()
	g.nothingHeld("the call")
}

// A client that goes away does not make room for its next request as long as the tool runs.
func TestPlaceUntilTheWorkEnds(t *testing.T) {
	g := start(t, func(d *Deps) { d.Limits.Concurrent = 1 })
	hold, began := make(chan struct{}), make(chan struct{}, requestsPerCall)
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) {
		began <- struct{}{}
		<-hold // whatever the context says
		return &catalog.Result{Text: "done"}, nil
	})
	ctx, leave := context.WithCancel(t.Context())
	for range requestsPerCall {
		go func() { _, _ = g.try(ctx, call(v2026, "whoami", "{}")) }()
		<-began
	}
	leave()
	time.Sleep(200 * time.Millisecond)
	if r := g.send(msg(v2026, "tools/list", "")); r.status != http.StatusTooManyRequests {
		t.Errorf("while the tools run: %d %s", r.status, r.raw)
	}
	close(hold)
	g.nothingHeld("the tools ended")
}

// Streams are open for hours. They have a limit of their own, so they hold nothing of what other requests need.
func TestStreamsHoldNoPlace(t *testing.T) {
	g := start(t, func(d *Deps) { d.Limits.Concurrent = 1 })
	for range requestsPerCall + 1 {
		defer g.listen("tok-alice", v2026, `"toolsListChanged":true`).close()
	}
	g.nothingHeld("the streams opened")
	if r := g.send(msg(v2026, "tools/list", "")); r.status != http.StatusOK {
		t.Errorf("%d %s", r.status, r.raw)
	}
	large := msg(v2026, methodListen, `"notifications":{"toolsListChanged":true},"x":"`+strings.Repeat("x", maxListenBody)+`"`)
	if l, r := g.tryListen(large); l != nil || r.status != http.StatusRequestEntityTooLarge || string(r.ID) != "7" {
		t.Errorf("a large request for a stream: %d %s", r.status, r.raw)
	}
}

// One id for a request: in the header, in the log and in the audit log.
func TestRequestIDComesFromTheEdge(t *testing.T) {
	g := start(t, nil)
	var got uuid.UUID
	g.handle("files_read", func(_ context.Context, r invoke.Request) (*catalog.Result, error) {
		got = r.ID
		return &catalog.Result{Text: "ok"}, nil
	})
	id := uuid.NewV7()
	inner := g.ts.Config.Handler
	g.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(telemetry.WithRequestID(r.Context(), id)))
	})
	if r := g.send(call(v2026, "files_read", "{}")); got != id || r.Result.Meta[metaRequestID] != id.String() {
		t.Errorf("the call has the id %s, the request %s", got, id)
	}
}

// A method without an entry is refused, and an entry says which check stands behind the method.
func TestEveryMethodNamesItsCheck(t *testing.T) {
	for method, access := range Methods() {
		if access != Connected && access != Filtered && access != Decided {
			t.Errorf("%s: %q", method, access)
		}
	}
	allowed["completion/complete"] = "" // somebody adds a method and forgets the check
	defer delete(allowed, "completion/complete")
	g := start(t, nil)
	r := g.send(msg(v2026, "completion/complete", `"ref":{"type":"ref/prompt","name":"x"},"argument":{"name":"a","value":"b"}`))
	if r.Error == nil {
		t.Errorf("%d %s", r.status, r.raw)
	}
}
