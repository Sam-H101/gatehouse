package connector

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/core"
)

// The API is away for a while: after some failures calls end at once, one call at a time finds out whether it is back, and then all go through.
// docs/connectors.md tells people these figures.
func TestFiguresOfTheGuide(t *testing.T) {
	if trips != 5 || firstPause != 10*time.Second || longPause != 2*time.Minute || retries != 2 || callsAtOnce != 64 || MinCredential != 8 ||
		MaxTimeout != 2*time.Minute || MaxSize != 16<<20 {
		t.Error("correct the guide, too")
	}
}

func TestBreaker(t *testing.T) {
	var asked, status atomic.Int64
	status.Store(503)
	hold, held := make(chan struct{}), make(chan struct{})
	var slow atomic.Bool
	api := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		if slow.Load() {
			held <- struct{}{}
			<-hold
		}
		reply(w, int(status.Load()), `{}`)
	})
	w := newWorld(t)
	h := w.host(t, settings(t, api))
	tool := w.tool(t, h, post()) // sent once, so the figures are plain
	for i := range trips {
		if r, err := run(t.Context(), tool, `{}`); err != nil || !r.IsError {
			t.Fatalf("call %d: %+v %v", i, r, err)
		}
	}
	paused := func(want float64) { // an alert asks for it
		t.Helper()
		if got := testutil.ToFloat64(w.metrics.paused.WithLabelValues(h.s.Slug)); got != want {
			t.Errorf("gatehouse_connector_paused is %v, want %v", got, want)
		}
	}
	paused(1)
	_, err := run(t.Context(), tool, `{}`)
	e := core.Public(err)
	if e.Kind != core.Limited || e.RetryAfter != firstPause || !strings.Contains(e.Message, "nothing was sent") || asked.Load() != trips {
		t.Fatalf("%v after %v, %d requests", err, e.RetryAfter, asked.Load())
	}

	// The pause is over: one call goes, the others wait for what it finds out.
	w.clock.add(firstPause)
	slow.Store(true)
	first := make(chan error, 1)
	go func() { _, err := run(t.Context(), tool, `{}`); first <- err }()
	<-held
	if _, err := run(t.Context(), tool, `{}`); core.Public(err).RetryAfter != betweenTest || h.breaker.health().State != Trying {
		t.Errorf("a second call went out as well: %v", err)
	}
	hold <- struct{}{}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	slow.Store(false)
	if s := h.breaker.health(); s.State != Paused || !s.RetryAt.Equal(w.clock.Now().Add(2*firstPause)) {
		t.Errorf("the second pause is not longer: %+v", s)
	}
	for range 10 { // it grows, up to a limit
		w.clock.add(longPause)
		_, _ = run(t.Context(), tool, `{}`)
	}
	if s := h.breaker.health(); !s.RetryAt.Equal(w.clock.Now().Add(longPause)) {
		t.Errorf("%+v", s)
	}

	w.clock.add(longPause)
	status.Store(200)
	before := asked.Load()
	for range 3 {
		must(t, tool, `{}`)
	}
	if s := h.breaker.health(); s != (Health{State: Working}) || asked.Load() != before+3 {
		t.Errorf("it is back: %+v", s)
	}
	paused(0)
}

// One operation that always fails or takes too long, or a caller who sends nonsense, must not take the API away from everybody else.
func TestWhatDoesNotTrip(t *testing.T) {
	var status atomic.Int64
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		if status.Load() == 302 {
			w.Header().Set("Location", "/x")
		}
		reply(w, int(status.Load()), `{}`)
	})))
	tool := w.tool(t, h, post())
	for _, s := range []int64{400, 401, 403, 404, 409, 422, 429, 500, 501, 302} {
		status.Store(s)
		for range trips + 1 {
			_, _ = run(t.Context(), tool, `{}`)
		}
		if got := h.breaker.health(); got.State != Working {
			t.Errorf("%d: %+v", s, got)
		}
	}
	// Too slow, with arguments that a caller can choose. A quick call in between is not needed.
	done := make(chan struct{})
	defer close(done)
	slow := w.host(t, settings(t, serve(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}), func(s *Settings) { s.Timeout = MinTimeout }))
	for range trips + 1 {
		if _, err := run(t.Context(), w.tool(t, slow, post()), `{}`); core.Public(err).Kind != core.Timeout {
			t.Errorf("a slow operation: %v", err)
		}
	}
	if got := slow.breaker.health(); got.State != Working {
		t.Errorf("a slow operation: %+v", got)
	}
	// An address where nobody takes the connection is another matter.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := w.host(t, settings(t, "https://"+l.Addr().String()))
	_ = l.Close()
	for range trips {
		_, _ = run(t.Context(), w.tool(t, gone, post()), `{}`)
	}
	if got := gone.breaker.health(); got.State != Paused {
		t.Errorf("nobody there: %+v", got)
	}
	for _, s := range []int64{502, 504} {
		status.Store(s)
		for range trips {
			_, _ = run(t.Context(), tool, `{}`)
		}
		if got := h.breaker.health(); got.State != Paused {
			t.Errorf("%d: %+v", s, got)
		}
		h.breaker.recovered()
	}
}

func TestBreakerAlone(t *testing.T) {
	c := &clock{now: time.Unix(0, 0)}
	paused := false
	b := &breaker{now: c.Now, change: func(p bool) { paused = p }}
	enter := func() func(outcome) {
		t.Helper()
		done, wait := b.enter()
		if done == nil {
			t.Fatalf("refused for %v", wait)
		}
		return done
	}
	early := enter() // began before everything and ends in the pause
	for range trips - 1 {
		enter()(failed)
	}
	enter()(worked)
	for range trips - 1 {
		enter()(failed)
	}
	if paused {
		t.Fatal("a success in between did not count")
	}
	enter()(failed)
	early(failed)
	if s := b.health(); !paused || s.State != Paused || s.Failures != trips {
		t.Errorf("%+v", s)
	}
	c.add(firstPause)
	enter()(unclear) // whoever tried it went away
	enter()(worked)
	if paused || b.health().State != Working {
		t.Error("it did not end")
	}
}

func TestOnlyReadingIsRepeated(t *testing.T) {
	var asked atomic.Int64
	var status atomic.Int64
	var after atomic.Value
	after.Store("")
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if status.Load() == 0 { // breaks off
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Retry-After", after.Load().(string))
		reply(w, int(status.Load()), `{}`)
	})
	w := newWorld(t)
	h := w.host(t, settings(t, api))
	marked := func(mutates bool) func(*Operation) { return func(o *Operation) { o.Mutates = mutates } }
	for name, tt := range map[string]struct {
		op     *Operation
		args   string
		status int64
		after  string
		want   int64
	}{
		"reading":                     {get(), `{"id":"1"}`, 503, "", 1 + retries},
		"broken connection":           {get(), `{"id":"1"}`, 0, "", 1 + retries},
		"search with POST":            {post(marked(false)), `{}`, 502, "", 1 + retries},
		"creating":                    {post(), `{}`, 503, "", 1},
		"creating, broken":            {post(), `{}`, 0, "", 1},
		"GET that changes":            {get(marked(true)), `{"id":"1"}`, 503, "", 1},
		"come back in an hour":        {get(), `{"id":"1"}`, 503, "3600", 1},
		"come back in a second":       {get(), `{"id":"1"}`, 503, "1", 1 + retries},
		"a fault":                     {get(), `{"id":"1"}`, 500, "", 1},
		"not found":                   {get(), `{"id":"1"}`, 404, "", 1},
		"too many requests":           {get(), `{"id":"1"}`, 429, "1", 1},
		"well":                        {get(), `{"id":"1"}`, 200, "", 1},
		"another address to be tried": {get(), `{"id":"1"}`, 307, "", 1},
	} {
		h.breaker.recovered()
		status.Store(tt.status)
		after.Store(tt.after)
		asked.Store(0)
		_, err := run(t.Context(), w.tool(t, h, tt.op), tt.args)
		if asked.Load() != tt.want {
			t.Errorf("%s: %d requests, want %d (%v)", name, asked.Load(), tt.want, err)
		}
		if tt.op.Mutates && tt.status == 0 && !strings.Contains(core.Public(err).Message, "it may have changed something") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, d := range w.pauses {
		if d <= 0 || d > 5*time.Second {
			t.Errorf("a pause of %v", d)
		}
	}
}

func TestTimeLimit(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "drip" { // the headers come at once, and the body never ends
			w.WriteHeader(200)
			for {
				if _, err := w.Write([]byte(" ")); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-done:
					return
				case <-r.Context().Done():
					return
				case <-time.After(5 * time.Millisecond):
				}
			}
		}
		select {
		case <-done:
		case <-r.Context().Done():
		}
	})
	w := newWorld(t)
	h := w.host(t, settings(t, api, func(s *Settings) { s.Timeout = 150 * time.Millisecond }))
	for _, o := range []*Operation{get(), get(func(o *Operation) { o.Mutates = true })} {
		tool := w.tool(t, h, o)
		if tool.Timeout <= h.s.Timeout {
			t.Error("the engine would end the call before it can say why")
		}
		for _, q := range []string{"silent", "drip"} {
			_, err := run(t.Context(), tool, `{"id":"1","q":"`+q+`"}`)
			e := core.Public(err)
			if e.Kind != core.Timeout || !strings.Contains(e.Message, "within 150ms") || o.Mutates != strings.Contains(e.Message, "it may have changed something") {
				t.Errorf("%s: %v", q, err)
			}
		}
	}
	// The API was reached. That an operation takes long says nothing about the others.
	if s := h.breaker.health(); s != (Health{State: Working}) {
		t.Errorf("%+v", s)
	}
}

func TestCallsAtOnce(t *testing.T) {
	hold, arrived := make(chan struct{}), make(chan struct{}, callsAtOnce)
	api := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-hold
		reply(w, 200, `{}`)
	})
	w := newWorld(t)
	h := w.host(t, settings(t, api))
	tool := w.tool(t, h, post())
	errs := make(chan error)
	for range callsAtOnce {
		go func() { _, err := run(context.WithoutCancel(t.Context()), tool, `{}`); errs <- err }()
	}
	for range callsAtOnce {
		<-arrived
	}
	if _, err := run(t.Context(), tool, `{}`); core.Public(err).Kind != core.Limited || core.Public(err).RetryAfter <= 0 {
		t.Errorf("one more: %v", err)
	}
	close(hold)
	for range callsAtOnce {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	must(t, tool, `{}`)
}
