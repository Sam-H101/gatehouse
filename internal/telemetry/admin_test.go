package telemetry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func get(h http.Handler, method, path string) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	b, _ := io.ReadAll(w.Result().Body)
	return w.Code, string(b)
}

func TestAdminRoutes(t *testing.T) {
	a := NewAdmin(AdminOptions{Metrics: NewRegistry("1.2.3")})
	for _, c := range []struct {
		method, path string
		code         int
		has          string
	}{
		{"GET", "/healthz", 200, "ok"},
		{"GET", "/readyz", 200, "ok"},
		{"GET", "/metrics", 200, `gatehouse_build_info{version="1.2.3"} 1`},
		{"GET", "/metrics", 200, "go_goroutines"},
		{"GET", "/metrics", 200, "process_open_fds"},
		{"GET", "/debug/pprof/", 200, "goroutine"},
		{"GET", "/debug/pprof/heap?debug=1", 200, "heap profile"},
		{"GET", "/debug/pprof/cmdline", 404, ""},
		{"POST", "/healthz", 405, ""},
		{"GET", "/", 404, ""},
		{"GET", "/other", 404, ""},
	} {
		code, body := get(a, c.method, c.path)
		if code != c.code || !strings.Contains(body, c.has) {
			t.Errorf("%s %s: %d %.200s", c.method, c.path, code, body)
		}
	}
}

// A figure that moves without a restart would raise GatehouseRestarts for nothing.
func TestStartStaysTheSame(t *testing.T) {
	line := func(a http.Handler) string {
		_, body := get(a, "GET", "/metrics")
		for l := range strings.Lines(body) {
			if v, ok := strings.CutPrefix(l, "gatehouse_start_timestamp_seconds "); ok {
				return v
			}
		}
		t.Fatal("the start of the process is not in the metrics")
		return ""
	}
	synctest.Test(t, func(t *testing.T) {
		a := NewAdmin(AdminOptions{Metrics: NewRegistry("")})
		first := line(a)
		time.Sleep(time.Hour)
		if again := line(a); again != first {
			t.Errorf("the start moved from %s to %s", first, again)
		}
		if later := line(NewAdmin(AdminOptions{Metrics: NewRegistry("")})); later == first {
			t.Error("a new process has the start of the one before")
		}
	})
}

func TestReadiness(t *testing.T) {
	var b bytes.Buffer
	var down atomic.Bool
	a := NewAdmin(AdminOptions{Metrics: NewRegistry(""), Log: slog.New(slog.NewTextHandler(&b, nil)), Checks: []Check{
		{"database", func(context.Context) error {
			if down.Load() {
				return errors.New("dial tcp 192.0.2.7:5432: refused for user gatehouse_app")
			}
			return nil
		}},
		{"limits", func(context.Context) error { return nil }},
	}})
	if code, body := get(a, "GET", "/readyz"); code != 200 || body != "database: ok\nlimits: ok\n" {
		t.Fatalf("%d %q", code, body)
	}
	down.Store(true)
	for range 3 {
		if code, body := get(a, "GET", "/readyz"); code != 503 || body != "database: failed\nlimits: ok\n" {
			t.Fatalf("%d %q", code, body)
		}
	}
	if code, _ := get(a, "GET", "/healthz"); code != 200 {
		t.Error("a database that is away must not restart the process")
	}
	down.Store(false)
	if code, _ := get(a, "GET", "/readyz"); code != 200 {
		t.Error("not ready again")
	}
	if log := b.String(); strings.Count(log, "not ready") != 1 || strings.Count(log, "ready again") != 1 || !strings.Contains(log, "192.0.2.7") {
		t.Errorf("one line per change, with the reason: %s", log)
	}
	a.Drain()
	if code, body := get(a, "GET", "/readyz"); code != 503 || body != "shutting down\n" {
		t.Errorf("while draining: %d %q", code, body)
	}
	if code, _ := get(a, "GET", "/healthz"); code != 200 {
		t.Error("a process that drains is still alive")
	}
}

// A role that does a part of its work stays ready, says which part is missing, and logs why.
func TestPartlyReady(t *testing.T) {
	var b bytes.Buffer
	var state atomic.Int32
	a := NewAdmin(AdminOptions{Metrics: NewRegistry(""), Log: slog.New(slog.NewTextHandler(&b, nil)), Checks: []Check{{"datanode", func(context.Context) error {
		return []error{nil, fmt.Errorf("wrapped: %w", &Partly{Text: "repositories are not served", Err: errors.New("no fence at 192.0.2.7")}), errors.New("no volume")}[state.Load()]
	}}}})
	for _, c := range []struct {
		state int32
		code  int
		body  string
	}{
		{1, 200, "datanode: partly ok: repositories are not served\n"},
		{1, 200, "datanode: partly ok: repositories are not served\n"},
		{0, 200, "datanode: ok\n"},
		{2, 503, "datanode: failed\n"},
		{1, 200, "datanode: partly ok: repositories are not served\n"},
	} {
		state.Store(c.state)
		if code, body := get(a, "GET", "/readyz"); code != c.code || body != c.body {
			t.Errorf("%d: %d %q", c.state, code, body)
		}
	}
	if log := b.String(); strings.Count(log, "ready in part") != 2 || !strings.Contains(log, "192.0.2.7") || strings.Count(log, "not ready") != 1 {
		t.Errorf("one line per change, with the reason: %s", log)
	}
}

func TestPanicInACheck(t *testing.T) {
	a := NewAdmin(AdminOptions{Metrics: NewRegistry(""), Checks: []Check{{"broken", func(context.Context) error { panic("bug") }}}})
	if code, body := get(a, "GET", "/readyz"); code != 503 || body != "broken: failed\n" {
		t.Errorf("%d %q", code, body)
	}
}

// A check that ignores its deadline must not hold the probe, and many probes must not pile up goroutines behind it.
func TestHangingCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		release := make(chan struct{})
		a := NewAdmin(AdminOptions{Metrics: NewRegistry(""), Timeout: time.Second, Checks: []Check{
			{"stuck", func(context.Context) error { runs.Add(1); <-release; return nil }},
			{"polite", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
		}})
		start := time.Now()
		for range 3 {
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() {
					if code, body := get(a, "GET", "/readyz"); code != 503 || body != "stuck: failed\npolite: failed\n" {
						t.Errorf("%d %q", code, body)
					}
				})
			}
			wg.Wait()
		}
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("60 probes took %v", took)
		}
		if n := runs.Load(); n != 1 {
			t.Errorf("the stuck check was started %d times", n)
		}
		close(release)
	})
}
