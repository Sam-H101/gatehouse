package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/pprof" //nolint:gosec // G108: it also registers on http.DefaultServeMux, which this program never serves
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/singleflight"
)

// NewRegistry returns a registry of our own with the figures of the runtime and the process. The global one of the Prometheus
// library stays unused, because any imported package can add to it.
func NewRegistry(version string) *prometheus.Registry {
	r := prometheus.NewRegistry()
	build := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gatehouse_build_info", Help: "Always 1. The label names the version of the program.",
		ConstLabels: prometheus.Labels{"version": version},
	})
	build.Set(1)
	// process_start_time_seconds is computed anew each time from the clock of the machine, so it moves by a hundredth of a second whenever that is corrected.
	// Whoever counts its changes sees restarts that never happened.
	started := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gatehouse_start_timestamp_seconds", Help: "When this process started. It stays the same until the process ends, so each change is a restart.",
	})
	started.SetToCurrentTime()
	r.MustRegister(build, started, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return r
}

// Check is something that must work before this process takes requests.
type Check struct {
	Name string // shown by /readyz, for example "database"
	Run  func(ctx context.Context) error
}

// Partly is what a Check returns when a part of the role does not work and the rest does, such as repositories without the workspaces beside them. The
// role stays ready, or the rest would be gone too. /readyz shows Text, which must hold no secret, and the reason is logged.
type Partly struct {
	Text string
	Err  error
}

func (p *Partly) Error() string { return p.Text + ": " + p.Err.Error() }

func (p *Partly) Unwrap() error { return p.Err }

// AdminOptions configure the admin listener.
type AdminOptions struct {
	Metrics prometheus.Gatherer
	Log     *slog.Logger
	Checks  []Check
	Timeout time.Duration // of one check; 0: 2 s
}

// Admin serves /healthz, /readyz, /metrics and /debug/pprof/. It has no access control, so it belongs on a listener of its
// own that only the cluster reaches.
type Admin struct {
	mux      *http.ServeMux
	log      *slog.Logger
	checks   []Check
	timeout  time.Duration
	draining atomic.Bool
	flight   singleflight.Group

	mu      sync.Mutex
	trouble map[string]string // for logging changes only: "", "part" or "all"
}

func NewAdmin(o AdminOptions) *Admin {
	a := &Admin{mux: http.NewServeMux(), log: o.Log, checks: o.Checks, timeout: o.Timeout, trouble: map[string]string{}}
	if a.log == nil {
		a.log = slog.New(slog.DiscardHandler)
	}
	if a.timeout <= 0 {
		a.timeout = 2 * time.Second
	}
	// Alive means that the process answers. Nothing else is asked, or a database outage would restart every replica.
	a.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { answer(w, http.StatusOK, "ok\n") })
	a.mux.HandleFunc("GET /readyz", a.ready)
	a.mux.Handle("GET /metrics", promhttp.HandlerFor(o.Metrics, promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelError), MaxRequestsInFlight: 4, Timeout: 10 * time.Second,
	}))
	// Without cmdline, which would show the arguments of the process.
	a.mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	a.mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	a.mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	a.mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	a.mux.HandleFunc("POST /debug/pprof/symbol", pprof.Symbol)
	return a
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.mux.ServeHTTP(w, r) }

// Drain makes /readyz fail from now on, so that no new requests are sent here while the process shuts down.
func (a *Admin) Drain() { a.draining.Store(true) }

// ready names the checks that fail and nothing more. The reasons, which can hold addresses, are only logged.
func (a *Admin) ready(w http.ResponseWriter, r *http.Request) {
	if a.draining.Load() {
		answer(w, http.StatusServiceUnavailable, "shutting down\n")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), a.timeout+a.timeout/4)
	defer cancel()
	running := make([]<-chan singleflight.Result, len(a.checks))
	for i, c := range a.checks {
		// Requests that come together share one run. A check that hangs in spite of its deadline therefore holds one goroutine
		// and not one for each probe.
		running[i] = a.flight.DoChan(c.Name, func() (any, error) { return nil, a.run(context.WithoutCancel(ctx), c) })
	}
	status := http.StatusOK
	var body strings.Builder
	for i, c := range a.checks {
		var err error
		select {
		case res := <-running[i]:
			err = res.Err
		case <-ctx.Done():
			err = errors.New("the check does not return")
		}
		if r.Context().Err() == nil { // otherwise the prober went away, which says nothing about the check
			a.note(c.Name, err)
		}
		var partly *Partly
		switch {
		case errors.As(err, &partly):
			fmt.Fprintf(&body, "%s: partly ok: %s\n", c.Name, partly.Text)
		case err != nil:
			status = http.StatusServiceUnavailable
			fmt.Fprintf(&body, "%s: failed\n", c.Name)
		default:
			fmt.Fprintf(&body, "%s: ok\n", c.Name)
		}
	}
	if len(a.checks) == 0 {
		body.WriteString("ok\n")
	}
	answer(w, status, body.String())
}

func (a *Admin) run(ctx context.Context, c Check) (err error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return c.Run(ctx)
}

// note logs when the state of a check changes, not every probe.
func (a *Admin) note(name string, err error) {
	partly, isPart := errors.AsType[*Partly](err)
	now := ""
	if isPart {
		now = "part"
	} else if err != nil {
		now = "all"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if now == a.trouble[name] {
		return
	}
	a.trouble[name] = now
	switch now {
	case "":
		a.log.Info("ready again", "check", name)
	case "part":
		a.log.Warn("ready in part", "check", name, "missing", partly.Text, "error", partly.Err)
	default:
		a.log.Warn("not ready", "check", name, "error", err)
	}
}

func answer(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(text))
}
