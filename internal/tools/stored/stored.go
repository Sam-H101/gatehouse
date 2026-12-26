// Package stored runs what people publish in the code store.
//
//   - provider.go turns the published versions into entries of the catalogue. Each one is checked and compiled once.
//   - program.go loads the text of a program when somebody calls it.
//   - run.go runs a program with the executor and turns what it leaves into an answer for the app.
//   - functions.go is the gateway's side of the capability API: what a program may ask for, and how the answer reaches it.
//   - fixed.go makes the one call of a declarative tool.
//   - trial.go checks programs and tries them out for their authors. It implements codestore.Runner.
//
// The gateway never runs a program itself. What a program says goes to its author only: an app hears texts of ours.
package stored

import (
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/codestore/kv"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
)

const (
	// margin is what a call has besides the time of its program, to find a place and to bring the result. Then the limit of the program is the one that ends
	// it, and the caller hears that and not only that the call took too long.
	margin = 2 * time.Second

	batch     = 100             // manifests in one query
	compilers = 4               // at once: the calls of others go on while a snapshot is made
	sources   = 64 << 20        // bytes of programs that are kept
	loading   = 5 * time.Second // the longest that reading a program takes
)

// Options configure New. All are required, except the executor and the registry.
type Options struct {
	Pool *pgxpool.Pool
	Keys keys.Source // has the public keys of the manifests
	// Executor runs the programs. nil: there is none, and only declarative tools are offered.
	Executor *executor.Client
	// Engine is what every call of a program goes through. It is asked for when a tool runs, because the engine is made after the tools.
	Engine   func() Engine
	Values   *kv.Store
	KVLimits kv.Limits // for the stores of test runs
	Log      *slog.Logger
	Reg      prometheus.Registerer
}

// Engine makes the calls of programs, and says whether the call that a program runs for may go on. *invoke.Engine fits.
type Engine interface {
	invoke.Invoker
	Still(running *catalog.Call) error
}

// Runtime is the provider of the stored tools, and what they work with.
type Runtime struct {
	o        Options
	metrics  *metrics
	programs *programs

	mu      sync.Mutex           // held by the provider only, never by a call
	entries map[uuid.UUID]*entry // by the id of the version
	told    map[string]bool      // problems that are in the log already

	offered atomic.Pointer[map[uuid.UUID]bool] // the versions in the newest snapshot, for runs that began with an older one
}

// New makes a runtime. It starts nothing.
func New(o Options) (*Runtime, error) {
	if o.Pool == nil || o.Keys == nil || o.Engine == nil || o.Values == nil || o.Log == nil {
		return nil, errors.New("stored: a part is missing")
	}
	r := &Runtime{o: o, entries: map[uuid.UUID]*entry{}, told: map[string]bool{}}
	r.programs = newPrograms(r.load, sources)
	var err error
	r.metrics, err = newMetrics(o.Reg)
	return r, err
}

// Runner is nil without an executor.
func (r *Runtime) Runner() codestore.Runner {
	if r.o.Executor == nil {
		return nil
	}
	return &runner{client: r.o.Executor, limits: r.o.KVLimits, log: r.o.Log}
}

type metrics struct {
	runs    *prometheus.CounterVec // tool, outcome
	seconds *prometheus.CounterVec // tool
	steps   *prometheus.CounterVec // tool
	calls   *prometheus.CounterVec // function, result
	loads   prometheus.Counter
	offered prometheus.Gauge
	broken  prometheus.Gauge
}

func newMetrics(reg prometheus.Registerer) (*metrics, error) {
	m := &metrics{
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_stored_runs_total", Help: "Runs of published programs, by tool and outcome. The outcome hostile is an alarm.",
		}, []string{"tool", "outcome"}),
		seconds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_stored_seconds_total", Help: "Time that the programs of a tool have had a place of an executor.",
		}, []string{"tool"}),
		steps: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_stored_steps_total", Help: "Steps of the interpreter that the programs of a tool have taken.",
		}, []string{"tool"}),
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_stored_calls_total", Help: "Calls that programs have made, by function. The result is ok, or the kind of the error.",
		}, []string{"function", "result"}),
		loads: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatehouse_stored_loads_total", Help: "Programs that were read from the database, because they were not in memory.",
		}),
		offered: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gatehouse_stored_tools", Help: "Stored tools in the catalogue.",
		}),
		broken: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gatehouse_stored_tools_missing", Help: "Published tools that are not in the catalogue, because something is wrong with them. The log says what.",
		}),
	}
	if reg == nil {
		return m, nil
	}
	for _, c := range []prometheus.Collector{m.runs, m.seconds, m.steps, m.calls, m.loads, m.offered, m.broken} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// forget drops the figures of a tool that is gone, or their number would only ever grow.
func (m *metrics) forget(tool string) {
	of := prometheus.Labels{"tool": tool}
	m.runs.DeletePartialMatch(of)
	m.seconds.DeletePartialMatch(of)
	m.steps.DeletePartialMatch(of)
}
