package executor

import (
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/sandbox"
)

type metrics struct {
	runs *prometheus.HistogramVec // outcome
	busy prometheus.Counter
}

func newMetrics(reg prometheus.Registerer, pool *sandbox.Pool) *metrics {
	m := &metrics{
		runs: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "gatehouse_code_run_seconds", Help: "Time of the runs of stored code, by outcome. The outcome hostile is an alarm.", Buckets: []float64{.001, .005, .02, .1, .5, 2, 10, 60, 600},
		}, []string{"outcome"}),
		busy: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatehouse_code_refused_total", Help: "Runs, checks and documents that found no free place here. The gateway then asks another replica.",
		}),
	}
	m.runs.WithLabelValues(OutcomeName(executorv1.Outcome_OUTCOME_HOSTILE)) // so that an alarm sees the first one as a change
	if reg == nil {
		return m
	}
	reg.MustRegister(m.runs, m.busy)
	for _, g := range []struct {
		name, help string
		value      func(sandbox.Stats) int
	}{
		{"gatehouse_code_places", "Places for stored code in this process.", func(s sandbox.Stats) int { return s.Places }},
		{"gatehouse_code_places_taken", "Places that are taken. A document takes several.", func(s sandbox.Stats) int { return s.Taken }},
		{"gatehouse_code_processes_ready", "Processes that wait for work. None for longer than a moment means that they do not start.", func(s sandbox.Stats) int { return s.Idle }},
	} {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: g.name, Help: g.help}, func() float64 { return float64(g.value(pool.Stats())) }))
	}
	return m
}

func (m *metrics) ran(o executorv1.Outcome, took time.Duration) {
	m.runs.WithLabelValues(OutcomeName(o)).Observe(took.Seconds())
}

// OutcomeName makes "limit_time" of OUTCOME_LIMIT_TIME, for metrics and the audit log.
func OutcomeName(o executorv1.Outcome) string {
	return strings.ToLower(strings.TrimPrefix(o.String(), "OUTCOME_"))
}
