package ratelimit

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type metrics struct {
	decisions     *prometheus.CounterVec
	failures      prometheus.Counter
	writeFailures prometheus.Counter
	seconds       prometheus.Histogram
}

func newMetrics() *metrics {
	return &metrics{
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_ratelimit_decisions_total",
			Help: "Calls by who decided (valkey, memory) and which limit refused (none: admitted, full: too many rates in memory, failure: could not be decided).",
		}, []string{"by", "refused"}),
		failures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatehouse_ratelimit_valkey_failures_total", Help: "Questions that Valkey did not answer in time.",
		}),
		writeFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatehouse_ratelimit_quota_write_failures_total", Help: "Batches of daily counts that could not be written.",
		}),
		seconds: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "gatehouse_ratelimit_valkey_seconds", Help: "Time Valkey takes to decide one call.",
			Buckets: []float64{.0002, .0005, .001, .002, .005, .01, .02, .05},
		}),
	}
}

func (m *metrics) decided(by string, k kind) { m.decisions.WithLabelValues(by, string(k)).Inc() }

func (m *metrics) register(r prometheus.Registerer, l *Limits) error {
	if r == nil {
		return nil
	}
	size := func(f func() int) func() float64 {
		return func() float64 {
			l.mu.Lock()
			defer l.mu.Unlock()
			return float64(f())
		}
	}
	all := []prometheus.Collector{
		m.decisions, m.writeFailures,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gatehouse_ratelimit_running", Help: "Calls of this replica that hold a slot.",
		}, size(func() int { return len(l.leases) })),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gatehouse_ratelimit_quota_pending", Help: "Daily counters that wait to be written to the database.",
		}, size(func() int { return len(l.pending) })),
	}
	for of, t := range map[string]*table{"callers": l.callers, "strangers": l.strangers} {
		all = append(all, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "gatehouse_ratelimit_rates",
			Help:        "Rates in memory, of callers and of addresses that did not sign in (strangers). At 200000 of a kind, new ones are refused.",
			ConstLabels: prometheus.Labels{"of": of},
		}, size(func() int { return len(t.tats) })))
	}
	if l.valkey != nil {
		l.valkey.seconds = func(d time.Duration) { m.seconds.Observe(d.Seconds()) }
		all = append(all, m.failures, m.seconds, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "gatehouse_ratelimit_valkey_up", Help: "1 while the limits are shared through Valkey, 0 while every replica decides alone.",
		}, func() float64 {
			if l.Shared() {
				return 1
			}
			return 0
		}))
	}
	for _, c := range all {
		if err := r.Register(c); err != nil {
			return err
		}
	}
	return nil
}
