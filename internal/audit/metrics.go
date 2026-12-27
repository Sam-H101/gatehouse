package audit

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics are the figures of this package. One set serves the writer, the keeper and the streamer of a process.
type Metrics struct {
	events, refused, failures, alarms                   *prometheus.CounterVec
	batches, sent, sendFailures                         prometheus.Counter
	commit, sync                                        prometheus.Histogram
	buffered, capacity, partitions, unsealed, streamLag prometheus.Gauge
	damaged, overdue                                    prometheus.Gauge
	checkpoint                                          atomic.Int64 // Unix microseconds of the newest checkpoint; 0: none seen
	outside                                             atomic.Int64 // the same of the newest one that is confirmed outside of the database
}

// NewMetrics registers the figures with r. r may be nil, then nobody sees them.
func NewMetrics(r prometheus.Registerer) *Metrics {
	f := promauto.With(r)
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return f.NewCounterVec(prometheus.CounterOpts{Namespace: "gatehouse", Subsystem: "audit", Name: name, Help: help}, labels)
	}
	gauge := func(name, help string) prometheus.Gauge {
		return f.NewGauge(prometheus.GaugeOpts{Namespace: "gatehouse", Subsystem: "audit", Name: name, Help: help})
	}
	histogram := func(name, help string) prometheus.Histogram {
		return f.NewHistogram(prometheus.HistogramOpts{
			Namespace: "gatehouse", Subsystem: "audit", Name: name, Help: help,
			Buckets: []float64{.0005, .001, .002, .005, .01, .02, .05, .1, .25, .5, 1, 2.5, 5},
		})
	}
	m := &Metrics{
		events:       counter("events_total", "Events that were committed, by the way they were logged: sync or async.", "mode"),
		batches:      counter("batches_total", "Batches that were committed.").WithLabelValues(),
		refused:      counter("refused_total", "Events that were not accepted, so their calls failed: full, unavailable or closed.", "reason"),
		failures:     counter("failures_total", "Failed attempts: store, chain, partitions, checkpoint, seal, copy, and refused_value for a batch that PostgreSQL did not take because of its content.", "step"),
		alarms:       counter("alarms_total", "Signs of tampering: foreign_row, checkpoint, or seal for a day with findings. Always look into it.", "kind"),
		commit:       histogram("commit_seconds", "Time to number, hash and commit one batch, with all attempts."),
		sync:         histogram("sync_seconds", "Time that a synchronous event waited for its commit."),
		buffered:     gauge("buffer_events", "Accepted events that are not committed yet."),
		capacity:     gauge("buffer_capacity_events", "Number of events at which further ones are refused. Ends of calls that have begun are still taken above it."),
		partitions:   gauge("partitions_left", "Days after today that already have a partition. Alert below 3: without one, every call fails."),
		unsealed:     gauge("unsealed_days", "Finished days without a valid seal. More than 2 mean that the retention job does not run."),
		damaged:      gauge("damaged_days", "Days that were sealed with findings and are still in the database. Always look into it: see gatehouse audit verify."),
		overdue:      gauge("overdue_days", "Days that are two days older than audit.retention and still there. Above 0, the retention job fails."),
		sent:         counter("stream_sent_total", "Events and checkpoints that the receiver of the stream took.").WithLabelValues(),
		sendFailures: counter("stream_failures_total", "Batches that the receiver did not take. They are sent again.").WithLabelValues(),
		streamLag:    gauge("stream_lag_seconds", "Age of the oldest event that the receiver of the stream did not have at the last turn. 0 on replicas that do not send. Alert above 300."),
	}
	started := time.Now()
	f.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "gatehouse", Subsystem: "audit", Name: "checkpoint_age_seconds",
		Help: "Age of the newest signed checkpoint that this replica has seen. Alert above 300.",
	}, func() float64 {
		last := started
		if us := m.checkpoint.Load(); us != 0 {
			last = time.UnixMicro(us)
		}
		return math.Max(0, time.Since(last).Seconds())
	})
	f.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "gatehouse", Subsystem: "audit", Name: "outside_copy_age_seconds",
		Help: "Age of the newest checkpoint that is confirmed to have a copy outside of the database, by the receiver of audit.stream or by the file of " +
			"gatehouse audit retention --every. +Inf: there is none. Copies of the log of a process are not known here. Alert above 900.",
	}, func() float64 {
		if us := m.outside.Load(); us != 0 {
			return math.Max(0, time.Since(time.UnixMicro(us)).Seconds())
		}
		return math.Inf(1)
	})
	// An alarm that appears with its first value has not risen for whoever watches it, so each one is there from the start.
	for _, kind := range []string{"foreign_row", "checkpoint", "seal"} {
		m.alarms.WithLabelValues(kind)
	}
	for _, reason := range []string{"full", "unavailable", "closed"} {
		m.refused.WithLabelValues(reason)
	}
	return m
}

func (m *Metrics) fail(step string) { m.failures.WithLabelValues(step).Inc() }
