// Package rpcrole is what every call between the roles has in common. The datanode and the executor serve with NewServer, and the gateway calls
// them with Dial. Both ends bring mutual TLS (package tlsid), limits on messages and time, metrics, traces, and errors that keep their kind: a
// handler returns a *core.Error, and the caller of the generated client gets the same one.
//
// Handlers and callers therefore never touch gRPC status codes. What must not leave a role stays in it: the cause of an error is written into the
// log where it happened, and only its kind, text, field and waiting time travel.
package rpcrole

import (
	"context"
	"log/slog"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc/filters"
	meternoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/metadata"

	"example.com/gatehouse/internal/telemetry"
)

const (
	// MaxMessage is the size of the largest message in either direction. It has room for a document of 4 MiB and what is made of it.
	MaxMessage = 8 << 20
	// Chunk is a good size for the pieces of a file in a stream: small beside MaxMessage, and large enough that the frames cost nothing.
	Chunk = 64 << 10
)

// Common is what all servers and connections of one process share.
type Common struct {
	Log     *slog.Logger         // nil: slog.Default
	Metrics *Metrics             // nil: nobody sees the figures
	Tracers trace.TracerProvider // nil: no spans
}

func (c *Common) complete() {
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.Metrics == nil {
		c.Metrics = NewMetrics(prometheus.NewRegistry())
	}
	if c.Tracers == nil {
		c.Tracers = noop.NewTracerProvider()
	}
}

// tracing leaves the health checks out, which would be most of the spans.
func (c *Common) tracing() []otelgrpc.Option {
	return []otelgrpc.Option{
		otelgrpc.WithTracerProvider(c.Tracers), otelgrpc.WithPropagators(propagation.TraceContext{}),
		otelgrpc.WithMeterProvider(meternoop.NewMeterProvider()), otelgrpc.WithFilter(filters.Not(filters.HealthCheck())),
	}
}

// Metrics count the calls of both ends. A process has one, also when it plays several roles.
type Metrics struct {
	served, made *prometheus.HistogramVec // method, result
}

// NewMetrics registers the figures.
func NewMetrics(r prometheus.Registerer) *Metrics {
	buckets := []float64{.001, .005, .02, .1, .5, 2, 10, 60, 600}
	labels := []string{"method", "result"}
	m := &Metrics{
		served: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "gatehouse_rpc_served_seconds", Help: "Time of the calls from other roles that this process answered, by result.", Buckets: buckets,
		}, labels),
		made: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "gatehouse_rpc_made_seconds", Help: "Time of the calls that this process made to other roles, by result.", Buckets: buckets,
		}, labels),
	}
	r.MustRegister(m.served, m.made)
	return m
}

func observe(h *prometheus.HistogramVec, method, result string, start time.Time) {
	h.WithLabelValues(method, result).Observe(time.Since(start).Seconds())
}

// requestHeader carries the id of the request, so that the log lines of all roles about one call can be found together.
const requestHeader = "gatehouse-request-id"

func sendRequestID(ctx context.Context) context.Context {
	if id := telemetry.RequestID(ctx); id != uuid.Nil() {
		return metadata.AppendToOutgoingContext(ctx, requestHeader, id.String())
	}
	return ctx
}

func receiveRequestID(ctx context.Context) context.Context {
	if v := metadata.ValueFromIncomingContext(ctx, requestHeader); len(v) == 1 {
		if id, err := uuid.Parse(v[0]); err == nil {
			return telemetry.WithRequestID(ctx, id)
		}
	}
	return ctx
}
