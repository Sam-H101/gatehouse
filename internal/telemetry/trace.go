package telemetry

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/credentials"
)

// TraceOptions say where spans go and how many.
type TraceOptions struct {
	Endpoint    string  // host:port of an OTLP collector that speaks gRPC; empty: no spans are recorded
	Plain       bool    // no TLS to the collector
	SampleRatio float64 // share of the traces that are kept, 0 to 1
	// TrustParent follows the decision of the caller. Only for roles whose callers are other roles: a client of the gateway
	// could otherwise have every one of its calls recorded.
	TrustParent bool

	Service string // empty: gatehouse
	Role    string
	Replica string
	Version string
	Log     *slog.Logger // for failed exports
}

// NewTracerProvider returns the source of tracers and a function that sends what is still queued. Spans wait in a bounded
// queue. When the collector is slow or away they are dropped, and requests never wait for it.
func NewTracerProvider(ctx context.Context, o TraceOptions) (trace.TracerProvider, func(context.Context) error, error) {
	if o.Endpoint == "" {
		return noop.NewTracerProvider(), func(context.Context) error { return nil }, nil
	}
	if !(o.SampleRatio >= 0 && o.SampleRatio <= 1) { // written so that NaN fails
		return nil, nil, fmt.Errorf("sample ratio %v is not between 0 and 1", o.SampleRatio)
	}
	opts := []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(o.Endpoint), otlptracegrpc.WithTimeout(10 * time.Second)}
	if o.Plain {
		opts = append(opts, otlptracegrpc.WithInsecure())
	} else {
		opts = append(opts, otlptracegrpc.WithTLSCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})))
	}
	exporter, err := otlptracegrpc.New(ctx, opts...) // connects in the background
	if err != nil {
		return nil, nil, fmt.Errorf("trace exporter: %w", err)
	}
	if o.Log != nil {
		// The SDK has only this global hook. Without it failed exports go to the standard logger as plain text.
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { o.Log.Warn("traces could not be exported", "error", err) }))
	}
	if o.Service == "" {
		o.Service = "gatehouse"
	}
	attrs := []attribute.KeyValue{attribute.String("service.name", o.Service)}
	for _, a := range [][2]string{{"service.version", o.Version}, {"service.instance.id", o.Replica}, {"gatehouse.role", o.Role}} {
		if a[1] != "" {
			attrs = append(attrs, attribute.String(a[0], a[1]))
		}
	}
	limits := sdktrace.NewSpanLimits()
	limits.AttributeValueLengthLimit = 1024 // the default has no limit
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(silent{exporter}),
		sdktrace.WithSampler(sampler(o)),
		sdktrace.WithRawSpanLimits(limits),
		sdktrace.WithResource(resource.NewSchemaless(attrs...)),
	)
	return tp, tp.Shutdown, nil
}

// silent leaves out what an error said. The library for gRPC takes the text of a failed call over, and that can quote what somebody has asked for. The code
// is enough here, and the log has the cause.
type silent struct{ sdktrace.SpanExporter }

func (s silent) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	out := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, span := range spans {
		out[i] = silentSpan{span}
	}
	return s.SpanExporter.ExportSpans(ctx, out)
}

type silentSpan struct{ sdktrace.ReadOnlySpan }

func (s silentSpan) Status() sdktrace.Status {
	return sdktrace.Status{Code: s.ReadOnlySpan.Status().Code}
}

func sampler(o TraceOptions) sdktrace.Sampler {
	ratio := sdktrace.TraceIDRatioBased(o.SampleRatio)
	if o.TrustParent {
		return sdktrace.ParentBased(ratio)
	}
	return sdktrace.ParentBased(ratio, sdktrace.WithRemoteParentSampled(ratio), sdktrace.WithRemoteParentNotSampled(ratio))
}

const (
	maxTraceparent = 128 // version 00 has 55 characters, a later one may add fields
	maxTracestate  = 512 // what the standard asks a receiver to carry at least
)

// ParseTraceContext reads the W3C values traceparent and tracestate. A tracestate that is too long or wrong is dropped, as
// the standard says. A wrong traceparent means that there is no context.
func ParseTraceContext(traceparent, tracestate string) (trace.SpanContext, bool) {
	if len(traceparent) > maxTraceparent {
		return trace.SpanContext{}, false
	}
	carrier := propagation.MapCarrier{"traceparent": traceparent}
	if len(tracestate) <= maxTracestate {
		carrier["tracestate"] = tracestate
	}
	sc := trace.SpanContextFromContext(propagation.TraceContext{}.Extract(context.Background(), carrier))
	return sc, sc.IsValid()
}

// ContextFromMeta continues the trace that an MCP client names in the _meta of a request (SEP-414). Values that are missing
// or wrong change nothing. Baggage is not taken over: it is free text from outside that would travel to other services.
func ContextFromMeta(ctx context.Context, meta map[string]any) context.Context {
	parent, _ := meta["traceparent"].(string)
	state, _ := meta["tracestate"].(string)
	sc, ok := ParseTraceContext(parent, state)
	if !ok {
		return ctx
	}
	return trace.ContextWithRemoteSpanContext(ctx, sc)
}
