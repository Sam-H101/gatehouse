package telemetry

import (
	"context"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc"
)

const (
	goodParent = "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"
	goodTrace  = "0af7651916cd43dd8448eb211c80319c"
)

func TestParseTraceContext(t *testing.T) {
	for _, c := range []struct {
		name, parent, state string
		ok, sampled         bool
		wantState           string
	}{
		{"complete", goodParent, "vendor=abc", true, true, "vendor=abc"},
		{"not sampled", strings.TrimSuffix(goodParent, "01") + "00", "", true, false, ""},
		{"later version with more fields", "01" + goodParent[2:] + "-extra", "", true, true, ""},
		{"broken tracestate is dropped", goodParent, "no equals sign", true, true, ""},
		{"long tracestate is dropped", goodParent, "a=" + strings.Repeat("b", 600), true, true, ""},
		{"empty", "", "", false, false, ""},
		{"version ff", "ff" + goodParent[2:], "", false, false, ""},
		{"version 00 with more fields", goodParent + "-extra", "", false, false, ""},
		{"trace id of zeros", "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "", false, false, ""},
		{"span id of zeros", "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01", "", false, false, ""},
		{"upper case", strings.ToUpper(goodParent), "", false, false, ""},
		{"not hex", strings.Replace(goodParent, "0af7", "0axx", 1), "", false, false, ""},
		{"too short", goodParent[:54], "", false, false, ""},
		{"far too long", "01" + goodParent[2:] + "-" + strings.Repeat("a", 1<<20), "", false, false, ""},
		{"line break", goodParent + "\r\nX-Evil: 1", "", false, false, ""},
	} {
		sc, ok := ParseTraceContext(c.parent, c.state)
		if ok != c.ok || ok && (sc.TraceID().String() != goodTrace || sc.IsSampled() != c.sampled || sc.TraceState().String() != c.wantState || !sc.IsRemote()) {
			t.Errorf("%s: %v %+v", c.name, ok, sc)
		}
	}
}

func TestContextFromMeta(t *testing.T) {
	ctx := ContextFromMeta(t.Context(), map[string]any{"traceparent": goodParent, "tracestate": "a=b", "baggage": "user=alice"})
	if sc := trace.SpanContextFromContext(ctx); sc.TraceID().String() != goodTrace || sc.TraceState().Get("a") != "b" {
		t.Errorf("%+v", sc)
	}
	for name, meta := range map[string]map[string]any{
		"nil": nil, "wrong type": {"traceparent": 7}, "list": {"traceparent": []any{goodParent}}, "wrong value": {"traceparent": "x"},
		"other case": {"Traceparent": goodParent},
	} {
		if got := ContextFromMeta(ctx, meta); got != ctx {
			t.Errorf("%s: the context changed", name)
		}
	}
}

func FuzzParseTraceContext(f *testing.F) {
	f.Add(goodParent, "a=b")
	f.Add("01"+goodParent[2:]+"-x", "a=b,c=d")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, parent, state string) {
		sc, ok := ParseTraceContext(parent, state)
		if ok != sc.IsValid() {
			t.Fatal("ok and the context disagree")
		}
		if ok && !strings.Contains(parent, sc.TraceID().String()) {
			t.Fatalf("%q became %s", parent, sc.TraceID())
		}
	})
}

type fakeCollector struct {
	collector.UnimplementedTraceServiceServer
	got chan *collector.ExportTraceServiceRequest
}

func (c *fakeCollector) Export(_ context.Context, r *collector.ExportTraceServiceRequest) (*collector.ExportTraceServiceResponse, error) {
	c.got <- r
	return &collector.ExportTraceServiceResponse{}, nil
}

func startCollector(t *testing.T) (addr string, got chan *collector.ExportTraceServiceRequest) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	c := &fakeCollector{got: make(chan *collector.ExportTraceServiceRequest, 10)}
	collector.RegisterTraceServiceServer(s, c)
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(l) }()
	t.Cleanup(func() { s.Stop(); <-done })
	return l.Addr().String(), c.got
}

func TestSpansReachTheCollector(t *testing.T) {
	addr, got := startCollector(t)
	tp, shutdown, err := NewTracerProvider(t.Context(), TraceOptions{Endpoint: addr, Plain: true, SampleRatio: 1, Role: "gateway", Replica: "gw-1", Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := ContextFromMeta(t.Context(), map[string]any{"traceparent": goodParent})
	_, span := tp.Tracer("test").Start(ctx, "tools/call whoami")
	span.SetAttributes(attribute.String("long", strings.Repeat("x", 5000)))
	span.SetStatus(codes.Error, `there is no "notes/diary.md"`) // as the library for gRPC does it
	span.End()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	r := (<-got).ResourceSpans[0]
	attrs := map[string]string{}
	for _, a := range r.Resource.Attributes {
		attrs[a.Key] = a.Value.GetStringValue()
	}
	if attrs["service.name"] != "gatehouse" || attrs["service.instance.id"] != "gw-1" || attrs["gatehouse.role"] != "gateway" || attrs["service.version"] != "1.2.3" {
		t.Errorf("resource: %v", attrs)
	}
	s := r.ScopeSpans[0].Spans[0]
	if s.Name != "tools/call whoami" || trace.TraceID(s.TraceId).String() != goodTrace || len(s.Attributes[0].Value.GetStringValue()) != 1024 {
		t.Errorf("span: %v", s)
	}
	if s.Status.GetMessage() != "" || s.Status.GetCode() != tracepb.Status_STATUS_CODE_ERROR {
		t.Errorf("the text of an error leaves with the span: %v", s.Status)
	}
}

// A client of the gateway must not decide that its calls are recorded, but the executor follows the gateway.
func TestWhoDecidesAboutSampling(t *testing.T) {
	sampled := ContextFromMeta(t.Context(), map[string]any{"traceparent": goodParent})
	silent := ContextFromMeta(t.Context(), map[string]any{"traceparent": strings.TrimSuffix(goodParent, "01") + "00"})
	for _, c := range []struct {
		name  string
		ctx   context.Context
		ratio float64
		trust bool
		want  bool
	}{
		{"client asks for it", sampled, 0, false, false},
		{"client does not want it", silent, 1, false, true},
		{"gateway recorded it", sampled, 0, true, true},
		{"gateway did not record it", silent, 1, true, false},
		{"no parent", t.Context(), 1, false, true},
	} {
		tp, shutdown, err := NewTracerProvider(t.Context(), TraceOptions{Endpoint: "127.0.0.1:1", Plain: true, SampleRatio: c.ratio, TrustParent: c.trust})
		if err != nil {
			t.Fatal(err)
		}
		_, span := tp.Tracer("test").Start(c.ctx, "x")
		if got := span.SpanContext().IsSampled(); got != c.want {
			t.Errorf("%s: sampled %v", c.name, got)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel() // nothing listens there, so do not wait
		_ = shutdown(ctx)
	}
}

func TestTracesOffAndWrongOptions(t *testing.T) {
	tp, shutdown, err := NewTracerProvider(t.Context(), TraceOptions{SampleRatio: 1})
	if err != nil {
		t.Fatal(err)
	}
	ctx, span := tp.Tracer("test").Start(ContextFromMeta(t.Context(), map[string]any{"traceparent": goodParent}), "x")
	if span.IsRecording() || trace.SpanContextFromContext(ctx).TraceID().String() != goodTrace {
		t.Error("without a collector nothing is recorded, but logs still get the trace id of the client")
	}
	if err := shutdown(t.Context()); err != nil {
		t.Error(err)
	}
	for _, r := range []float64{-0.1, 1.1, math.NaN()} {
		if _, _, err := NewTracerProvider(t.Context(), TraceOptions{Endpoint: "127.0.0.1:1", SampleRatio: r}); err == nil {
			t.Errorf("ratio %v was accepted", r)
		}
	}
}
