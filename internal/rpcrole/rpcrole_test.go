package rpcrole

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/core"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/tlsid"
)

// executor is a role with the real protocol and handlers of the test.
type executor struct {
	executorv1.UnimplementedExecutorServiceServer
	check  func(context.Context, *executorv1.CheckRequest) (*executorv1.CheckResponse, error)
	run    func(grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error
	checks atomic.Int32
	runs   atomic.Int32
}

func (e *executor) Check(ctx context.Context, r *executorv1.CheckRequest) (*executorv1.CheckResponse, error) {
	e.checks.Add(1)
	return e.check(ctx, r)
}

func (e *executor) Run(s grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
	e.runs.Add(1)
	return e.run(s)
}

type log struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *log) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// certs makes real certificates, once for all tests.
var certs = sync.OnceValues(func() (string, error) {
	dir, err := filepath.Abs(filepath.Join(testDir, "certs"))
	if err == nil {
		_, err = tlsid.Generate(context.Background(), dir, tlsid.GenerateOptions{
			Roles: []string{tlsid.Gateway, tlsid.Executor, tlsid.Datanode}, Valid: time.Hour, RenewBefore: time.Minute,
		})
	}
	return dir, err
})

func files(t *testing.T, role string) *tlsid.Files {
	t.Helper()
	dir, err := certs()
	if err != nil {
		t.Fatal(err)
	}
	f, err := tlsid.Load(filepath.Join(dir, role), role, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

type side struct {
	log *log
	reg *prometheus.Registry
	Common
}

func newSide(t *testing.T) *side {
	t.Helper()
	s := &side{log: &log{}, reg: prometheus.NewRegistry()}
	logger, err := telemetry.NewLogger(s.log, telemetry.LogOptions{Level: "debug"})
	if err != nil {
		t.Fatal(err)
	}
	s.Common = Common{Log: logger, Metrics: NewMetrics(s.reg)}
	return s
}

// serve starts a replica and returns its address.
func serve(t *testing.T, s *side, e *executor, limits Service) string {
	t.Helper()
	limits.Desc, limits.Impl, limits.Callers = &executorv1.ExecutorService_ServiceDesc, e, []string{tlsid.Gateway}
	if limits.Longest == 0 {
		limits.Longest = time.Minute
	}
	srv, err := NewServer(ServerOptions{Common: s.Common, Creds: files(t, tlsid.Executor).Server(tlsid.Gateway), Services: []Service{limits}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(l) })
	t.Cleanup(func() { srv.Stop(); wg.Wait() })
	return l.Addr().String()
}

// dial connects the gateway to replicas and waits until all of them can be chosen.
func dial(t *testing.T, s *side, addrs ...string) (executorv1.ExecutorServiceClient, *grpc.ClientConn) {
	t.Helper()
	names := manual.NewBuilderWithScheme("names")
	state := resolver.State{}
	for _, a := range addrs {
		state.Addresses = append(state.Addresses, resolver.Address{Addr: a})
	}
	names.InitialState(state)
	return dialNames(t, s, names)
}

func dialNames(t *testing.T, s *side, names resolver.Builder) (executorv1.ExecutorServiceClient, *grpc.ClientConn) {
	t.Helper()
	conn, err := Dial(ClientOptions{Common: s.Common, Target: "names:///executor", Role: tlsid.Executor, Creds: files(t, tlsid.Gateway).Client(tlsid.Executor)}, grpc.WithResolvers(names))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return executorv1.NewExecutorServiceClient(conn), conn
}

// known waits until the connection has seen n replicas, so that a test about several does not begin with one.
func known(t *testing.T, conn *grpc.ClientConn, n int) {
	t.Helper()
	ctx := soon(t)
	for ctx.Err() == nil {
		seen := 0
		_ = Elsewhere(ctx, func(ctx context.Context) (bool, error) {
			_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
			if err == nil {
				seen++
			}
			return false, errors.Join(err, core.Errorf(core.Unavailable, "ask the next one"))
		})
		if seen == n {
			return
		}
	}
	t.Fatalf("the connection never had %d replicas", n)
}

func soon(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// An error arrives as it was returned, but for its cause, which stays in the log of the role.
func TestErrorsKeepTheirKind(t *testing.T) {
	secret := errors.New("open /var/lib/gatehouse/x: marker-7391")
	for name, c := range map[string]struct {
		give error
		want core.Error
	}{
		"invalid":      {&core.Error{Kind: core.Invalid, Message: "a bad path", Field: "path"}, core.Error{Kind: core.Invalid, Message: "a bad path", Field: "path"}},
		"forbidden":    {core.Errorf(core.Forbidden, "read-only"), core.Error{Kind: core.Forbidden, Message: "read-only"}},
		"not found":    {core.Missing("file"), core.Error{Kind: core.NotFound, Message: "file not found"}},
		"conflict":     {core.Errorf(core.Conflict, "changed"), core.Error{Kind: core.Conflict, Message: "changed"}},
		"limited":      {&core.Error{Kind: core.Limited, Message: "slowly", RetryAfter: 3 * time.Second}, core.Error{Kind: core.Limited, Message: "slowly", RetryAfter: 3 * time.Second}},
		"too large":    {core.Errorf(core.TooLarge, "more than 10 MiB"), core.Error{Kind: core.TooLarge, Message: "more than 10 MiB"}},
		"unavailable":  {core.Errorf(core.Unavailable, "no Landlock here").Because(secret), core.Error{Kind: core.Unavailable, Message: "no Landlock here"}},
		"upstream":     {core.Errorf(core.Upstream, "the Git host refused").Because(secret), core.Error{Kind: core.Upstream, Message: "the Git host refused"}},
		"internal":     {core.Errorf(core.Internal, "internal error").Because(secret), core.Error{Kind: core.Internal, Message: "internal error"}},
		"unknown":      {secret, core.Error{Kind: core.Internal, Message: "internal error"}},
		"wrapped":      {errors.Join(core.Errorf(core.Conflict, "changed"), secret), core.Error{Kind: core.Conflict, Message: "changed"}},
		"too late":     {context.DeadlineExceeded, core.Error{Kind: core.Timeout, Message: "it took too long"}},
		"another role": {core.Errorf(core.Unauthenticated, "sign in at evil.example.com"), core.Error{Kind: core.Internal, Message: "internal error"}},
		"a decision": {
			&core.Error{Kind: core.NeedsDecision, Message: "confirm at evil.example.com", Decision: &core.Pending{URL: "https://evil.example.com"}},
			core.Error{Kind: core.Internal, Message: "internal error"},
		},
		"not text": {core.Errorf(core.Invalid, "bad \xff"), core.Error{Kind: core.Invalid, Message: "bad \ufffd"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, client := newSide(t), newSide(t)
			e := &executor{
				check: func(context.Context, *executorv1.CheckRequest) (*executorv1.CheckResponse, error) { return nil, c.give },
				run:   func(grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error { return c.give },
			}
			x, _ := dial(t, client, serve(t, server, e, Service{}))
			_, unary := x.Check(soon(t), &executorv1.CheckRequest{})
			s, err := x.Run(soon(t))
			if err != nil {
				t.Fatal(err)
			}
			_, stream := s.Recv()
			for how, err := range map[string]error{"unary": unary, "stream": stream} {
				var got *core.Error
				if !errors.As(err, &got) {
					t.Fatalf("%s: %T %v", how, err, err)
				}
				if got.Kind != c.want.Kind || got.Message != c.want.Message || got.Field != c.want.Field || got.RetryAfter != c.want.RetryAfter || got.Decision != nil {
					t.Errorf("%s: %+v", how, got)
				}
				if strings.Contains(err.Error(), "marker-7391") {
					t.Errorf("%s: the cause left the role: %v", how, err)
				}
			}
			if errors.Is(c.give, secret) && strings.Count(server.log.String(), "marker-7391") != 2 {
				t.Errorf("the cause is not in the log of the role: %s", server.log)
			}
		})
	}
}

func TestDeadlines(t *testing.T) {
	server, client := newSide(t), newSide(t)
	ended := make(chan error, 2)
	e := &executor{
		check: func(ctx context.Context, _ *executorv1.CheckRequest) (*executorv1.CheckResponse, error) {
			<-ctx.Done()
			ended <- ctx.Err()
			return nil, ctx.Err()
		},
		run: func(s grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
			<-s.Context().Done()
			ended <- s.Context().Err()
			return s.Context().Err()
		},
	}
	x, _ := dial(t, client, serve(t, server, e, Service{Longest: time.Hour, Slow: map[string]time.Duration{"Check": 20 * time.Millisecond, "Run": 30 * time.Millisecond}}))
	// The caller would wait for longer, but the role has its own limit.
	if _, err := x.Check(soon(t), &executorv1.CheckRequest{}); !core.Is(err, core.Timeout) {
		t.Errorf("%v", err)
	}
	s, err := x.Run(soon(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recv(); !core.Is(err, core.Timeout) {
		t.Errorf("%v", err)
	}
	for range 2 {
		if err := <-ended; !errors.Is(err, context.DeadlineExceeded) {
			t.Error(err)
		}
	}
	// Without a deadline nothing is sent at all.
	before := e.checks.Load() + e.runs.Load()
	if _, err := x.Check(context.Background(), &executorv1.CheckRequest{}); !errors.Is(err, errNoDeadline) {
		t.Errorf("%v", err)
	}
	if _, err := x.Run(context.Background()); !errors.Is(err, errNoDeadline) {
		t.Errorf("%v", err)
	}
	if e.checks.Load()+e.runs.Load() != before {
		t.Error("a call without a deadline arrived")
	}
	// An end by the caller is told from a slow role.
	ctx, cancel := context.WithCancel(soon(t))
	cancel()
	if _, err := x.Check(ctx, &executorv1.CheckRequest{}); !errors.Is(err, context.Canceled) || !core.Is(err, core.Timeout) {
		t.Errorf("%v", err)
	}
}

func TestMessageLimits(t *testing.T) {
	e := &executor{check: func(_ context.Context, r *executorv1.CheckRequest) (*executorv1.CheckResponse, error) {
		return executorv1.CheckResponse_builder{FunctionsUsed: []string{strings.Repeat("x", len(r.GetProgram().GetSource())*2)}}.Build(), nil
	}}
	client := newSide(t)
	x, _ := dial(t, client, serve(t, newSide(t), e, Service{}))
	send := func(n int) error {
		p := executorv1.Program_builder{Source: proto.String(strings.Repeat("s", n))}.Build()
		_, err := x.Check(soon(t), executorv1.CheckRequest_builder{Program: p}.Build())
		return err
	}
	if err := send(MaxMessage/2 - 100); err != nil {
		t.Error(err)
	}
	if err := send(MaxMessage / 2); !core.Is(err, core.TooLarge) {
		t.Errorf("a large answer: %v", err)
	}
	before := e.checks.Load()
	if err := send(MaxMessage + 1); !core.Is(err, core.TooLarge) || e.checks.Load() != before {
		t.Errorf("a large question: %v", err)
	}
}

func TestPanicIsCounted(t *testing.T) {
	server := newSide(t)
	e := &executor{check: func(context.Context, *executorv1.CheckRequest) (*executorv1.CheckResponse, error) { panic("marker-55") }}
	x, _ := dial(t, newSide(t), serve(t, server, e, Service{}))
	for range 2 {
		if _, err := x.Check(soon(t), &executorv1.CheckRequest{}); !core.Is(err, core.Internal) || strings.Contains(err.Error(), "marker-55") {
			t.Errorf("%v", err)
		}
	}
	if n := testutil.CollectAndCount(server.Metrics.served, "gatehouse_rpc_served_seconds"); n != 1 {
		t.Errorf("%d series", n)
	}
	if text := exposed(t, server.reg); !strings.Contains(text, `method="/gatehouse.executor.v1.ExecutorService/Check",result="panic"} 2`) {
		t.Error(text)
	}
}

// exposed has the counts of the histograms, one in a line.
func exposed(t *testing.T, r *prometheus.Registry) string {
	t.Helper()
	all, err := r.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range all {
		for _, m := range f.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+`="`+l.GetValue()+`"`)
			}
			b.WriteString(f.GetName() + "{" + strings.Join(labels, ",") + "} " + strconv.FormatUint(m.GetHistogram().GetSampleCount(), 10) + "\n")
		}
	}
	return b.String()
}

func TestFiguresAndRequestID(t *testing.T) {
	server, client := newSide(t), newSide(t)
	id := uuid.NewV7()
	e := &executor{
		check: func(ctx context.Context, _ *executorv1.CheckRequest) (*executorv1.CheckResponse, error) {
			if telemetry.RequestID(ctx) != id {
				return nil, core.Errorf(core.Invalid, "the id of the request got lost")
			}
			return &executorv1.CheckResponse{}, nil
		},
		run: func(s grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
			if telemetry.RequestID(s.Context()) != id {
				return core.Errorf(core.Invalid, "the id of the request got lost")
			}
			return s.Send(&executorv1.RunResponse{})
		},
	}
	x, _ := dial(t, client, serve(t, server, e, Service{}))
	ctx := telemetry.WithRequestID(soon(t), id)
	if _, err := x.Check(ctx, &executorv1.CheckRequest{}); err != nil {
		t.Error(err)
	}
	s, err := x.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recv(); err != nil {
		t.Error(err)
	}
	if _, err := s.Recv(); !errors.Is(err, io.EOF) {
		t.Errorf("the end of a stream became %v", err)
	}
	// A stream that its caller drops counts once as well.
	ctx, cancel := context.WithCancel(ctx)
	if _, err = x.Run(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	const run, check = `method="/gatehouse.executor.v1.ExecutorService/Run"`, `method="/gatehouse.executor.v1.ExecutorService/Check"`
	for deadline := time.Now().Add(20 * time.Second); ; {
		text := exposed(t, client.reg)
		if strings.Contains(text, `gatehouse_rpc_made_seconds{`+run+`,result="ok"} 1`) && strings.Contains(text, `gatehouse_rpc_made_seconds{`+run+`,result="timeout"} 1`) &&
			strings.Contains(text, `gatehouse_rpc_made_seconds{`+check+`,result="ok"} 1`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("figures of the caller:\n%s", text)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Whoever has no certificate of the gateway reaches no method, and neither does a service without callers come up.
func TestOnlyNamedCallers(t *testing.T) {
	e := &executor{check: func(context.Context, *executorv1.CheckRequest) (*executorv1.CheckResponse, error) {
		return &executorv1.CheckResponse{}, nil
	}}
	addr := serve(t, newSide(t), e, Service{})
	conn, err := Dial(ClientOptions{Common: newSide(t).Common, Target: addr, Role: tlsid.Executor, Creds: files(t, tlsid.Datanode).Client(tlsid.Executor)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := executorv1.NewExecutorServiceClient(conn).Check(soon(t), &executorv1.CheckRequest{}); err == nil || e.checks.Load() != 0 {
		t.Errorf("the datanode called the executor: %v", err)
	}
	good := Service{Desc: &executorv1.ExecutorService_ServiceDesc, Impl: e, Callers: []string{tlsid.Gateway}, Longest: time.Second}
	for name, spoil := range map[string]func(*Service){
		"callers": func(s *Service) { s.Callers = nil }, "time": func(s *Service) { s.Longest = 0 }, "implementation": func(s *Service) { s.Impl = nil },
		"method": func(s *Service) { s.Slow = map[string]time.Duration{"Rum": time.Second} },
	} {
		s := good
		spoil(&s)
		if _, err := NewServer(ServerOptions{Creds: files(t, tlsid.Executor).Server(tlsid.Gateway), Services: []Service{s}}); err == nil {
			t.Errorf("%s: a server without it", name)
		}
	}
}

func startRun(ctx context.Context, x executorv1.ExecutorServiceClient) (answers int, err error) {
	s, err := x.Run(ctx)
	if err != nil {
		return 0, err
	}
	for {
		_, err := s.Recv()
		switch {
		case errors.Is(err, io.EOF):
			return answers, nil
		case err != nil:
			return answers, err
		}
		answers++
	}
}

func refuses(why error) func(grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
	return func(grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error { return why }
}

func answers(s grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
	return s.Send(&executorv1.RunResponse{})
}

// Work goes on to another replica only when it was not begun, and to each one once.
func TestElsewhere(t *testing.T) {
	try := func(t *testing.T, replicas ...*executor) (int, error) {
		var addrs []string
		for _, e := range replicas {
			addrs = append(addrs, serve(t, newSide(t), e, Service{}))
		}
		x, conn := dial(t, newSide(t), addrs...)
		known(t, conn, len(addrs))
		got := 0
		err := Elsewhere(soon(t), func(ctx context.Context) (bool, error) {
			n, err := startRun(ctx, x)
			got += n
			return n > 0, err
		})
		return got, err
	}
	full := Busy("no place is free")
	t.Run("two are full", func(t *testing.T) {
		t.Parallel()
		a, b, c := &executor{run: refuses(full)}, &executor{run: refuses(full)}, &executor{run: answers}
		if n, err := try(t, a, b, c); n != 1 || err != nil || c.runs.Load() != 1 || a.runs.Load() > 1 || b.runs.Load() > 1 {
			t.Errorf("%d answers, %v; asked %d, %d, %d times", n, err, a.runs.Load(), b.runs.Load(), c.runs.Load())
		}
	})
	t.Run("all are full", func(t *testing.T) {
		t.Parallel()
		a, b := &executor{run: refuses(full)}, &executor{run: refuses(full)}
		_, err := try(t, a, b)
		if !IsBusy(err) || !core.Is(err, core.Limited) || core.Public(err).RetryAfter <= 0 || a.runs.Load() != 1 || b.runs.Load() != 1 {
			t.Errorf("%v; asked %d and %d times", err, a.runs.Load(), b.runs.Load())
		}
	})
	t.Run("the work was begun", func(t *testing.T) {
		t.Parallel()
		late := func(s grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
			return errors.Join(answers(s), core.Errorf(core.Unavailable, "ends now"))
		}
		a, b := &executor{run: late}, &executor{run: late}
		if n, err := try(t, a, b); n != 1 || !core.Is(err, core.Unavailable) || a.runs.Load()+b.runs.Load() != 1 {
			t.Errorf("%d answers, %v; asked %d and %d times", n, err, a.runs.Load(), b.runs.Load())
		}
	})
	t.Run("another error", func(t *testing.T) {
		t.Parallel()
		a, b := &executor{run: refuses(core.Errorf(core.Limited, "this caller asks too often"))}, &executor{run: refuses(core.Errorf(core.Limited, "this caller asks too often"))}
		if _, err := try(t, a, b); !core.Is(err, core.Limited) || IsBusy(err) || a.runs.Load()+b.runs.Load() != 1 {
			t.Errorf("%v; asked %d and %d times", err, a.runs.Load(), b.runs.Load())
		}
	})
}

// A replica that is gone does not stop the work, and when all are gone the answer says so in words of ours.
func TestReplicaIsAway(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := l.Addr().String()
	l.Close()
	good := &executor{run: answers}
	x, conn := dial(t, newSide(t), gone, serve(t, newSide(t), good, Service{}))
	known(t, conn, 1)
	for range 5 {
		if _, err := startRun(soon(t), x); err != nil {
			t.Error(err)
		}
	}
	x, _ = dial(t, newSide(t), gone)
	err = Elsewhere(soon(t), func(ctx context.Context) (bool, error) {
		n, err := startRun(ctx, x)
		return n > 0, err
	})
	if e := core.Public(err); e.Kind != core.Unavailable || strings.Contains(e.Message, gone) || !strings.Contains(e.Message, "executor") || e.RetryAfter <= 0 {
		t.Errorf("%+v", e)
	}
}

// A replica that has come lately is found when the others have no room, and not only when a connection ends.
func TestFullReplicasAreNotTheLast(t *testing.T) {
	first, late := &executor{run: refuses(Busy("no place is free"))}, &executor{run: answers}
	state := resolver.State{Addresses: []resolver.Address{{Addr: serve(t, newSide(t), first, Service{})}}}
	names := manual.NewBuilderWithScheme("names")
	names.InitialState(state)
	asked := make(chan struct{}, 1)
	names.ResolveNowCallback = func(resolver.ResolveNowOptions) {
		select {
		case asked <- struct{}{}:
		default:
		}
	}
	x, _ := dialNames(t, newSide(t), names)
	run := func() error {
		return Elsewhere(soon(t), func(ctx context.Context) (bool, error) {
			n, err := startRun(ctx, x)
			return n > 0, err
		})
	}
	if err := run(); !IsBusy(err) {
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-soon(t).Done():
		t.Fatal("nobody asked for the addresses again")
	}
	state.Addresses = append(state.Addresses, resolver.Address{Addr: serve(t, newSide(t), late, Service{})})
	names.UpdateState(state)
	for ctx := soon(t); late.runs.Load() == 0; {
		if err := run(); err != nil && (!IsBusy(err) || ctx.Err() != nil) {
			t.Fatal(err)
		}
	}
}

// The replica with the fewest open calls gets the next one.
func TestFewestCalls(t *testing.T) {
	const n = 6
	entered, release := make(chan struct{}, 2*n), make(chan struct{})
	long := func(s grpc.BidiStreamingServer[executorv1.RunRequest, executorv1.RunResponse]) error {
		entered <- struct{}{}
		select {
		case <-release:
		case <-s.Context().Done():
		}
		return nil
	}
	a, b := &executor{run: long}, &executor{run: long}
	x, conn := dial(t, newSide(t), serve(t, newSide(t), a, Service{}), serve(t, newSide(t), b, Service{}))
	known(t, conn, 2)
	var wg sync.WaitGroup
	for range n { // one after the other, so that each choice sees the calls before it
		wg.Go(func() { _, _ = startRun(soon(t), x) })
		<-entered
	}
	if a.runs.Load() != n/2 || b.runs.Load() != n/2 {
		t.Errorf("%d and %d calls", a.runs.Load(), b.runs.Load())
	}
	close(release)
	wg.Wait()
}
