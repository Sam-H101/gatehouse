package rpcrole

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tlsid"
)

// Service is one gRPC service of a role.
type Service struct {
	Desc *grpc.ServiceDesc // &datanodev1.WorkspaceService_ServiceDesc
	Impl any
	// Callers are the roles that may call it, usually {tlsid.Gateway}. There is no default: a service that nobody may call is an error.
	Callers []string
	// Longest is how long one call can take, whatever deadline its caller has. Slow has the methods that differ, by their short name.
	Longest time.Duration
	Slow    map[string]time.Duration
}

// ServerOptions configure NewServer.
type ServerOptions struct {
	Common
	Creds    credentials.TransportCredentials // from tlsid.Files.Server
	Services []Service
}

// Server is a gRPC server with the services of a role and the health service, which the gateway watches.
type Server struct {
	*grpc.Server
	// Health answers SERVING from the start. Shutdown ends the watches and tells the gateway that the process ends.
	Health *health.Server

	o      ServerOptions
	limits map[string]time.Duration // by full method name
}

const healthTime = 10 * time.Second

// NewServer registers the services. A handler returns a *core.Error for everything that its caller can act on; any other error, and the cause of
// one, goes into the log here, and the caller learns that something failed. A handler has to stop when its context ends.
func NewServer(o ServerOptions, extra ...grpc.ServerOption) (*Server, error) {
	o.complete()
	s := &Server{Health: health.NewServer(), o: o, limits: map[string]time.Duration{}}
	services := append([]Service{{
		Desc: &healthpb.Health_ServiceDesc, Impl: s.Health, Callers: []string{tlsid.Gateway}, Longest: healthTime,
		Slow: map[string]time.Duration{"Watch": time.Hour},
	}}, o.Services...)
	methods, longest := tlsid.Methods{}, time.Duration(0)
	for _, v := range services {
		if v.Desc == nil || v.Impl == nil || len(v.Callers) == 0 || v.Longest <= 0 {
			return nil, errors.New("rpcrole: a service needs a description, an implementation, callers and the time of its longest call")
		}
		names := map[string]bool{}
		for _, m := range v.Desc.Methods {
			names[m.MethodName] = true
		}
		for _, m := range v.Desc.Streams {
			names[m.StreamName] = true
		}
		for slow := range v.Slow {
			if !names[slow] {
				return nil, fmt.Errorf("rpcrole: %s has no method %s", v.Desc.ServiceName, slow)
			}
		}
		for name := range names {
			full := "/" + v.Desc.ServiceName + "/" + name
			limit := v.Longest
			if t, ok := v.Slow[name]; ok {
				limit = t
			}
			methods[full], s.limits[full] = v.Callers, limit
			if v.Desc != &healthpb.Health_ServiceDesc {
				longest = max(longest, limit)
			}
		}
	}
	s.Server = tlsid.NewServer(tlsid.ServerOptions{Creds: o.Creds, Methods: methods, LongestCall: longest, Log: o.Log}, append([]grpc.ServerOption{
		grpc.MaxRecvMsgSize(MaxMessage), grpc.MaxSendMsgSize(MaxMessage),
		grpc.StatsHandler(otelgrpc.NewServerHandler(o.tracing()...)),
		grpc.ChainUnaryInterceptor(s.unary), grpc.ChainStreamInterceptor(s.stream),
	}, extra...)...)
	for _, v := range services {
		s.RegisterService(v.Desc, v.Impl)
	}
	return s, methods.Check(s.Server)
}

func (s *Server) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (res any, err error) {
	ctx, cancel := context.WithTimeout(receiveRequestID(ctx), s.limits[info.FullMethod])
	defer cancel()
	start, outcome := time.Now(), "panic" // which passes through here on its way to the interceptor of tlsid
	defer func() { observe(s.o.Metrics.served, info.FullMethod, outcome, start) }()
	res, err = h(ctx, req)
	outcome, err = s.answer(ctx, info.FullMethod, err)
	return res, err
}

func (s *Server) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) (err error) {
	ctx, cancel := context.WithTimeout(receiveRequestID(ss.Context()), s.limits[info.FullMethod])
	defer cancel()
	start, outcome := time.Now(), "panic"
	defer func() { observe(s.o.Metrics.served, info.FullMethod, outcome, start) }()
	err = h(srv, &serverStream{ss, ctx})
	outcome, err = s.answer(ctx, info.FullMethod, err)
	return err
}

type serverStream struct {
	grpc.ServerStream
	ctx context.Context //nolint:containedctx // this is how gRPC hands a context to the handler of a stream
}

func (s *serverStream) Context() context.Context { return s.ctx }

// answer writes the part of an error into the log that the caller does not get.
func (s *Server) answer(ctx context.Context, method string, err error) (outcome string, _ error) {
	if err == nil {
		return result(nil), nil
	}
	out := toStatus(err)
	e := core.Public(err)
	if cause := core.ForLog(err); cause != nil && !IsBusy(err) {
		level := slog.LevelWarn
		switch {
		case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
			level = slog.LevelDebug // the caller went away or lost its patience
		case e.Kind == core.Internal:
			level = slog.LevelError
		}
		s.o.Log.Log(ctx, level, "a call from another role failed", "method", method, "kind", e.Kind, "error", cause)
	}
	return result(fromStatus("", out)), out
}
