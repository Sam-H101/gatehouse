package rpcrole

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"example.com/gatehouse/internal/tlsid"
)

// ClientOptions configure Dial.
type ClientOptions struct {
	Common
	Target string // host:port or dns:///host:port, in Kubernetes that of a headless service
	Role   string // whom it calls: tlsid.Datanode, for the texts of errors
	Creds  credentials.TransportCredentials
}

var errNoDeadline = errors.New("rpcrole: the context has no deadline")

// Dial makes the connection to a role, for the generated clients. It connects by itself, now and after every failure, so a role that is away
// is an Unavailable error of a call and not one of Dial.
//
// Every context needs a deadline; without one the call is refused. Every error of a call is a *core.Error. A call goes to the replica on which this
// process has the fewest open calls. The caller of a stream reads it to its end or cancels its context, as always with gRPC.
func Dial(o ClientOptions, extra ...grpc.DialOption) (*grpc.ClientConn, error) {
	o.complete()
	return tlsid.Dial(o.Target, o.Creds, append([]grpc.DialOption{
		grpc.WithDefaultServiceConfig(`{"loadBalancingConfig":[{"` + balancerName + `":{}}]}`),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxMessage), grpc.MaxCallSendMsgSize(MaxMessage)),
		grpc.WithStatsHandler(otelgrpc.NewClientHandler(o.tracing()...)),
		grpc.WithChainUnaryInterceptor(o.unary), grpc.WithChainStreamInterceptor(o.stream),
	}, extra...)...)
}

func (o *ClientOptions) unary(ctx context.Context, method string, req, res any, conn *grpc.ClientConn, call grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	if _, ok := ctx.Deadline(); !ok {
		return errNoDeadline
	}
	start := time.Now()
	err := fromStatus(o.Role, call(sendRequestID(ctx), method, req, res, conn, opts...))
	observe(o.Metrics.made, method, result(err), start)
	return err
}

func (o *ClientOptions) stream(ctx context.Context, desc *grpc.StreamDesc, conn *grpc.ClientConn, method string, open grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errNoDeadline
	}
	start := time.Now()
	inner, err := open(sendRequestID(ctx), desc, conn, method, opts...)
	if err != nil {
		err = fromStatus(o.Role, err)
		observe(o.Metrics.made, method, result(err), start)
		return nil, err
	}
	s := &clientStream{ClientStream: inner, role: o.Role, many: desc.ServerStreams}
	s.end = func(err error) { observe(o.Metrics.made, method, result(err), start) }
	// Somebody who has what they wanted cancels the context and reads no further.
	s.unwatch = context.AfterFunc(ctx, func() { s.finish(fromStatus(o.Role, ctx.Err())) })
	return s, nil
}

// clientStream translates the errors of a stream and notices its end.
type clientStream struct {
	grpc.ClientStream
	role    string
	many    bool // the other side sends any number of messages, and not exactly one
	once    sync.Once
	end     func(error)
	unwatch func() bool
}

func (s *clientStream) finish(err error) {
	s.once.Do(func() { s.end(err) })
}

func (s *clientStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	switch {
	case err == nil && s.many:
		return nil
	case err == nil, errors.Is(err, io.EOF):
		s.unwatch()
		s.finish(nil)
		return err
	}
	err = fromStatus(s.role, err)
	s.unwatch()
	s.finish(err)
	return err
}

// SendMsg returns io.EOF when the other side has ended the stream. RecvMsg then says why.
func (s *clientStream) SendMsg(m any) error {
	err := s.ClientStream.SendMsg(m)
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	return fromStatus(s.role, err)
}
