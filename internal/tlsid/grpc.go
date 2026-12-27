package tlsid

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"runtime/debug"
	"slices"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Methods names the roles that may call each gRPC method, by its full name ("/package.Service/Method"). A method that is not
// listed is refused.
type Methods map[string][]string

// Check compares the list with the services of a server. Call it at start: it finds methods that nobody may call and entries
// for methods that do not exist.
func (m Methods) Check(s *grpc.Server) error {
	var errs []error
	seen := map[string]bool{}
	for service, info := range s.GetServiceInfo() {
		for _, method := range info.Methods {
			full := "/" + service + "/" + method.Name
			seen[full] = true
			if len(m[full]) == 0 {
				errs = append(errs, fmt.Errorf("no role may call %s", full))
			}
		}
	}
	for full := range m {
		if !seen[full] {
			errs = append(errs, fmt.Errorf("there is no method %s", full))
		}
	}
	return errors.Join(errs...)
}

func (m Methods) allow(ctx context.Context, method string) error {
	role, err := PeerRole(ctx)
	if err != nil {
		return status.Error(codes.Unauthenticated, "no verified certificate")
	}
	if !slices.Contains(m[method], role) {
		return status.Errorf(codes.PermissionDenied, "the role %s may not call %s", role, method)
	}
	return nil
}

// PeerRole returns the role of the caller of a gRPC method, from its verified certificate.
func PeerRole(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", errors.New("no peer")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", errors.New("the connection has no TLS")
	}
	_, role, err := verifiedName(ti.State) // the handshake has compared the domain
	return role, err
}

// ServerOptions configure NewServer.
type ServerOptions struct {
	Creds   credentials.TransportCredentials // from Files.Server
	Methods Methods
	// LongestCall is how long a call can take. A connection that is being renewed waits that long for its calls.
	LongestCall time.Duration
	Log         *slog.Logger  // for panics in handlers
	renewEvery  time.Duration // how old a connection gets; tests are in more of a hurry than connectionAge
}

// connectionAge is how long a client can go on without noticing a new replica or a renewed certificate. Clients ask DNS again only
// when a connection ends.
const connectionAge = 90 * time.Second

// NewServer makes a gRPC server that checks the role of the caller for each method and survives a panic in a handler. Options
// in extra win over the defaults.
func NewServer(o ServerOptions, extra ...grpc.ServerOption) *grpc.Server {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.renewEvery == 0 {
		o.renewEvery = connectionAge
	}
	return grpc.NewServer(append([]grpc.ServerOption{
		grpc.Creds(o.Creds),
		// gRPC does not recover from panics: without this, one bad call ends the process and every other call in it. A goroutine
		// that a handler starts needs its own recover.
		grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (res any, err error) {
			defer recovered(ctx, o.Log, info.FullMethod, &err)
			if err := o.Methods.allow(ctx, info.FullMethod); err != nil {
				return nil, err
			}
			return h(ctx, req)
		}),
		grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) (err error) {
			defer recovered(ss.Context(), o.Log, info.FullMethod, &err)
			if err := o.Methods.allow(ss.Context(), info.FullMethod); err != nil {
				return err
			}
			return h(srv, ss)
		}),
		grpc.ConnectionTimeout(10 * time.Second), // for the handshake
		grpc.MaxRecvMsgSize(4 << 20),
		grpc.MaxConcurrentStreams(256),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge: o.renewEvery, MaxConnectionAgeGrace: o.LongestCall + 30*time.Second, Time: 30 * time.Second, Timeout: 10 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 15 * time.Second, PermitWithoutStream: true}),
	}, extra...)...)
}

func recovered(ctx context.Context, log *slog.Logger, method string, err *error) {
	v := recover()
	if v == nil {
		return
	}
	// The value of a panic can quote what a caller sent. Errors of the runtime ("index out of range") cannot.
	what := fmt.Sprintf("%T", v)
	if re, ok := v.(runtime.Error); ok {
		what = re.Error()
	}
	log.ErrorContext(ctx, "panic in a gRPC handler", "method", method, "panic", what, "stack", string(debug.Stack()))
	*err = status.Error(codes.Internal, "internal error")
}

// Dial makes a connection to a role. It connects at the first call and again after a failure. target is host:port or
// dns:///host:port. In Kubernetes it must be a headless service: behind a normal one, the single HTTP/2 connection would send
// every call to the same pod.
func Dial(target string, creds credentials.TransportCredentials, extra ...grpc.DialOption) (*grpc.ClientConn, error) {
	retry := backoff.DefaultConfig
	retry.MaxDelay = 5 * time.Second // the default of 2 minutes would outlast most restarts
	return grpc.NewClient(target, append([]grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithResolvers(names{lookup: net.DefaultResolver.LookupHost}),
		grpc.WithDefaultServiceConfig(`{"loadBalancingConfig":[{"round_robin":{}}]}`),
		grpc.WithDisableServiceConfig(), // DNS does not get to change it
		grpc.WithNoProxy(),              // HTTPS_PROXY is for the outside
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: retry, MinConnectTimeout: 5 * time.Second}),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
	}, extra...)...)
}
