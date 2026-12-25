package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	adminops "example.com/gatehouse/internal/admin/ops"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/tlsid"
)

const (
	certEvery  = 20 * time.Second // between two looks at the certificate files; `gatehouse certs --settle` is longer
	probeEvery = 10 * time.Second
)

// certificates reads the certificate of every role that this process plays.
func certificates(c *config.Config, log *slog.Logger) (map[string]*tlsid.Files, error) {
	out := map[string]*tlsid.Files{}
	if c.Internal.CertDir == "" {
		return out, nil
	}
	for _, role := range c.Roles {
		dir := c.Internal.CertDir
		if len(c.Roles) > 1 {
			dir = filepath.Join(dir, role)
		}
		f, err := tlsid.Load(dir, role, log)
		if err != nil {
			return nil, fmt.Errorf("certificate of the role %s: %w", role, err)
		}
		out[role] = f
	}
	return out, nil
}

// inner is the listener for calls from other roles.
type inner struct {
	srv    *grpc.Server
	health *health.Server
	ln     net.Listener
}

// newInner opens the port. The health service is what the gateway watches; a role adds its own services and methods.
func newInner(ctx context.Context, c *config.Config, files []*tlsid.Files, log *slog.Logger) (*inner, error) {
	methods := tlsid.Methods{}
	for _, m := range []string{"Check", "List", "Watch"} {
		methods["/"+healthpb.Health_ServiceDesc.ServiceName+"/"+m] = []string{tlsid.Gateway}
	}
	creds := files[0].Server(tlsid.Gateway)
	if len(files) > 1 {
		creds = tlsid.ServerFor(files, tlsid.Gateway)
	}
	s := &inner{health: health.NewServer()}
	s.srv = tlsid.NewServer(tlsid.ServerOptions{Creds: creds, Methods: methods, LongestCall: c.MCP.CallTimeout, Log: log}) //nolint:contextcheck // every call brings its own
	healthpb.RegisterHealthServer(s.srv, s.health)
	if err := methods.Check(s.srv); err != nil {
		return nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Internal.Listen)
	if err != nil {
		return nil, err
	}
	s.ln = ln
	return s, nil
}

func (s *inner) run(ctx context.Context) error {
	if err := s.srv.Serve(s.ln); err != nil && ctx.Err() == nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// drain lets running calls end until ctx does. Then it cancels them.
func (s *inner) drain(ctx context.Context) {
	s.health.Shutdown() // ends the watches too
	done := make(chan struct{})
	go func() { defer close(done); s.srv.GracefulStop() }()
	select {
	case <-done:
	case <-ctx.Done():
		s.srv.Stop() // GracefulStop returns then as well
		<-done
	}
}

// peer is the connection to another role.
type peer struct {
	role string
	conn *grpc.ClientConn
	up   prometheus.Gauge
	log  *slog.Logger

	mu    sync.Mutex
	since time.Time // of the last change; zero: nobody has asked it yet
	good  bool
	seen  bool // it has answered at least once
}

// state is what the last look at the peer found, for the notices to administrators. known is false before the first look.
func (p *peer) state() (state adminops.Peer, known bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return adminops.Peer{Role: p.role, Up: p.good, Seen: p.seen, Since: p.since}, !p.since.IsZero()
}

func (p *peer) found(up bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.good, p.seen, p.since = up, p.seen || up, time.Now()
}

// peers makes the connections of the gateway. They connect by themselves, now and after every failure, so a role that is away does
// not keep the gateway from starting.
func peers(c *config.Config, own *tlsid.Files, reg prometheus.Registerer, log *slog.Logger) ([]*peer, error) {
	up := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "gatehouse_peer_up", Help: "Whether the last health check of another role succeeded.",
	}, []string{"role"})
	reg.MustRegister(up)
	var out []*peer
	for _, t := range []struct{ role, setting, address, lost string }{
		{tlsid.Executor, "internal.executor_addr", c.Internal.ExecutorAddr, "stored code is not available"},
		{tlsid.Datanode, "internal.datanode_addr", c.Internal.DatanodeAddr, "workspaces and repositories are not available"},
	} {
		if t.address == "" {
			log.Info(t.setting+" is not set: "+t.lost, "role", t.role)
			continue
		}
		if own == nil {
			closeAll(out)
			return nil, fmt.Errorf("%s needs internal.cert_dir as well", t.setting)
		}
		conn, err := tlsid.Dial(t.address, own.Client(t.role))
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("%s: %w", t.setting, err)
		}
		out = append(out, &peer{role: t.role, conn: conn, up: up.WithLabelValues(t.role), log: log})
	}
	return out, nil
}

func closeAll(ps []*peer) {
	for _, p := range ps {
		_ = p.conn.Close()
	}
}

// watch asks the peer for its health until ctx ends. It decides nothing: a call finds out by itself. The gauge and the log are for
// people.
func (p *peer) watch(ctx context.Context) {
	known, was := false, false
	for {
		err := p.ask(ctx)
		if ctx.Err() != nil {
			return
		}
		if up := err == nil; !known || up != was {
			p.found(up)
			if up {
				p.up.Set(1)
				p.log.InfoContext(ctx, "the peer answers", "peer", p.role)
			} else {
				p.up.Set(0)
				p.log.WarnContext(ctx, "the peer does not answer", "peer", p.role, "error", err)
			}
			known, was = true, up
		}
		if !sleep(ctx, probeEvery) {
			return
		}
	}
}

func (p *peer) ask(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, probeEvery/2)
	defer cancel()
	res, err := healthpb.NewHealthClient(p.conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return err
	}
	if s := res.GetStatus(); s != healthpb.HealthCheckResponse_SERVING {
		return errors.New("it says " + s.String())
	}
	return nil
}
