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
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	adminops "example.com/gatehouse/internal/admin/ops"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/telemetry"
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
	srv *rpcrole.Server
	ln  net.Listener
}

// newInner opens the port. The health service is what the gateway watches; parts bring the services of their roles.
func newInner(ctx context.Context, c *config.Config, files []*tlsid.Files, ps []*part, common rpcrole.Common) (*inner, error) {
	creds := files[0].Server(tlsid.Gateway)
	if len(files) > 1 {
		creds = tlsid.ServerFor(files, tlsid.Gateway)
	}
	var services []rpcrole.Service
	for _, p := range ps {
		services = append(services, p.services...)
	}
	srv, err := rpcrole.NewServer(rpcrole.ServerOptions{Common: common, Creds: creds, Services: services}) //nolint:contextcheck // every call brings its own
	if err != nil {
		return nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Internal.Listen)
	if err != nil {
		return nil, err
	}
	return &inner{srv, ln}, nil
}

func (s *inner) run(ctx context.Context) error {
	if err := s.srv.Serve(s.ln); err != nil && ctx.Err() == nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// drain lets running calls end until ctx does. Then it cancels them.
func (s *inner) drain(ctx context.Context) {
	s.srv.Health.Shutdown() // ends the watches too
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

	away telemetry.Reminder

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

func (p *peer) found(up bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.good, p.seen, p.since = up, p.seen || up, now
}

// peers makes the connections of the gateway. They connect by themselves, now and after every failure, so a role that is away does
// not keep the gateway from starting.
func peers(c *config.Config, own *tlsid.Files, reg prometheus.Registerer, common rpcrole.Common) ([]*peer, error) {
	log := common.Log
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
		conn, err := rpcrole.Dial(rpcrole.ClientOptions{Common: common, Target: t.address, Role: t.role, Creds: own.Client(t.role)})
		if err != nil {
			closeAll(out)
			return nil, fmt.Errorf("%s: %w", t.setting, err)
		}
		out = append(out, &peer{role: t.role, conn: conn, up: up.WithLabelValues(t.role), log: log})
	}
	return out, nil
}

// connTo returns the connection to a role, or nil when the gateway was not told where it is.
func connTo(ps []*peer, role string) *grpc.ClientConn {
	for _, p := range ps {
		if p.role == role {
			return p.conn
		}
	}
	return nil
}

func closeAll(ps []*peer) {
	for _, p := range ps {
		_ = p.conn.Close()
	}
}

// watch asks the peer for its health until ctx ends. It decides nothing: a call finds out by itself. The gauge and the log are for
// people.
func (p *peer) watch(ctx context.Context) {
	for {
		err := p.ask(ctx)
		if ctx.Err() != nil {
			return
		}
		p.heard(ctx, time.Now(), err)
		if !sleep(ctx, probeEvery) {
			return
		}
	}
}

// heard notes what a look at the peer found: nil when it answered.
func (p *peer) heard(ctx context.Context, now time.Time, err error) {
	up := err == nil
	if last, known := p.state(); !known || up != last.Up {
		p.found(up, now)
		if up {
			p.away.Over()
			p.up.Set(1)
			p.log.InfoContext(ctx, "the peer answers", "peer", p.role)
		} else {
			p.up.Set(0)
		}
	}
	if !up && p.away.Due(now) {
		p.log.WarnContext(ctx, "the peer does not answer", "peer", p.role, "error", err)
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
