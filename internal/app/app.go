// Package app puts a process together from its configuration: it starts the parts in an order in which each finds what it needs, serves,
// and ends them so that no accepted call and no audit event is lost.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/tlsid"
)

// shutdown_grace promises that the process has ended 20 s after the grace period, whatever hangs. In that time httpx.Server gives
// cancelled requests 5 s, the audit events get 10 s, and nothing at all takes longer than windUp and adminClose.
const (
	windUp     = 17 * time.Second // from the end of the grace period until everything but the admin listener is closed
	auditFlush = 10 * time.Second // to store the events that wait
	traceFlush = 3 * time.Second
	poolClose  = 2 * time.Second // for the connections to say goodbye
	adminClose = 2 * time.Second // after windUp
)

// Options are what a process gets from outside.
type Options struct {
	Config  *config.Config
	Version string
	Log     *slog.Logger
	// Stdout gets the event stream when audit.stream is "stdout". Logs belong somewhere else then.
	Stdout io.Writer
	// Replica names this process in logs, in the audit log and in the list of replicas. Default: the host name.
	Replica string
	// Providers add tools to the built-in ones.
	Providers []snapshot.Provider
}

// App is one process. New opens its ports, Run serves.
type App struct {
	o     Options
	log   *slog.Logger
	reg   *prometheus.Registry
	admin *telemetry.Admin
	probe *httpx.Server // admin listener
	certs map[string]*tlsid.Files
	inner *inner   // nil without the roles executor and datanode
	parts []*part  // of these two roles
	gate  *gateway // nil without the role gateway

	outer  *group // admin listener: first to start and last to end
	work   *group // everything that runs beside the requests
	ready  atomic.Bool
	failed chan error
	flush  func(context.Context) error // traces
	once   sync.Once
}

var errStarting = errors.New("the process is starting")

// New builds the process and opens its ports. The admin listener answers from here on, so that a start that has to wait for the database
// can be told from a process that hangs. ctx limits the start only.
func New(ctx context.Context, o Options) (_ *App, err error) {
	if o.Config == nil || o.Log == nil {
		return nil, errors.New("app: a part is missing")
	}
	if o.Replica == "" {
		if o.Replica, err = os.Hostname(); err != nil || o.Replica == "" {
			o.Replica = "unnamed"
		}
	}
	a := &App{o: o, log: o.Log, reg: telemetry.NewRegistry(o.Version), failed: make(chan error, 1)}
	a.outer, a.work = newGroup(a.log, a.stopWith), newGroup(a.log, a.stopWith)
	a.flush = func(context.Context) error { return nil }
	defer func() { //nolint:contextcheck // what was opened has to be closed even when ctx has ended
		if err != nil {
			a.Close()
		}
	}()
	c := o.Config

	if a.certs, err = certificates(c, a.log); err != nil {
		return nil, err
	}
	certificateMetrics(a.reg, a.certs)
	a.admin = telemetry.NewAdmin(telemetry.AdminOptions{Metrics: a.reg, Log: a.log, Checks: a.checks()})
	if a.probe, err = httpx.NewServer(ctx, httpx.ServerOptions{Listen: c.HTTP.AdminListen, Handler: a.admin, Log: a.log, Grace: time.Second}); err != nil {
		return nil, fmt.Errorf("admin listener: %w", err)
	}
	a.outer.Go("admin listener", a.probe.Run)

	tracers, flush, err := telemetry.NewTracerProvider(ctx, telemetry.TraceOptions{
		Endpoint: c.Telemetry.OTLP, Plain: c.Telemetry.OTLPPlain, SampleRatio: c.Telemetry.SampleRatio,
		TrustParent: !c.Plays(config.RoleGateway), Role: strings.Join(c.Roles, ","), Replica: o.Replica, Version: o.Version, Log: a.log,
	})
	if err != nil {
		return nil, err
	}
	a.flush = flush
	calls := rpcrole.Common{Log: a.log, Metrics: rpcrole.NewMetrics(a.reg), Tracers: tracers}

	var files []*tlsid.Files
	for _, role := range []string{config.RoleExecutor, config.RoleDatanode} {
		if c.Plays(role) {
			files = append(files, a.certs[role])
		}
	}
	if len(files) > 0 {
		if a.parts, err = parts(ctx, &room{c: c, log: a.log, reg: a.reg}); err != nil {
			return nil, err
		}
		if a.inner, err = newInner(ctx, c, files, a.parts, calls); err != nil {
			return nil, fmt.Errorf("internal listener: %w", err)
		}
	}
	if c.Plays(config.RoleGateway) {
		if a.gate, err = a.newGateway(ctx, tracers.Tracer("example.com/gatehouse"), calls); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// checks decide whether requests are sent here. A gateway that has lost the database takes itself out: it would refuse every call.
// The certificates of the gateway do not count, because most tools work without the other roles.
func (a *App) checks() []telemetry.Check {
	out := []telemetry.Check{{Name: "start", Run: func(context.Context) error {
		if !a.ready.Load() {
			return errStarting
		}
		return nil
	}}}
	c := a.o.Config
	if c.Plays(config.RoleGateway) {
		out = append(out, telemetry.Check{Name: "policy", Run: func(context.Context) error {
			if !a.ready.Load() {
				return errStarting
			}
			return a.gate.holder.Ready()
		}})
	}
	for _, role := range []string{config.RoleExecutor, config.RoleDatanode} {
		if f := a.certs[role]; c.Plays(role) && f != nil {
			out = append(out, telemetry.Check{Name: role + " certificate", Run: f.Check}, a.ofParts(role))
		}
	}
	return out
}

// Addr is the address of the public listener, or nil without the role gateway.
func (a *App) Addr() net.Addr {
	if a.gate == nil {
		return nil
	}
	return a.gate.front.Addr()
}

// AdminAddr is the address of the admin listener.
func (a *App) AdminAddr() net.Addr { return a.probe.Addr() }

// InternalAddr is the address of the listener for other roles, or nil without the roles executor and datanode.
func (a *App) InternalAddr() net.Addr {
	if a.inner == nil {
		return nil
	}
	return a.inner.ln.Addr()
}

// Routes lists what the public listener serves.
func (a *App) Routes() []Route {
	if a.gate == nil {
		return nil
	}
	return append([]Route(nil), a.gate.routes...)
}

// stopWith ends the process because of an error. Only the first one counts, the others follow from it.
func (a *App) stopWith(err error) {
	select {
	case a.failed <- err:
	default:
	}
}

// Run serves until ctx ends or something breaks that the process cannot do without. Then it shuts down in order: it reports itself as
// not ready, still serves for shutdown_delay, ends the streams, lets running calls finish within shutdown_grace, stores the audit events
// and only then gives up the database. It returns nil after a clean end.
func (a *App) Run(ctx context.Context) error {
	c := a.o.Config
	var serving sync.WaitGroup
	serve, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()

	for role, f := range a.certs {
		a.work.Go("certificate of "+role, forever(func(ctx context.Context) { f.Run(ctx, certEvery) }))
	}
	for _, p := range a.parts {
		for _, t := range p.tasks {
			a.work.Go(t.name, t.run)
		}
	}
	if a.gate != nil {
		a.gate.start(a.work)
		serving.Go(func() {
			if err := a.gate.front.Run(serve); err != nil {
				a.stopWith(fmt.Errorf("public listener: %w", err))
			}
		})
	}
	if a.inner != nil {
		serving.Go(func() {
			if err := a.inner.run(serve); err != nil {
				a.stopWith(fmt.Errorf("internal listener: %w", err))
			}
		})
		serving.Go(func() {
			<-serve.Done()
			grace, cancel := context.WithTimeout(context.WithoutCancel(serve), c.ShutdownGrace)
			defer cancel()
			a.admin.Drain()
			sleep(grace, c.ShutdownDelay)
			a.inner.drain(grace)
		})
	}
	a.ready.Store(true)
	a.log.InfoContext(ctx, "started", "roles", c.Roles)

	var err error
	select {
	case <-ctx.Done():
		a.log.InfoContext(ctx, "shutting down", "delay", c.ShutdownDelay.String(), "grace", c.ShutdownGrace.String())
	case err = <-a.failed:
		a.log.ErrorContext(ctx, "shutting down, because something failed", "error", err)
	}
	graceEnds := time.Now().Add(c.ShutdownGrace)
	stop()
	serving.Wait()
	from := time.Now()
	if from.After(graceEnds) { // requests that had to be cancelled have used a part of the time
		from = graceEnds
	}
	a.close(from.Add(windUp)) //nolint:contextcheck // ctx has ended, and that is why this runs
	if err == nil {
		select {
		case err = <-a.failed:
		default:
		}
	}
	a.log.InfoContext(ctx, "stopped")
	return err
}

// Close gives back everything that New took. Run does it by itself; call it when Run is not called.
func (a *App) Close() { a.close(time.Now().Add(windUp)) }

// close comes after the last request. What does not need another part ends at the same time: each of them may wait for a database that
// hangs, and one after the other they would take longer than anybody waits before the process is killed.
func (a *App) close(until time.Time) {
	a.once.Do(func() {
		ctx, cancel := context.WithDeadline(context.Background(), until)
		defer cancel()
		if a.inner != nil {
			a.inner.srv.Stop()
			_ = a.inner.ln.Close()
		}
		if a.gate != nil {
			a.gate.front.Close()
			a.gate.close(ctx, a.work.stop, a.sendTraces)
		} else {
			together(ctx, a.work.stop, a.sendTraces)
		}
		closeParts(a.parts)
		if a.probe != nil {
			last, cancel := context.WithTimeout(context.Background(), adminClose) // also when the time above is used up
			defer cancel()
			a.outer.stop(last)
			a.probe.Close()
		}
	})
}

func (a *App) sendTraces(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, traceFlush)
	defer cancel()
	if err := a.flush(ctx); err != nil {
		a.log.WarnContext(ctx, "the last traces could not be sent", "error", err)
	}
}
