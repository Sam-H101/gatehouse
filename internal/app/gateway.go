package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/trace"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/mcpserver"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/tools/system"
	"example.com/gatehouse/internal/ui"
)

// databaseWait is how long a start waits for a database that does not answer, for example because everything starts together.
const databaseWait = time.Minute

// gateway is the role that callers talk to.
type gateway struct {
	log      *slog.Logger
	pool     *pgxpool.Pool
	audit    *audit.Writer
	limits   *ratelimit.Limits
	holder   *snapshot.Holder
	keys     *keys.Manager
	replicas *replicas
	jobs     *jobs
	keeper   *audit.Keeper
	streamer *audit.Streamer // nil: audit.stream is not set
	sessions *authn.Sessions
	signIn   *authn.SignIn
	verifier *authn.Verifier
	mcp      *mcpserver.Server
	peers    []*peer
	front    *httpx.Server
	routes   []Route

	// What requests need from the first to the last. It starts before the group of the app does.
	limiting, policy *group
}

// OpenDatabase opens the pool of the application role, waits until the database answers, and checks that it has the schema of this
// version.
func OpenDatabase(ctx context.Context, c *config.Config, log *slog.Logger) (*pgxpool.Pool, error) {
	pool, err := store.Open(ctx, c.Database.URL.Reveal(), c.Database.MaxConns)
	if err != nil {
		return nil, err
	}
	if tls := pool.Config().ConnConfig.TLSConfig; (tls == nil || tls.InsecureSkipVerify) && !loopback(pool.Config().ConnConfig.Host) {
		log.WarnContext(ctx, "the connection to the database does not check whom it talks to: use sslmode=verify-full unless the network is trusted")
	}
	ctx, cancel := context.WithTimeout(ctx, databaseWait)
	defer cancel()
	for wait, told := 250*time.Millisecond, false; ; wait = min(2*wait, 5*time.Second) {
		if err = pool.Ping(ctx); err == nil {
			break
		}
		if !told {
			told = true
			log.WarnContext(ctx, "waiting for the database", "error", err)
		}
		if !sleep(ctx, wait) {
			pool.Close()
			return nil, fmt.Errorf("the database does not answer: %w", err)
		}
	}
	if err := store.Check(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// loopback also covers a socket in the file system.
func loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || strings.HasPrefix(host, "/") || err == nil && a.IsLoopback()
}

// Box makes the box that seals secrets from the configured master keys.
func Box(c *config.Config) (secrets.Box, error) {
	master, err := c.Secrets.Keys()
	if err != nil {
		return nil, fmt.Errorf("secrets.master_keys: %w", err)
	}
	list := make([]secrets.Key, len(master))
	for i, k := range master {
		list[i] = secrets.Key{ID: k.ID, Key: []byte(k.Key.Reveal())}
	}
	return secrets.NewKeyring(list...)
}

// OpenKeys loads the keys that Gatehouse makes for itself, and makes those that are missing.
func OpenKeys(ctx context.Context, c *config.Config, pool *pgxpool.Pool, box secrets.Box, log *slog.Logger) (*keys.Manager, error) {
	m, err := keys.New(ctx, keys.Options{
		Pool: pool, Box: box, Log: log, RotateEvery: c.OAuth.KeyRotation,
		Lifetimes: keys.Lifetimes{
			KeySetCache: keys.KeySetCache, MaxStale: c.Database.MaxStale, AccessToken: c.OAuth.AccessToken, RefreshMax: c.OAuth.RefreshMax,
			State: mcpserver.StateLife,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("own keys: %w", err)
	}
	return m, nil
}

func (a *App) newGateway(ctx context.Context, tracer trace.Tracer) (_ *gateway, err error) {
	c, log := a.o.Config, a.log
	g := &gateway{log: log, limiting: newGroup(log, a.stopWith), policy: newGroup(log, a.stopWith)}
	defer func() { //nolint:contextcheck // what was opened has to be closed even when ctx has ended
		if err != nil {
			end, cancel := context.WithTimeout(context.Background(), windUp)
			defer cancel()
			g.close(end)
		}
	}()

	if g.pool, err = OpenDatabase(ctx, c, log); err != nil {
		return nil, err
	}
	box, err := Box(c)
	if err != nil {
		return nil, err
	}
	if g.keys, err = OpenKeys(ctx, c, g.pool, box, log); err != nil {
		return nil, err
	}

	auditing := audit.NewMetrics(a.reg)
	if g.audit, err = audit.Open(ctx, g.pool, audit.Options{
		Replica: a.o.Replica, Lanes: c.Audit.Lanes, Buffer: c.Audit.Buffer, FlushEvery: c.Audit.FlushEvery, FlushSize: c.Audit.FlushSize,
		Metrics: auditing, Log: log,
	}); err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	g.keeper = audit.NewKeeper(g.pool, g.keys, audit.KeeperOptions{Every: c.Audit.Checkpoint, Metrics: auditing, Log: log})
	if g.streamer, err = a.newStreamer(g, auditing); err != nil {
		return nil, fmt.Errorf("audit.stream: %w", err)
	}

	g.replicas = newReplicas(g.pool, a.o.Replica, a.o.Version, log)
	if g.limits, err = ratelimit.New(ratelimit.Options{Valkey: c.Valkey, DB: g.pool, Replicas: g.replicas.alive, Log: log, Metrics: a.reg}); err != nil {
		return nil, fmt.Errorf("limits: %w", err)
	}
	g.limiting.Go("limits", forever(g.limits.Run))
	if len(c.Valkey.Addresses) == 0 {
		log.InfoContext(ctx, "valkey.addresses is not set: every replica counts limits for itself, which is right for a single one only")
	}

	if g.holder, err = snapshot.New(snapshot.Options{
		Pool: g.pool, ListenURL: c.Database.ListenURL.Reveal(), Poll: c.Database.Poll, MaxStale: c.Database.MaxStale,
		AccessToken: c.OAuth.AccessToken, Providers: append([]snapshot.Provider{builtIn}, a.o.Providers...), Log: log,
	}); err != nil {
		return nil, err
	}
	g.holder.Subscribe(g.keys.Notify) // a rotation on another replica arrives with the same notice
	g.policy.Go("policy", g.holder.Run)

	waiting, idempotency := approvals.New(g.pool, approvals.Options{}), invoke.NewKeys(g.pool, box, c.Limits.IdempotencyTTL, nil)
	g.jobs = newJobs(g.pool, log, newJobMetrics(a.reg), waiting, idempotency)
	engine, err := invoke.New(invoke.Options{
		Snapshots: g.holder, Limiter: g.limits, Decisions: waiting, Idempotency: idempotency, Audit: g.audit,
		Limits: c.Limits, MCP: c.MCP, PublicURL: c.PublicURL, Log: log, Metrics: a.reg, Tracer: tracer,
	})
	if err != nil {
		return nil, err
	}

	crossSite := httpx.CrossSite(authn.SessionToken, ui.Refuse)
	if g.sessions, err = authn.NewSessions(authn.SessionOptions{Auth: c.Auth, Pool: g.pool, SignInPage: "/", ErrorPage: ui.ErrorPage, Log: log}); err != nil {
		return nil, err
	}
	if g.signIn, err = authn.NewSignIn(authn.SignInOptions{
		Config: c, Pool: g.pool, Sessions: g.sessions, Secrets: box, Audit: g.audit, Limits: g.limits, CrossSite: crossSite, ErrorPage: ui.ErrorPage, Log: log,
	}); err != nil {
		return nil, err
	}
	if g.verifier, err = authn.NewVerifier(authn.VerifierOptions{
		Config: c, Pool: g.pool, Snapshot: g.holder, Keys: g.keys, Limits: g.limits, Log: log,
	}); err != nil {
		return nil, err
	}
	if g.mcp, err = mcpserver.New(mcpserver.Deps{
		Config: c.MCP, Limits: c.Limits, PublicURL: c.PublicURL, Version: a.o.Version, Log: log,
		Verifier: g.verifier, Snapshots: g.holder, Invoker: engine, Approvals: waiting, Keys: g.keys, Audit: g.audit,
		EdgeChecked: true, ClientIP: func(r *http.Request) netip.Addr { return httpx.ClientAddr(r.Context()) },
	}); err != nil {
		return nil, err
	}
	if g.peers, err = peers(c, a.certs[config.RoleGateway], a.reg, log); err != nil {
		return nil, err
	}

	handler, err := g.handler(c, waiting, crossSite)
	if err != nil {
		return nil, err
	}
	if g.front, err = httpx.NewServer(ctx, httpx.ServerOptions{
		Listen: c.HTTP.Listen, Handler: handler, TLSCert: c.HTTP.TLSCert, TLSKey: c.HTTP.TLSKey, Log: log,
		MaxBody: max(32<<20, c.MCP.MaxBody), Grace: c.ShutdownGrace,
		OnShutdown: []func(context.Context){
			func(context.Context) { a.admin.Drain() },
			func(ctx context.Context) { sleep(ctx, c.ShutdownDelay) },
			func(ctx context.Context) {
				if err := g.mcp.Shutdown(ctx); err != nil {
					log.WarnContext(ctx, "open streams did not end by themselves", "error", err)
				}
			},
		},
	}); err != nil {
		return nil, fmt.Errorf("public listener: %w", err)
	}
	a.reg.MustRegister(figures{policy: g.holder.Stats, pool: g.pool.Stat, streams: g.mcp.Streams, replicas: g.replicas.alive})
	if err := g.first(ctx); err != nil {
		return nil, err
	}
	return g, nil
}

// builtIn are the tools that every installation has.
func builtIn(context.Context, pgx.Tx, *slog.Logger) ([]*catalog.Tool, error) {
	return []*catalog.Tool{system.Whoami()}, nil
}

func (a *App) newStreamer(g *gateway, m *audit.Metrics) (*audit.Streamer, error) {
	c := a.o.Config
	if c.Audit.Stream == "" {
		return nil, nil
	}
	o := audit.StreamOptions{To: c.Audit.Stream, Stdout: a.o.Stdout, Metrics: m, Log: a.log}
	if c.Audit.Stream != "stdout" {
		client, err := httpx.NewClient(httpx.ClientOptions{AllowNetworks: c.Audit.StreamNetworks, Timeout: 30 * time.Second, Proxy: c.Egress.Proxy})
		if err != nil {
			return nil, err
		}
		o.Client = client
	}
	return audit.NewStreamer(g.pool, g.keys, o)
}

// first waits for the first policy and the first look at the other replicas. A process that is ready can answer.
func (g *gateway) first(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, databaseWait)
	defer cancel()
	if err := g.replicas.beat(ctx); err != nil {
		return fmt.Errorf("list of replicas: %w", err)
	}
	for g.holder.Ready() != nil {
		if !sleep(ctx, 10*time.Millisecond) {
			return fmt.Errorf("first policy: %w", errors.Join(g.holder.Ready(), ctx.Err()))
		}
	}
	return nil
}

// start runs what works beside the requests.
func (g *gateway) start(work *group) {
	work.Go("own keys", forever(g.keys.Run))
	work.Go("audit checkpoints", forever(g.keeper.Run))
	if g.streamer != nil {
		work.Go("audit stream", forever(g.streamer.Run))
	}
	work.Go("list of replicas", forever(g.replicas.run))
	work.Go("scheduled jobs", forever(g.jobs.run))
	work.Go("sessions", g.sessions.Run)
	work.Go("sign-in", g.signIn.Run)
	work.Go("tokens", g.verifier.Run)
	for _, p := range g.peers {
		work.Go("connection to "+p.role, forever(p.watch))
	}
}

// close ends what the requests used, at the same time as what beside names, and then the connections that all of them share.
func (g *gateway) close(ctx context.Context, beside ...func(context.Context)) {
	together(ctx, append(beside, g.storeEvents, g.limiting.stop, g.policy.stop)...)
	closeAll(g.peers)
	if g.pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, poolClose)
	defer cancel()
	if !within(ctx, g.pool.Close) { // a connection that leads nowhere would hold it up for 15 s
		g.log.WarnContext(ctx, "some connections to the database did not close in time")
	}
}

func (g *gateway) storeEvents(ctx context.Context) {
	if g.audit == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, auditFlush)
	defer cancel()
	if lost := g.audit.Close(ctx); lost > 0 {
		g.log.ErrorContext(ctx, "audit events could not be stored before the end", "events", lost)
	}
}

// signInRoutes are the addresses of authn.SignIn.
var signInRoutes = map[string]Access{
	"GET /auth/login":        Visitor,
	"GET /auth/callback":     Visitor, // proves itself with the cookie and the state of the sign-in that it ends
	"POST /auth/logout":      Visitor, // without a session there is nothing to end
	"POST /auth/backchannel": Proof,   // signed by the provider
}

// handler puts the public address together.
func (g *gateway) handler(c *config.Config, waiting *approvals.DB, crossSite func(http.Handler) http.Handler) (http.Handler, error) {
	public, err := url.Parse(c.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("public_url: %w", err)
	}
	// This version has no authorization server of its own, whatever oauth.enabled says. Clients must not be sent to one that is not there.
	announced := *c
	announced.OAuth.Enabled = false
	if c.OAuth.Enabled {
		g.log.Info("this version has no authorization server of its own: clients need an API token or a token of auth.external")
	}
	resource, err := authn.NewResource(&announced)
	if err != nil {
		return nil, err
	}
	pages, err := ui.New(ui.Options{SignIn: g.signIn, Snapshots: g.holder, Decisions: waiting, Audit: g.audit, Endpoint: resource.Address()})
	if err != nil {
		return nil, err
	}
	endpoint, err := httpx.MCPOrigins(append([]string{c.PublicURL}, c.HTTP.AllowedOrigins...)).Handler(g.mcp)
	if err != nil {
		return nil, err
	}

	t := &table{mux: http.NewServeMux(), sessions: g.sessions}
	t.add("GET /{$}", Visitor, http.HandlerFunc(pages.Home))
	t.add("GET /static/{file}", Public, http.HandlerFunc(ui.Static))
	t.add("GET /confirm/{id}", Person, http.HandlerFunc(pages.Confirm))
	t.add("POST /confirm/{id}", Person, httpx.LimitBody(64<<10, 10*time.Second)(crossSite(http.HandlerFunc(pages.Decide))))
	t.add(c.MCP.Path, Proof, endpoint)
	t.add("/", Public, http.HandlerFunc(ui.NotFound))
	resource.Routes(t.all(Public))
	handle, done := t.named(signInRoutes)
	g.signIn.Routes(handle)
	done()
	if err := t.err(); err != nil {
		return nil, err
	}
	g.routes = t.routes

	hosts, err := httpx.AllowHosts(append([]string{public.Host}, c.HTTP.AllowedHosts...))
	if err != nil {
		return nil, err
	}
	inner := httpx.SecurityHeaders(public.Scheme == "https")(hosts(httpx.Routes(t.mux)))
	return httpx.Front(httpx.FrontOptions{Log: g.log, TrustedProxies: c.HTTP.TrustedProxies})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The id that the client sees in X-Request-Id is the one in every log line and in the audit log.
			inner.ServeHTTP(w, r.WithContext(telemetry.WithRequestID(r.Context(), httpx.RequestID(r.Context()))))
		})), nil
}
