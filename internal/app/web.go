package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access"
	adminclients "example.com/gatehouse/internal/admin/clients"
	adminops "example.com/gatehouse/internal/admin/ops"
	"example.com/gatehouse/internal/api"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/oauthas"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/ui"
	accessui "example.com/gatehouse/internal/ui/access"
	clientsui "example.com/gatehouse/internal/ui/clients"
	opsui "example.com/gatehouse/internal/ui/ops"
)

// web is what the public address needs besides the parts of the gateway.
type web struct {
	c         *config.Config
	reg       prometheus.Registerer
	waiting   *approvals.DB
	crossSite func(http.Handler) http.Handler
	invoker   invoke.Invoker
}

// services are the administration, for the pages and for the REST API.
type services struct {
	guard   *admin.Guard
	access  *access.Service
	ops     *adminops.Service
	clients *adminclients.Service
}

func (g *gateway) services(w web) (s services, err error) {
	c := w.c
	s.guard = &admin.Guard{Pool: g.pool, Snapshots: g.holder, Audit: g.audit, Fresh: c.Auth.FreshSignIn, CatchUp: g.holder.CatchUp, Log: g.log}
	if s.ops, err = adminops.New(adminops.Options{
		Guard: s.guard, Config: c, Approvals: w.waiting, Keys: g.keys, Stream: g.streamer, Peers: g.peerStates, Doubt: g.history.Doubt,
	}); err != nil {
		return s, err
	}
	if s.access, err = access.New(access.Options{Guard: s.guard, Sessions: g.sessions, Events: s.ops, TokenMax: c.Auth.APITokenMax}); err != nil {
		return s, err
	}
	s.clients, err = adminclients.New(s.guard, c)
	return s, err
}

func (g *gateway) peerStates() []adminops.Peer {
	var out []adminops.Peer
	for _, p := range g.peers {
		if state, known := p.state(); known {
			out = append(out, state)
		}
	}
	return out
}

// signInRoutes are the addresses of authn.SignIn.
var signInRoutes = map[string]Access{
	"GET /auth/login":        Visitor,
	"GET /auth/callback":     Visitor, // proves itself with the cookie and the state of the sign-in that it ends
	"POST /auth/logout":      Visitor, // without a session there is nothing to end
	"POST /auth/backchannel": Proof,   // signed by the provider
}

// handler puts the public address together.
func (g *gateway) handler(w web) (http.Handler, error) {
	c := w.c
	public, err := url.Parse(c.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("public_url: %w", err)
	}
	resource, err := authn.NewResource(c)
	if err != nil {
		return nil, err
	}
	endpoint, err := httpx.MCPOrigins(append([]string{c.PublicURL}, c.HTTP.AllowedOrigins...)).Handler(g.mcp)
	if err != nil {
		return nil, err
	}
	s, err := g.services(w)
	if err != nil {
		return nil, err
	}
	g.figures = s.ops

	running := &authn.AtOnce{} // of the pages and of the REST API together
	rate, atOnce := authn.LimitRequests(g.limits, c.Limits, nil, ui.Refuse), running.Pages(ui.Refuse)
	t := &table{mux: http.NewServeMux(), sessions: g.sessions, settle: g.settled, limit: func(h http.Handler) http.Handler { return rate(atOnce(h)) }}
	t.add(c.MCP.Path, Proof, endpoint)
	resource.Routes(t.all(Public))
	handle, done := t.named(signInRoutes)
	g.signIn.Routes(handle)
	done()
	offered := api.Services{
		People: s.access, Policy: s.access, Explainer: s.access, Tokens: s.access, Account: s.access, AuditLog: s.ops, Decisions: s.ops, System: s.ops,
		Clients: s.clients,
	}
	if err := g.pages(t, w, s, &offered, resource.Address()); err != nil {
		return nil, err
	}
	rest, err := api.New(api.Options{
		Services: offered,
		Authenticate: func(h http.Handler) http.Handler {
			return g.sessions.SessionOrToken(g.verifier)(g.settled(authn.LimitRequests(g.limits, c.Limits, nil, nil)(h)))
		},
		AtOnce: running,
	})
	if err != nil {
		return nil, err
	}
	rest.Routes(t.all(Caller))
	if err := t.err(); err != nil {
		return nil, err
	}
	g.routes = t.routes

	hosts, err := httpx.AllowHosts(append([]string{public.Host}, c.HTTP.AllowedHosts...))
	if err != nil {
		return nil, err
	}
	inner := httpx.SecurityHeaders(public.Scheme == "https")(hosts(httpx.Routes(t.mux)))
	return httpx.Front(httpx.FrontOptions{Log: g.log, TrustedProxies: c.HTTP.TrustedProxies, Answered: answers(w.reg, c.MCP.Path)})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The id that the client sees in X-Request-Id is the one in every log line and in the audit log.
			inner.ServeHTTP(w, r.WithContext(telemetry.WithRequestID(r.Context(), httpx.RequestID(r.Context()))))
		})), nil
}

// pages adds the web interface, and the authorization server with it, which shows its pages in the same frame. The families add their services to
// offered.
func (g *gateway) pages(t *table, w web, s services, offered *api.Services, endpoint string) error {
	c := w.c
	menu := slices.Concat(opsui.Menu, accessui.Menu, clientsui.Menu)
	for _, f := range g.families {
		menu = append(menu, f.menu...)
	}
	pages, err := ui.New(ui.Options{
		SignIn: g.signIn, Account: s.access, Menu: menu,
		// The start page belongs to screens that need the pages first.
		Start: func(w http.ResponseWriter, r *http.Request, p *core.Principal) error { return g.screens.Start(w, r, p) },
	})
	if err != nil {
		return err
	}
	if g.screens, err = opsui.New(opsui.Options{
		UI: pages, Audit: s.ops, Decisions: s.ops, System: s.ops, Account: s.access, Endpoint: endpoint, Consents: s.clients, OAuth: c.OAuth.Enabled,
		TokenMax: c.Auth.APITokenMax, People: s.access, Fresh: g.sessions.RequireFresh, Log: g.log,
	}); err != nil {
		return err
	}
	rights, err := accessui.New(accessui.Options{
		UI: pages, People: s.access, Policy: s.access, Explainer: s.access, Tokens: s.access, Tools: s.ops, Consents: s.clients, Events: s.ops,
		TokenMax: c.Auth.APITokenMax, Fresh: g.sessions.RequireFresh,
	})
	if err != nil {
		return err
	}
	var issuers []string
	for _, x := range c.Auth.External {
		issuers = append(issuers, x.Issuer)
	}
	programs, err := clientsui.New(clientsui.Options{
		UI: pages, Clients: s.clients, People: s.access, Snapshots: g.holder, Endpoint: endpoint, Issuers: issuers, BuiltIn: c.OAuth.Enabled,
		Fresh: g.sessions.RequireFresh,
	})
	if err != nil {
		return err
	}
	t.add("GET /{$}", Visitor, http.HandlerFunc(pages.Home))
	t.add("GET /static/{file}", Public, http.HandlerFunc(ui.Static))
	t.add("/", Public, http.HandlerFunc(ui.NotFound))
	g.screens.Routes(t.all(Person))
	rights.Routes(t.all(Person))
	programs.Routes(t.all(Person))
	if err := serveFamilies(g.families, &serving{
		guard: s.guard, invoker: w.invoker, others: s, rest: offered, pages: pages, fresh: g.sessions.RequireFresh, handle: t.all(Person),
		public: t.all(Public), arrival: t.arrival,
	}); err != nil {
		return err
	}

	if !c.OAuth.Enabled {
		return nil
	}
	if g.grants, err = oauthas.New(oauthas.Options{
		Config: c, Pool: g.pool, Snapshots: g.holder, Keys: g.keys, Limits: g.limits, Audit: g.audit, Pages: programs.Pages(), CrossSite: w.crossSite,
		Metrics: w.reg, Log: g.log,
	}); err != nil {
		return err
	}
	return g.grants.Routes(t.all(Public), t.all(Proof), t.all(Person))
}

// settled holds up the first request of somebody whom the policy of this replica does not know yet, for as long as that takes. They have signed in for
// the first time a moment ago, perhaps at another replica, and would be told that they have no rights.
func (g *gateway) settled(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := core.PrincipalFrom(r.Context()); p != nil && p.HasUser() {
			if snap, err := g.holder.Get(); err == nil && snap.Users[p.UserID].ID != p.UserID {
				ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
				if err := g.holder.CatchUp(ctx); err != nil {
					g.log.WarnContext(ctx, "the policy of this replica does not know somebody who has signed in", "user", p.UserID, "error", err)
				}
				cancel()
			}
		}
		next.ServeHTTP(w, r)
	})
}
