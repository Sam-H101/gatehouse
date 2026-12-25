package oauthbrowser

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access"
	adminclients "example.com/gatehouse/internal/admin/clients"
	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/oauthas"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/clients"
	"example.com/gatehouse/test/browser"
)

const (
	resource = browser.Origin + "/mcp"

	desk     = "https://assistant.example.com/client.json" // describes itself, and wants its answers at webBack
	webBack  = "https://app.example.com/callback"
	terminal = "http://127.0.0.1:49152/callback" // what a program on the person's computer listens at
)

var helper = uuid.MustParse("0198c000-0000-7000-8000-0000000000a1")

// world is one installation and the internet around it.
type world struct {
	t    *testing.T
	db   *testdb.DB
	site *browser.Site
	mux  *http.ServeMux
	h    http.Handler // for requests without a browser
	snap *snapshot.Holder

	mu       sync.Mutex
	seen     []exchange
	arrivals []*url.URL // what the browser brought to an assistant
	strays   []string   // requests at hosts that nothing should lead to
}

// exchange is a request at the authorization server and its answer.
type exchange struct {
	method, path string
	status       int
	header       http.Header
}

func env(t *testing.T, name string) string {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not set", name)
		}
		t.Skipf("%s is not set: run scripts/test-env.sh up full", name)
	}
	return s
}

func must[T any](t *testing.T) func(v T, err error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func configure(t *testing.T, provider *url.URL) *config.Config {
	t.Helper()
	ips := must[[]netip.Addr](t)(net.DefaultResolver.LookupNetIP(t.Context(), "ip", provider.Hostname()))
	var networks []string
	for _, ip := range ips {
		networks = append(networks, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String())
	}
	allowed, _ := json.Marshal(networks) // YAML reads JSON
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	file := filepath.Join(t.TempDir(), "gatehouse.yaml")
	text := fmt.Sprintf(`
roles: [gateway]
public_url: %s
http: {listen: "127.0.0.1:0", admin_listen: "127.0.0.1:0"}
database: {url: "postgres://not-used.example.com/gatehouse"}
secrets: {master_keys: "test:%s"}
auth:
  issuers:
    - {name: Example, issuer: %q, client_id: gatehouse, client_secret: gatehouse-test-secret, allow_networks: %s}
  administrators: ["%s group:gatehouse-admins"]
oauth: {dynamic_registration: true}
`, browser.Origin, base64.StdEncoding.EncodeToString(master), provider, allowed, provider)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return must[*config.Config](t)(config.Load(file, nil))
}

// tools are what the policy of these tests is about.
func tools(context.Context, pgx.Tx, *slog.Logger) (out []*catalog.Tool, err error) {
	for _, x := range []struct {
		name, title, scope string
		changes            bool
	}{
		{"whoami", "Say for whom it works", core.ScopeMCP, false},
		{"files_read", "Read a file", core.ScopeFilesRead, false},
		{"files_write", "Write a file", core.ScopeFilesWrite, true},
	} {
		out = append(out, &catalog.Tool{Name: x.name, Title: x.title, Project: core.NoProject, Scopes: []string{x.scope}, Mutates: x.changes})
	}
	return out, nil
}

func newWorld(t *testing.T) *world {
	t.Helper()
	provider := must[*url.URL](t)(url.Parse(env(t, "GATEHOUSE_TEST_IDP")))
	env(t, "GATEHOUSE_TEST_CHROME")
	w := &world{t: t, db: testdb.New(t)}
	cfg, pool := configure(t, provider), w.db.Pool
	log := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, stop := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { stop(); running.Wait() })
	run := func(f func(context.Context) error) {
		running.Go(func() {
			if err := f(ctx); err != nil && ctx.Err() == nil {
				t.Errorf("something ended by itself: %v", err)
			}
		})
	}

	w.exec(`INSERT INTO iam.agents (id, slug, name) VALUES ($1, 'helper', 'Team helper')`, helper)
	w.allow("agent_id", helper)

	// The same parts as in the program, see internal/app.
	box := must[*secrets.Keyring](t)(app.Box(cfg))
	own := must[*keys.Manager](t)(app.OpenKeys(ctx, cfg, pool, box, log))
	run(func(ctx context.Context) error { own.Run(ctx); return nil })
	var err error
	if w.snap, err = snapshot.New(snapshot.Options{
		Pool: pool, ListenURL: w.db.App, Poll: 100 * time.Millisecond, MaxStale: cfg.Database.MaxStale, AccessToken: cfg.OAuth.AccessToken, Providers: []snapshot.Provider{tools}, Log: log,
	}); err != nil {
		t.Fatal(err)
	}
	run(w.snap.Run)
	trail := must[*audit.Writer](t)(audit.Open(ctx, pool, audit.Options{Replica: "test", Lanes: 1, Buffer: 1000, FlushEvery: 10 * time.Millisecond, FlushSize: 100, Log: log}))
	t.Cleanup(func() {
		end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		trail.Close(end)
	})
	limits := ratelimit.NewMemory(time.Now)
	crossSite := httpx.CrossSite(authn.SessionToken, ui.Refuse)
	sessions := must[*authn.Sessions](t)(authn.NewSessions(authn.SessionOptions{Auth: cfg.Auth, Pool: pool, SignInPage: "/", ErrorPage: ui.ErrorPage, Log: log}))
	signIn := must[*authn.SignIn](t)(authn.NewSignIn(authn.SignInOptions{
		Config: cfg, Pool: pool, Sessions: sessions, Secrets: box, Audit: trail, Limits: limits, CrossSite: crossSite, ErrorPage: ui.ErrorPage, Log: log,
	}))
	run(signIn.Run)

	guard := &admin.Guard{Pool: pool, Snapshots: w.snap, Audit: trail, Fresh: cfg.Auth.FreshSignIn, Log: log}
	people := must[*access.Service](t)(access.New(access.Options{Guard: guard, Sessions: sessions, Events: unread{}, TokenMax: cfg.Auth.APITokenMax}))
	service := must[*adminclients.Service](t)(adminclients.New(guard, cfg))
	var pages *ui.UI
	start := func(rw http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return pages.Show(rw, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}
	pages = must[*ui.UI](t)(ui.New(ui.Options{SignIn: signIn, Start: start, Account: people, Menu: clients.Menu}))
	screens := must[*clients.Screens](t)(clients.New(clients.Options{
		UI: pages, Clients: service, People: people, Snapshots: w.snap, Endpoint: resource, BuiltIn: true, Fresh: sessions.RequireFresh,
	}))
	server := must[*oauthas.Server](t)(oauthas.New(oauthas.Options{
		Config: cfg, Pool: pool, Snapshots: w.snap, Keys: own, Limits: limits, Audit: trail, Pages: screens.Pages(), CrossSite: crossSite, Client: w.internet(), Log: log,
	}))

	w.mux = http.NewServeMux()
	public := func(pattern string, h http.Handler) { w.mux.Handle(pattern, h) }
	visitor := func(pattern string, h http.Handler) { w.mux.Handle(pattern, sessions.Middleware(h)) }
	person := func(pattern string, h http.Handler) { w.mux.Handle(pattern, sessions.Middleware(sessions.Require(h))) }
	visitor("GET /{$}", http.HandlerFunc(pages.Home))
	public("GET /static/{file}", http.HandlerFunc(ui.Static))
	public("/", http.HandlerFunc(ui.NotFound))
	signIn.Routes(visitor)
	screens.Routes(person)
	if err := server.Routes(public, public, person); err != nil {
		t.Fatal(err)
	}
	w.h = httpx.Front(httpx.FrontOptions{Log: log})(w.watch(httpx.SecurityHeaders(true)(httpx.Routes(w.mux))))
	w.settle()

	w.site = browser.Serve(t, w.h)
	w.site.Route(provider.Host, provider.Host)
	arrival := httptest.NewUnstartedServer(http.HandlerFunc(w.arrive))
	arrival.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	arrival.StartTLS()
	plain := httptest.NewServer(http.HandlerFunc(w.arrive))
	t.Cleanup(arrival.Close)
	t.Cleanup(plain.Close)
	for _, host := range []string{"app.example.com:443", "other.example.com:443", "evil.example.com:443"} {
		w.site.Route(host, arrival.Listener.Addr().String())
	}
	w.site.Route("127.0.0.1:49152", plain.Listener.Addr().String())
	return w
}

// unread stands for the audit log on the pages about people: no test here opens the explanation of an event.
type unread struct{}

func (unread) Event(context.Context, *core.Principal, uuid.UUID) (*admin.AuditEvent, error) {
	return nil, core.Missing("event")
}

// internet is where the descriptions of clients are.
func (w *world) internet() *http.Client {
	s := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		id := "https://" + r.Host + r.URL.Path
		if id != desk {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"client_id": id, "client_name": "What it calls itself", "redirect_uris": []string{webBack, "https://app.example.com/onward", "http://127.0.0.1/callback"},
			"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none", "application_type": "native",
		})
	}))
	w.t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate()) // it is for *.example.com
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, s.Listener.Addr().String())
		},
	}}
}

// arrive is everything in the internet that a browser can be sent to.
func (w *world) arrive(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/favicon.ico" {
		rw.WriteHeader(http.StatusNoContent)
		return
	}
	u := *r.URL
	u.Host = r.Host
	w.mu.Lock()
	if strings.HasPrefix(r.Host, "evil.") {
		w.strays = append(w.strays, r.Method+" "+u.String())
	} else {
		w.arrivals = append(w.arrivals, &u)
	}
	w.mu.Unlock()
	if r.URL.Path == "/onward" { // some assistants send people on to another of their hosts
		http.Redirect(rw, r, "https://other.example.com/welcome", http.StatusFound)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(rw, `<!doctype html><html lang="en"><head><title>The assistant</title></head><body><h1>Back at the assistant</h1></body></html>`)
}

// watch keeps what the browser asks of the authorization server and the sign-in, and what it gets.
func (w *world) watch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/oauth/") && !strings.HasPrefix(r.URL.Path, "/auth/") {
			next.ServeHTTP(rw, r)
			return
		}
		s := &statusWriter{ResponseWriter: rw}
		next.ServeHTTP(s, r)
		w.mu.Lock()
		defer w.mu.Unlock()
		w.seen = append(w.seen, exchange{r.Method, r.URL.Path, cmp.Or(s.status, http.StatusOK), rw.Header().Clone()})
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(n int)           { s.status = n; s.ResponseWriter.WriteHeader(n) }
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// exchanges are those at a path since the last call of forget.
func (w *world) exchanges(method, path string) (out []exchange) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range w.seen {
		if e.method == method && e.path == path {
			out = append(out, e)
		}
	}
	return out
}

func (w *world) forget() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seen, w.arrivals = nil, nil
}

func (w *world) astray() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.strays)
}

// ---- The database ----

func (w *world) exec(q string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Pool.Exec(context.Background(), q, args...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) count(q string, args ...any) (n int) {
	w.t.Helper()
	if err := w.db.Pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// allow gives somebody every tool. column is user_id or agent_id.
func (w *world) allow(column string, who any) {
	w.t.Helper()
	w.exec(`WITH r AS (INSERT INTO policy.roles (name, grants) VALUES ('r' || replace(gen_random_uuid()::text, '-', ''), $1) RETURNING id)
		INSERT INTO policy.bindings (role_id, `+column+`) SELECT id, $2 FROM r`, `[{"action":"tool:call","resource":"tool/*"}]`, who)
}

// settle waits until the policy has everything that is in the database.
func (w *world) settle() {
	w.t.Helper()
	want := int64(w.count(`SELECT version FROM ops.state`))
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if s, err := w.snap.Get(); err == nil && s.Version >= want {
			return
		}
	}
	w.t.Fatal("the policy does not get the newest version")
}

// approve makes a client with a description usable, as an administrator does.
func (w *world) approve(id, name string) {
	w.t.Helper()
	w.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes) VALUES ($1, 'metadata', $2, $3, $4)`, id, name, helper, append(slices.Clone(core.Scopes), core.ScopeOffline))
	w.settle()
}

// person signs in at the provider and gets the rights of their own that an assistant needs.
func (w *world) person(name string) *browser.Tab {
	w.t.Helper()
	tab := w.site.Tab()
	w.signIn(tab, name)
	w.allow("user_id", w.id(name))
	w.settle()
	return tab
}

func (w *world) signIn(tab *browser.Tab, name string) {
	w.t.Helper()
	tab.SignIn(name)
}

func (w *world) id(name string) (id uuid.UUID) {
	w.t.Helper()
	if err := w.db.Pool.QueryRow(context.Background(), `SELECT id FROM iam.users WHERE display_name = $1`, name).Scan(&id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// ---- The assistant ----

// attempt is an assistant that wants to connect.
type attempt struct {
	w                                 *world
	client, redirect, state, verifier string
}

func (w *world) attempt(client, redirect string) *attempt {
	return &attempt{w: w, client: client, redirect: redirect, state: rand.Text(), verifier: rand.Text() + rand.Text()}
}

// address is what the assistant opens in the browser.
func (a *attempt) address(scopes ...string) string {
	sum := sha256.Sum256([]byte(a.verifier))
	return "/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {a.client}, "redirect_uri": {a.redirect}, "state": {a.state}, "resource": {resource}, "scope": {strings.Join(scopes, " ")},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}.Encode()
}

// answers are what the browser has brought back to this attempt.
func (a *attempt) answers() (out []url.Values) {
	a.w.mu.Lock()
	defer a.w.mu.Unlock()
	for _, u := range a.w.arrivals {
		if q := u.Query(); q.Get("state") == a.state {
			out = append(out, q)
		}
	}
	return out
}

// connected checks that exactly one code came back and that it is worth a token.
func (a *attempt) connected() (refresh string) {
	a.w.t.Helper()
	got := a.answers()
	if len(got) != 1 || got[0].Get("code") == "" || got[0].Has("error") {
		a.w.t.Fatalf("the assistant got %v", got)
	}
	status, answer := a.w.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {got[0].Get("code")}, "redirect_uri": {a.redirect}, "client_id": {a.client}, "code_verifier": {a.verifier}, "resource": {resource},
	})
	if status != http.StatusOK || answer["access_token"] == nil {
		a.w.t.Fatalf("the code is worth nothing: %d %v", status, answer)
	}
	refresh, _ = answer["refresh_token"].(string)
	return refresh
}

func (w *world) token(form url.Values) (int, map[string]any) {
	w.t.Helper()
	r := httptest.NewRequestWithContext(w.t.Context(), http.MethodPost, browser.Origin+"/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, r)
	var answer map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		w.t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return rec.Code, answer
}

// consents is how many programs people let act for them.
func (w *world) consents() int { w.t.Helper(); return w.count(`SELECT count(*) FROM oauth.consents`) }
