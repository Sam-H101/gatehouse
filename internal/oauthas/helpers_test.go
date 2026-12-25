package oauthas

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The tests speak HTTP to the whole thing: a real database, the real snapshot, and the verifier that the MCP endpoint uses.

var (
	alice  = uuid.MustParse("0198c000-0000-7000-8000-00000000000a")
	bob    = uuid.MustParse("0198c000-0000-7000-8000-00000000000b")
	helper = uuid.MustParse("0198c000-0000-7000-8000-0000000000a1")
	robot  = uuid.MustParse("0198c000-0000-7000-8000-0000000000a2")
	other  = uuid.MustParse("0198c000-0000-7000-8000-0000000000a3")
	caller = netip.MustParseAddr("203.0.113.7")
)

// Documents as real clients publish them, with other names. %ID% becomes the address.
var documents = map[string]string{
	"/desktop.json": `{"client_id":"%ID%","client_name":"Desktop","client_uri":"https://app.example.com","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","application_type":"native"}`,
	// The example of the MCP specification: loopback addresses with a port, no application_type.
	"/example.json": `{"client_id":"%ID%","client_name":"Example MCP Client","client_uri":"https://app.example.com","logo_uri":"https://app.example.com/logo.png","redirect_uris":["http://127.0.0.1:3000/callback","http://localhost:3000/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}`,
	// Two that name grant types which we do not have. The second one forbids to be kept.
	"/web.json":    `{"client_id":"%ID%","client_name":"Web","redirect_uris":["https://app.example.com/callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}`,
	"/editor.json": `{"client_id":"%ID%","client_name":"Editor","redirect_uris":["http://127.0.0.1:33418/","https://editor.example.com/redirect"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"],"response_types":["code"],"token_endpoint_auth_method":"none","application_type":"native"}`,
	// Broken ones.
	"/mismatch.json":   `{"client_id":"https://attacker.example.net/client.json","client_name":"x","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","application_type":"native"}`,
	"/secret.json":     `{"client_id":"%ID%","client_name":"x","client_secret":"s3cret","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","application_type":"native"}`,
	"/basic.json":      `{"client_id":"%ID%","client_name":"x","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"client_secret_basic","application_type":"native"}`,
	"/noredirect.json": `{"client_id":"%ID%","client_name":"x","token_endpoint_auth_method":"none"}`,
	"/httpweb.json":    `{"client_id":"%ID%","client_name":"x","redirect_uris":["http://app.example.com/callback"],"token_endpoint_auth_method":"none"}`,
	"/big.json":        `{"client_id":"%ID%","client_name":"` + strings.Repeat("x", 6000) + `","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","application_type":"native"}`,
	"/html.json":       `{"client_id":"%ID%","client_name":"x","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","application_type":"native"}`,
	"/broken.json":     `{"client_id":"%ID%",`,
}

const loopback = "http://127.0.0.1:49152/callback" // fits desktop.json

// env is one gateway, and a host for the documents of clients.
type env struct {
	t        *testing.T
	d        *testdb.DB
	cfg      *config.Config
	as       *Server
	srv      *httptest.Server
	base     string
	resource string
	verifier *authn.Verifier
	holder   *source
	keys     *keyRing
	audit    *recorder
	clock    *fakeClock
	log      *buffer
	metrics  *prometheus.Registry

	docs    *httptest.Server
	fetched atomic.Int64
	answers sync.Map // path: http.HandlerFunc, instead of a document

	mu       sync.Mutex
	sessions map[string]*core.Principal // by cookie
	issued   []string                   // codes, tokens and secrets, none of which may be in a log
}

// setup starts everything. change may bend the options of the server.
func setup(t *testing.T, change ...func(*Options)) *env {
	t.Helper()
	e := &env{
		t: t, d: testdb.New(t), clock: newClock(), log: &buffer{}, keys: newKeyRing(t), audit: &recorder{}, metrics: prometheus.NewRegistry(),
		sessions: map[string]*core.Principal{},
	}
	e.exec(`INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice'), ($2, 'Bob')`, alice, bob)
	e.exec(`INSERT INTO iam.agents (id, slug, name, headless) VALUES ($1, 'helper', 'Helper', false), ($2, 'robot', 'Robot', true), ($3, 'other', 'Other', false)`, helper, robot, other)
	e.allow("user_id", alice, "whoami", "files_read", "files_write", "repo_query", "code_run")
	e.allow("user_id", bob, "whoami", "files_read")
	e.allow("agent_id", helper, "whoami", "files_read", "files_write", "repo_query")
	e.allow("agent_id", robot, "whoami", "files_read", "code_run")
	e.allow("agent_id", other, "whoami", "files_read")

	log := slog.New(slog.NewTextHandler(e.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h, err := snapshot.New(snapshot.Options{
		Pool: e.d.Pool, ListenURL: e.d.App, Poll: 100 * time.Millisecond, MaxStale: 30 * time.Second, AccessToken: 10 * time.Minute,
		Providers: []snapshot.Provider{tools}, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.holder = &source{Holder: h, pool: e.d.Pool}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = h.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })

	e.docs = httptest.NewTLSServer(http.HandlerFunc(e.document))
	t.Cleanup(e.docs.Close)

	mux := http.NewServeMux()
	e.srv = httptest.NewUnstartedServer(httpx.Front(httpx.FrontOptions{Log: log, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})(httpx.SecurityHeaders(true)(mux)))
	e.srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	e.base = "https://" + e.srv.Listener.Addr().String()
	e.cfg = config.Default()
	e.cfg.PublicURL = e.base
	e.resource = e.base + "/mcp"
	limits := ratelimit.NewMemory(e.clock.now)
	client, err := httpx.NewClient(httpx.ClientOptions{
		AllowNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Timeout: 5 * time.Second,
		CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.docs.Certificate().Raw}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	o := Options{
		Config: e.cfg, Pool: e.d.Pool, Snapshots: e.holder, Keys: e.keys, Limits: limits, Audit: e.audit, Pages: pages{}, Client: client,
		CrossSite: httpx.CrossSite(cookieOf, func(w http.ResponseWriter, r *http.Request, err error) {
			pages{}.ShowError(w, r, httpx.Status(core.Public(err).Kind), core.Public(err).Message)
		}), Metrics: e.metrics, Now: e.clock.now, Log: log,
	}
	for _, f := range change {
		f(&o)
	}
	e.cfg = o.Config
	if e.as, err = New(o); err != nil {
		t.Fatal(err)
	}
	all := func(pattern string, h http.Handler) { mux.Handle(pattern, h) }
	if err := e.as.Routes(all, all, func(pattern string, h http.Handler) { mux.Handle(pattern, e.person(h)) }); err != nil {
		t.Fatal(err)
	}
	if e.verifier, err = authn.NewVerifier(authn.VerifierOptions{
		Config: e.cfg, Pool: e.d.Pool, Snapshot: e.holder, Keys: e.keys, Limits: limits, Now: e.clock.now, Log: log,
	}); err != nil {
		t.Fatal(err)
	}
	e.mcp(mux)
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	t.Cleanup(e.noSecretsInLogs)
	e.settle()
	return e
}

// tools are what the policy of the tests is about.
func tools(context.Context, pgx.Tx, *slog.Logger) (out []*catalog.Tool, err error) {
	for name, scope := range map[string]string{
		"whoami": core.ScopeMCP, "files_read": core.ScopeFilesRead, "files_write": core.ScopeFilesWrite, "repo_query": core.ScopeRepoRead, "code_run": core.ScopeCodeRun,
	} {
		out = append(out, &catalog.Tool{Name: name, Project: core.NoProject, Scopes: []string{scope}})
	}
	return out, nil
}

// person lets people with a session through, like authn.Sessions.
func (e *env) person(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		p := e.sessions[cookieOf(r)]
		e.mu.Unlock()
		if p == nil {
			http.Redirect(w, r, "/auth/login?"+url.Values{"return": {r.URL.RequestURI()}}.Encode(), http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
	})
}

func cookieOf(r *http.Request) string {
	c, err := r.Cookie("session")
	if err != nil {
		return ""
	}
	return c.Value
}

// document is the host of the clients' documents.
func (e *env) document(w http.ResponseWriter, r *http.Request) {
	e.fetched.Add(1)
	if h, ok := e.answers.Load(r.URL.Path); ok {
		h.(http.HandlerFunc)(w, r)
		return
	}
	body, ok := documents[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	switch r.URL.Path {
	case "/html.json":
		w.Header().Set("Content-Type", "text/html")
	case "/editor.json":
		w.Header().Set("Cache-Control", "no-store, no-cache, max-age=0")
	}
	_, _ = io.WriteString(w, strings.ReplaceAll(body, "%ID%", "https://"+r.Host+r.URL.Path))
}

// publish puts a document at a path of this test's host.
func (e *env) publish(path, body string) string {
	e.answers.Store(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = io.WriteString(w, strings.ReplaceAll(body, "%ID%", "https://"+r.Host+r.URL.Path))
	}))
	return e.docs.URL + path
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Pool.Exec(context.Background(), q, args...); err != nil {
		e.t.Fatal(err)
	}
}

// owner changes the tables themselves, which the application may not.
func (e *env) owner(q string) {
	e.t.Helper()
	conn, err := pgx.Connect(context.Background(), e.d.Admin)
	if err != nil {
		e.t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), q); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	if err := e.d.Pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// allow gives somebody some tools. column is user_id or agent_id.
func (e *env) allow(column string, who uuid.UUID, names ...string) {
	e.t.Helper()
	var grants []map[string]string
	for _, n := range names {
		grants = append(grants, map[string]string{"action": string(core.ToolCall), "resource": "tool/" + n})
	}
	b, err := json.Marshal(grants)
	if err != nil {
		e.t.Fatal(err)
	}
	e.exec(`WITH r AS (INSERT INTO policy.roles (name, grants) VALUES ('r' || replace(gen_random_uuid()::text, '-', ''), $1) RETURNING id)
		INSERT INTO policy.bindings (role_id, `+column+`) SELECT id, $2 FROM r`, b, who)
}

// settle waits until the snapshot has everything that is in the database.
func (e *env) settle() {
	e.t.Helper()
	want := int64(e.count(`SELECT version FROM ops.state`))
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if s, err := e.holder.Holder.Get(); err == nil && s.Version == want {
			return
		}
	}
	e.t.Fatal("the snapshot does not get the newest version")
}

var everything = append(slices.Clone(core.Scopes), core.ScopeOffline)

// approve makes a client with a document usable, with every scope unless some are named.
func (e *env) approve(path string, scopes ...string) string {
	e.t.Helper()
	id := path
	if strings.HasPrefix(path, "/") {
		id = e.docs.URL + path
	}
	if scopes == nil {
		scopes = everything
	}
	e.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes) VALUES ($1, 'metadata', 'Approved name', $2, $3)`, id, helper, scopes)
	e.settle()
	return id
}

// client is a row that an administrator made.
type client struct {
	id, auth  string
	agent     uuid.UUID
	scopes    []string
	redirects []string
	types     []string
	secret    *string // its hash
	jwks      []byte
	jwksURI   *string
}

func (e *env) register(c client) string {
	e.t.Helper()
	if c.auth == "" {
		c.auth = authNone
	}
	if c.agent == (uuid.UUID{}) {
		c.agent = helper
	}
	if c.scopes == nil {
		c.scopes = everything
	}
	if c.redirects == nil && c.types == nil {
		c.redirects = []string{"http://127.0.0.1/callback", "https://app.example.com/callback"}
	}
	if c.types == nil {
		c.types = []string{grantCode, grantRefresh}
	}
	e.exec(`INSERT INTO oauth.clients (client_id, kind, name, agent_id, scopes, redirect_uris, grant_types, auth_method, secret_hash, jwks, jwks_uri)
		VALUES ($1, 'registered', 'Registered name', $2, $3, coalesce($4, '{}'::text[]), $5, $6, $7, $8, $9)`,
		c.id, c.agent, c.scopes, c.redirects, c.types, c.auth, c.secret, c.jwks, c.jwksURI)
	e.settle()
	return c.id
}

// ---- The person ----

// browser is a person with a session.
type browser struct {
	e      *env
	cookie string
	p      *core.Principal
	c      *http.Client
}

func (e *env) signIn(who uuid.UUID) *browser {
	p := &core.Principal{
		UserID: who, UserName: map[uuid.UUID]string{alice: "Alice", bob: "Bob"}[who], CredentialID: uuid.New(), Credential: core.Session,
		SignedInAt: e.clock.now(), SourceIP: caller,
	}
	b := &browser{e: e, cookie: rand.Text(), p: p, c: e.plainClient()}
	e.mu.Lock()
	e.sessions[b.cookie] = p
	e.mu.Unlock()
	return b
}

// plainClient follows no redirect.
func (e *env) plainClient() *http.Client {
	return &http.Client{Transport: e.srv.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// reply is what a browser got: a page, or a redirect.
type reply struct {
	status  int
	header  http.Header
	to      *url.URL
	client  url.Values // the query for the client; nil when the person was not sent to one
	body    string
	consent *Consent
	blocked *Blocked
	message string
}

func (b *browser) send(method, address string, form url.Values) reply {
	b.e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequest(method, address, body)
	if err != nil {
		b.e.t.Fatal(err)
	}
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Referer", b.e.base+authorizePath+"?from=here")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: "session", Value: b.cookie})
	}
	resp, err := b.c.Do(r)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	if err != nil {
		b.e.t.Fatal(err)
	}
	out := reply{status: resp.StatusCode, header: resp.Header, body: string(text)}
	l := resp.Header.Get("Location")
	if on, ok := strings.CutPrefix(resp.Header.Get("Refresh"), "0; url="); ok && l == "" { // the page after the form
		if l = on; method != http.MethodPost || !strings.Contains(out.body, `"Return"`) {
			b.e.t.Errorf("%s leads on with %s", method, out.body)
		}
	}
	if l != "" {
		if out.to, err = url.Parse(l); err != nil {
			b.e.t.Fatal(err)
		}
		if out.to.IsAbs() {
			out.client = out.to.Query()
			if out.to.Fragment != "" { // the answer to a response_type that uses one, which is always an error
				if out.client, err = url.ParseQuery(out.to.EscapedFragment()); err != nil {
					b.e.t.Fatal(err)
				}
			}
			b.e.secret(out.client.Get("code"))
		}
		return out
	}
	var page struct {
		Consent *Consent
		Blocked *Blocked
		Message string
	}
	if len(text) > 0 && jsonv1.Unmarshal(text, &page) == nil {
		out.consent, out.blocked, out.message = page.Consent, page.Blocked, page.Message
	}
	return out
}

func (b *browser) open(q url.Values) reply {
	b.e.t.Helper()
	return b.send(http.MethodGet, b.e.base+authorizePath+"?"+q.Encode(), nil)
}

func (b *browser) form(c *Consent, decision string) url.Values {
	b.e.secret(c.Transaction)
	return url.Values{TransactionField: {c.Transaction}, DecisionField: {decision}, httpx.FormTokenField: {httpx.FormToken(b.cookie)}}
}

func (b *browser) decide(c *Consent, decision string) reply {
	b.e.t.Helper()
	return b.send(http.MethodPost, b.e.base+c.Action, b.form(c, decision))
}

// allow opens the address and agrees, if it is asked.
func (b *browser) allow(q url.Values) reply {
	b.e.t.Helper()
	r := b.open(q)
	if r.consent != nil {
		return b.decide(r.consent, Allow)
	}
	return r
}

// pages is a plain implementation of Pages: JSON.
type pages struct{}

func (pages) show(w http.ResponseWriter, status int, what string, v any) {
	b, err := jsonv1.Marshal(map[string]any{what: v})
	if err != nil {
		panic(err)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (p pages) ShowConsent(w http.ResponseWriter, _ *http.Request, c Consent) {
	p.show(w, http.StatusOK, "Consent", c)
}

func (p pages) ShowReturn(w http.ResponseWriter, _ *http.Request, b Return) {
	p.show(w, http.StatusOK, "Return", b)
}

func (p pages) ShowBlocked(w http.ResponseWriter, _ *http.Request, b Blocked) {
	p.show(w, http.StatusForbidden, "Blocked", b)
}

func (p pages) ShowError(w http.ResponseWriter, _ *http.Request, status int, message string) {
	p.show(w, status, "Message", message)
}

// ---- The client ----

func challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func newVerifier() string { return rand.Text() + rand.Text() }

// with returns a copy of a form with other values. An empty one takes the field out.
func with(v url.Values, change ...string) url.Values {
	c := maps.Clone(v)
	for i := 0; i < len(change); i += 2 {
		if change[i+1] == "" {
			c.Del(change[i])
		} else {
			c.Set(change[i], change[i+1])
		}
	}
	return c
}

func (e *env) query(client, redirect, verifier string, change ...string) url.Values {
	return with(url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"state-1234567890"},
		"scope": {"mcp files:read offline_access"}, "resource": {e.resource}, "code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"},
	}, change...)
}

func (e *env) codeForm(client, redirect, verifier, code string, change ...string) url.Values {
	return with(url.Values{
		"grant_type": {grantCode}, "client_id": {client}, "redirect_uri": {redirect}, "code": {code}, "code_verifier": {verifier}, "resource": {e.resource},
	}, change...)
}

func refreshForm(client, token string, change ...string) url.Values {
	return with(url.Values{"grant_type": {grantRefresh}, "client_id": {client}, "refresh_token": {token}}, change...)
}

type tokens struct {
	Access      string `json:"access_token"`
	Refresh     string `json:"refresh_token"`
	Type        string `json:"token_type"`
	Scope       string `json:"scope"`
	Expires     int    `json:"expires_in"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
	status      int
	header      http.Header
}

func (e *env) post(path string, form url.Values, header ...string) tokens {
	e.t.Helper()
	r, err := http.NewRequest(http.MethodPost, e.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		e.t.Error(err)
		return tokens{}
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	resp, err := e.srv.Client().Do(r)
	if err != nil {
		e.t.Error(err)
		return tokens{}
	}
	defer resp.Body.Close()
	out := tokens{status: resp.StatusCode, header: resp.Header}
	if b, err := io.ReadAll(resp.Body); err != nil || len(b) > 0 && json.Unmarshal(b, &out) != nil {
		e.t.Errorf("the answer of %s is no JSON: %v %.200q", path, err, b)
	}
	e.secret(out.Access, out.Refresh, form.Get("code_verifier"), form.Get("client_secret"), form.Get("client_assertion"))
	return out
}

func (e *env) token(form url.Values, header ...string) tokens {
	e.t.Helper()
	return e.post(tokenPath, form, header...)
}

// login is the whole way of a client for a person: consent, code, tokens.
func (e *env) login(b *browser, client, redirect string, change ...string) (code, verifier string, t tokens) {
	e.t.Helper()
	verifier = newVerifier()
	r := b.allow(e.query(client, redirect, verifier, change...))
	if r.client.Get("code") == "" {
		e.t.Fatalf("no code: %d %v %s", r.status, r.to, r.body)
	}
	code = r.client.Get("code")
	if t = e.token(e.codeForm(client, redirect, verifier, code)); t.status != http.StatusOK || t.Access == "" {
		e.t.Fatalf("no token: %+v", t)
	}
	return code, verifier, t
}

// who is what the MCP endpoint makes of an access token: nil when it refuses it.
func (e *env) who(access string) *core.Principal {
	e.t.Helper()
	e.settle()
	p, err := e.verifier.Authenticate(context.Background(), access, caller)
	if err != nil && !core.Is(err, core.Unauthenticated) {
		e.t.Fatal(err)
	}
	return p
}

func (e *env) secret(all ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range all {
		if s != "" {
			e.issued = append(e.issued, s)
		}
	}
}

// noSecretsInLogs runs after every test: whatever was sent and issued in it is in no log line and no audit event.
func (e *env) noSecretsInLogs() {
	events, err := jsonv1.Marshal(e.audit.all())
	if err != nil {
		e.t.Fatal(err)
	}
	log := e.log.String()
	for _, s := range e.issued {
		for part := range strings.SplitSeq(s, ".") {
			if len(part) >= 16 && (strings.Contains(log, part) || strings.Contains(string(events), part)) {
				e.t.Errorf("a code, token or secret is in the log or the audit log: %.20s...", part)
			}
		}
	}
}

// ---- Fakes ----

// source answers from the real snapshot, and about grants from the database, so that a test sees a revocation at once. How replicas learn of
// it is tested in internal/snapshot.
type source struct {
	*snapshot.Holder
	pool *pgxpool.Pool
	down atomic.Bool
}

func (s *source) Get() (*snapshot.Snapshot, error) {
	if s.down.Load() {
		return nil, &core.Error{Kind: core.Unavailable, Message: "permissions cannot be checked at the moment", RetryAfter: time.Second}
	}
	return s.Holder.Get()
}

func (s *source) GrantRevoked(id string) bool {
	var revoked bool
	err := s.pool.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM oauth.grants WHERE id = $1`, id).Scan(&revoked)
	return err != nil || revoked
}

type fakeClock struct{ at atomic.Int64 }

func newClock() *fakeClock {
	c := &fakeClock{}
	c.at.Store(time.Now().Truncate(time.Second).UnixNano())
	return c
}
func (c *fakeClock) now() time.Time      { return time.Unix(0, c.at.Load()) }
func (c *fakeClock) add(d time.Duration) { c.at.Add(int64(d)) }

// keyRing holds keys in memory, so that a test can rotate them.
type keyRing struct {
	mu      sync.Mutex
	active  string
	signing map[string]*ecdsa.PrivateKey
	secrets []keys.Secret
	fail    error
}

func newECKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newKeyRing(t testing.TB) *keyRing {
	return &keyRing{active: "k1", signing: map[string]*ecdsa.PrivateKey{"k1": newECKey(t)}, secrets: []keys.Secret{newSecretKey("h1")}}
}

func newSecretKey(id string) keys.Secret {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return keys.Secret{ID: id, Key: b}
}

func (k *keyRing) change(f func()) { k.mu.Lock(); defer k.mu.Unlock(); f() }

func (k *keyRing) Signer(p keys.Purpose) (string, crypto.Signer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fail != nil || p != keys.OAuthSigning {
		return "", nil, errors.Join(k.fail, errors.New("no key"))
	}
	return k.active, k.signing[k.active], nil
}

func (k *keyRing) Verifiers(p keys.Purpose) map[string]crypto.PublicKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := map[string]crypto.PublicKey{}
	if k.fail == nil && p == keys.OAuthSigning {
		for id, key := range k.signing {
			out[id] = key.Public()
		}
	}
	return out
}

func (k *keyRing) Secrets(p keys.Purpose) ([]keys.Secret, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p != keys.OAuthHMAC {
		return nil, errors.New("another purpose")
	}
	return slices.Clone(k.secrets), k.fail
}

type recorder struct {
	mu     sync.Mutex
	events []audit.Event
	fail   error
}

func (r *recorder) Log(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail == nil {
		r.events = append(r.events, e)
	}
	return r.fail
}
func (r *recorder) LogSync(ctx context.Context, e audit.Event) error { return r.Log(ctx, e) }

func (r *recorder) setFail(err error) { r.mu.Lock(); defer r.mu.Unlock(); r.fail = err }

func (r *recorder) all() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func (r *recorder) of(action string) (out []audit.Event) {
	for _, e := range r.all() {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func (e *env) detailOf(ev audit.Event) (d detail) {
	e.t.Helper()
	if err := json.Unmarshal(ev.Detail, &d); err != nil {
		e.t.Fatal(err)
	}
	return d
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }

func (b *buffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// counted reads how many answers there were.
func (e *env) counted(endpoint, outcome string) float64 {
	return testutil.ToFloat64(e.as.figures.answers.WithLabelValues(endpoint, outcome))
}

func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func counterValue(c prometheus.Counter) float64 { return testutil.ToFloat64(c) }
