package authn

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/testutil/testdb"
)

func secret(s string) config.Secret {
	var out config.Secret
	_ = out.UnmarshalText([]byte(s))
	return out
}

// gateway is sign-in and sessions behind a real HTTPS server.
type gateway struct {
	t        *testing.T
	db       *testdb.DB
	cfg      *config.Config
	signIn   *SignIn
	sessions *Sessions
	audit    *fakeAudit
	limits   *fakeLimiter
	box      *fakeBox
	clock    *clock
	log      *logged // of the sign-in
	base     string
	addr     string // where the server really listens
}

var requestID = uuid.MustParse("0193b3a0-0000-7000-8000-0000000000ff")

func plainClient([]netip.Prefix, bool) (*http.Client, error) {
	return &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}, nil
}

func newGateway(t *testing.T, base string, issuers []config.Issuer, keys NewKeySource, change func(*config.Config)) *gateway {
	t.Helper()
	g := &gateway{t: t, db: testdb.New(t), cfg: config.Default(), audit: &fakeAudit{}, limits: &fakeLimiter{}, box: &fakeBox{}, clock: newClock(time.Now()), log: &logged{}, base: base}
	g.cfg.PublicURL = base
	g.cfg.Auth.Issuers = issuers
	g.cfg.Limits.SignInsPerMinute = 1000
	if change != nil {
		change(g.cfg)
	}
	source := func(*http.Request) netip.Addr { return caller }
	client := NewClient(plainClient)
	if keys == nil { // then everything as in production
		client = nil
	}
	var err error
	g.sessions, err = NewSessions(SessionOptions{Auth: g.cfg.Auth, Pool: g.db.Pool, SourceIP: source, SignInPage: "/signin", Now: g.clock.now, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	g.signIn, err = NewSignIn(SignInOptions{
		Config: g.cfg, Pool: g.db.Pool, Sessions: g.sessions, Secrets: g.box, Audit: g.audit, Limits: g.limits,
		Client: client, Keys: keys, RequestID: func(context.Context) uuid.UUID { return requestID },
		SourceIP: source, Now: g.clock.now, Log: slog.New(slog.NewTextHandler(g.log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range g.signIn.providers {
		p.pace = pace{5 * time.Millisecond, 20 * time.Millisecond, time.Hour}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = g.signIn.Run(ctx) }()

	mux := http.NewServeMux()
	g.signIn.Routes(mux.Handle)
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		p := core.PrincipalFrom(r.Context())
		if p == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "%s", p.UserName)
	})
	mux.HandleFunc("GET /target", func(w http.ResponseWriter, r *http.Request) {
		if u := g.signIn.SignOutTarget(r.Context()); u != nil {
			io.WriteString(w, u.String())
			return
		}
		io.WriteString(w, "none")
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "home") })
	srv := httptest.NewTLSServer(g.sessions.Middleware(mux))
	g.addr = srv.Listener.Addr().String()
	t.Cleanup(func() { srv.Close(); cancel(); <-done })
	return g
}

// from makes every issuer use this key source.
func from(k KeySource) NewKeySource {
	return func(*http.Client, string) (KeySource, error) { return k, nil }
}

// fakeGateway uses one fake provider that is ready.
func fakeGateway(t *testing.T, change func(*config.Config)) (*gateway, *fakeOP) {
	t.Helper()
	op := newFakeOP(t)
	g := newGateway(t, "https://gatehouse.example.com", []config.Issuer{op.config()}, from(op.keys), change)
	op.now = g.clock.now
	g.waitReady()
	return g, op
}

func (f *fakeOP) config() config.Issuer {
	return config.Issuer{Name: "Example", URL: f.URL, ClientID: "gatehouse", ClientSecret: secret("test-secret")}
}

func (g *gateway) waitReady() {
	g.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		ready := true
		for _, c := range g.signIn.Choices("/") {
			ready = ready && c.Ready
		}
		if ready {
			return
		}
		if time.Now().After(deadline) {
			g.t.Fatal("the provider did not become ready")
		}
	}
}

// browser follows redirects and keeps cookies, as a real one does.
type browser struct {
	*http.Client
	g *gateway
}

func (g *gateway) browser() *browser {
	jar, _ := cookiejar.New(nil)
	host := strings.TrimPrefix(g.base, "https://")
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == host {
				addr = g.addr
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	g.t.Cleanup(tr.CloseIdleConnections)
	return &browser{&http.Client{Jar: jar, Transport: tr, Timeout: 20 * time.Second}, g}
}

// form is a form of one of our pages, with its token.
func (b *browser) form() url.Values {
	return url.Values{httpx.FormTokenField: {httpx.FormToken(b.cookie(SessionCookie))}}
}

type page struct {
	status int
	body   string
	url    *url.URL
	header http.Header
}

func (b *browser) read(resp *http.Response, err error) page {
	b.g.t.Helper()
	if err != nil {
		b.g.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return page{resp.StatusCode, string(body), resp.Request.URL, resp.Header}
}

func (b *browser) get(u string) page {
	b.g.t.Helper()
	return b.read(b.Get(b.abs(u)))
}

func (b *browser) post(u string, form url.Values) page {
	b.g.t.Helper()
	return b.read(b.PostForm(b.abs(u), form))
}

func (b *browser) abs(u string) string {
	if strings.HasPrefix(u, "/") {
		return b.g.base + u
	}
	return u
}

// stopAt makes the browser stop before it follows a redirect to this path of ours, and returns that address.
func (b *browser) stopAt(path string, f func()) *url.URL {
	b.g.t.Helper()
	var stopped *url.URL
	b.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Path == path && strings.HasPrefix(b.g.base, req.URL.Scheme+"://"+req.URL.Host) {
			stopped = req.URL
			return http.ErrUseLastResponse
		}
		return nil
	}
	defer func() { b.CheckRedirect = nil }()
	f()
	if stopped == nil {
		b.g.t.Fatalf("never came to %s", path)
	}
	return stopped
}

func (b *browser) cookie(name string) string {
	u, _ := url.Parse(b.g.base)
	for _, c := range b.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) whoami() string {
	b.g.t.Helper()
	if p := b.get("/whoami"); p.status == http.StatusOK {
		return p.body
	}
	return ""
}

var (
	formTag   = regexp.MustCompile(`(?s)<form[^>]*>`)
	actionTag = regexp.MustCompile(`action="([^"]*)"`)
)

// submit fills in the only form of a page.
func (b *browser) submit(p page, fields url.Values) page {
	b.g.t.Helper()
	form := formTag.FindString(p.body)
	if form == "" {
		b.g.t.Fatalf("no form on %s (%d): %.300s", p.url, p.status, p.body)
	}
	to := p.url
	if m := actionTag.FindStringSubmatch(form); m != nil {
		u, err := p.url.Parse(html.UnescapeString(m[1]))
		if err != nil {
			b.g.t.Fatal(err)
		}
		to = u
	}
	return b.post(to.String(), fields)
}

func (g *gateway) one(query string, args ...any) (out string) {
	g.t.Helper()
	if err := g.db.Pool.QueryRow(context.Background(), query, args...).Scan(&out); err != nil {
		g.t.Fatalf("%s: %v", query, err)
	}
	return out
}

func (g *gateway) exec(query string, args ...any) {
	g.t.Helper()
	if _, err := g.db.Pool.Exec(context.Background(), query, args...); err != nil {
		g.t.Fatalf("%s: %v", query, err)
	}
}

func (g *gateway) version() string { g.t.Helper(); return g.one(`SELECT version::text FROM ops.state`) }

// groupsOf returns the names of a person's groups.
func (g *gateway) groupsOf(subject string) string {
	g.t.Helper()
	return g.one(`SELECT coalesce(string_agg(g.name, ',' ORDER BY g.name), '') FROM iam.identities i
		JOIN iam.memberships m ON m.user_id = i.user_id JOIN iam.groups g ON g.id = m.group_id WHERE i.subject = $1`, subject)
}

// rolesOf returns the roles that a person has, directly or through a group.
func (g *gateway) rolesOf(subject string) string {
	g.t.Helper()
	return g.one(`SELECT coalesce(string_agg(DISTINCT r.name, ',' ORDER BY r.name), '') FROM iam.identities i
		JOIN policy.bindings b ON b.user_id = i.user_id
			OR b.group_id IN (SELECT group_id FROM iam.memberships m WHERE m.user_id = i.user_id)
		JOIN policy.roles r ON r.id = b.role_id WHERE i.subject = $1`, subject)
}

func (g *gateway) userID(subject string) uuid.UUID {
	g.t.Helper()
	return uuid.MustParse(g.one(`SELECT user_id::text FROM iam.identities WHERE subject = $1`, subject))
}
