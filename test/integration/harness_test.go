// Package integration runs whole gateways, as the program starts them, against PostgreSQL, Valkey and an OIDC provider, and proves what no
// single package can: that the parts together keep the promises of the documentation. Start the services with scripts/test-env.sh up full.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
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

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

const (
	host     = "gatehouse.localhost:8443" // what the provider has registered; the clients here know where it leads
	base     = "https://" + host
	endpoint = base + "/mcp"
)

// installation is a database with its keys and certificates. Any number of gateways can serve it.
type installation struct {
	t      *testing.T
	db     *testdb.DB
	file   string // configuration
	roots  *x509.CertPool
	change func(*config.Config)
	parts  *parts    // see installWithParts
	stream io.Writer // gets what audit.stream sends to stdout; nil: the output of the test
}

func service(t *testing.T, name string) string {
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

// install makes an installation. extra is more YAML for the configuration.
func install(t *testing.T, extra string) *installation {
	t.Helper()
	in := &installation{t: t, db: testdb.New(t), roots: x509.NewCertPool()}
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{ServerNames: []string{"gatehouse.localhost"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "server", "ca.crt"))
	if err != nil || !in.roots.AppendCertsFromPEM(ca) {
		t.Fatal("no authority", err)
	}
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	idp := service(t, "GATEHOUSE_TEST_IDP")
	list, _ := json.Marshal(networks(t, idp)) // YAML reads JSON
	text := fmt.Sprintf(`
roles: [gateway]
public_url: %s
shutdown_delay: 0s
http: {listen: "127.0.0.1:0", admin_listen: "127.0.0.1:0", tls_cert: %s/server/tls.crt, tls_key: %s/server/tls.key}
database: {url: %q, max_conns: 12}
valkey: {addresses: [%q]}
secrets: {master_keys: "test:%s"}
auth:
  issuers:
    - {name: Example, issuer: %q, client_id: gatehouse, client_secret: gatehouse-test-secret, allow_networks: %s}
  administrators: ["%s group:gatehouse-admins"]
limits: {calls_per_minute: 100000, concurrent: 200, sign_ins_per_minute: 100000, failures_per_minute: 100000,
  requests_per_minute: 1000000}
%s`, base, dir, dir, in.db.App, service(t, "GATEHOUSE_TEST_VALKEY"), base64.StdEncoding.EncodeToString(master), idp, list, idp, extra)
	in.file = filepath.Join(dir, "gatehouse.yaml")
	if err := os.WriteFile(in.file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	in.exec(`CREATE TABLE public.ledger (call uuid NOT NULL, item text NOT NULL)`)
	in.exec(`GRANT INSERT, SELECT ON public.ledger TO gatehouse_app`)
	return in
}

// networks are the addresses of a test service, like allow_networks in the configuration.
func networks(t *testing.T, address string) []netip.Prefix {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", u.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, ip := range ips {
		out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
	}
	return out
}

// exec changes something as the owner of the database, past every rule of the application.
func (in *installation) exec(q string, args ...any) {
	in.t.Helper()
	in.admin(func(c *pgx.Conn) error { _, err := c.Exec(in.t.Context(), q, args...); return err })
}

func (in *installation) admin(f func(*pgx.Conn) error) {
	in.t.Helper()
	c, err := pgx.Connect(in.t.Context(), in.db.Admin)
	if err != nil {
		in.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if err := f(c); err != nil {
		in.t.Fatal(err)
	}
}

func one[T any](in *installation, q string, args ...any) T {
	in.t.Helper()
	var v T
	if err := in.db.Pool.QueryRow(in.t.Context(), q, args...).Scan(&v); err != nil {
		in.t.Fatalf("%s: %v", q, err)
	}
	return v
}

// eventually waits for something that happens beside the test.
func eventually(t *testing.T, what string, within time.Duration, f func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !f() {
		if time.Since(start) > within {
			t.Fatalf("%s: not within %s", what, within)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// role makes a global role with these grants.
func (in *installation) role(name, grants string) {
	in.t.Helper()
	in.exec(`INSERT INTO policy.roles (name, grants) VALUES ($1, $2)`, name, grants)
}

// everything is what a token can be used for, apart from the administration.
var everything = []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite, core.ScopeRepoRead, core.ScopeAPICall, core.ScopeCodeRun, core.ScopeCodeRead}

// token makes an agent, when there is none with that name, and an API token, which has the scope mcp unless the request says something else.
func (in *installation) token(r app.TokenRequest) *app.CreatedToken {
	in.t.Helper()
	r.CreateAgent, r.Name = true, "test"
	if r.Scopes == nil {
		r.Scopes = []string{"mcp"}
	}
	if r.Life == 0 {
		r.Life = time.Hour
	}
	tok, err := app.CreateToken(in.t.Context(), in.db.Pool, r, 24*time.Hour, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		in.t.Fatal(err)
	}
	return tok
}

// replica is a running gateway.
type replica struct {
	in     *installation
	app    *app.App
	addr   string // public listener
	admin  string
	stop   context.CancelFunc
	ended  chan struct{}
	err    error
	http   *http.Client
	client *http.Client // follows no redirect
	log    *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// start runs a gateway in this process.
func (in *installation) start(name string) *replica {
	in.t.Helper()
	cfg, err := config.Load(in.file, nil)
	if err != nil {
		in.t.Fatal(err)
	}
	if in.change != nil {
		in.change(cfg)
	}
	r := &replica{in: in, ended: make(chan struct{}), log: &syncBuffer{}}
	log, err := telemetry.NewLogger(r.log, telemetry.LogOptions{Level: "debug", Replica: name})
	if err != nil {
		in.t.Fatal(err)
	}
	o := options(cfg, log, name)
	if in.stream != nil {
		o.Stdout = in.stream
	}
	if r.app, err = app.New(in.t.Context(), o); err != nil {
		in.t.Fatal(err, "\n", r.log)
	}
	r.addr, r.admin = r.app.Addr().String(), r.app.AdminAddr().String()
	ctx, stop := context.WithCancel(context.Background())
	r.stop = stop
	go func() { defer close(r.ended); r.err = r.app.Run(ctx) }()
	r.http = in.httpClient(func() string { return r.addr })
	r.client = &http.Client{Transport: r.http.Transport, Timeout: r.http.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	in.t.Cleanup(func() {
		r.http.CloseIdleConnections()
		r.end()
		if in.t.Failed() {
			in.t.Logf("log of %s:\n%s", name, tail(r.log.String(), 25))
		}
	})
	return r
}

// end stops the gateway in order and expects that nothing went wrong.
func (r *replica) end() {
	r.in.t.Helper()
	r.stop()
	select {
	case <-r.ended:
		if r.err != nil {
			r.in.t.Errorf("the gateway ended with %v", r.err)
		}
	case <-time.After(60 * time.Second):
		r.in.t.Error("the gateway did not end")
	}
}

// tail leaves out the lines about single requests, unless one failed.
func tail(s string, lines int) string {
	all := slices.DeleteFunc(strings.Split(strings.TrimSpace(s), "\n"), func(l string) bool {
		return strings.Contains(l, `"msg":"request"`) && !strings.Contains(l, `"status":5`)
	})
	return strings.Join(all[max(0, len(all)-lines):], "\n")
}

// httpClient connects to whatever address where names, for every name in the URL that is ours.
func (in *installation) httpClient(where func() string) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == host {
				addr = where()
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: in.roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 100,
	}}
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(q *http.Request) (*http.Response, error) {
	q = q.Clone(q.Context())
	q.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(q)
}

// connect opens a session with the client of the MCP library.
func connect(ctx context.Context, hc *http.Client, token string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "integration", Version: "1"}, nil)
	return c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: bearer{token, hc.Transport}}, MaxRetries: -1}, nil)
}

func (r *replica) connect(token string) *mcp.ClientSession {
	r.in.t.Helper()
	cs, err := connect(r.in.t.Context(), r.http, token)
	if err != nil {
		r.in.t.Fatal(err)
	}
	r.in.t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func text(res *mcp.CallToolResult) string {
	if res != nil && len(res.Content) > 0 {
		if t, ok := res.Content[0].(*mcp.TextContent); ok {
			return t.Text
		}
	}
	return ""
}

// answer is a response that was read to its end.
type answer struct {
	status int
	header http.Header
	body   string
}

func do(t *testing.T, c *http.Client, method, address string, header http.Header, body string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
		req.Header.Del("Host")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{res.StatusCode, res.Header, string(b)}
}

// message builds a correct request of the newest revision. params are members without braces.
func message(token, method, params string) (http.Header, string) {
	h := http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}, "Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {method},
	}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	if method == "tools/call" {
		name, _, _ := strings.Cut(strings.TrimPrefix(params, `"name":"`), `"`)
		h.Set("Mcp-Name", name)
	}
	if params != "" {
		params += ","
	}
	return h, `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + params +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},` +
		`"io.modelcontextprotocol/clientCapabilities":{}}}}`
}

// ask sends one MCP request without any library.
func (r *replica) ask(token, method, params string) answer {
	r.in.t.Helper()
	h, body := message(token, method, params)
	return do(r.in.t, r.client, http.MethodPost, endpoint, h, body)
}

func (r *replica) call(token, tool, args string) answer {
	r.in.t.Helper()
	return r.ask(token, "tools/call", `"name":"`+tool+`","arguments":`+args)
}

func newID() string { return uuid.New().String() }
