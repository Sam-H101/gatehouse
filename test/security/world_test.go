// Package security attacks a whole Gatehouse from outside: a gateway, an executor and a datanode with real files, real git and certificates between them. The
// packages prove their own rules. Here the same attacks come in at the front, as a call of an app, a request to the REST API or a visit to a page, and have to
// fail all the same. Start the services with scripts/test-env.sh up full.
package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

	"github.com/jackc/pgx/v5"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/datanode/datanodetest"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/testutil/testworker"
	"example.com/gatehouse/internal/tlsid"
)

const (
	host     = "gatehouse.localhost:8443" // what the provider has registered; the clients here know where it leads
	base     = "https://" + host
	endpoint = base + "/mcp"
)

var worker string

func TestMain(m *testing.M) { testworker.Main(m, &worker, false) }

// everything is what a token can be used for, apart from the administration.
var everything = []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite, core.ScopeRepoRead, core.ScopeAPICall, core.ScopeCodeRun, core.ScopeCodeRead}

// world is one installation with somebody who may do everything in it.
type world struct {
	t       *testing.T
	db      *testdb.DB
	gate    *app.App
	node    *datanodetest.Node
	http    *http.Client // follows no redirect
	project string       // everything here belongs to it
	idp     string
	master  string // the key of the installation, as the configuration has it
	boss    string // the cookie of an administrator who has just signed in
	dir     string // configuration and certificates, by role

	stops []func()

	logs   map[string]*buffer // by role
	traces *traces

	mu    sync.Mutex
	heard []heard
}

// heard is one answer of the gateway, with its header.
type heard struct{ what, text string }

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *buffer) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *buffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// traces is where all spans go.
type traces struct {
	collector.UnimplementedTraceServiceServer
	mu   sync.Mutex
	got  bytes.Buffer
	many int
}

func (c *traces) Export(_ context.Context, r *collector.ExportTraceServiceRequest) (*collector.ExportTraceServiceResponse, error) {
	b, err := proto.Marshal(r) // texts stand in it as they are
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got.Write(b)
	c.many++
	return &collector.ExportTraceServiceResponse{}, err
}

func (c *traces) String() string { c.mu.Lock(); defer c.mu.Unlock(); return c.got.String() }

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

func eventually(t *testing.T, what string, within time.Duration, f func() bool) {
	t.Helper()
	for start := time.Now(); !f(); time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > within {
			t.Fatalf("%s: not within %s", what, within)
		}
	}
}

// secret is a text that nobody can have by accident.
func secret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// newWorld starts everything. change may set options of the datanode.
func newWorld(t *testing.T, change func(*datanode.Options)) *world {
	t.Helper()
	w := &world{t: t, idp: service(t, "GATEHOUSE_TEST_IDP"), db: testdb.New(t), traces: &traces{}, logs: map[string]*buffer{}}
	dir := t.TempDir()
	w.dir = dir
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{
		ServerNames: []string{"gatehouse.localhost"}, Roles: []string{tlsid.Gateway, tlsid.Datanode, tlsid.Executor}, Valid: 24 * time.Hour, RenewBefore: time.Hour,
	}); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	spans := grpc.NewServer()
	collector.RegisterTraceServiceServer(spans, w.traces)
	go func() { _ = spans.Serve(l) }()
	t.Cleanup(spans.Stop)
	common := fmt.Sprintf(`
shutdown_delay: 0s
log_level: debug
telemetry: {otlp: %q, otlp_plain: true, sample_ratio: 1}
`, l.Addr())

	w.node = datanodetest.StartWith(t, worker, dir, func(o *datanode.Options) {
		o.Log = w.log(tlsid.Datanode)
		if change != nil {
			change(o)
		}
	})
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	w.master = base64.StdEncoding.EncodeToString(key)
	provider, _ := json.Marshal(networks(t, w.idp)) // YAML reads JSON
	gateway := func(executor string) string {
		return common + fmt.Sprintf(`
roles: [gateway]
public_url: %s
http: {listen: "127.0.0.1:0", admin_listen: "127.0.0.1:0", tls_cert: %s/server/tls.crt, tls_key: %s/server/tls.key}
database: {url: %q, max_conns: 12}
valkey: {addresses: [%q]}
secrets: {master_keys: "test:%s"}
auth:
  issuers:
    - {name: Example, issuer: %q, client_id: gatehouse, client_secret: gatehouse-test-secret, allow_networks: %s}
limits: {calls_per_minute: 100000, concurrent: 200, sign_ins_per_minute: 100000, failures_per_minute: 100000, requests_per_minute: 1000000}
internal: {cert_dir: %s, datanode_addr: %q, executor_addr: %q}
egress: {private_networks: ["127.0.0.0/8", "::1/128", "192.0.2.0/24"]}
`, base, dir, dir, w.db.App, service(t, "GATEHOUSE_TEST_VALKEY"), w.master, w.idp, provider, filepath.Join(dir, tlsid.Gateway), w.node.Addr, executor)
	}
	executor := w.run(tlsid.Executor, dir, common+fmt.Sprintf(`
roles: [executor]
http: {admin_listen: "127.0.0.1:0"}
internal: {listen: "127.0.0.1:0", cert_dir: %s}
executor: {worker: %s, slots: 2, manifest_keys: [%q]}
`, filepath.Join(dir, tlsid.Executor), worker, w.signs(gateway("127.0.0.1:1"))))
	w.gate = w.run(tlsid.Gateway, dir, gateway(executor.InternalAddr().String()))

	ca, err := os.ReadFile(filepath.Join(dir, "server", "ca.crt"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatal("no authority", err)
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	w.http = &http.Client{
		Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == host {
					addr = w.gate.Addr().String()
				}
				return d.DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true,
		},
	}
	t.Cleanup(w.http.CloseIdleConnections)

	w.boss = w.administrator("boss")
	w.project = one[string](w, `INSERT INTO policy.projects (slug, name) VALUES ('support', 'Support') RETURNING id::text`)
	eventually(t, "the administrator is known", 10*time.Second, func() bool {
		return strings.Contains(w.rest(http.MethodGet, "/projects", "").body, `"support"`)
	})
	return w
}

// signs makes the keys of the installation, as a gateway with this configuration does it when it starts, and gives the public one for published code.
func (w *world) signs(text string) string {
	w.t.Helper()
	cfg := w.config("keys", w.dir, text)
	box, err := app.Box(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	own, err := app.OpenKeys(w.t.Context(), cfg, w.db.Pool, box, slog.New(slog.DiscardHandler))
	if err != nil {
		w.t.Fatal(err)
	}
	id, signer, err := own.Signer(keys.ManifestSigning)
	if err != nil {
		w.t.Fatal(err)
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok {
		w.t.Fatalf("the key is a %T", signer.Public())
	}
	return id + ":" + base64.StdEncoding.EncodeToString(public)
}

func (w *world) config(name, dir, text string) *config.Config {
	w.t.Helper()
	file := filepath.Join(dir, name+".yaml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		w.t.Fatal(err)
	}
	cfg, err := config.Load(file, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	return cfg
}

func (w *world) log(role string) *slog.Logger {
	w.t.Helper()
	b := &buffer{}
	w.logs[role] = b
	log, err := telemetry.NewLogger(b, telemetry.LogOptions{Level: "debug", Replica: role})
	if err != nil {
		w.t.Fatal(err)
	}
	return log
}

// run starts a role in this process, as the program does.
func (w *world) run(role, dir, text string) *app.App {
	t := w.t
	t.Helper()
	a, err := app.New(t.Context(), app.Options{Config: w.config(role, dir, text), Version: "test", Log: w.log(role), Replica: role})
	if err != nil {
		t.Fatal(err, "\n", w.logs[role])
	}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- a.Run(ctx) }()
	end := sync.OnceFunc(func() {
		stop()
		if err := <-ended; err != nil {
			t.Errorf("the %s ended with %v", role, err)
		}
	})
	t.Cleanup(end)
	w.stops = append(w.stops, end)
	return a
}

// stop ends the gateway and the executor in order, which sends the last spans and writes the last events.
func (w *world) stop() {
	for _, end := range slices.Backward(w.stops) {
		end()
	}
}

// networks are the addresses of a test service, like allow_networks in the configuration.
func networks(t *testing.T, address string) (out []netip.Prefix) {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", u.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range ips {
		out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
	}
	return out
}

func (w *world) admin(f func(*pgx.Conn) error) {
	w.t.Helper()
	c, err := pgx.Connect(w.t.Context(), w.db.Admin)
	if err != nil {
		w.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if err := f(c); err != nil {
		w.t.Fatal(err)
	}
}

// exec changes something as the owner of the database, past every rule of the program.
func (w *world) exec(q string, args ...any) {
	w.t.Helper()
	w.admin(func(c *pgx.Conn) error { _, err := c.Exec(w.t.Context(), q, args...); return err })
}

func one[T any](w *world, q string, args ...any) (v T) {
	w.t.Helper()
	w.admin(func(c *pgx.Conn) error { return c.QueryRow(w.t.Context(), q, args...).Scan(&v) })
	return v
}

// administrator is somebody who has just signed in. It returns the cookie.
func (w *world) administrator(name string) string {
	w.t.Helper()
	cookie := secret()
	sum := sha256.Sum256([]byte(cookie))
	w.exec(`WITH who AS (INSERT INTO iam.users (display_name, email) VALUES ($3, $3 || '@example.com') RETURNING id),
		may AS (INSERT INTO policy.bindings (role_id, user_id) SELECT r.id, who.id FROM policy.roles r, who WHERE r.name = 'administrator')
		INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, signed_in_at, expires_at) SELECT $1, id, $2, id::text, now(), now() + interval '8 hours' FROM who`, sum[:], w.idp, name)
	return cookie
}

// token is one for an agent that acts on its own and has these grants.
func (w *world) token(agent, grants string) string {
	w.t.Helper()
	w.exec(`INSERT INTO policy.roles (name, grants) VALUES ($1, $2)`, agent, grants)
	tok, err := app.CreateToken(w.t.Context(), w.db.Pool, app.TokenRequest{
		Agent: agent, CreateAgent: true, Headless: true, Name: "test", Roles: []string{agent}, Scopes: everything, Life: time.Hour,
	}, 24*time.Hour, "test", slog.New(slog.DiscardHandler))
	if err != nil {
		w.t.Fatal(err)
	}
	eventually(w.t, "the token is known", 10*time.Second, func() bool { return w.mcp(tok.Text, "tools/list", "").status == http.StatusOK })
	return tok.Text
}

const allTools = `[{"action":"tool:call","resource":"tool/files_*"},{"action":"tool:call","resource":"tool/repo_*"},{"action":"tool:call","resource":"tool/api_*"},{"action":"tool:call","resource":"tool/whoami"}]`

// ---- Requests ----

type answer struct {
	status int
	header http.Header
	body   string
}

func (w *world) do(method, address string, header http.Header, body string) answer {
	w.t.Helper()
	req, err := http.NewRequestWithContext(w.t.Context(), method, address, strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := w.http.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	a := answer{res.StatusCode, res.Header, string(b)}
	if strings.HasPrefix(address, base) {
		var h strings.Builder
		_ = a.header.Write(&h)
		w.mu.Lock()
		w.heard = append(w.heard, heard{method + " " + strings.TrimPrefix(address, base), h.String() + a.body})
		w.mu.Unlock()
	}
	return a
}

// as sends a request with a session, as the pages do it.
func (w *world) as(cookie, method, path, kind, body string) answer {
	w.t.Helper()
	h := http.Header{"Accept": {"text/html"}, "Cookie": {authn.SessionCookie + "=" + cookie}}
	if strings.HasPrefix(path, "/api/") {
		h.Set("Accept", "application/json")
	}
	if method != http.MethodGet {
		h.Set("Origin", base)
		h.Set(httpx.FormTokenHeader, httpx.FormToken(cookie))
	}
	if kind != "" {
		h.Set("Content-Type", kind)
	}
	return w.do(method, base+path, h, body)
}

func (w *world) rest(method, path, body string) answer {
	w.t.Helper()
	kind := ""
	if body != "" {
		kind = "application/json"
	}
	return w.as(w.boss, method, "/api/v1"+path, kind, body)
}

// with sends a request with a token, as a script or an agent does it.
func (w *world) with(token, method, path, kind, body string) answer {
	w.t.Helper()
	h := http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer " + token}}
	if kind != "" {
		h.Set("Content-Type", kind)
	}
	return w.do(method, base+path, h, body)
}

// make creates something over the REST API and returns the answer, which has to be good.
func (w *world) make(path string, body map[string]any) string {
	w.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		w.t.Fatal(err)
	}
	a := w.rest(http.MethodPost, path, string(b))
	if a.status/100 != 2 {
		w.t.Fatalf("%s: %d %s", path, a.status, a.body)
	}
	return a.body
}

func (w *world) page(path string) answer {
	w.t.Helper()
	return w.as(w.boss, http.MethodGet, path, "", "")
}

func (w *world) form(path string, values url.Values) answer {
	w.t.Helper()
	return w.as(w.boss, http.MethodPost, path, "application/x-www-form-urlencoded", values.Encode())
}

// mcp sends one message without any library. params are members without braces.
func (w *world) mcp(token, method, params string) answer {
	w.t.Helper()
	return w.mcpWith(token, "{}", method, params)
}

// mcpWith is mcp for an app that says what it can do.
func (w *world) mcpWith(token, capabilities, method, params string) answer {
	w.t.Helper()
	h := http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}, "Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {method},
		"Authorization": {"Bearer " + token},
	}
	if method == "tools/call" || method == "resources/read" {
		_, name, _ := strings.Cut(params, `:"`) // the first member is the name or the address
		name, _, _ = strings.Cut(name, `"`)
		h.Set("Mcp-Name", name)
	}
	if params != "" {
		params += ","
	}
	return w.do(http.MethodPost, endpoint, h, `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":{`+params+
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},`+
		`"io.modelcontextprotocol/clientCapabilities":`+capabilities+`}}}`)
}

// result is what an app gets from a tool.
type result struct {
	good bool
	text string // of the message, whether it says yes or no
	all  string // everything that came
}

// raw calls a tool with arguments that need not be JSON.
func (w *world) raw(token, tool, args string) result {
	w.t.Helper()
	a := w.mcp(token, "tools/call", `"name":"`+tool+`","arguments":`+args)
	data := a.body
	if _, event, found := strings.Cut("\n"+a.body, "\ndata: "); found { // an answer can come as a stream of one event
		data = event
	}
	var got struct {
		Result *struct {
			IsError bool `json:"isError"`
			Content []struct{ Text string }
		}
		Error *struct{ Message string }
	}
	if err := json.NewDecoder(strings.NewReader(data)).Decode(&got); err != nil {
		if a.status/100 == 2 {
			w.t.Fatalf("%s %s: %v: %s", tool, args, err, a.body)
		}
		return result{all: a.body, text: a.body}
	}
	out := result{all: a.body}
	switch {
	case got.Result != nil:
		out.good = a.status == http.StatusOK && !got.Result.IsError
		for _, c := range got.Result.Content {
			out.text += c.Text + "\n"
		}
	case got.Error != nil:
		out.text = got.Error.Message
	}
	return out
}

func (w *world) call(token, tool string, args map[string]any) result {
	w.t.Helper()
	b, err := json.Marshal(args)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.raw(token, tool, string(b))
}

// must is call for something that has to work and to say all this.
func (w *world) must(token, tool string, args map[string]any, want ...string) result {
	w.t.Helper()
	r := w.call(token, tool, args)
	for _, s := range append(want, "") {
		if !r.good || !strings.Contains(r.all, s) {
			w.t.Fatalf("%s %v has not %q: %s", tool, args, s, r.all)
		}
	}
	return r
}

func (w *world) metrics(a *app.App) string {
	w.t.Helper()
	return w.do(http.MethodGet, "http://"+a.AdminAddr().String()+"/metrics", nil, "").body
}

func authority(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}
