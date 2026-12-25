package integration

import (
	"context"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
)

// Every package has tests for what it does with its options. These tests are about what no package can see: that the settings of the file
// reach the right package at all, and that the parts are connected.
//
// Only tests that mostly wait run side by side: every one starts whole gateways with a database of its own.

func (r *replica) metrics() string {
	r.in.t.Helper()
	return do(r.in.t, http.DefaultClient, http.MethodGet, "http://"+r.admin+"/metrics", nil, "").body
}

// ready is the status of /readyz, or 0 when nobody answers.
func (r *replica) ready() int {
	r.in.t.Helper()
	req, err := http.NewRequestWithContext(r.in.t.Context(), http.MethodGet, "http://"+r.admin+"/readyz", http.NoBody)
	if err != nil {
		r.in.t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_ = res.Body.Close()
	return res.StatusCode
}

// known waits until the gateway accepts a token.
func (r *replica) known(tok *app.CreatedToken) string {
	r.in.t.Helper()
	eventually(r.in.t, "the token is known", 5*time.Second, func() bool { return r.call(tok.Text, "whoami", "{}").status != http.StatusUnauthorized })
	return tok.Text
}

// Load balancers need a moment to notice that a gateway is about to end. During shutdown_delay it says so and still serves whoever comes.
func TestServesUntilLoadBalancersHaveNoticed(t *testing.T) {
	t.Parallel()
	const delay = 2 * time.Second
	in := install(t, "")
	in.change = func(c *config.Config) { c.ShutdownDelay = delay }
	r := in.start("a")
	eventually(t, "a gateway that serves is ready", 5*time.Second, func() bool { return r.ready() == http.StatusOK })
	begin := time.Now()
	r.stop()
	eventually(t, "it reports itself as not ready", delay/2, func() bool { return r.ready() == http.StatusServiceUnavailable })
	fresh := in.httpClient(func() string { return r.addr }) // a connection that is not open yet
	defer fresh.CloseIdleConnections()
	if a := do(t, fresh, http.MethodGet, base+"/static/app.css", nil, ""); a.status != http.StatusOK {
		t.Errorf("a new caller during the delay: %d", a.status)
	}
	r.end()
	if d := time.Since(begin); d < delay {
		t.Errorf("it ended after %s, before the delay was over", d)
	}
}

// http.allowed_hosts and http.allowed_origins open the door for those that they name and for nobody else.
func TestAllowedHostsAndOrigins(t *testing.T) {
	const page, other = "https://app.example.com", "https://attacker.example.net"
	in := install(t, "")
	in.change = func(c *config.Config) {
		c.HTTP.AllowedOrigins, c.HTTP.AllowedHosts = []string{page}, []string{"gatehouse.example.com"}
	}
	r := in.start("a")
	tok := r.known(in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}}))
	for origin, want := range map[string]int{page: http.StatusNoContent, base: http.StatusNoContent, other: http.StatusForbidden} {
		a := do(t, r.client, http.MethodOptions, endpoint, http.Header{
			"Origin": {origin}, "Access-Control-Request-Method": {"POST"}, "Access-Control-Request-Headers": {"authorization, content-type"},
		}, "")
		allowed := a.header.Get("Access-Control-Allow-Origin")
		if a.status != want || (allowed == origin) != (want == http.StatusNoContent) {
			t.Errorf("the browser asks for %s: %d, allowed is %q", origin, a.status, allowed)
		}
		head, body := message(tok, "tools/call", `"name":"whoami"`)
		head.Set("Origin", origin)
		if a := do(t, r.client, http.MethodPost, endpoint, head, body); (a.status == http.StatusOK) != (want == http.StatusNoContent) {
			t.Errorf("a call of a page of %s: %d %s", origin, a.status, a.body)
		}
	}
	for name, want := range map[string]int{"gatehouse.example.com": http.StatusOK, host: http.StatusOK, "attacker.example.net": http.StatusForbidden} {
		if a := do(t, r.client, http.MethodGet, base+"/static/app.css", http.Header{"Host": {name}}, ""); a.status != want {
			t.Errorf("the host %s: %d", name, a.status)
		}
	}
}

// The address of a caller comes from X-Forwarded-For when a trusted proxy says so. Tokens, grants and the audit log depend on it.
func TestAddressOfTheCaller(t *testing.T) {
	in := install(t, "")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	from := func(r *replica, address string) answer {
		t.Helper()
		head, body := message(tok.Text, "tools/call", `"name":"whoami"`)
		if address != "" {
			head.Set("X-Forwarded-For", address)
		}
		return do(t, r.client, http.MethodPost, endpoint, head, body)
	}
	in.change = func(c *config.Config) { c.HTTP.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} }
	behind := in.start("behind a proxy")
	in.change = nil
	open := in.start("open")
	eventually(t, "the token works from its network", 5*time.Second, func() bool { return from(behind, "192.0.2.7").status == http.StatusOK })
	for _, c := range []struct {
		name    string
		r       *replica
		address string
	}{
		{"from another network", behind, "198.51.100.7"},
		{"without an address", behind, ""},
		{"as it says itself", open, "192.0.2.7"},
	} {
		if a := from(c.r, c.address); a.status != http.StatusUnauthorized && a.status != http.StatusForbidden {
			t.Errorf("%s: %d %s", c.name, a.status, a.body)
		}
	}
	id := from(behind, "192.0.2.8").header.Get("X-Request-Id")
	const q = `SELECT coalesce(string_agg(DISTINCT host(source_ip), ', '), '') FROM audit.events WHERE request_id = $1`
	eventually(t, "the event is stored", 5*time.Second, func() bool { return one[string](in, q, id) != "" })
	if got := one[string](in, q, id); got != "192.0.2.8" {
		t.Errorf("audit log: %s", got)
	}
}

// While Valkey is away, each replica allows its share: two of them together no more than the limit.
func TestReplicasDivideLimitsWithoutValkey(t *testing.T) {
	t.Parallel()
	const limit = 100 // a minute, of which a tenth can come at once
	in := install(t, "")
	in.change = func(c *config.Config) {
		c.Valkey.Addresses, c.Limits.CallsPerMinute = []string{"127.0.0.1:1"}, limit
	}
	a, b := in.start("a"), in.start("b")
	for _, r := range []*replica{a, b} {
		eventually(t, "the replicas know each other", 15*time.Second, func() bool { return strings.Contains(r.metrics(), "\ngatehouse_replicas 2\n") })
	}
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}})
	for _, r := range []*replica{a, b} {
		eventually(t, "the token is known", 5*time.Second, func() bool { return r.ask(tok.Text, "tools/list", "").status == http.StatusOK })
		begin, admitted := time.Now(), 0
		for range 3 * limit / 10 {
			if r.call(tok.Text, "whoami", "{}").status == http.StatusOK {
				admitted++
			}
		}
		share := limit/10/2 + int(time.Since(begin).Minutes()*limit/2) + 1 // what can come at once, and what comes back in this time
		if admitted == 0 || admitted > share {
			t.Errorf("one of two replicas admitted %d calls at once, its share is %d", admitted, share)
		}
	}
}

// limits.calls_per_minute also bounds requests that are no calls: four of them for each call, and a tenth of a minute's worth at once.
func TestRequestsHaveALimitToo(t *testing.T) {
	in := install(t, "")
	in.change = func(c *config.Config) { c.Limits.CallsPerMinute = 25 }
	r := in.start("a")
	tok := r.known(in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}}))
	begin, admitted := time.Now(), 0
	for range 40 {
		if r.ask(tok, "tools/list", "").status == http.StatusOK {
			admitted++
		}
	}
	if most := 10 + int(time.Since(begin).Minutes()*100) + 1; admitted == 0 || admitted > most {
		t.Errorf("%d requests were answered at once, want at most %d", admitted, most)
	}
}

// Somebody whose pages take long has used up their requests at the pages and at the REST API, with every token, and nobody else notices.
func TestOnePersonHasFewRequestsAtOnce(t *testing.T) {
	in := install(t, "")
	r := in.start("a")
	alice, bob := in.staff("alice", in.person("Alice", "administrator"), 0), in.staff("bob", in.person("Bob", "administrator"), 0)
	script := in.token(app.TokenRequest{Agent: "script", Headless: true, Roles: []string{"administrator"}})
	token := staff{token: r.adminToken(alice, script.AgentID.String())}
	ends := make(chan answer, 10)
	in.admin(func(c *pgx.Conn) error { // while this runs, the list of approvals takes its time
		slow, err := c.Begin(t.Context())
		if err != nil {
			return err
		}
		if _, err := slow.Exec(t.Context(), `LOCK TABLE tools.approvals IN ACCESS EXCLUSIVE MODE`); err != nil {
			return err
		}
		for range cap(ends) {
			go func() { ends <- r.sends(alice, http.MethodGet, "/approvals", "", "") }()
		}
		eventually(t, "the pages wait for the database", 5*time.Second, func() bool {
			return one[int](in, `SELECT count(*) FROM pg_locks WHERE relation = 'tools.approvals'::regclass AND NOT granted`) == cap(ends)
		})
		for name, a := range map[string]answer{
			"the REST API with the session": r.rest(alice, http.MethodGet, "/me", ""), "the REST API with a token": r.rest(token, http.MethodGet, "/roles", ""),
			"another page": r.sends(alice, http.MethodGet, "/account", "", ""),
		} {
			if a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") == "" || !strings.Contains(a.body, "too many requests running at once") {
				t.Errorf("%s: %d %.300s", name, a.status, a.body)
			}
		}
		if a := r.sends(bob, http.MethodGet, "/account", "", ""); a.status != http.StatusOK {
			t.Errorf("somebody else: %d", a.status)
		}
		return slow.Rollback(t.Context())
	})
	for range cap(ends) {
		if a := <-ends; a.status != http.StatusOK {
			t.Errorf("a page that took long: %d", a.status)
		}
	}
	if a := r.rest(token, http.MethodGet, "/roles", ""); a.status != http.StatusOK {
		t.Errorf("afterwards: %d %.300s", a.status, a.body)
	}
}

// mcp.max_body also counts above the size that the listener takes by default.
func TestLargeRequests(t *testing.T) {
	in := install(t, "")
	in.change = func(c *config.Config) { c.MCP.MaxBody = 40 << 20 }
	r := in.start("a")
	tok := r.known(in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}}))
	for size, refused := range map[int]bool{36 << 20: false, 41 << 20: true} {
		a := r.call(tok, "ledger_look", `{"item":"`+strings.Repeat("x", size)+`"}`)
		if (a.status == http.StatusRequestEntityTooLarge) != refused || a.status >= 500 {
			t.Errorf("%d MiB: %d %.300s", size>>20, a.status, a.body)
		}
	}
}

// Clients find the authorization server through the metadata of the resource. With oauth.enabled switched off there is none, and nothing may name
// one: a client that is told about it goes there and fails, instead of asking its user for a token.
func TestAuthorizationServerIsAnnounced(t *testing.T) {
	in := install(t, "")
	for _, enabled := range []bool{true, false} {
		in.change = func(c *config.Config) { c.OAuth.Enabled = enabled }
		r := in.start(fmt.Sprint("enabled ", enabled))
		for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
			a := do(t, r.client, http.MethodGet, base+path, nil, "")
			if a.status != http.StatusOK || !strings.Contains(a.body, `"resource":"`+endpoint+`"`) || strings.Contains(a.body, `"authorization_servers":["`+base+`"]`) != enabled {
				t.Errorf("enabled %v, %s: %d %s", enabled, path, a.status, a.body)
			}
		}
		a := do(t, r.client, http.MethodGet, base+"/.well-known/oauth-authorization-server", nil, "")
		if (a.status == http.StatusOK && strings.Contains(a.body, `"issuer":"`+base+`"`)) != enabled || !enabled && a.status != http.StatusNotFound {
			t.Errorf("enabled %v: %d %s", enabled, a.status, a.body)
		}
		for _, path := range []string{"/oauth/token", "/oauth/revoke", "/oauth/register"} {
			a := do(t, r.client, http.MethodPost, base+path, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, "grant_type=client_credentials")
			if !enabled && a.status != http.StatusNotFound {
				t.Errorf("%s without an authorization server: %d %s", path, a.status, a.body)
			}
		}
	}
}

// limits.idempotency_ttl is how long a result is kept.
func TestResultsAreKeptAsLongAsConfigured(t *testing.T) {
	in := install(t, "")
	in.change = func(c *config.Config) { c.Limits.IdempotencyTTL = 90 * time.Minute }
	r := in.start("a")
	tok := r.known(in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"administrator"}}))
	head, body := message(tok, "tools/call", `"name":"ledger_add","arguments":{"item":"x"}`)
	body = strings.Replace(body, `"_meta":{`, `"_meta":{"gatehouse/idempotencyKey":"k",`, 1)
	if a := do(t, r.client, http.MethodPost, endpoint, head, body); a.status != http.StatusOK || strings.Contains(a.body, `"isError":true`) {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if s := one[float64](in, `SELECT extract(epoch FROM expires_at - created_at)::float8 FROM tools.idempotency`); s != (90 * time.Minute).Seconds() {
		t.Errorf("the result is kept for %v s", s)
	}
}

// spans is a collector of traces.
type spans struct {
	collector.UnimplementedTraceServiceServer
	mu    sync.Mutex
	names []string // trace id and name
}

func (s *spans) Export(_ context.Context, r *collector.ExportTraceServiceRequest) (*collector.ExportTraceServiceResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rs := range r.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			for _, x := range ss.Spans {
				s.names = append(s.names, hex.EncodeToString(x.TraceId)+" "+x.Name)
			}
		}
	}
	return &collector.ExportTraceServiceResponse{}, nil
}

// The gateway decides with telemetry.sample_ratio which calls are traced, not the caller, whose trace the call joins all the same. The last
// traces are sent before the process ends.
func TestTraces(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got, srv, over := &spans{}, grpc.NewServer(), make(chan struct{})
	collector.RegisterTraceServiceServer(srv, got)
	go func() { defer close(over); _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Stop(); <-over })

	in := install(t, "")
	tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}})
	for i, ratio := range []float64{0, 1} {
		in.change = func(c *config.Config) {
			c.Telemetry = config.Telemetry{OTLP: ln.Addr().String(), OTLPPlain: true, SampleRatio: ratio}
		}
		r := in.start(fmt.Sprint("ratio ", ratio))
		r.known(tok)
		trace := strings.Repeat(fmt.Sprint(i+1), 32)
		head, body := message(tok.Text, "tools/call", `"name":"whoami"`)
		body = strings.Replace(body, `"_meta":{`, `"_meta":{"traceparent":"00-`+trace+`-00f067aa0ba902b7-01",`, 1)
		if a := do(t, r.client, http.MethodPost, endpoint, head, body); a.status != http.StatusOK {
			t.Fatalf("%d %s", a.status, a.body)
		}
		r.end()
		got.mu.Lock()
		text := strings.Join(got.names, "\n")
		got.mu.Unlock()
		if ratio == 0 && text != "" {
			t.Errorf("nothing should be traced, and the collector got\n%s", text)
		}
		if ratio == 1 && !strings.Contains(text, trace+" tool call") {
			t.Errorf("the collector has no trace of the last call when the gateway has ended:\n%s", text)
		}
	}
}

// The event stream goes to an address: only into the networks of audit.stream_networks, and through egress.proxy when there is one.
func TestAuditStreamToAnAddress(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		networks, proxy bool
	}{
		{"directly", true, false},
		{"through a proxy", true, true},
		{"into a network that nobody named", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			var received strings.Builder
			var tunnels []string
			receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				received.Write(b)
			}))
			defer receiver.Close()
			roots := filepath.Join(t.TempDir(), "roots.pem")
			if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					w.WriteHeader(http.StatusBadGateway) // the sign-in provider, which this test does not need
					return
				}
				mu.Lock()
				tunnels = append(tunnels, r.Host)
				mu.Unlock()
				tunnel(w, r)
			}))
			defer proxy.Close()

			extra := "audit: {stream: \"" + receiver.URL + "/events\""
			if c.networks {
				extra += `, stream_networks: ["127.0.0.0/8"]`
			}
			extra += "}\n"
			if c.proxy {
				extra += "egress: {proxy: \"" + proxy.URL + "\"}\n"
			}
			in := install(t, extra)
			p := in.spawn("SSL_CERT_FILE=" + roots) // a process reads the system's authorities only once
			tok := in.token(app.TokenRequest{Agent: "helper", Headless: true, Roles: []string{"connect"}})
			arrived := func() bool {
				mu.Lock()
				defer mu.Unlock()
				return strings.Contains(received.String(), "tokens/"+tok.ID.String())
			}
			if !c.networks {
				eventually(t, "the gateway says why it sends nothing", 10*time.Second, func() bool {
					return strings.Contains(p.stderr.String(), "audit events cannot be sent")
				})
				if arrived() {
					t.Error("the events went into a network that nobody named")
				}
				return
			}
			eventually(t, "the event arrives", 15*time.Second, arrived)
			mu.Lock()
			defer mu.Unlock()
			if want := strings.TrimPrefix(receiver.URL, "https://"); c.proxy != (len(tunnels) > 0) || c.proxy && tunnels[0] != want {
				t.Errorf("tunnels through the proxy: %q", tunnels)
			}
		})
	}
}

// tunnel connects a caller of a proxy with where it wants to go, until one of them has enough.
func tunnel(w http.ResponseWriter, r *http.Request) {
	to, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer to.Close()
	w.WriteHeader(http.StatusOK)
	from, rest, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer from.Close()
	go func() { defer to.Close(); _, _ = io.Copy(to, rest) }()
	_, _ = io.Copy(from, to)
}
