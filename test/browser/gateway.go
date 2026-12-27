package browser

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

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

// Installation is a Site with the whole program behind it.
type Installation struct {
	*Site
	DB  *testdb.DB // to put something into the database first, or to look at what an action has changed
	App *app.App
	log *safeBuffer
	ca  string
}

// Client is how a program on the same machine reaches the installation at Origin: it trusts the authority of the certificate, as
// docs/getting-started.md says.
func (in *Installation) Client(t testing.TB) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(in.ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("the certificate of the authority cannot be read")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, in.App.Addr().String())
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// Gateway starts the program as "gatehouse serve" does, with a database of its own. People sign in at the test provider, see Tab.SignIn, and
// alice is an administrator. change can adapt the configuration.
func Gateway(t testing.TB, change ...func(*config.Config)) *Installation {
	t.Helper()
	chrome := service(t, "GATEHOUSE_TEST_CHROME")
	idp, valkey := service(t, "GATEHOUSE_TEST_IDP"), service(t, "GATEHOUSE_TEST_VALKEY")
	in := &Installation{DB: testdb.New(t), log: &safeBuffer{}}
	provider, err := url.Parse(idp)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{ServerNames: []string{"gatehouse.localhost"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	in.ca = filepath.Join(dir, "server", "ca.crt")
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	list, err := json.Marshal(networks(t, provider.Hostname())) // YAML reads JSON
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "gatehouse.yaml")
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
  fresh_sign_in: 12h # a test that follows a guide takes longer than the usual 15 minutes when all of them share a busy browser
limits: {calls_per_minute: 100000, concurrent: 200, sign_ins_per_minute: 100000, failures_per_minute: 100000}
`, Origin, dir, dir, in.DB.App, valkey, base64.StdEncoding.EncodeToString(master), idp, list, idp)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range change {
		f(cfg)
	}
	log := slog.New(slog.NewJSONHandler(in.log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if in.App, err = app.New(t.Context(), app.Options{Config: cfg, Version: "test", Log: log, Stdout: io.Discard, Replica: "browser"}); err != nil {
		t.Fatalf("%v\n%s", err, in.log)
	}
	ctx, stop := context.WithCancel(context.Background()) // the program ends after the browser has closed its tabs
	ended := make(chan error, 1)
	go func() { ended <- in.App.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("the gateway ended with %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("the gateway did not end")
		}
		if t.Failed() {
			t.Logf("log of the gateway:\n%s", in.log.tail(30))
		}
	})
	in.Site = newSite(t, chrome, in.App.Addr().String())
	in.Route(provider.Host, provider.Host)
	return in
}

// networks are the addresses of a test service, for allow_networks.
func networks(t testing.TB, host string) []netip.Prefix {
	t.Helper()
	ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", host)
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, ip := range ips {
		out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
	}
	return out
}

// safeBuffer takes a log from several goroutines.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *safeBuffer) tail(n int) string {
	lines := slices.DeleteFunc(strings.Split(strings.TrimSpace(s.String()), "\n"), func(l string) bool { // requests that went well say nothing
		return strings.Contains(l, `"msg":"request"`) && !strings.Contains(l, `"status":5`)
	})
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
