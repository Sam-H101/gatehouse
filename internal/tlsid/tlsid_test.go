package tlsid

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	health_v1 "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/grpc/status"
)

var (
	allRoles = []string{Gateway, Executor, Datanode}
	quiet    = slog.New(slog.DiscardHandler)
	methods  = Methods{
		health_v1.Health_Check_FullMethodName: {Gateway, Datanode},
		health_v1.Health_Watch_FullMethodName: {Gateway},
		health_v1.Health_List_FullMethodName:  {Gateway},
	}
)

func certs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if made, err := Generate(t.Context(), dir, GenerateOptions{Roles: allRoles, Valid: time.Hour, RenewBefore: time.Minute}); err != nil || !made {
		t.Fatal(made, err)
	}
	return dir
}

func files(t *testing.T, dir, role string) *Files {
	t.Helper()
	f, err := Load(filepath.Join(dir, role), role, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// poll runs f.Run until the test ends.
func poll(t *testing.T, f *Files, every time.Duration) *Files {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { f.Run(ctx, every) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	return f
}

func serve(t *testing.T, o ServerOptions, srv health_v1.HealthServer) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if o.Log == nil {
		o.Log = quiet
	}
	s := NewServer(o)
	health_v1.RegisterHealthServer(s, srv)
	var wg sync.WaitGroup
	wg.Go(func() { _ = s.Serve(l) })
	t.Cleanup(func() { s.Stop(); wg.Wait() })
	return l.Addr().String()
}

func dial(t *testing.T, addr string, creds credentials.TransportCredentials) health_v1.HealthClient {
	t.Helper()
	c, err := Dial(addr, creds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return health_v1.NewHealthClient(c)
}

func check(t *testing.T, c health_v1.HealthClient) error {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := c.Check(ctx, &health_v1.HealthCheckRequest{})
	return err
}

func watch(t *testing.T, c health_v1.HealthClient) error {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := c.Watch(ctx, &health_v1.HealthCheckRequest{})
	if err == nil {
		_, err = s.Recv()
	}
	return err
}

func TestWhoIsRefused(t *testing.T) {
	dir, other := certs(t), certs(t)
	addr := serve(t, ServerOptions{Creds: files(t, dir, Executor).Server(Gateway, Datanode), Methods: methods}, health.NewServer())
	gw := files(t, dir, Gateway)
	config := func(change func(*tls.Config)) credentials.TransportCredentials {
		m := gw.cur.Load()
		c := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: m.pool, Certificates: []tls.Certificate{m.cert}, ServerName: ServerName(Executor)}
		change(c)
		return credentials.NewTLS(c)
	}
	for _, c := range []struct {
		name          string
		creds         credentials.TransportCredentials
		unary, stream codes.Code
	}{
		{"gateway", gw.Client(Executor), codes.OK, codes.OK},
		{"datanode, for one method only", files(t, dir, Datanode).Client(Executor), codes.OK, codes.PermissionDenied},
		{"a role that this server does not accept", files(t, dir, Executor).Client(Executor), codes.Unavailable, codes.Unavailable},
		{"gateway of another installation", files(t, other, Gateway).Client(Executor), codes.Unavailable, codes.Unavailable},
		{"client that wants another role", gw.Client(Datanode), codes.Unavailable, codes.Unavailable},
		{"no certificate", config(func(c *tls.Config) { c.Certificates = nil }), codes.Unavailable, codes.Unavailable},
		{"TLS 1.2", config(func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }), codes.Unavailable, codes.Unavailable},
		{"no TLS", insecure.NewCredentials(), codes.Unavailable, codes.Unavailable},
	} {
		cl := dial(t, addr, c.creds)
		if e1, e2 := check(t, cl), watch(t, cl); status.Code(e1) != c.unary || status.Code(e2) != c.stream {
			t.Errorf("%s: unary %v, stream %v", c.name, e1, e2)
		}
	}
}

// A certificate of the right CA that names no role, or two, must not get in, although TLS itself is satisfied.
// Two roles in one process share a listener, and each still proves who it is.
func TestSharedListener(t *testing.T) {
	dir := certs(t)
	both := []*Files{files(t, dir, Executor), files(t, dir, Datanode)}
	addr := serve(t, ServerOptions{Creds: ServerFor(both, Gateway), Methods: methods}, health.NewServer())
	gw := files(t, dir, Gateway)
	for creds, want := range map[credentials.TransportCredentials]codes.Code{
		gw.Client(Executor):                          codes.OK,
		gw.Client(Datanode):                          codes.OK,
		gw.Client(Gateway):                           codes.Unavailable, // a role that is not here
		files(t, dir, Datanode).Client(Executor):     codes.Unavailable, // a client that is not accepted
		files(t, certs(t), Gateway).Client(Executor): codes.Unavailable, // from another installation
	} {
		if err := check(t, dial(t, addr, creds)); status.Code(err) != want {
			t.Errorf("%v, want %v", err, want)
		}
	}
}

func TestCertificateWithoutOneRole(t *testing.T) {
	root, err := newCA("test", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(role string, uris ...*url.URL) *material {
		t.Helper()
		c, k, err := root.issue(&x509.Certificate{
			DNSNames: []string{ServerName(role)}, URIs: uris, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}, time.Hour, time.Now())
		if err == nil {
			err = errors.Join(put(filepath.Join(dir, role), "ca.crt", root.pem), putPair(filepath.Join(dir, role), c, k))
		}
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(c, k)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(root.cert)
		return &material{cert: pair, pool: pool, domain: TrustDomain}
	}
	write(Executor, RoleURI(Executor))
	addr := serve(t, ServerOptions{Creds: files(t, dir, Executor).Server(Gateway), Methods: methods}, health.NewServer())
	for name, c := range map[string]struct {
		uris []*url.URL
		want codes.Code
	}{
		"one":       {[]*url.URL{RoleURI(Gateway)}, codes.OK},
		"none":      {nil, codes.Unavailable},
		"two":       {[]*url.URL{RoleURI(Gateway), RoleURI(Executor)}, codes.Unavailable},
		"elsewhere": {[]*url.URL{{Scheme: "spiffe", Host: "example.com", Path: "/role/gateway"}}, codes.Unavailable},
	} {
		m := write(Gateway, c.uris...)
		f := &Files{now: time.Now}
		f.cur.Store(m)
		if err := check(t, dial(t, addr, f.Client(Executor))); status.Code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := Load(filepath.Join(dir, Gateway), Gateway, quiet); (err == nil) != (c.want == codes.OK) {
			t.Errorf("%s: loading: %v", name, err)
		}
	}
}

func TestRoleNames(t *testing.T) {
	for uri, want := range map[string]string{
		"spiffe://gatehouse.internal/role/gateway":            "gateway",
		"spiffe://gatehouse.internal/role/":                   "",
		"spiffe://gatehouse.internal/role/a/b":                "",
		"spiffe://gatehouse.internal/role/gateway/":           "",
		"spiffe://gatehouse.internal/role/Gateway":            "",
		"spiffe://gatehouse.internal/role/gate%77ay":          "",
		"spiffe://gatehouse.internal/role/gateway?x":          "",
		"spiffe://gatehouse.internal/role/gateway?":           "",
		"spiffe://gatehouse.internal/role/gateway#x":          "",
		"spiffe://u@gatehouse.internal/role/gateway":          "",
		"spiffe://gatehouse.internal:1/role/gateway":          "",
		"spiffe://gatehouse.internal.example.com/role/x":      "",
		"spiffe://other/role/gateway":                         "",
		"https://gatehouse.internal/role/gateway":             "",
		"spiffe://gatehouse.internal/gateway":                 "",
		"spiffe:gatehouse.internal/role/gateway":              "",
		"spiffe://gatehouse.internal/x/../role/gateway":       "",
		"spiffe://gatehouse.internal/role/" + long("a", 1000): "",
	} {
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		if _, got, err := NameOf(&x509.Certificate{URIs: []*url.URL{u}}); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", uri, got, err)
		}
	}
}

func TestTrustDomains(t *testing.T) {
	for domain, ok := range map[string]bool{
		"gatehouse.internal":                     true,
		"production.gatehouse.internal":          true,
		"main.team-7.gatehouse.internal":         true,
		long("a", 63) + ".gatehouse.internal":    true,
		"":                                       false,
		"internal":                               false,
		".gatehouse.internal":                    false,
		"a..gatehouse.internal":                  false,
		"-a.gatehouse.internal":                  false,
		"a-.gatehouse.internal":                  false,
		"A.gatehouse.internal":                   false,
		"a_b.gatehouse.internal":                 false,
		"*.gatehouse.internal":                   false,
		"u@a.gatehouse.internal":                 false,
		"a.gatehouse.internal:1":                 false,
		"agatehouse.internal":                    false,
		"gatehouse.internal.example.com":         false,
		"a/role/gateway/b.gatehouse.internal":    false,
		"a.gatehouse.internal/role/gateway/..":   false,
		long("a", 64) + ".gatehouse.internal":    false,
		long(long("a", 60)+".", 4) + TrustDomain: false,
		"a.gatehouse.internal/x":                 false,
		"a%2egatehouse.internal":                 false,
		"b\u00fccher.gatehouse.internal":         false,
	} {
		c := &x509.Certificate{URIs: []*url.URL{{Scheme: "spiffe", Opaque: "//" + domain + "/role/gateway"}}}
		if got, role, err := NameOf(c); (err == nil) != ok || ok && (got != domain || role != Gateway) {
			t.Errorf("%q: %q, %q, %v", domain, got, role, err)
		}
	}
}

// One authority of a company signs for two installations. Neither may use the datanode of the other, and nobody becomes the gateway of one with a
// certificate for the other.
func TestInstallationsWithOneAuthority(t *testing.T) {
	root, err := newCA("test", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	load := func(at, domain, role string, names ...string) (*Files, error) {
		t.Helper()
		d := filepath.Join(dir, at, role)
		uri := &url.URL{Scheme: "spiffe", Host: domain, Path: "/role/" + role}
		c, k, err := root.issue(&x509.Certificate{
			DNSNames: names, URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}, time.Hour, time.Now())
		if err = errors.Join(err, put(d, "ca.crt", root.pem), putPair(d, c, k)); err != nil {
			t.Fatal(err)
		}
		return Load(d, role, quiet)
	}
	domains := map[string]string{"staging": "staging.gatehouse.internal", "production": "production.gatehouse.internal", "without a name": TrustDomain}
	all := map[string]map[string]*Files{}
	for at, domain := range domains {
		all[at] = map[string]*Files{}
		for _, role := range []string{Gateway, Datanode} {
			if all[at][role], err = load(at, domain, role, serverName(role, domain)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for at, theirs := range all {
		alone := serve(t, ServerOptions{Creds: theirs[Datanode].Server(Gateway), Methods: methods}, health.NewServer())
		shared := serve(t, ServerOptions{Creds: ServerFor([]*Files{theirs[Datanode]}, Gateway), Methods: methods}, health.NewServer())
		for from, ours := range all {
			want := codes.OK
			if from != at {
				want = codes.Unavailable
			}
			for _, addr := range []string{alone, shared} {
				if err := check(t, dial(t, addr, ours[Gateway].Client(Datanode))); status.Code(err) != want {
					t.Errorf("the gateway of %s at the datanode of %s: %v, want %v", from, at, err, want)
				}
			}
			// Both sides look. A caller that trusts any server of the authority is refused by the server.
			m := ours[Gateway].cur.Load()
			careless := credentials.NewTLS(&tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: m.pool, Certificates: []tls.Certificate{m.cert}, ServerName: serverName(Datanode, domains[at]),
			})
			if err := check(t, dial(t, alone, careless)); status.Code(err) != want {
				t.Errorf("the certificate of %s at the datanode of %s: %v, want %v", from, at, err, want)
			}
		}
	}

	// The two names in a certificate have to say the same.
	if _, err := load("mixed", domains["staging"], Gateway, serverName(Gateway, domains["production"])); err == nil {
		t.Error("a certificate with the names of two installations was loaded")
	}
}

func long(s string, n int) string { return strings.Repeat(s, n) }

func TestExpiry(t *testing.T) {
	dir := certs(t)
	now := time.Now()
	clock := func() time.Time { return now }
	ex, err := load(filepath.Join(dir, Executor), Executor, quiet, clock)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := load(filepath.Join(dir, Gateway), Gateway, quiet, clock)
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, ServerOptions{Creds: ex.Server(Gateway), Methods: methods}, health.NewServer())
	if err := errors.Join(ex.Check(t.Context()), check(t, dial(t, addr, gw.Client(Executor)))); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if ex.Check(t.Context()) == nil {
		t.Error("an expired certificate passes the readiness check")
	}
	if err := check(t, dial(t, addr, gw.Client(Executor))); status.Code(err) != codes.Unavailable {
		t.Errorf("an expired certificate was accepted: %v", err)
	}
	if _, err := load(filepath.Join(dir, Executor), Executor, quiet, clock); err == nil {
		t.Error("a process started with an expired certificate")
	}
}

func TestReloadKeepsWhatWorks(t *testing.T) {
	dir, other := certs(t), certs(t)
	gw := filepath.Join(dir, Gateway)
	f := files(t, dir, Gateway)
	before := f.cur.Load()
	copyFile := func(from, name string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(from, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := put(gw, name, b); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := f.reload(); changed || err != nil {
		t.Errorf("nothing changed: %v %v", changed, err)
	}
	// The steps of a replacement, seen one by one.
	for _, name := range []string{"ca.crt", "tls.key"} {
		copyFile(filepath.Join(other, Gateway), name)
		if changed, err := f.reload(); changed || err == nil || f.cur.Load() != before {
			t.Errorf("after %s: a half finished set was taken over: %v %v", name, changed, err)
		}
	}
	copyFile(filepath.Join(other, Gateway), "tls.crt")
	if changed, err := f.reload(); !changed || err != nil || f.cur.Load() == before {
		t.Errorf("complete set: %v %v", changed, err)
	}
	// Certificates that landed in the wrong directory.
	for _, name := range []string{"ca.crt", "tls.key", "tls.crt"} {
		copyFile(filepath.Join(other, Executor), name)
	}
	if changed, err := f.reload(); changed || err == nil {
		t.Error("the certificate of another role was taken over")
	}
	if err := os.Remove(filepath.Join(gw, "tls.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reload(); err == nil {
		t.Error("a missing file is no error")
	}
}

type badHealth struct {
	health_v1.UnimplementedHealthServer
}

func (badHealth) Check(ctx context.Context, r *health_v1.HealthCheckRequest) (*health_v1.HealthCheckResponse, error) {
	if role, err := PeerRole(ctx); role != Gateway || err != nil {
		return nil, status.Error(codes.Internal, "who is this?")
	}
	if r.Service != "" {
		panic("cannot handle " + r.Service)
	}
	return &health_v1.HealthCheckResponse{}, nil
}

func (badHealth) Watch(*health_v1.HealthCheckRequest, grpc.ServerStreamingServer[health_v1.HealthCheckResponse]) error {
	var none []int
	_ = none[len(none)]
	return nil
}

func TestPanicEndsOneCallOnly(t *testing.T) {
	dir := certs(t)
	var b bytes.Buffer
	addr := serve(t, ServerOptions{Creds: files(t, dir, Executor).Server(Gateway), Methods: methods, Log: slog.New(slog.NewTextHandler(&b, nil))}, badHealth{})
	c := dial(t, addr, files(t, dir, Gateway).Client(Executor))
	_, err := c.Check(t.Context(), &health_v1.HealthCheckRequest{Service: "MARKER"})
	if status.Code(err) != codes.Internal || strings.Contains(err.Error(), "MARKER") {
		t.Errorf("unary: %v", err)
	}
	if err := watch(t, c); status.Code(err) != codes.Internal || strings.Contains(err.Error(), "index") {
		t.Errorf("stream: %v", err)
	}
	if err := check(t, c); err != nil {
		t.Errorf("the server does not work any more: %v", err)
	}
	if log := b.String(); strings.Contains(log, "MARKER") || !strings.Contains(log, "index out of range") || !strings.Contains(log, "Health/Watch") {
		t.Errorf("log: %s", log)
	}
}

// counting is a replica that counts its calls.
type counting struct {
	health_v1.UnimplementedHealthServer
	calls atomic.Int32
}

func (c *counting) Check(context.Context, *health_v1.HealthCheckRequest) (*health_v1.HealthCheckResponse, error) {
	c.calls.Add(1)
	return &health_v1.HealthCheckResponse{}, nil
}

// A client is connected and busy when a second replica starts. Nothing but the end of its connection makes it look for others.
func TestNewReplicaGetsWork(t *testing.T) {
	dir := certs(t)
	var first, second counting
	opts := ServerOptions{Creds: files(t, dir, Executor).Server(Gateway), Methods: methods, renewEvery: 200 * time.Millisecond}
	addresses := []resolver.Address{{Addr: serve(t, opts, &first)}}
	names := manual.NewBuilderWithScheme("names")
	names.InitialState(resolver.State{Addresses: addresses})
	added := make(chan struct{})
	names.ResolveNowCallback = func(resolver.ResolveNowOptions) {
		select {
		case <-added:
			go names.UpdateState(resolver.State{Addresses: addresses}) // the callback runs under locks that UpdateState needs
		default:
		}
	}
	conn, err := Dial("names:///executor", files(t, dir, Gateway).Client(Executor), grpc.WithResolvers(names))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := health_v1.NewHealthClient(conn)
	if err := check(t, client); err != nil {
		t.Fatal(err)
	}
	addresses = append(addresses, resolver.Address{Addr: serve(t, opts, &second)})
	close(added)
	for start := time.Now(); second.calls.Load() < 10; {
		if err := check(t, client); err != nil {
			t.Fatalf("a call was lost: %v", err)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("the new replica got %d calls and the old one %d", second.calls.Load(), first.calls.Load())
		}
	}
}

func TestMethodList(t *testing.T) {
	s := grpc.NewServer()
	health_v1.RegisterHealthServer(s, health.NewServer())
	if err := methods.Check(s); err != nil {
		t.Error(err)
	}
	err := Methods{health_v1.Health_Check_FullMethodName: {Gateway}, health_v1.Health_Watch_FullMethodName: {}, "/x.Y/Z": {Gateway}}.Check(s)
	for _, want := range []string{"no role may call /grpc.health.v1.Health/Watch", "no role may call /grpc.health.v1.Health/List", "there is no method /x.Y/Z"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q is missing in: %v", want, err)
		}
	}
	// A method that was forgotten is refused, and so is everything on a server without TLS.
	dir := certs(t)
	addr := serve(t, ServerOptions{Creds: files(t, dir, Executor).Server(Gateway)}, health.NewServer())
	if err := check(t, dial(t, addr, files(t, dir, Gateway).Client(Executor))); status.Code(err) != codes.PermissionDenied {
		t.Errorf("not listed: %v", err)
	}
	addr = serve(t, ServerOptions{Creds: insecure.NewCredentials(), Methods: methods}, health.NewServer())
	if err := check(t, dial(t, addr, insecure.NewCredentials())); status.Code(err) != codes.Unauthenticated {
		t.Errorf("no TLS: %v", err)
	}
}

// The CA changes while the roles run. Every new connection must work at every moment, and a stream must go on.
func TestRenewalWhileRunning(t *testing.T) {
	dir := certs(t)
	ex := poll(t, files(t, dir, Executor), 150*time.Millisecond)
	gw := poll(t, files(t, dir, Gateway), 20*time.Millisecond)
	addr := serve(t, ServerOptions{Creds: ex.Server(Gateway), Methods: methods}, health.NewServer())
	stream, err := dial(t, addr, gw.Client(Executor)).Watch(t.Context(), &health_v1.HealthCheckRequest{})
	if err == nil {
		_, err = stream.Recv()
	}
	if err != nil {
		t.Fatal(err)
	}
	oldServer, oldClient := ex.cur.Load(), gw.cur.Load()

	done := make(chan error, 1)
	go func() {
		// "Everything that expires within 59 minutes" is all of it.
		_, err := Generate(context.Background(), dir, GenerateOptions{Roles: allRoles, Valid: 2 * time.Hour, RenewBefore: 61 * time.Minute, Settle: 500 * time.Millisecond})
		done <- err
	}()
	tries := 0
	for running := true; running || bytes.Equal(ex.cur.Load().cert.Certificate[0], oldServer.cert.Certificate[0]); tries++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
		}
		if err := check(t, dial(t, addr, gw.Client(Executor))); err != nil {
			t.Fatalf("connection %d: %v", tries, err)
		}
		if t.Context().Err() != nil {
			t.Fatal("the new certificate never arrived")
		}
	}
	if err := check(t, dial(t, addr, gw.Client(Executor))); err != nil {
		t.Fatalf("afterwards: %v", err)
	}
	if bytes.Equal(gw.cur.Load().cert.Certificate[0], oldClient.cert.Certificate[0]) {
		t.Error("the client still uses the old certificate")
	}
	if tries < 10 {
		t.Errorf("only %d connections", tries)
	}
	if err := stream.CloseSend(); err != nil {
		t.Errorf("the stream broke: %v", err)
	}
	if stream.Context().Err() != nil {
		t.Error("the stream ended")
	}
}

func TestGenerate(t *testing.T) {
	opts := GenerateOptions{Roles: allRoles, Valid: time.Hour, RenewBefore: time.Minute}
	for _, c := range []struct {
		name string
		do   func(t *testing.T, dir string)
		made bool
	}{
		{"complete", func(*testing.T, string) {}, false},
		{"a key is missing", func(t *testing.T, d string) { remove(t, filepath.Join(d, Gateway, "tls.key")) }, true},
		{"a directory is missing", func(t *testing.T, d string) { remove(t, filepath.Join(d, Datanode)) }, true},
		{"a file is empty", func(t *testing.T, d string) { write(t, filepath.Join(d, Executor, "tls.crt"), nil) }, true},
		{"another run was interrupted between two roles", func(t *testing.T, d string) {
			other := certs(t)
			remove(t, filepath.Join(d, Gateway))
			if err := os.CopyFS(filepath.Join(d, Gateway), os.DirFS(filepath.Join(other, Gateway))); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"two roles are swapped", func(t *testing.T, d string) {
			for _, m := range [][2]string{{Gateway, "x"}, {Executor, Gateway}, {"x", Executor}} {
				if err := os.Rename(filepath.Join(d, m[0]), filepath.Join(d, m[1])); err != nil {
					t.Fatal(err)
				}
			}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := certs(t)
			c.do(t, dir)
			made, err := Generate(t.Context(), dir, opts)
			if made != c.made || err != nil {
				t.Fatalf("made %v, %v", made, err)
			}
			if err := consistent(dir, allRoles, time.Now()); err != nil {
				t.Error(err)
			}
			if made, err := Generate(t.Context(), dir, opts); made || err != nil {
				t.Errorf("the run after that: made %v, %v", made, err)
			}
		})
	}
	dir := certs(t)
	if made, err := generate(t.Context(), dir, opts, time.Now().Add(59*time.Minute+30*time.Second)); !made || err != nil {
		t.Errorf("about to expire: made %v, %v", made, err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The key of the CA can make a certificate for any role, so it may lie around only when somebody asked for it.
func TestCAKeyIsForgotten(t *testing.T) {
	caKeys := func(dir string) (n int) {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if strings.HasSuffix(p, ".key") && info.Mode().Perm() != 0o600 {
				t.Errorf("%s has mode %v", p, info.Mode())
			}
			for _, root := range []string{filepath.Join(filepath.Dir(p), "ca.crt"), filepath.Join(filepath.Dir(p), "tls.crt")} {
				if pair, err := tls.LoadX509KeyPair(root, p); err == nil && pair.Leaf.IsCA {
					n++
					break
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	dir := t.TempDir()
	o := GenerateOptions{Roles: allRoles, Valid: time.Hour, RenewBefore: time.Minute, ServerNames: []string{"gatehouse.localhost"}}
	if _, err := Generate(t.Context(), dir, o); err != nil {
		t.Fatal(err)
	}
	if n := caKeys(dir); n != 0 {
		t.Errorf("%d keys of a CA were written", n)
	}

	dir = t.TempDir()
	o.KeepCAKey = true
	if _, err := Generate(t.Context(), dir, o); err != nil {
		t.Fatal(err)
	}
	if n := caKeys(dir); n != 1 {
		t.Errorf("%d keys of a CA, want the one that was asked for", n)
	}
	// With the kept CA a renewal changes no root, so nothing has to settle.
	roots, _ := os.ReadFile(filepath.Join(dir, Gateway, "ca.crt"))
	cert, _ := os.ReadFile(filepath.Join(dir, Gateway, "tls.crt"))
	o.Settle = time.Hour
	if made, err := generate(t.Context(), dir, o, time.Now().Add(59*time.Minute+30*time.Second)); !made || err != nil {
		t.Fatalf("made %v, %v", made, err)
	}
	roots2, _ := os.ReadFile(filepath.Join(dir, Gateway, "ca.crt"))
	cert2, _ := os.ReadFile(filepath.Join(dir, Gateway, "tls.crt"))
	if !bytes.Equal(roots, roots2) || bytes.Equal(cert, cert2) {
		t.Error("want a new certificate from the same root")
	}
	write(t, filepath.Join(dir, "ca", "tls.key"), []byte("broken"))
	if _, err := generate(t.Context(), dir, o, time.Now().Add(2*time.Hour)); err == nil {
		t.Error("a kept CA that cannot be read was replaced without a word")
	}
}

// After two changes of the CA the first one is no longer trusted.
func TestOldRootsLeave(t *testing.T) {
	dir := certs(t)
	first, err := os.ReadFile(filepath.Join(dir, Gateway, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	has := func() (bool, int) {
		b, err := os.ReadFile(filepath.Join(dir, Gateway, "ca.crt"))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(b, first), bytes.Count(b, []byte("BEGIN CERTIFICATE"))
	}
	for i, want := range []bool{true, false, false} {
		o := GenerateOptions{Roles: allRoles, Valid: time.Duration(i+2) * time.Hour, RenewBefore: time.Duration(i+1)*time.Hour + time.Minute}
		if made, err := Generate(t.Context(), dir, o); !made || err != nil {
			t.Fatal(made, err)
		}
		if got, n := has(); got != want || n != 2 {
			t.Errorf("after renewal %d: first root %v, %d roots", i+1, got, n)
		}
	}
}

func TestServerCertificate(t *testing.T) {
	dir := t.TempDir()
	o := GenerateOptions{Roles: allRoles, ServerNames: []string{"gatehouse.localhost", "gateway"}, Valid: 10 * 365 * 24 * time.Hour, RenewBefore: time.Hour}
	run := func(want bool) {
		t.Helper()
		if made, err := Generate(t.Context(), dir, o); made != want || err != nil {
			t.Fatalf("made %v, %v", made, err)
		}
	}
	run(true)
	run(false)
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server", "tls.crt"), filepath.Join(dir, "server", "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if life := time.Until(pair.Leaf.NotAfter); life > browserLife {
		t.Errorf("lives for %v, which browsers refuse", life)
	}
	pool := func(role string) *x509.CertPool {
		b, err := os.ReadFile(filepath.Join(dir, role, "ca.crt"))
		if err != nil {
			t.Fatal(err)
		}
		p := x509.NewCertPool()
		p.AppendCertsFromPEM(b)
		return p
	}
	for _, name := range o.ServerNames {
		if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: pool("server"), DNSName: name}); err != nil {
			t.Error(err)
		}
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: pool(Gateway)}); err == nil {
		t.Error("the certificate for browsers comes from the CA of the roles")
	}
	if _, _, err := NameOf(pair.Leaf); err == nil {
		t.Error("the certificate for browsers has a role")
	}
	o.ServerNames = append(o.ServerNames, "other.localhost")
	run(true)
	run(false)
}

func TestWrongGenerateOptions(t *testing.T) {
	for name, o := range map[string]GenerateOptions{
		"no life":           {Roles: allRoles},
		"renews for ever":   {Roles: allRoles, Valid: time.Hour, RenewBefore: time.Hour},
		"path as role":      {Roles: []string{"../x"}, Valid: time.Hour},
		"empty role":        {Roles: []string{""}, Valid: time.Hour},
		"reserved name":     {Roles: []string{"ca"}, Valid: time.Hour},
		"twice":             {Roles: []string{Gateway, Gateway}, Valid: time.Hour},
		"address as a name": {ServerNames: []string{"https://example.com"}, Valid: time.Hour},
	} {
		dir := t.TempDir()
		if made, err := Generate(t.Context(), dir, o); made || err == nil {
			t.Errorf("%s: made %v, %v", name, made, err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: files were written", name)
		}
	}
	dir := certs(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	o := GenerateOptions{Roles: allRoles, Valid: 2 * time.Hour, RenewBefore: 61 * time.Minute, Settle: time.Hour}
	if _, err := Generate(ctx, dir, o); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while waiting: %v", err)
	}
	if err := consistent(dir, allRoles, time.Now()); err != nil {
		t.Errorf("a run that was stopped while waiting broke the old certificates: %v", err)
	}
}
