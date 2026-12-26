package connector

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/secrets"
)

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

// opened is what the operator of the tests lets a connector name.
var opened = open(append(loopback, netip.MustParsePrefix("192.0.2.0/24")))

func open(list []netip.Prefix) *httpx.Opened {
	o, err := httpx.NewOpened(list)
	if err != nil {
		panic(err)
	}
	return o
}

// names is what the resolver of this test process knows. The names end in .test.example, so every test has its own.
var names sync.Map // string to func() []netip.Addr

func resolve(name string, f func() []netip.Addr) { names.Store(name, f) }

func always(addresses ...string) func() []netip.Addr {
	var out []netip.Addr
	for _, a := range addresses {
		out = append(out, netip.MustParseAddr(a))
	}
	return func() []netip.Addr { return out }
}

func TestMain(m *testing.M) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go nameServer(pc)
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	resolve("api.test.example", always("127.0.0.1"))
	code := m.Run()
	pc.Close()
	os.Exit(code)
}

func nameServer(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := buf[:n]
		name, i := "", 12
		for q[i] != 0 {
			name += string(q[i+1:i+1+int(q[i])]) + "."
			i += 1 + int(q[i])
		}
		kind := binary.BigEndian.Uint16(q[i+1:])
		question := q[12 : i+5]
		var answers []byte
		count, code := 0, byte(3)
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		f, ok := names.Load(name)
		if !ok && !strings.Contains(name, ".") { // the database of the test network
			if known, err := new(net.Resolver).LookupNetIP(context.Background(), "ip4", name); err == nil {
				f, ok = func() []netip.Addr { return known }, true
			}
		}
		if ok {
			code = 0
			for _, a := range f.(func() []netip.Addr)() {
				a = a.Unmap()
				if a.Is4() != (kind == 1) || kind != 1 && kind != 28 {
					continue
				}
				count++
				answers = append(answers, 0xc0, 12, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 0, 0, byte(len(a.AsSlice())))
				answers = append(answers, a.AsSlice()...)
			}
		}
		out := append([]byte{q[0], q[1], 0x81, 0x80 | code, 0, 1, 0, byte(count), 0, 0, 0, 0}, question...)
		_, _ = pc.WriteTo(append(out, answers...), from)
	}
}

// authority makes certificates.
type authority struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  string
}

func newAuthority() (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &authority{key, cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}, err
}

// issue makes a certificate and its key, one below the other. life is counted from a day ago.
func (a *authority) issue(t testing.TB, name string, life time.Duration) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour).Add(life),
		DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if name == "api.test.example" {
		tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}

var (
	ownAuthority     = sync.OnceValues(newAuthority)
	foreignAuthority = sync.OnceValues(newAuthority)
)

func own(t testing.TB) *authority {
	t.Helper()
	a, err := ownAuthority()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// serve starts an API at https://api.test.example:<port>.
func serve(t testing.TB, h http.HandlerFunc, change ...func(*httptest.Server)) (address string) {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	pair := []byte(own(t).issue(t, "api.test.example", 48*time.Hour))
	cert, err := tls.X509KeyPair(pair, pair)
	if err != nil {
		t.Fatal(err)
	}
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	for _, f := range change {
		f(s)
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return "https://api.test.example:" + port(s)
}

func port(s *httptest.Server) string {
	_, p, _ := net.SplitHostPort(s.Listener.Addr().String())
	return p
}

// lines is a log that can be read while others write.
type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// clock stands still unless a test moves it.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type world struct {
	*Runtime
	log    *lines
	clock  *clock
	spans  *tracetest.InMemoryExporter
	reg    *prometheus.Registry
	box    secrets.Box
	mu     sync.Mutex
	pauses []time.Duration
}

func newWorld(t testing.TB, change ...func(*Options)) *world {
	t.Helper()
	w := &world{log: &lines{}, clock: &clock{now: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}, spans: tracetest.NewInMemoryExporter(), reg: prometheus.NewRegistry()}
	box, err := secrets.NewKeyring(secrets.Key{ID: "test", Key: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	w.box = box
	provider := trace.NewTracerProvider(trace.WithSyncer(w.spans))
	o := Options{
		Box: box, Opened: opened, Log: slog.New(slog.NewTextHandler(w.log, &slog.HandlerOptions{Level: slog.LevelDebug})), Metrics: w.reg, Tracer: provider.Tracer("test"), Now: w.clock.Now,
		pause: func(ctx context.Context, d time.Duration) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.pauses = append(w.pauses, d)
			return ctx.Err()
		},
	}
	for _, f := range change {
		f(&o)
	}
	if w.Runtime, err = New(o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	return w
}

// settings are good ones for the API at address.
func settings(t testing.TB, address string, change ...func(*Settings)) *Settings {
	t.Helper()
	s := &Settings{
		ID: uuid.MustParse("00000000-0000-7000-8000-0000000000c1"), Slug: "tickets", Name: "Ticket system", BaseURL: address + "/v1", Auth: Auth{Kind: Public},
		CA: own(t).pem, Networks: loopback, Timeout: 20 * time.Second, MaxRequest: 1 << 20, MaxResponse: 1 << 20,
	}
	for _, f := range change {
		f(s)
	}
	return s
}

func signsWith(a Auth, secret string) func(*Settings) {
	return func(s *Settings) { s.Auth, s.Credential = a, NewCredential(secret) }
}

func (w *world) host(t testing.TB, s *Settings) *host {
	t.Helper()
	if err := s.Check(opened); err != nil {
		t.Fatal(err)
	}
	h, err := w.newHost(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.client.CloseIdleConnections)
	return h
}

func get(change ...func(*Operation)) *Operation {
	o := &Operation{
		Slug: "get_ticket", Description: "Read a ticket.", Method: "GET", Path: "/tickets/{id}", AuditArgs: "redacted",
		Input:  json.RawMessage(`{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":["string","integer","array","object"]},"q":{},"h":{}}}`),
		Params: json.RawMessage(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"X-Note"}}`),
	}
	for _, f := range change {
		f(o)
	}
	return o
}

func post(change ...func(*Operation)) *Operation {
	o := &Operation{
		Slug: "create_ticket", Description: "Create a ticket.", Method: "POST", Path: "/tickets", Mutates: true, AuditArgs: "redacted",
		Input:  json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"title":{},"body":{}}}`),
		Params: json.RawMessage(`{"title":{"in":"body","name":"title"},"body":{"in":"body","name":"body"}}`),
	}
	for _, f := range change {
		f(o)
	}
	return o
}

func (w *world) tool(t testing.TB, h *host, o *Operation) *catalog.Tool {
	t.Helper()
	op, err := o.compile()
	if err != nil {
		t.Fatal(err)
	}
	return h.tool(o, op)
}

// run calls a tool like the engine: arguments through the input schema.
func run(ctx context.Context, tool *catalog.Tool, args string) (*catalog.Result, error) {
	in, err := tool.Input.Decode(json.RawMessage(args))
	if err != nil {
		return nil, err
	}
	return tool.Run(ctx, &catalog.Call{Tool: tool, Args: in, Progress: func(float64, float64, string) {}})
}

// must is run for a call that works.
func must(t testing.TB, tool *catalog.Tool, args string) *catalog.Result {
	t.Helper()
	r, err := run(t.Context(), tool, args)
	if err != nil {
		t.Fatalf("%s: %v", args, err)
	}
	return r
}

func kindOf(err error) core.Kind {
	if err == nil {
		return ""
	}
	return core.Public(err).Kind
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func tlsPair(text []byte) (tls.Certificate, error) { return tls.X509KeyPair(text, text) }
