package httpx

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

func client(t testing.TB, o ClientOptions) *http.Client {
	t.Helper()
	c, err := NewClient(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func get(t testing.TB, c *http.Client, address string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err == nil {
		t.Cleanup(func() { resp.Body.Close() })
	}
	return resp, err
}

// dns is a name server that asks f for the addresses of a name. nil: the name does not exist.
func dns(t testing.TB, f func(name string) []netip.Addr) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { pc.Close(); <-done })
	go func() {
		defer close(done)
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
			count := 0
			all := f(strings.TrimSuffix(name, "."))
			for _, a := range all {
				if a.Is4() != (kind == 1) {
					continue
				}
				count++
				answers = append(answers, 0xc0, 12, byte(kind>>8), byte(kind), 0, 1, 0, 0, 0, 0, 0, byte(len(a.AsSlice())))
				answers = append(answers, a.AsSlice()...)
			}
			code := byte(0)
			if all == nil {
				code = 3
			}
			out := append([]byte{q[0], q[1], 0x81, 0x80 | code, 0, 1, 0, byte(count), 0, 0, 0, 0}, question...)
			_, _ = pc.WriteTo(append(out, answers...), from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

// target counts the connections that reach it. Nothing in the corpus may.
func target(t testing.TB) (port string, reached *atomic.Int64) {
	t.Helper()
	reached = &atomic.Int64{}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "secret") }))
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			reached.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	_, port, _ = net.SplitHostPort(s.Listener.Addr().String())
	return port, reached
}

func TestAddressesInEveryForm(t *testing.T) {
	port, reached := target(t)
	res := dns(t, func(name string) []netip.Addr {
		switch name {
		case "inside.example.com", "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "0x7f.1":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		case "metadata.example.com":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}
		case "mapped.example.com":
			return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}
		case "six.example.com":
			return []netip.Addr{netip.IPv6Loopback()}
		case "both.example.com":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback(), netip.MustParseAddr("10.0.0.1")}
		}
		return nil
	})
	c := client(t, ClientOptions{AllowHTTP: true, Timeout: 3 * time.Second, resolver: res})
	hosts := []string{
		"127.0.0.1", "127.1", "2130706433", "0x7f000001", "0x7f.1", "0177.0.0.1", "127.0.0.1.", "localhost", "LOCALHOST", "localhost.", "[::1]", "[::]", "0.0.0.0", "0",
		"[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[64:ff9b::7f00:1]", "[64:ff9b::a9fe:a9fe%25eth0]", "[fe80::1%25eth0]", "[::1%25lo]", "[::ffff:127.0.0.1%25lo]",
		"169.254.169.254", "[fd00:ec2::254]", "inside.example.com", "metadata.example.com", "mapped.example.com", "six.example.com",
		"both.example.com", "%31%32%37.0.0.1", "①②⑦.⓪.⓪.①", "127。0。0。1",
	}
	for _, h := range hosts {
		resp, err := get(t, c, "http://"+h+":"+port+"/")
		if err == nil {
			t.Errorf("%s: answered with %d", h, resp.StatusCode)
		}
	}
	for _, h := range []string{"127.0.0.1", "inside.example.com", "both.example.com", "[::ffff:127.0.0.1]", "[::1%25lo]", "localhost"} {
		if _, err := get(t, c, "http://"+h+":"+port+"/"); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: refused for another reason: %v", h, err)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d connections reached a loopback server", n)
	}

	// The same server is reachable once its network is named.
	c = client(t, ClientOptions{AllowHTTP: true, AllowNetworks: loopback, resolver: res})
	for _, h := range []string{"127.0.0.1", "inside.example.com", "both.example.com"} {
		resp, err := get(t, c, "http://"+h+":"+port+"/")
		if err != nil || resp.StatusCode != 200 {
			t.Errorf("%s: %v", h, err)
		}
	}
}

// The name has an allowed address when somebody looks, and another one later.
func TestRebinding(t *testing.T) {
	port, reached := target(t)
	var asked atomic.Int64
	res := dns(t, func(string) []netip.Addr {
		if asked.Add(1) <= 2 { // the first lookup asks for both families
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	})
	c := client(t, ClientOptions{AllowHTTP: true, AllowNetworks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Timeout: 200 * time.Millisecond, resolver: res})
	for range 5 {
		if _, err := get(t, c, "http://rebind.example.com:"+port+"/"); err == nil {
			t.Error("answered")
		}
	}
	if asked.Load() < 4 {
		t.Errorf("only %d lookups, the second answer was never seen", asked.Load())
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d connections reached a loopback server", n)
	}
}

func TestSchemesAndCredentials(t *testing.T) {
	port, reached := target(t)
	strict := client(t, ClientOptions{AllowNetworks: loopback})
	for _, u := range []string{"http://127.0.0.1:" + port, "ftp://127.0.0.1:" + port, "file:///etc/passwd", "gopher://127.0.0.1:" + port} {
		if _, err := get(t, strict, u); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
	plain := client(t, ClientOptions{AllowNetworks: loopback, AllowHTTP: true})
	for _, u := range []string{"http://user:pw@127.0.0.1:" + port, "http://user@127.0.0.1:" + port, "http://:" + port, "http:///x"} {
		if _, err := get(t, plain, u); !errors.Is(err, ErrURL) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if reached.Load() != 0 {
		t.Error("a request was sent")
	}
}

func TestRedirects(t *testing.T) {
	port, reached := target(t)
	var hops atomic.Int64
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	defer s.Close()
	to := func(path, location string, status int) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			hops.Add(1)
			w.Header().Set("Location", location)
			w.WriteHeader(status)
		})
	}
	to("/other-port", "http://127.0.0.1:"+port+"/", 302)
	to("/other-host", "http://localhost:"+port+"/", 307)
	to("/metadata", "http://169.254.169.254/latest/meta-data/", 302)
	to("/scheme", "https://"+s.Listener.Addr().String()+"/", 302)
	to("/file", "file:///etc/passwd", 302)
	to("/protocol-relative", "//127.0.0.1:"+port+"/", 302)
	to("/user", "http://x:y@"+s.Listener.Addr().String()+"/end", 302)
	to("/loop", "/loop", 302)
	to("/step", "/end", 303)
	mux.HandleFunc("/end", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "end") })

	c := client(t, ClientOptions{AllowNetworks: loopback, AllowHTTP: true, SameOriginRedirects: 3})
	for _, p := range []string{"/other-port", "/other-host", "/metadata", "/scheme", "/file", "/protocol-relative", "/loop"} {
		if _, err := get(t, c, s.URL+p); !errors.Is(err, ErrRedirect) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := get(t, c, s.URL+"/user"); err == nil {
		t.Error("a redirect brought a user name with it")
	}
	if n := hops.Load(); n != 7+1+3 { // /loop: the first request and three redirects
		t.Errorf("%d requests", n)
	}
	resp, err := get(t, c, s.URL+"/step")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "end" {
		t.Errorf("%q", b)
	}
	none := client(t, ClientOptions{AllowNetworks: loopback, AllowHTTP: true})
	if _, err := get(t, none, s.URL+"/step"); !errors.Is(err, ErrRedirect) {
		t.Errorf("no redirect is the default: %v", err)
	}
	if reached.Load() != 0 {
		t.Error("a redirect was followed to another origin")
	}
}

func TestResponseLimits(t *testing.T) {
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	defer s.Close()
	body := func(path string, n int, announce bool) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			if !announce {
				w.WriteHeader(200)
				_ = http.NewResponseController(w).Flush()
			}
			_, _ = w.Write(make([]byte, n))
		})
	}
	body("/exact", 1000, true)
	body("/exact-chunked", 1000, false)
	body("/more", 1001, true)
	body("/more-chunked", 1001, false)
	body("/much", 1<<20, false)
	mux.HandleFunc("/bomb", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		_, _ = z.Write(make([]byte, 10<<20))
		z.Close()
	})
	mux.HandleFunc("/headers", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Long", strings.Repeat("x", 100<<10)) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		for {
			fmt.Fprint(w, "x")
			_ = http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("/silent", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })

	c := client(t, ClientOptions{AllowNetworks: loopback, AllowHTTP: true, MaxResponse: 1000, Timeout: time.Minute})
	read := func(path string) (int, error) {
		resp, err := get(t, c, s.URL+path)
		if err != nil {
			return 0, err
		}
		b, err := io.ReadAll(resp.Body)
		return len(b), err
	}
	for _, p := range []string{"/exact", "/exact-chunked"} {
		if n, err := read(p); n != 1000 || err != nil {
			t.Errorf("%s: %d bytes, %v", p, n, err)
		}
	}
	for _, p := range []string{"/more", "/more-chunked", "/much", "/bomb"} {
		if n, err := read(p); n > 1000 || !errors.Is(err, ErrResponseTooLarge) {
			t.Errorf("%s: %d bytes, %v", p, n, err)
		}
	}
	if _, err := read("/headers"); err == nil {
		t.Error("100 KiB of headers")
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodHead, s.URL+"/more", nil)
	if resp, err := c.Do(req); err != nil || resp.ContentLength != 1001 {
		t.Errorf("HEAD has no body to limit: %v", err)
	}

	c = client(t, ClientOptions{AllowNetworks: loopback, AllowHTTP: true, MaxResponse: 1 << 20, Timeout: 500 * time.Millisecond})
	for _, p := range []string{"/slow", "/silent"} {
		start := time.Now()
		if _, err := read(p); err == nil || errors.Is(err, ErrResponseTooLarge) || time.Since(start) > 20*time.Second {
			t.Errorf("%s: %v after %v", p, err, time.Since(start))
		}
	}
}

// authority makes certificates for tests.
type authority struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

func newAuthority(t testing.TB) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &authority{key, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (a *authority) issue(t testing.TB, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}

func (a *authority) pair(t testing.TB, name string) tls.Certificate {
	t.Helper()
	p, err := tls.X509KeyPair(a.issue(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCertificates(t *testing.T) {
	ca, other := newAuthority(t), newAuthority(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Proto, " ", r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	s.EnableHTTP2 = true
	s.Config.ErrorLog = quiet
	s.TLS = &tls.Config{Certificates: []tls.Certificate{ca.pair(t, "api.example.com")}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	s.StartTLS()
	defer s.Close()
	mine := []tls.Certificate{ca.pair(t, "gateway")}
	resp, err := get(t, client(t, ClientOptions{AllowNetworks: loopback, CA: ca.pem, Certificates: mine}), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "HTTP/2.0 gateway" {
		t.Errorf("%q", b)
	}
	for name, o := range map[string]ClientOptions{
		"no authority":         {Certificates: mine},
		"another authority":    {CA: other.pem, Certificates: mine},
		"no client credential": {CA: ca.pem},
	} {
		o.AllowNetworks = loopback
		if _, err := get(t, client(t, o), s.URL); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewClient(ClientOptions{CA: []byte("not a certificate")}); err == nil {
		t.Error("nonsense as an authority")
	}
}

// proxyServer is an HTTP proxy that notes what it was asked for and answers itself.
func proxyServer(t testing.TB) (address string, asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.RequestURI+" "+r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, "by proxy")
	}))
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}
}

func TestEgressProxy(t *testing.T) {
	port, reached := target(t)
	addr, asked := proxyServer(t)
	res := dns(t, func(name string) []netip.Addr {
		if name == "inside.example.com" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return nil // behind a proxy, outside names often do not resolve
	})
	c := client(t, ClientOptions{AllowHTTP: true, Proxy: "http://gw:pw@" + addr, resolver: res}) // the proxy itself may be anywhere
	resp, err := get(t, c, "http://outside.example.com/x")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "by proxy" {
		t.Errorf("%q", b)
	}
	if _, err := get(t, c, "https://outside.example.com/x"); err == nil {
		t.Error("the proxy refused, and yet there is an answer")
	}
	if got := fmt.Sprint(asked()); got != "[GET http://outside.example.com/x Basic Z3c6cHc= CONNECT outside.example.com:443 Basic Z3c6cHc=]" {
		t.Errorf("the proxy saw %s", got)
	}
	for _, u := range []string{"http://127.0.0.1:" + port, "http://169.254.169.254/", "http://inside.example.com:" + port, "https://[::ffff:127.0.0.1]/"} {
		if _, err := get(t, c, u); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if got := asked(); len(got) != 0 || reached.Load() != 0 {
		t.Errorf("forbidden addresses reached the proxy: %v", got)
	}

	// Only what the options say counts.
	t.Setenv("HTTP_PROXY", "http://"+addr)
	t.Setenv("http_proxy", "http://"+addr)
	if resp, err := get(t, client(t, ClientOptions{AllowHTTP: true, AllowNetworks: loopback}), "http://127.0.0.1:"+port); err != nil {
		t.Error(err)
	} else if b, _ := io.ReadAll(resp.Body); string(b) != "secret" {
		t.Errorf("%q", b)
	}
	if len(asked()) != 0 {
		t.Error("the environment chose a proxy")
	}
	for _, bad := range []string{"https://proxy.example.com", "socks5://proxy.example.com:1080", "proxy.example.com:3128", "http://", "http://proxy.example.com/path", "::"} {
		if _, err := NewClient(ClientOptions{Proxy: bad}); err == nil {
			t.Errorf("proxy %q: accepted", bad)
		}
	}
}

func errAddress(err error) string {
	if u, ok := errors.AsType[*url.Error](err); ok {
		return u.URL
	}
	return ""
}

func TestErrorText(t *testing.T) {
	c := client(t, ClientOptions{AllowHTTP: true})
	_, err := get(t, c, "http://127.0.0.1/customers/alice?token=s3cret&q=\"x\"")
	if err == nil || !strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("this test needs an error that contains the address: %v", err)
	}
	for _, e := range []error{err, fmt.Errorf("connector crm: %w", err), errors.Join(errors.New("first"), err), fmt.Errorf("calling %s: %w", errAddress(err), err)} {
		text := ErrorText(e)
		if strings.Contains(text, "s3cret") || strings.Contains(text, "alice") || !strings.Contains(text, "http://127.0.0.1") || !strings.Contains(text, "loopback") {
			t.Errorf("%s", text)
		}
	}
	if got := ErrorText(&url.Error{Op: "Get", URL: "%zz?secret", Err: io.EOF}); strings.Contains(got, "secret") {
		t.Error(got)
	}
	if ErrorText(nil) != "" || ErrorText(io.EOF) != "EOF" {
		t.Error("other errors change")
	}
}

func FuzzClientAddress(f *testing.F) {
	for _, h := range []string{"127.0.0.1", "[::1]", "[::ffff:7f00:1]", "2130706433", "localhost", "[fe80::1%25eth0]", "a@127.0.0.1", "127.0.0.1#", "127.0.0.1\\@example.com"} {
		f.Add("http://" + h + "/x")
		f.Add("https://" + h + ":443")
	}
	port, reached := target(f)
	res := dns(f, func(string) []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} })
	c := client(f, ClientOptions{AllowHTTP: true, Timeout: time.Second, resolver: res})
	f.Fuzz(func(t *testing.T, address string) {
		u, err := url.Parse(address)
		if err != nil {
			return
		}
		// Public addresses are none of a test's business: keep the host only when it cannot be one.
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate() {
			return
		}
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port()) + ":" + port
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
		if err != nil {
			return
		}
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			t.Errorf("%q: %d", address, resp.StatusCode)
		}
		if reached.Load() != 0 {
			t.Fatalf("%q reached a loopback server", address)
		}
	})
}
