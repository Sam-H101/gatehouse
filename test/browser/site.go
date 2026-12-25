// Package browser drives a real browser through the web interface, for the tests of every screen. It needs the services of
// scripts/test-env.sh up full.
//
//	site := browser.Serve(t, handler) // screens with something invented behind them, or
//	site := browser.Gateway(t)        // the whole program, with PostgreSQL and a sign-in at the test provider
//
//	tab := site.Tab()
//	tab.SignIn("alice")
//	tab.Open("/agents")
//	tab.Follow("New agent")
//	tab.Fill("Slug", "helper")
//	tab.Follow("Create agent")
//	tab.See("The agent Helper was created.")
//	tab.Screens("agent")
//	tab.Walk()
//
// Each tab has a browser profile of its own. A test fails when a page breaks its content security policy, writes an error to the console, asks
// for something that fails or that does not belong to the site: nothing has to be called for that. Expect names the exceptions.
//
// Everything is found by what a person or a screen reader reads: the text of a link or a button, the label of a field.
package browser

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

const (
	// Host is where the browser finds the site. The test provider has it registered, and cookies need https.
	Host   = "gatehouse.localhost:8443"
	Origin = "https://" + Host
)

// Site is something that serves pages, and the way to it for the browser.
type Site struct {
	t       testing.TB
	browser context.Context
	proxy   string

	mu     sync.Mutex
	routes map[string]string // host with port, and where it really is
}

// service returns the address of a test service. Without it the test is skipped, but not where everything has to run.
func service(t testing.TB, name string) string {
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

// Serve shows a handler to the browser at Origin.
func Serve(t testing.TB, h http.Handler) *Site {
	t.Helper()
	chrome := service(t, "GATEHOUSE_TEST_CHROME")
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError) // the browser tries once whether the certificate is good
	s.StartTLS()                                                                // the browser does not check the certificate
	t.Cleanup(s.Close)
	return newSite(t, chrome, s.Listener.Addr().String())
}

// newSite makes the way from the browser to an address of this process.
func newSite(t testing.TB, chrome, address string) *Site {
	t.Helper()
	s := &Site{t: t, routes: map[string]string{Host: address}}
	s.serveProxy(chrome)
	ctx, stop := remote.NewAllocator(context.Background(), chrome) // t.Context ends before the clean-up, and closing a tab needs a browser
	t.Cleanup(stop)
	ctx, stopFirst := chromedp.NewContext(ctx, chromedp.WithErrorf(t.Logf), chromedp.WithLogf(func(string, ...any) {}))
	t.Cleanup(stopFirst)
	if err := chromedp.Do(ctx); err != nil { // the connection lives as long as this context
		t.Fatalf("the browser at %s: %v", chrome, err)
	}
	s.browser = ctx
	return s
}

// Route lets the browser reach another host, such as the callback of an application. address is where the host really is.
func (s *Site) Route(host, address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[host] = address
}

func (s *Site) route(host string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.routes[host]
	return a, ok
}

// serveProxy starts the proxy that all tabs use. The browser runs elsewhere and does not know the names of the site and of the provider. And
// because everything goes through here, a page that asks for something from outside is found.
func (s *Site) serveProxy(chrome string) {
	s.t.Helper()
	u, err := url.Parse(chrome)
	if err != nil {
		s.t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		s.t.Fatal(err)
	}
	self := conn.LocalAddr().(*net.TCPAddr).IP.String() // where the browser reaches this process
	conn.Close()
	ln, err := net.Listen("tcp", net.JoinHostPort(self, "0"))
	if err != nil {
		s.t.Fatal(err)
	}
	var open sync.WaitGroup
	ctx, stop := context.WithCancel(context.Background())
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	dial := func(ctx context.Context, network, host string) (net.Conn, error) {
		to, ok := s.route(host)
		if !ok {
			return nil, errors.New("no way to " + host)
		}
		return dialer.DialContext(ctx, network, to)
	}
	transport := &http.Transport{DialContext: dial}
	forward := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = "http", r.In.Host
			if r.In.URL.Port() == "" {
				r.Out.URL.Host += ":80"
			}
			r.Out.Host = r.In.Host
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if r.Method != http.MethodConnect && r.URL.Port() == "" {
			host += ":80"
		}
		if _, ok := s.route(host); !ok {
			s.stray(host)
			http.Error(w, "not part of this test", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodConnect {
			forward.ServeHTTP(w, r)
			return
		}
		there, err := dial(r.Context(), "tcp", host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		here, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			there.Close()
			return
		}
		open.Go(func() { tunnel(ctx, here, there) })
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(ln) }()
	s.t.Cleanup(func() {
		stop()
		server.Close()
		<-done
		open.Wait()
		transport.CloseIdleConnections()
	})
	s.proxy = "http://" + ln.Addr().String()
}

func tunnel(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	_, _ = io.WriteString(a, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{}, 2)
	pipe := func(to, from net.Conn) {
		_, _ = io.Copy(to, from)
		to.Close()
		from.Close()
		done <- struct{}{}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
}

// stray notes that the browser wanted to go somewhere else.
func (s *Site) stray(host string) {
	s.t.Errorf("a page wants something from %s", host)
}
