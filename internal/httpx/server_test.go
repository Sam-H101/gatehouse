package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// running starts a server and returns the function that begins its shutdown and waits for it.
func running(t testing.TB, s *Server) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- s.Run(ctx) }()
	var once atomic.Bool
	stop = func() error {
		cancel()
		if !once.CompareAndSwap(false, true) {
			return nil
		}
		select {
		case err := <-ended:
			return err
		case <-time.After(20 * time.Second):
			return errors.New("the server does not end")
		}
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func newServer(t testing.TB, o ServerOptions) *Server {
	t.Helper()
	o.Listen = "127.0.0.1:0"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel() // requests must not depend on it: a shutdown lets them finish
	s, err := NewServer(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestServerSetup(t *testing.T) {
	h := http.NotFoundHandler()
	s := newServer(t, ServerOptions{Handler: h})
	if s.http.ReadHeaderTimeout <= 0 || s.http.IdleTimeout <= 0 || s.http.WriteTimeout != 0 || s.http.ReadTimeout != 0 || s.http.MaxHeaderBytes <= 0 {
		t.Errorf("%+v", s.http)
	}
	dir := t.TempDir()
	for name, o := range map[string]ServerOptions{
		"port in use":         {Listen: s.Addr().String(), Handler: h},
		"no handler":          {Listen: "127.0.0.1:0"},
		"certificate, no key": {Listen: "127.0.0.1:0", Handler: h, TLSCert: "x"},
		"key, no certificate": {Listen: "127.0.0.1:0", Handler: h, TLSKey: "x"},
		"missing files":       {Listen: "127.0.0.1:0", Handler: h, TLSCert: filepath.Join(dir, "a"), TLSKey: filepath.Join(dir, "b")},
	} {
		if _, err := NewServer(t.Context(), o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s.Close()
	s2, err := NewServer(t.Context(), ServerOptions{Listen: s.Addr().String(), Handler: h})
	if err != nil {
		t.Fatalf("Close did not give the port back: %v", err)
	}
	s2.Close()

	s3 := newServer(t, ServerOptions{Handler: h})
	_ = s3.ln.Close()
	if err := s3.Run(t.Context()); err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Errorf("a listener that fails: %v", err)
	}
}

func TestServerLimitsBodies(t *testing.T) {
	s := newServer(t, ServerOptions{MaxBody: 10, BodyTime: 100 * time.Millisecond, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			WriteError(w, r, err)
		}
	})})
	running(t, s)
	resp, err := http.Post("http://"+s.Addr().String(), "text/plain", strings.NewReader("more than ten"))
	if err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("%v %v", resp, err)
	}
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\na")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "HTTP/1.1 400" {
		t.Errorf("a body that never ends: %q %v", b, err)
	}
}

func TestShutdown(t *testing.T) {
	var log []string // the hooks and the check afterwards run one after the other
	inside, finish := make(chan struct{}), make(chan struct{})
	var address string
	reach := func() error {
		c, err := net.DialTimeout("tcp", address, time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	s := newServer(t, ServerOptions{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(inside)
			<-finish
			if r.Context().Err() != nil {
				t.Error("the shutdown cancelled a running request")
			}
			fmt.Fprint(w, "done")
		}),
		OnShutdown: []func(context.Context){
			func(ctx context.Context) {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
					t.Error("the hook has no time limit, or none left")
				}
				if err := reach(); err != nil {
					t.Errorf("the port was closed before the load balancer could notice: %v", err)
				}
				log = append(log, "first")
			},
			func(context.Context) { log = append(log, "second"); close(finish) },
		},
	})
	address = s.Addr().String()
	stop := running(t, s)
	answer := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + address)
		if err != nil {
			answer <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		answer <- string(b)
	}()
	<-inside
	if err := stop(); err != nil {
		t.Error(err)
	}
	if a := <-answer; a != "done" {
		t.Errorf("the running request got %q", a)
	}
	if fmt.Sprint(log) != "[first second]" {
		t.Error(log)
	}
	if reach() == nil {
		t.Error("the port is still open")
	}
}

// A request that does not end is cancelled after the grace period, and Run waits until its handler is out.
func TestGraceEnds(t *testing.T) {
	inside := make(chan struct{})
	var ended atomic.Bool
	s := newServer(t, ServerOptions{Grace: 200 * time.Millisecond, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(inside)
		<-r.Context().Done()
		time.Sleep(200 * time.Millisecond) // writes what it has to
		ended.Store(true)
	})})
	stop := running(t, s)
	go func() {
		if resp, err := http.Get("http://" + s.Addr().String()); err == nil {
			resp.Body.Close()
		}
	}()
	<-inside
	start := time.Now()
	err := stop()
	if !errors.Is(err, context.DeadlineExceeded) || !ended.Load() {
		t.Errorf("%v, the handler ended: %v", err, ended.Load())
	}
	if d := time.Since(start); d < 200*time.Millisecond || d > 4*time.Second {
		t.Errorf("it took %v", d)
	}
}

func TestCertificateReload(t *testing.T) {
	ca := newAuthority(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	write := func(file string, b []byte) {
		t.Helper()
		// In one step: a reload that finds the file empty is right to log another error, and this test counts them.
		if err := errors.Join(os.WriteFile(file+".new", b, 0o600), os.Rename(file+".new", file)); err != nil {
			t.Fatal(err)
		}
	}
	cert, key := ca.issue(t, "first.example.com")
	write(certFile, cert)
	write(keyFile, key)
	var log logBuffer
	s := newServer(t, ServerOptions{TLSCert: certFile, TLSKey: keyFile, Log: jsonLog(&log), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Proto) })})
	s.cert.every = 5 * time.Millisecond
	stop := running(t, s)
	name := func() string {
		c, err := tls.Dial("tcp", s.Addr().String(), &tls.Config{RootCAs: pool})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	until := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("never: %s", what)
			}
		}
	}
	if n := name(); n != "first.example.com" {
		t.Fatal(n)
	}
	if left := time.Until(s.CertificateEnds()); left <= 0 || left > 2*time.Hour {
		t.Errorf("the certificate ends in %s", left)
	}
	cert, key = ca.issue(t, "second.example.com")
	write(certFile, cert) // the key is still the old one
	until("the error is in the log", func() bool { return strings.Contains(log.String(), "cannot be read again") })
	time.Sleep(50 * time.Millisecond)
	if n := name(); n != "first.example.com" {
		t.Errorf("a certificate without its key is in use: %s", n)
	}
	if n := strings.Count(log.String(), "cannot be read again"); n != 1 {
		t.Errorf("the same error %d times in the log", n)
	}
	write(keyFile, key)
	until("the second certificate", func() bool { return name() == "second.example.com" })
	write(certFile, []byte("garbage"))
	until("the next error is in the log", func() bool { return strings.Count(log.String(), "cannot be read again") == 2 })
	if n := name(); n != "second.example.com" {
		t.Error(n)
	}

	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}}
	resp, err := c.Get("https://" + s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	c.CloseIdleConnections()
	if string(b) != "HTTP/2.0" {
		t.Errorf("%q", b)
	}
	if _, err := tls.Dial("tcp", s.Addr().String(), &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS11}); err == nil { //nolint:gosec // it must be refused
		t.Error("TLS 1.1 was accepted")
	}
	until("the failed handshake is in the log", func() bool { return strings.Contains(log.String(), "TLS handshake error") })
	for l := range strings.Lines(log.String()) {
		if strings.Contains(l, "TLS handshake error") && !strings.Contains(l, `"level":"DEBUG"`) {
			t.Errorf("a port scanner writes to our log: %s", l)
		}
	}
	if err := stop(); err != nil {
		t.Error(err)
	}
}
