package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ServerOptions configure a listener.
type ServerOptions struct {
	Listen  string // ":8080"
	Handler http.Handler
	// TLSCert and TLSKey are files. They are read again when they change. Empty: plain HTTP behind an ingress that ends TLS.
	TLSCert, TLSKey string
	Log             *slog.Logger

	WriteStall time.Duration // how long one write may take, default 30 s
	BodyTime   time.Duration // how long a client may take to send a body, default 60 s; LimitBody sets a shorter one per route
	MaxBody    int64         // the most that any route can take, default 32 MiB

	// Grace is how long running requests may go on after shutdown began, default 30 s. Then they are cancelled.
	Grace time.Duration
	// OnShutdown runs in order when shutdown begins, before the listener closes: report not ready, wait for the load balancer
	// to notice, end the streams that would stay open for ever. The context ends with the grace period.
	OnShutdown []func(context.Context)
}

// Server is one listener.
type Server struct {
	o    ServerOptions
	http *http.Server
	ln   net.Listener
	cert *Certificate
	stop context.CancelFunc
	busy atomic.Int64 // handlers that run
}

// NewServer opens the port, so an address that is in use is an error at once. Run serves it.
func NewServer(ctx context.Context, o ServerOptions) (*Server, error) {
	if o.Handler == nil {
		return nil, errors.New("server without a handler")
	}
	if (o.TLSCert == "") != (o.TLSKey == "") {
		return nil, errors.New("TLS needs both a certificate and a key file")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	o.WriteStall, o.BodyTime = orDefault(o.WriteStall, 30*time.Second), orDefault(o.BodyTime, time.Minute)
	o.MaxBody, o.Grace = orDefault(o.MaxBody, 32<<20), orDefault(o.Grace, 30*time.Second)
	base, stop := context.WithCancel(context.WithoutCancel(ctx))
	s := &Server{o: o, stop: stop}
	s.http = &http.Server{
		Handler:           s.count(WriteDeadlines(o.WriteStall)(LimitBody(o.MaxBody, o.BodyTime)(o.Handler))),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		// No WriteTimeout: it would end every stream, however alive. See WriteDeadlines.
		// The answer to a ping waits behind everything that is on its way to the receiver: megabytes in the buffers of both kernels and of a proxy.
		// PingTimeout is the time that somebody slow needs for them, and not for the ping. TCP keep-alive and WriteStall find those who are gone.
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: 250, SendPingTimeout: 30 * time.Second, PingTimeout: 10 * time.Minute, WriteByteTimeout: o.WriteStall, MaxReadFrameSize: maxFrame,
		},
		ErrorLog: slog.NewLogLogger(serverLog{o.Log.Handler()}, slog.LevelWarn),
		// Requests end with the grace period and not with ctx, or a shutdown would cut off every running call.
		BaseContext: func(net.Listener) context.Context { return base },
	}
	if o.TLSCert != "" {
		c, err := NewCertificate(o.TLSCert, o.TLSKey, o.Log)
		if err != nil {
			stop()
			return nil, err
		}
		s.cert = c
		s.http.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.Get}
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", o.Listen)
	if err != nil {
		stop()
		return nil, err
	}
	s.ln = ln
	return s, nil
}

func orDefault[T int64 | time.Duration](v, d T) T {
	if v <= 0 {
		return d
	}
	return v
}

// Addr returns the address that the server listens on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// CertificateEnds is when the certificate in use ends. Zero: the server speaks plain HTTP.
func (s *Server) CertificateEnds() time.Time {
	if s.cert == nil {
		return time.Time{}
	}
	return s.cert.NotAfter()
}

// Close gives the port back when Run was never called.
func (s *Server) Close() {
	s.stop()
	_ = s.ln.Close()
}

// Run serves until ctx ends, then shuts down and returns when every request has ended, or a little after the grace period, in which
// the requests that were cancelled then can write what they have to. The error is nil after a clean shutdown.
func (s *Server) Run(ctx context.Context) error {
	defer s.stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	run, done := context.WithCancel(ctx)
	defer done()
	failed := make(chan error, 1)
	wg.Go(func() {
		if s.cert != nil {
			failed <- s.http.ServeTLS(s.ln, "", "")
			return
		}
		failed <- s.http.Serve(s.ln)
	})
	if s.cert != nil {
		wg.Go(func() { s.cert.Run(run) })
	}
	select {
	case err := <-failed:
		s.stop()
		_ = s.http.Close()
		return fmt.Errorf("listener %s: %w", s.ln.Addr(), err)
	case <-ctx.Done():
	}

	grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.o.Grace)
	defer cancel()
	for _, f := range s.o.OnShutdown {
		f(grace)
	}
	if err := s.http.Shutdown(grace); err != nil {
		s.stop() // cancels what is still running
		_ = s.http.Close()
		s.settle()
		return fmt.Errorf("listener %s: requests were still running after %v: %w", s.ln.Addr(), s.o.Grace, err)
	}
	return nil
}

func (s *Server) count(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.busy.Add(1)
		defer s.busy.Add(-1)
		next.ServeHTTP(w, r)
	})
}

// settle waits for cancelled handlers: whoever called Run closes the database next.
func (s *Server) settle() {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for end := time.Now().Add(5 * time.Second); s.busy.Load() > 0 && time.Now().Before(end); {
		<-t.C
	}
}

// serverLog takes the lines of http.Server. Handshakes that fail are the doing of clients and port scanners.
type serverLog struct{ slog.Handler }

func (h serverLog) Handle(ctx context.Context, r slog.Record) error {
	if strings.Contains(r.Message, "TLS handshake error") {
		r.Level = slog.LevelDebug
		if !h.Enabled(ctx, r.Level) {
			return nil
		}
	}
	return h.Handler.Handle(ctx, r)
}

// Certificate is a TLS certificate that follows its files, so that a renewed one needs no restart.
type Certificate struct {
	certFile, keyFile string
	log               *slog.Logger
	every             time.Duration
	pair              atomic.Pointer[loadedPair]
}

type loadedPair struct {
	cert            tls.Certificate
	certPEM, keyPEM string
}

// NewCertificate reads the files once and fails when they cannot be used.
func NewCertificate(certFile, keyFile string, log *slog.Logger) (*Certificate, error) {
	c := &Certificate{certFile: certFile, keyFile: keyFile, log: log, every: 30 * time.Second}
	if _, err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Certificate) load() (changed bool, err error) {
	cert, err := os.ReadFile(c.certFile)
	if err != nil {
		return false, err
	}
	key, err := os.ReadFile(c.keyFile)
	if err != nil {
		return false, err
	}
	if old := c.pair.Load(); old != nil && old.certPEM == string(cert) && old.keyPEM == string(key) {
		return false, nil
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return false, fmt.Errorf("%s: %w", c.certFile, err)
	}
	c.pair.Store(&loadedPair{pair, string(cert), string(key)})
	return true, nil
}

// Get is for tls.Config.GetCertificate.
func (c *Certificate) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return &c.pair.Load().cert, nil
}

// NotAfter is when the certificate in use ends.
func (c *Certificate) NotAfter() time.Time { return c.pair.Load().cert.Leaf.NotAfter }

// Run looks for new files until ctx ends. The two files are never replaced at the same moment, so a pair that does not fit is
// tried again, and the old one stays in use.
func (c *Certificate) Run(ctx context.Context) {
	t := time.NewTicker(c.every)
	defer t.Stop()
	var last string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed, err := c.load()
		switch {
		case err != nil && err.Error() != last:
			last = err.Error()
			c.log.Error("the TLS certificate cannot be read again; the old one stays in use", "error", err)
		case err != nil:
		case changed:
			c.log.Info("a new TLS certificate is in use", "expires", c.NotAfter())
		}
		if err == nil {
			last = ""
		}
	}
}
