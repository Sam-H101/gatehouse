// Command mockapi is the internal API of the local stack and of the integration tests: a small ticket system with a bearer token,
// and calls that are slow, fail, answer with too much or redirect. /openapi.yaml describes it.
//
// The same API is served over HTTPS and over plain HTTP. The plain port also hands out the certificate to trust.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"example.com/gatehouse/test/fixtures/devtls"
)

const (
	plainAddr = ":8080"
	tlsAddr   = ":8443"
)

func main() {
	state := flag.String("state", "/state", "directory for the certificate that is made at the first start")
	token := flag.String("token-file", "/run/secrets/token", "bearer token that callers need")
	names := flag.String("names", "mock-api,mock-api.example.com,localhost,127.0.0.1", "names in the certificate")
	overTLS := flag.String("https", tlsAddr, "where to listen for HTTPS")
	plain := flag.String("http", plainAddr, "where to listen for plain HTTP")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	var err error
	if flag.Arg(0) == "healthcheck" {
		err = healthy(ctx, "http://127.0.0.1"+plainAddr+"/healthz")
	} else {
		err = serve(ctx, *state, *token, strings.Split(*names, ","), *overTLS, *plain)
	}
	stop()
	if err != nil {
		slog.Error("mockapi", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, state, tokenFile string, names []string, overTLS, inPlain string) error {
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return fmt.Errorf("%s is empty", tokenFile)
	}
	pair, err := devtls.Load(state, names, time.Now())
	if err != nil {
		return err
	}
	api := newServer(token, time.Now).handler()
	plain := http.NewServeMux()
	plain.Handle("/", api)
	plain.HandleFunc("GET /tls.crt", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(state, devtls.CertFile))
	})

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// The plain port opens last, so whoever reaches it finds the other one too.
	servers := []*http.Server{
		{Addr: overTLS, Handler: api, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}},
		{Addr: inPlain, Handler: plain},
	}
	at := make([]string, len(servers))
	for i, s := range servers {
		// Writing may take longer than the slowest answer.
		s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = 10*time.Second, 30*time.Second, (maxSlow+60)*time.Second, time.Minute
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.Addr)
		if err != nil {
			return err
		}
		at[i] = l.Addr().String()
		go func() { // ends with Shutdown
			if s.TLSConfig != nil {
				cancel(s.ServeTLS(l, "", ""))
			} else {
				cancel(s.Serve(l))
			}
		}()
	}
	slog.Info("serving", "https", at[0], "http", at[1])

	<-ctx.Done()
	cause := context.Cause(ctx)
	grace, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	for _, s := range servers {
		_ = s.Shutdown(grace) // what is still open after the grace time ends with the process
	}
	if errors.Is(cause, context.Canceled) {
		return nil // asked to stop
	}
	return cause
}

func healthy(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("health: %s", res.Status)
	}
	return nil
}
