// Command documents stands for the internet in scripts/clients-check.sh. It is the web site where the clients of this folder describe
// themselves, with a certificate of its own, and the proxy through which the gateway gets there. The gateway refuses addresses inside a
// private network, as it should, so it could not reach a site in a Compose network directly.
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
	"strings"
	"syscall"
	"time"

	"example.com/gatehouse/test/fixtures/devtls"
)

func main() {
	state := flag.String("state", "/state", "directory for the certificate that is made at the first start")
	host := flag.String("host", "clients.example.com", "name of the site")
	siteAddr := flag.String("site", ":8443", "address of the site")
	proxyAddr := flag.String("proxy", ":3128", "address of the proxy")
	forward := flag.String("forward", "", "hosts with ports, separated by commas, that the proxy also reaches over plain http")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	var err error
	if flag.Arg(0) == "healthcheck" {
		err = healthy(ctx, *proxyAddr)
	} else {
		err = serve(ctx, *state, *host, *siteAddr, *proxyAddr, strings.Split(*forward, ","))
	}
	stop()
	if err != nil {
		slog.Error("documents", "error", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, state, host, siteAddr, proxyAddr string, forward []string) error {
	pair, err := devtls.Load(state, []string{host}, time.Now())
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(siteAddr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	servers := []*http.Server{
		{Addr: siteAddr, Handler: site(host, slog.Default()), TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}},
		// The proxy opens last, so whoever reaches it finds the site too.
		{Addr: proxyAddr, Handler: newProxy(host, "127.0.0.1:"+port, forward, slog.Default())},
	}
	for _, s := range servers {
		s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout = 10*time.Second, 30*time.Second, time.Minute, time.Minute
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.Addr)
		if err != nil {
			return err
		}
		go func() { // ends with Close
			if s.TLSConfig != nil {
				cancel(s.ServeTLS(l, "", ""))
			} else {
				cancel(s.Serve(l))
			}
		}()
	}
	<-ctx.Done()
	for _, s := range servers {
		_ = s.Close() // nobody waits for an answer of a fixture that is stopped
	}
	if cause := context.Cause(ctx); !errors.Is(cause, context.Canceled) {
		return cause
	}
	return nil
}

func healthy(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+port)
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	return c.Close()
}
