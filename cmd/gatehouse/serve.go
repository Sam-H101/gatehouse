package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/tlsid"
)

func (c *cli) serve(ctx context.Context, args []string) error {
	f := c.flags("serve", "Starts the roles that the configuration names and serves until it gets SIGTERM or SIGINT.", true)
	if err := f.parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(f.config, c.environ)
	if err != nil {
		return err
	}
	app.RunAsInit(cfg)
	replica, err := os.Hostname()
	if err != nil {
		return err
	}
	log, err := c.logger(cfg, replica)
	if err != nil {
		return err
	}
	a, err := app.New(ctx, app.Options{Config: cfg, Version: version, Log: log, Stdout: c.stdout, Replica: replica})
	if err != nil {
		if ctx.Err() != nil {
			log.Info("stopped during the start")
			return nil //nolint:nilerr // the error is only that somebody asked for the stop
		}
		return err
	}
	return a.Run(ctx)
}

const migrateWait = time.Minute

func (c *cli) migrate(ctx context.Context, args []string) error {
	f := c.flags("migrate", "Brings the database to the schema of this version. It needs database.migrate_url and may run again at any time.", true)
	if err := f.parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadFor(f.config, c.environ, "database.migrate_url")
	if err != nil {
		return err
	}
	var n int
	for deadline, told := time.Now().Add(migrateWait), false; ; {
		n, err = store.Migrate(ctx, cfg.Database.MigrateURL.Reveal())
		if _, away := errors.AsType[*pgconn.ConnectError](err); !away || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		if !told {
			told = true
			_, _ = fmt.Fprintf(c.stderr, "Waiting for the database: %s\n", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.stdout, "The schema is up to date, %d migrations were applied.\n", n)
	return err
}

func (c *cli) certs(ctx context.Context, args []string) error {
	f := c.flags("certs", "Makes the certificates for the traffic between the roles, one directory per role, and renews those that are about to end.", false)
	dir := f.String("dir", "", "`directory` for the certificates (required)")
	roles := f.String("roles", strings.Join([]string{tlsid.Gateway, tlsid.Executor, tlsid.Datanode}, ","), "roles, separated by commas")
	names := f.String("server", "", "DNS `names` for a certificate of the public listener, for development")
	valid := f.Duration("valid", 365*24*time.Hour, "life of a certificate")
	before := f.Duration("renew-before", 30*24*time.Hour, "renew what ends within this time")
	wait := f.Duration("settle", time.Minute, "during a renewal, time for running processes to read the new authority before the new certificates")
	keep := f.Bool("keep-ca-key", false, "keep the key of the authority in DIR/ca; whoever reads it can play every role")
	if err := f.parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return f.wrong("--dir is missing")
	}
	changed, err := tlsid.Generate(ctx, *dir, tlsid.GenerateOptions{
		Roles: list(*roles), ServerNames: list(*names), Valid: *valid, RenewBefore: *before, Settle: *wait, KeepCAKey: *keep,
	})
	if err != nil {
		return err
	}
	text := "The certificates are still good.\n"
	if changed {
		text = "New certificates were written.\n"
	}
	_, err = fmt.Fprint(c.stdout, text)
	return err
}

// list reads "a, b,c".
func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// thisMachine has the addresses where the admin listener can be: the loopback, and those of the network interfaces, because http.admin_listen may name one.
func thisMachine() []netip.Prefix {
	out := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	addresses, _ := net.InterfaceAddrs() // without them the loopback is left
	for _, a := range addresses {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			}
		}
	}
	return out
}

func (c *cli) healthcheck(ctx context.Context, args []string) error {
	f := c.flags("healthcheck", "Asks the admin listener on this machine whether the process is ready. Containers use it, because the image has no shell.", true)
	wait := f.Duration("timeout", 2*time.Second, "how long to wait for the answer")
	if err := f.parse(args); err != nil {
		return err
	}
	address, err := config.AdminListen(f.config, c.environ)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	client, err := httpx.NewClient(httpx.ClientOptions{AllowNetworks: thisMachine(), AllowHTTP: true, Timeout: *wait})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", http.NoBody)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready (%s)", res.Status)
	}
	return nil
}
