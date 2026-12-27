package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// failures runs what test/cluster/failures.sh needs.
func failures(ctx context.Context, command string, args []string, out io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	var (
		url      = f.String("url", "https://gatehouse.example.com/mcp", "the MCP endpoint")
		admin    = f.String("admin", "", "file with the token of an administrator")
		connect  = f.String("connect", "", "connect to these host:port, separated by commas, whatever the address says")
		network  = f.String("network", "", "network of the API that counts")
		listen   = f.String("listen", ":8443", "where the API that counts listens")
		cert     = f.String("cert", "", "file with its certificate")
		key      = f.String("key", "", "file with the key of the certificate")
		database = f.String("database", "", "file with the address of the database, to read the audit log")
		entries  = f.String("entries", "https://entries.fixtures.svc:8443/v1/entries", "where the API that counts says what was done")
		length   = f.Duration("for", time.Minute, "how long")
		rate     = f.Int("rate", 16, "calls in a second")
		stale    = f.Duration("stale", 6*time.Second, "how long a revoked token may still work: database.max_stale and a second for the way")
		most     = limits{}
		replicas = f.String("replicas", "", "for attack: the addresses of single gateways, host:port, separated by commas")
		patient  = f.Bool("patient", false, "for attack: gateways come and go meanwhile")
		wait     = f.Duration("patience", 5*time.Minute, "for syncs: how long after the end one may take to succeed")
		one      call
		attack   = f.String("attack", "", "for attack: which one")
		behind   = f.String("behind", "192.0.2.10", "for attack: the address of the caller, as an ingress controller would give it")
		repo     = f.String("repository", "handbook", "the repository that syncs asks for")
	)
	f.Func("call", "for attack one-call: a tool and its arguments as JSON", func(s string) error {
		one.tool, one.arguments, _ = strings.Cut(s, " ")
		return nil
	})
	f.Func("limit", "kind=failures or kind=failures,longest-gap that are allowed. Can be repeated", most.set)
	if err := f.Parse(args); err != nil {
		return err
	}
	token := os.Getenv("ENTRIES_TOKEN")
	switch command {
	case "entries":
		return serveEntries(ctx, *listen, *cert, *key, token)
	case "nonsense":
		return serveNonsense(ctx, *listen)
	}
	bearer, err := fromFile(*admin)
	if err != nil {
		return err
	}
	l := &ledger{url: *url, token: bearer, maxStale: *stale, pace: 2 * time.Second, out: out}
	for _, target := range strings.Split(*connect, ",") {
		way := through(target)
		l.ways = append(l.ways, &app{url: *url, client: way})
		l.admin = append(l.admin, &rest{gateway: strings.TrimSuffix(*url, "/mcp"), token: bearer, client: way})
	}
	switch command {
	case "prepare":
		return prepare(ctx, l.admin[0], token, *network, out)
	case "syncs":
		return syncs(ctx, l.admin, *repo, *length, *wait, out)
	case "attack":
		a := &attacker{admin: l.admin[0], stale: *stale, patient: *patient, one: one, entries: *entries, secret: token, out: out}
		inside := strings.Replace(*url, "https://", "http://", 1) // TLS ends before the gateways
		for _, target := range strings.Split(*replicas, ",") {
			way := through(target)
			if *behind != "" {
				way.Transport = forwarded{way.Transport, []string{*behind}}
			}
			a.replicas, a.names = append(a.replicas, &app{url: inside, client: way}), append(a.names, target)
		}
		if *replicas == "" { // the ways in, as everybody else has them
			a.replicas, a.names = l.ways, strings.Split(*connect, ",")
		}
		return a.try(ctx, *attack)
	case "sign-in":
		if _, err := l.admin[0].signIn(ctx); err != nil {
			return err
		}
		fmt.Fprintln(out, "alice is signed in")
		return nil
	}
	address, err := fromFile(*database)
	if err != nil {
		return err
	}
	if token == "" || *rate < 1 || *rate > 200 || *length <= 0 {
		return errors.New("ledger needs ENTRIES_TOKEN, a time and a rate from 1 to 200")
	}
	if err := keepLedger(ctx, l, ledgerOptions{database: address, entries: *entries, entriesToken: token, rate: *rate, length: *length, limits: most}); err != nil {
		return err
	}
	fmt.Fprintln(out, "every rule was kept")
	return nil
}

// through makes a client whose connections go to one address, whatever the name in the URL means; empty: the name decides.
func through(target string) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 32
	if target != "" {
		d := &net.Dialer{Timeout: 10 * time.Second}
		t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if !strings.HasPrefix(address, "gatehouse.") {
				return d.DialContext(ctx, network, address) // the identity provider is somewhere else
			}
			return d.DialContext(ctx, network, target)
		}
	}
	return &http.Client{Transport: t}
}
