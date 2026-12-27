// Command seed fills an empty installation with what a load test needs: people, agents, roles and projects by the thousand, and workspaces,
// repositories, a connector and stored code that calls can go to. The apps with their tokens go to a file for cmd/loadgen.
//
// People come into an installation by signing in, so those of a test are written into its database. Everything else goes through the REST API.
// It is for test/load/run.sh, and never for an installation that somebody uses: it makes an administrator with a token.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, log io.Writer) error {
	f := flag.NewFlagSet("seed", flag.ContinueOnError)
	f.SetOutput(log)
	var (
		s        = seeder{log: log}
		size     size
		database = f.String("database", "", "file with the URL of the database of the gateway")
		ca       = f.String("ca", "", "file with the authority of the gateway's certificate")
		connect  = f.String("connect", "", "address that the connections go to, in place of the name in -url")
		out      = f.String("out", "", "file for the apps, for loadgen -apps")
		document = f.String("document", "", "description of the sample API (test/fixtures/mockapi/openapi.yaml)")
		admin    = f.String("admin", "", "file for the token of the administrator, for measurements of the REST API")
	)
	f.StringVar(&s.gateway, "url", "", "public address of the gateway")
	f.StringVar(&s.gitNetwork, "git-network", "", "network of the sample Git host")
	f.StringVar(&s.apiNetwork, "api-network", "", "network of the sample API")
	f.IntVar(&size.people, "people", 1000, "people, each with an app and a token")
	f.IntVar(&size.robots, "robots", 50, "apps without a person, which fetch their tokens with a client secret")
	f.IntVar(&size.roles, "roles", 200, "roles of the projects")
	f.IntVar(&size.projects, "projects", 20, "projects, each with a workspace and a connector")
	f.IntVar(&size.tools, "tools", 2000, "operations of the connectors")
	if err := f.Parse(args); err != nil {
		return err
	}
	for name, v := range map[string]string{"url": s.gateway, "database": *database, "out": *out, "document": *document, "git-network": s.gitNetwork, "api-network": s.apiNetwork} {
		if v == "" {
			return fmt.Errorf("-%s is missing", name)
		}
	}
	if min(size.people, size.projects, size.roles) < 1 || size.robots < 0 || size.tools < 0 || size.projects > 99 {
		return errors.New("there must be people, roles and 1 to 99 projects")
	}
	var err error
	if s.document, err = os.ReadFile(*document); err != nil {
		return err
	}
	if s.apiToken = os.Getenv(apiToken); s.apiToken == "" {
		return fmt.Errorf("%s is not set", apiToken)
	}
	if s.client, err = client(*ca, *connect); err != nil {
		return err
	}
	b, err := os.ReadFile(*database)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, strings.TrimSpace(string(b)))
	if err != nil {
		return errors.New("the URL of the database cannot be read") // the reason would show its password
	}
	defer pool.Close()

	made, err := people(ctx, pool, size)
	if err != nil {
		return err
	}
	fmt.Fprintf(log, "%d people with %d roles are there\n", size.people, size.roles)
	s.author, s.reviewer = made.author, made.reviewer
	if *admin != "" {
		if err := os.WriteFile(*admin, []byte(made.author), 0o600); err != nil {
			return err
		}
	}
	if err := s.things(ctx, size, made); err != nil {
		return err
	}
	var lines bytes.Buffer
	for _, a := range made.apps {
		if err := json.MarshalWrite(&lines, a); err != nil {
			return err
		}
		lines.WriteByte('\n')
	}
	return os.WriteFile(*out, lines.Bytes(), 0o600)
}

func client(ca, connect string) (*http.Client, error) {
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
	if ca != "" {
		b, err := os.ReadFile(ca) //nolint:gosec // G304: the person who starts the program names the file
		if err != nil {
			return nil, err
		}
		t.TLSClientConfig.RootCAs = x509.NewCertPool()
		if !t.TLSClientConfig.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s has no certificate", ca)
		}
	}
	if connect != "" {
		t.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, connect)
		}
	}
	return &http.Client{Transport: t, Timeout: time.Minute}, nil
}

// seeder makes things with the REST API.
type seeder struct {
	log                    io.Writer
	gateway                string
	client                 *http.Client
	author, reviewer       string // tokens
	gitNetwork, apiNetwork string
	apiToken               string
	document               []byte
}

// ask sends a request with a token and reads the answer into to. It comes back later when the gateway says that it is too fast.
func (s *seeder) ask(ctx context.Context, token, method, path string, body, to any) error {
	for {
		wait, err := s.once(ctx, token, method, path, body, to)
		if wait == 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

func (s *seeder) once(ctx context.Context, token, method, path string, body, to any) (wait time.Duration, err error) {
	kind, b := "application/json", []byte(nil)
	if text, ok := body.(string); ok { // the content of a file
		kind, b = "application/octet-stream", []byte(text)
	} else if body != nil {
		if b, err = json.Marshal(body); err != nil {
			return 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, s.gateway+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json, text/event-stream")
	if path == "/mcp" {
		req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	}
	if body != nil {
		req.Header.Set("Content-Type", kind)
	}
	res, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return 0, err
	}
	if res.StatusCode/100 != 2 {
		if seconds, _ := strconv.Atoi(res.Header.Get("Retry-After")); res.StatusCode == http.StatusTooManyRequests {
			wait = time.Duration(min(max(seconds, 1), 60)) * time.Second
		}
		return wait, fmt.Errorf("%s %s: %d %.500s", method, path, res.StatusCode, got)
	}
	if to == nil {
		return 0, nil
	}
	for line := range bytes.Lines(got) { // an answer of /mcp is a stream with one message at the end
		if data, found := bytes.CutPrefix(line, []byte("data: ")); found {
			got = data
		}
	}
	return 0, json.Unmarshal(got, to)
}

func (s *seeder) make(ctx context.Context, path string, body map[string]any, to any) error {
	return s.ask(ctx, s.author, http.MethodPost, "/api/v1"+path, body, to)
}

// eventually repeats something that needs a moment to reach the gateway.
func eventually(ctx context.Context, patience time.Duration, f func() error) error {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	for {
		err := f()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}
