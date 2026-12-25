// Command client signs in to a running Gatehouse with an API token, as an assistant does, and calls whoami. It exists for
// scripts/stack-check.sh, uses the official MCP library and nothing of Gatehouse, and is not part of any image.
//
//	GATEHOUSE_TOKEN=ght_… client -url https://gatehouse.localhost:8443/mcp -ca ca.crt [-connect 127.0.0.1:8443]
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		cancel()
		os.Exit(1)
	}
}

// bearer adds the token to every request.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func run(ctx context.Context) error {
	address := flag.String("url", "https://gatehouse.localhost:8443/mcp", "the MCP endpoint")
	ca := flag.String("ca", "ca.crt", "the only certificate authority to trust")
	connect := flag.String("connect", "", "connect to this host and port, whatever the address says")
	flag.Parse()

	pem, err := os.ReadFile(*ca)
	if err != nil {
		return err
	}
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(pem) {
		return errors.New("there is no certificate in the file")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted}, ForceAttemptHTTP2: true}
	if *connect != "" {
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, *connect)
		}
	}
	defer transport.CloseIdleConnections()

	session, err := mcp.NewClient(&mcp.Implementation{Name: "stack-check", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: *address, HTTPClient: &http.Client{Transport: bearer{os.Getenv("GATEHOUSE_TOKEN"), transport}}, MaxRetries: -1,
	}, nil)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer session.Close()
	about := session.InitializeResult()
	fmt.Printf("%s %s speaks MCP %s\n", about.ServerInfo.Name, about.ServerInfo.Version, about.ProtocolVersion)

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		return fmt.Errorf("list tools: %w", err)
	}
	var names []string
	for _, t := range list.Tools {
		names = append(names, t.Name)
	}
	fmt.Println("tools:", names)
	if !slices.Contains(names, "whoami") {
		return errors.New("whoami is not offered")
	}

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		return fmt.Errorf("whoami: %w", err)
	}
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			fmt.Println(t.Text)
		}
	}
	if res.IsError || len(res.Content) == 0 {
		return errors.New("whoami failed")
	}
	return nil
}
