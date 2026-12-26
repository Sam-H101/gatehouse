// Command golang connects to a Gatehouse with the OAuth support of the official Go SDK, as a program of a third party would. It uses nothing of
// Gatehouse. README.md in the folder above says what the steps are; the clients in the other languages take the same variables:
//
//	MCP_URL       the MCP endpoint
//	CLIENT_ID     the address of this client's metadata document
//	BROWSER       the program that opens an address
//	REFRESH       "yes": wait until the access token has ended and go on without the person
//	STEP_UP_TOOL  a tool without arguments that needs one more scope; empty: leave this step out
//	DISCOVERY     yes: this tool is not in the list. It is found with tool_search and called through tool_invoke
//	SSL_CERT_FILE the certificate authorities to trust
package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Println("FAILED", err)
		cancel()
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	id := os.Getenv("CLIENT_ID")
	log := &recorder{next: http.DefaultTransport}
	back, err := listen(ctx)
	if err != nil {
		return err
	}
	defer back.Close()
	opened := 0
	handler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		ClientIDMetadataDocumentConfig: &auth.ClientIDMetadataDocumentConfig{URL: id},
		RedirectURL:                    back.address,
		RequestRefreshToken:            true,
		Client:                         &http.Client{Transport: log, Timeout: 30 * time.Second},
		AuthorizationCodeFetcher: func(ctx context.Context, a *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			opened++
			return back.fetch(ctx, a.URL)
		},
	})
	if err != nil {
		return err
	}

	client := mcp.NewClient(&mcp.Implementation{Name: "go-sdk-check", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: os.Getenv("MCP_URL"), HTTPClient: &http.Client{Transport: log}, OAuthHandler: handler, MaxRetries: -1,
	}, nil)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer session.Close()
	about := session.InitializeResult()
	fmt.Printf("ok connect: %s %s, MCP %s\n", about.ServerInfo.Name, about.ServerInfo.Version, about.ProtocolVersion)

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		return fmt.Errorf("list tools: %w", err)
	}
	var names []string
	for _, t := range list.Tools {
		names = append(names, t.Name)
	}
	if !slices.Contains(names, "whoami") {
		return fmt.Errorf("whoami is not among the tools %q", names)
	}
	fmt.Println("ok list tools:", strings.Join(names, " "))

	who := func(step string) error {
		text, got, err := call(ctx, session, "whoami")
		if err == nil && got != id {
			err = fmt.Errorf("the server takes us for %q", got)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", step, err)
		}
		fmt.Printf("ok %s: %s\n", step, text)
		return nil
	}
	if err := who("whoami"); err != nil {
		return err
	}
	if opened != 1 {
		return fmt.Errorf("the browser was opened %d times", opened)
	}

	if os.Getenv("REFRESH") == "yes" {
		life, before := log.token()
		time.Sleep(life + 7*time.Second) // the server allows clocks to differ by 5 seconds
		if err := who("refresh"); err != nil {
			return err
		}
		if _, after := log.token(); after == before || opened != 1 {
			return fmt.Errorf("refresh: %d refreshes, and the browser was opened %d times", after-before, opened)
		}
	}
	if tool := os.Getenv("STEP_UP_TOOL"); tool != "" {
		args := map[string]any{}
		if os.Getenv("DISCOVERY") == "yes" {
			text, _, err := use(ctx, session, "tool_search", map[string]any{"query": tool})
			if err != nil || slices.Contains(names, tool) || !strings.Contains(text, tool) {
				return fmt.Errorf("search: the tools are %q, and %s is found with %q: %w", names, tool, text, err)
			}
			fmt.Println("ok search: finds", tool)
			tool, args = "tool_invoke", map[string]any{"tool": tool, "arguments": args}
		}
		text, _, err := use(ctx, session, tool, args)
		if err != nil {
			return fmt.Errorf("step-up: %w", err)
		}
		if opened != 2 {
			return fmt.Errorf("step-up: the browser was opened %d times", opened)
		}
		fmt.Printf("ok step-up: %s\n", text)
	}
	return nil
}

func call(ctx context.Context, s *mcp.ClientSession, tool string) (text, client string, err error) {
	return use(ctx, s, tool, map[string]any{})
}

func use(ctx context.Context, s *mcp.ClientSession, tool string, args map[string]any) (text, client string, err error) {
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return "", "", err
	}
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text += t.Text
		}
	}
	if res.IsError {
		return "", "", errors.New(text)
	}
	if m, ok := res.StructuredContent.(map[string]any); ok {
		client, _ = m["client_id"].(string)
	}
	return text, client, nil
}

// callback is where the browser brings the answer of the authorization server.
type callback struct {
	*http.Server
	address string
	answers chan url.Values
}

func listen(ctx context.Context) (*callback, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	c := &callback{address: "http://" + l.Addr().String() + "/callback", answers: make(chan url.Values, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		select {
		case c.answers <- r.URL.Query():
			fmt.Fprintln(w, "You can close this window.")
		default:
			http.Error(w, "nobody has asked for this", http.StatusConflict)
		}
	})
	c.Server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = c.Serve(l) }() // ends with Close
	return c, nil
}

func (c *callback) fetch(ctx context.Context, address string) (*auth.AuthorizationResult, error) {
	open := exec.CommandContext(ctx, os.Getenv("BROWSER"), address) //nolint:gosec // G204: the program that the check names
	open.Stdout, open.Stderr = os.Stdout, os.Stdout
	if err := open.Run(); err != nil {
		return nil, fmt.Errorf("the person did not come back: %w", err)
	}
	select {
	case q := <-c.answers:
		if e := q.Get("error"); e != "" {
			return nil, fmt.Errorf("the authorization server says %s: %s", e, q.Get("error_description"))
		}
		return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// recorder prints what the SDK sends to the authorization server, without what is secret, and which answers of the MCP endpoint ask for a token.
type recorder struct {
	next http.RoundTripper

	mu        sync.Mutex
	life      time.Duration
	refreshes int
}

func (l *recorder) token() (life time.Duration, refreshes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.life, l.refreshes
}

func (l *recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() == os.Getenv("MCP_URL") {
		resp, err := l.next.RoundTrip(r)
		if err == nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			fmt.Println("got", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
		return resp, err
	}
	var form url.Values
	if r.Body != nil && r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" {
		b, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Body = io.NopCloser(bytes.NewReader(b))
		if form, err = url.ParseQuery(string(b)); err != nil {
			return nil, err
		}
	}
	resp, err := l.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	fmt.Println("sent", r.Method, r.URL.Path, describe(form), "authorization:", or(scheme, "none"), "->", resp.StatusCode)
	if form.Get("grant_type") != "" && resp.StatusCode == http.StatusOK {
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		resp.Body = io.NopCloser(bytes.NewReader(b))
		var t struct {
			ExpiresIn int    `json:"expires_in"`
			Scope     string `json:"scope"`
			Refresh   string `json:"refresh_token"`
		}
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, err
		}
		fmt.Printf("got token: expires_in=%d scope=%q refresh_token=%t\n", t.ExpiresIn, t.Scope, t.Refresh != "")
		l.mu.Lock()
		l.life = time.Duration(t.ExpiresIn) * time.Second
		if form.Get("grant_type") == "refresh_token" {
			l.refreshes++
		}
		l.mu.Unlock()
	}
	return resp, nil
}

func or(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

// describe names all parameters and shows the values of those that are not secret.
func describe(form url.Values) string {
	var out []string
	for name, values := range form {
		switch name {
		case "code", "code_verifier", "refresh_token", "client_secret", "client_assertion":
			out = append(out, name)
		default:
			out = append(out, name+"="+strings.Join(values, ","))
		}
	}
	slices.Sort(out)
	return "{" + strings.Join(out, " ") + "}"
}
