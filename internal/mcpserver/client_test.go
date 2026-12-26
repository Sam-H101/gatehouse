package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
)

type tokenRT struct {
	token string
	next  http.RoundTripper
}

func (r tokenRT) RoundTrip(q *http.Request) (*http.Response, error) {
	q = q.Clone(q.Context())
	q.Header.Set("Authorization", "Bearer "+r.token)
	return r.next.RoundTrip(q)
}

// connect opens a session with the library's own client. An empty version means the newest.
func (g *gate) connect(token, version string, o *mcp.ClientOptions) *mcp.ClientSession {
	g.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, o)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: g.url, HTTPClient: &http.Client{Transport: tokenRT{token, g.hc.Transport}}},
		&mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { cs.Close() })
	return cs
}

func toolText(r *mcp.CallToolResult) string {
	if r == nil || len(r.Content) == 0 {
		return ""
	}
	t, _ := r.Content[0].(*mcp.TextContent)
	if t == nil {
		return ""
	}
	return t.Text
}

// TestClient: the library's client through a whole session, on every revision and both HTTP versions. No refusal may end it.
func TestClient(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		for _, v := range versions {
			t.Run(proto+"/"+v, func(t *testing.T) {
				things := &shelf{}
				things.set("alice", "code://a/b@1", "code://a/c@1", "code://a/d@1")
				g := startWith(t, newWorld(), proto, func(d *Deps) { d.Resources, d.Prompts, d.PageSize = things, things, 2 })
				limited := core.Errorf(core.Limited, "slow down")
				g.handle("files_read", func(context.Context, invoke.Request) (*catalog.Result, error) { return nil, limited })
				paused := &core.Error{Kind: core.Limited, Message: "Tickets does not answer at the moment", RetryAfter: 10 * time.Second, InTool: true}
				g.handle("api_tickets_get", func(context.Context, invoke.Request) (*catalog.Result, error) { return nil, paused })
				ctx := t.Context()
				cs := g.connect("tok-weak", v, nil)
				if got := cs.InitializeResult().ProtocolVersion; got != v {
					t.Fatalf("negotiated %s", got)
				}

				var got []string
				for tool, err := range cs.Tools(ctx, nil) {
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, tool.Name)
				}
				if strings.Join(got, " ") != "api_tickets_get files_delete files_read files_write report_weekly whoami" {
					t.Errorf("tools: %v", got)
				}
				n := 0
				for _, err := range cs.Resources(ctx, nil) {
					if err != nil {
						t.Fatal(err)
					}
					n++
				}
				for _, err := range cs.Prompts(ctx, nil) {
					if err != nil {
						t.Fatal(err)
					}
					n++
				}
				if n != 6 {
					t.Errorf("%d resources and prompts", n)
				}

				// One refusal of each kind, and after every one of them the session goes on.
				var deep any = "x"
				for range 80 {
					deep = []any{deep}
				}
				g.callers["tok-weak"].Scopes = []string{core.ScopeMCP, core.ScopeFilesRead}
				for name, p := range map[string]*mcp.CallToolParams{
					"scope":     {Name: "files_write"},
					"unknown":   {Name: "nope"},
					"too deep":  {Name: "whoami", Arguments: map[string]any{"x": deep}},
					"limited":   {Name: "files_read"},
					"too large": {Name: "whoami", Arguments: map[string]any{"x": strings.Repeat("a", 1<<20)}},
				} {
					if _, err := cs.CallTool(ctx, p); err == nil {
						t.Errorf("%s: no error", name)
					}
					if r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"}); err != nil || toolText(r) != "whoami ran for alice" {
						t.Fatalf("after %q: %v", name, err)
					}
				}
				// An API that is away is the business of one tool: the model reads about it, and the client notices nothing.
				if r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "api_tickets_get"}); err != nil || !r.IsError || !strings.Contains(toolText(r), "Wait 10 seconds") {
					t.Errorf("an API that is away: %v %v", r, err)
				}
				if r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"}); err != nil || toolText(r) != "whoami ran for alice" {
					t.Errorf("after an API that is away: %v", err)
				}
				if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "code://a/zzz@1"}); err == nil {
					t.Error("an unknown resource was read")
				}
				if _, err := cs.Complete(ctx, &mcp.CompleteParams{Ref: &mcp.CompleteReference{Type: "ref/prompt", Name: "x"}}); err == nil {
					t.Error("completion was answered")
				}
				if r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "code://a/b@1"}); err != nil || r.Contents[0].Text != "text of code://a/b@1" {
					t.Error(err)
				}
			})
		}
	}
}

// stepping is what a client does on 403: it gets a token with the scopes that the challenge names.
type stepping struct {
	g     *gate
	token atomic.Value
	asked []string
}

func (s *stepping) TokenSource(context.Context) (oauth2.TokenSource, error) {
	return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: s.token.Load().(string), TokenType: "Bearer"}), nil
}

func (s *stepping) Authorize(_ context.Context, _ *http.Request, res *http.Response) error {
	defer res.Body.Close()
	c := res.Header.Get("WWW-Authenticate")
	s.asked = append(s.asked, c)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(c, `scope="mcp files:write"`) {
		return errors.New("not a step-up: " + c)
	}
	s.token.Store("tok-alice")
	return nil
}

var _ auth.OAuthHandler = (*stepping)(nil)

func TestStepUp(t *testing.T) {
	for _, v := range versions {
		g := start(t, nil)
		h := &stepping{g: g}
		h.token.Store("tok-weak")
		c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
		cs, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: g.url, HTTPClient: g.hc, OAuthHandler: h}, &mcp.ClientSessionOptions{ProtocolVersion: v})
		if err != nil {
			t.Fatal(err)
		}
		r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "files_write", Arguments: map[string]any{"path": "x"}})
		if err != nil || toolText(r) != "files_write ran for alice" || len(h.asked) != 1 || g.ran("files_write") != 1 {
			t.Errorf("%s: %v %v, %d challenges", v, toolText(r), err, len(h.asked))
		}
		cs.Close()
	}
}

// TestClientConfirms: one CallTool in the client's code covers the question, the wait and the call.
func TestClientConfirms(t *testing.T) {
	g := start(t, nil)
	asked := make(chan string, 10)
	o := &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}}},
		ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked <- r.Params.URL
			return &mcp.ElicitResult{Action: "accept"}, nil
		},
	}
	cs := g.connect("tok-alice", "", o)
	go func() {
		record := strings.TrimPrefix(<-asked, "https://gatehouse.example.com/confirm/")
		time.Sleep(700 * time.Millisecond) // longer than one wait of 300 ms
		g.decide(uuid.MustParse(record), approvals.Approved)
	}()
	r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "files_delete", Arguments: map[string]any{"path": "x"}})
	if err != nil || toolText(r) != "files_delete ran for alice" {
		t.Errorf("%s %v", toolText(r), err)
	}
	if len(asked) != 0 {
		t.Errorf("the person was asked %d more times", len(asked))
	}

	o.ElicitationHandler = func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "decline"}, nil
	}
	cs = g.connect("tok-alice", "", o)
	r, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "files_delete", Arguments: map[string]any{"path": "x"}})
	if err != nil || !r.IsError || !strings.Contains(toolText(r), "did not confirm") || g.ran("files_delete") != 1 {
		t.Errorf("%s %v", toolText(r), err)
	}
}

// TestLoad: many clients on all revisions, while the policy and the catalogue change all the time. Nobody sees or hears about
// what belongs to somebody else, and nothing is left at the end.
func TestLoad(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		t.Run(proto, func(t *testing.T) {
			g := startWith(t, newWorld(), proto, func(d *Deps) {
				d.Config.StreamsPerUser, d.Config.ListTTL = 100, 0 // or the client answers from its cache
			})
			stop := make(chan struct{})
			var changes sync.WaitGroup
			changes.Go(func() {
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					case <-time.After(2 * time.Millisecond):
					}
					if i%2 == 0 {
						g.replace(tools())
					} else {
						g.grant("alice", []string{"files_read", "files_write", "whoami", "hidden"}[i%3:]...)
					}
				}
			})
			var alice, bob atomic.Int64
			var clients sync.WaitGroup
			for i := range 24 {
				name, heard := "bob", &bob
				if i%2 == 0 {
					name, heard = "alice", &alice
				}
				version := append([]string{""}, versions[1:]...)[i%3]
				clients.Go(func() {
					cs := g.connect("tok-"+name, version, &mcp.ClientOptions{
						ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { heard.Add(1) },
					})
					defer cs.Close()
					for end := time.Now().Add(700 * time.Millisecond); time.Now().Before(end); {
						l, err := cs.ListTools(t.Context(), nil)
						if err != nil {
							t.Error(name, version, err)
							return
						}
						for _, x := range l.Tools {
							if name == "bob" && x.Name != "files_read" && x.Name != "whoami" {
								t.Errorf("bob sees %s", x.Name)
							}
						}
						if name == "bob" {
							if r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "whoami"}); err != nil || toolText(r) != "whoami ran for bob" {
								t.Errorf("%s %v", toolText(r), err)
							}
							_, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "files_write"})
							if rpc, ok := errors.AsType[*jsonrpc.Error](err); !ok || rpc.Code != jsonrpc.CodeInvalidParams {
								t.Errorf("bob calls files_write: %v", err)
							}
						}
					}
				})
			}
			clients.Wait()
			close(stop)
			changes.Wait()
			eventually(t, "the end of all streams", func() bool { return g.s.Streams() == 0 && g.running.Load() == 0 })
			if alice.Load() == 0 || bob.Load() != 0 {
				t.Errorf("alice heard %d times, bob %d times", alice.Load(), bob.Load())
			}
			t.Logf("alice heard of %d changes", alice.Load())
			if left := len(g.s.hub.perCaller.n) + len(g.s.waits.n); left != 0 {
				t.Errorf("%d counters are left", left)
			}
		})
	}
}
