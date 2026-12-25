package oauthas

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/auth/extauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// mcp is a small MCP endpoint behind the real verifier, with the challenges that clients follow.
func (e *env) mcp(mux *http.ServeMux) {
	resource, err := authn.NewResource(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	resource.Routes(mux.Handle)
	type said struct {
		Person string   `json:"person"`
		Client string   `json:"client"`
		Scopes []string `json:"scopes"`
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	for _, name := range []string{"whoami", "files_write"} {
		mcp.AddTool(srv, &mcp.Tool{Name: name}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, said, error) {
			p := core.PrincipalFrom(ctx)
			return nil, said{p.UserName, p.ClientID, p.Scopes}, nil
		})
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	mux.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		p, err := e.verifier.Authenticate(r.Context(), token, httpx.ClientAddr(r.Context()))
		if err != nil {
			w.Header().Set("WWW-Authenticate", resource.Challenge("", core.ScopeMCP))
			httpx.WriteError(w, r, err)
			return
		}
		if missing := p.MissingScopes([]string{core.ScopeFilesWrite}); len(missing) > 0 && r.Header.Get("Mcp-Name") == "files_write" {
			w.Header().Set("WWW-Authenticate", resource.Challenge("insufficient_scope", append(p.Scopes, missing...)...))
			httpx.WriteError(w, r, &core.Error{Kind: core.MissingScope, Message: "the token lacks a scope", Scopes: missing})
			return
		}
		h.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
	}))
}

func (e *env) connect(h auth.OAuthHandler) *mcp.ClientSession {
	e.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
	s, err := c.Connect(e.t.Context(), &mcp.StreamableClientTransport{Endpoint: e.resource, OAuthHandler: h, HTTPClient: e.srv.Client(), DisableStandaloneSSE: true}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = s.Close() })
	return s
}

func (e *env) call(s *mcp.ClientSession, tool string) map[string]any {
	e.t.Helper()
	res, err := s.CallTool(e.t.Context(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
	if err != nil {
		e.t.Fatalf("%s: %v", tool, err)
	}
	out, _ := res.StructuredContent.(map[string]any)
	return out
}

// The client of the official SDK finds everything by itself: the challenge, the metadata, its own document, the consent, the tokens, a refresh,
// and one more consent for a tool that needs another scope.
func TestOfficialClient(t *testing.T) {
	e := setup(t)
	id := e.approve("/desktop.json")
	b := e.signIn(alice)
	var seen []*Consent
	h, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		ClientIDMetadataDocumentConfig: &auth.ClientIDMetadataDocumentConfig{URL: id}, RedirectURL: "http://localhost:53124/callback", RequestRefreshToken: true, Client: e.srv.Client(),
		AuthorizationCodeFetcher: func(_ context.Context, a *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			r := b.send(http.MethodGet, a.URL, nil)
			if r.consent == nil {
				return nil, errors.New("no page: " + r.body)
			}
			seen = append(seen, r.consent)
			q := b.decide(r.consent, Allow).client
			return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := e.connect(h)
	if w := e.call(s, "whoami"); w["person"] != "Alice" || w["client"] != id {
		t.Errorf("%v", w)
	}
	if len(seen) != 1 || seen[0].Before || len(seen[0].Scopes) != 1 || seen[0].Stays == 0 {
		t.Fatalf("%d pages, %+v", len(seen), seen)
	}
	if w := e.call(s, "files_write"); w["person"] != "Alice" {
		t.Errorf("%v", w)
	}
	if len(seen) != 2 || !seen[1].Before || len(seen[1].Scopes) != 2 || seen[1].Scopes[0].New || !seen[1].Scopes[1].New {
		t.Fatalf("%d pages, %+v", len(seen), seen)
	}
}

// And for an agent on its own.
func TestOfficialClientOfAnAgent(t *testing.T) {
	e := setup(t)
	secret, hash := newSecret(t)
	e.register(client{id: "robot", auth: authForm, secret: &hash, agent: robot, types: []string{grantMachine}})
	h, err := extauth.NewClientCredentialsHandler(&extauth.ClientCredentialsHandlerConfig{
		HTTPClient: e.srv.Client(), Credentials: &oauthex.ClientCredentials{ClientID: "robot", ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: secret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if w := e.call(e.connect(h), "whoami"); w["person"] != "" || w["client"] != "robot" {
		t.Errorf("%v", w)
	}
}
