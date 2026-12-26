package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/test/clients/person"
)

const (
	address   = "https://gatehouse.example.com"
	assistant = "ght_assistant"
	reader    = "ght_reader"
)

// fake answers as a good installation does. A test changes one answer, by method and path.
type fake struct {
	change   map[string]http.HandlerFunc
	revoked  bool
	samples  *samples
	networks []string // of the last thing that was made
	tokens   int
	steps    []string // that were taken with a version
	searches bool     // the agent gets the tools for searching

	refusedOnce bool // the author was told that they cannot approve
}

func readAll(r *http.Request) ([]byte, error) { // and leaves it for whoever comes next
	b, err := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b, err
}

func problem(w http.ResponseWriter, status int, kind string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"status":%d,"kind":%q}`, status, kind)
}

func say(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) }
}

func page(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, text)
	}
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.Method + " " + r.URL.Path
	if h := f.change[path]; h != nil {
		h(w, r)
		return
	}
	cookie, err := r.Cookie("session")
	session := err == nil && cookie.Value == "s"
	if rest, ok := strings.CutPrefix(path, r.Method+" /api/v1"); ok {
		f.api(w, r, rest, session)
		return
	}
	switch path {
	case "GET /":
		if session {
			page(`<form method="post" action="/auth/logout"><input type="hidden" name="_token" value="t1"><button>Sign out</button></form>`)(w, r)
			return
		}
		page(`<a href="/auth/login?provider=a">Continue</a>`)(w, r)
	case "GET /auth/login":
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "s", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case "POST /mcp":
		if r.Header.Get("Authorization") != "" {
			f.tools(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+address+`/.well-known/oauth-protected-resource/mcp"`)
		problem(w, http.StatusUnauthorized, "unauthenticated")
	case "GET /.well-known/oauth-protected-resource/mcp":
		say(`{"resource":"`+address+`/mcp","authorization_servers":["`+address+`"]}`)(w, r)
	case "GET /.well-known/oauth-authorization-server":
		say(metadata(""))(w, r)
	case "GET /oauth/jwks.json":
		say(`{"keys":[{"kty":"EC","kid":"1","x":"a","y":"b"}]}`)(w, r)
	default:
		http.NotFound(w, r)
	}
}

func metadata(more string) string {
	return `{"issuer":"` + address + `","authorization_endpoint":"` + address + `/oauth/authorize","token_endpoint":"` + address + `/oauth/token",
		"code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true` + more + `}`
}

func (f *fake) api(w http.ResponseWriter, r *http.Request, path string, session bool) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case session && token == "":
		if r.Method != http.MethodGet && r.Header.Get("X-Form-Token") != "t1" {
			problem(w, http.StatusForbidden, "forbidden")
			return
		}
	case token == assistant:
		problem(w, http.StatusForbidden, "missing_scope")
		return
	case token == reader && !f.revoked:
		if r.Method != http.MethodGet {
			problem(w, http.StatusForbidden, "forbidden")
			return
		}
	default:
		problem(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if f.samples != nil && f.resources(w, r, path) {
		return
	}
	switch r.Method + " " + path {
	case "GET /clients":
		say(`{"items":[]}`)(w, r)
	case "POST /agents":
		w.WriteHeader(http.StatusCreated)
		say(`{"id":"a1","name":"Reader"}`)(w, r)
	case "GET /roles":
		say(`{"items":[{"id":"r0","name":"auditors"},{"id":"r1","name":"auditor"}]}`)(w, r)
	case "POST /bindings":
		var b map[string]string
		if err := json.UnmarshalRead(r.Body, &b); err != nil || b["role"] != "r1" || b["subject"] != map[string]string{"agent": "a1", "user": "u2"}[b["kind"]] {
			problem(w, http.StatusBadRequest, "invalid")
			return
		}
		w.WriteHeader(http.StatusCreated)
	case "POST /tokens":
		w.WriteHeader(http.StatusCreated)
		if f.tokens++; f.tokens > 1 {
			say(`{"id":"t2","text":"`+user+`"}`)(w, r)
			return
		}
		say(`{"id":"t1","text":"`+reader+`"}`)(w, r)
	case "DELETE /tokens/t1":
		f.revoked = true
		w.WriteHeader(http.StatusNoContent)
	case "GET /audit/events":
		say(`{"items":[{"action":"iam.token.create","target":"token/t1"}]}`)(w, r)
	case "GET /openapi.json":
		paths := make([]string, 30)
		for i := range paths {
			paths[i] = fmt.Sprintf(`"/p%d":{}`, i)
		}
		say(`{"openapi":"3.1.0","paths":{`+strings.Join(paths, ",")+`}}`)(w, r)
	default:
		problem(w, http.StatusNotFound, "not_found")
	}
}

func (f *fake) look(t *testing.T) (bool, string) {
	t.Helper()
	server := httptest.NewServer(f)
	defer server.Close()
	var out strings.Builder
	c := &checker{
		gateway: address, who: person.Person{Name: "alice", Password: "x"}, second: person.Person{Name: "bob", Password: "x"}, assistant: assistant, out: &out, patience: 300 * time.Millisecond, samples: f.samples,
		client: here(strings.TrimPrefix(server.URL, "http://")),
	}
	return c.run(t.Context()), out.String()
}

// here finds every name on this computer.
type here string

func (h here) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host, r.URL.Scheme, r.URL.Host = r.URL.Host, "http", string(h)
	return http.DefaultTransport.RoundTrip(r)
}

func TestGoodInstallation(t *testing.T) {
	good, out := (&fake{}).look(t)
	if !good || strings.Contains(out, "FAILED") || strings.Count(out, "ok      ") != 12 {
		t.Errorf("%v\n%s", good, out)
	}
}

// A check that cannot fail is worth nothing, so every one of them gets an installation with that one fault.
func TestFaults(t *testing.T) {
	const documents = "GET /.well-known/oauth-authorization-server"
	gone := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	for _, c := range []struct {
		name, where string
		answer      http.HandlerFunc
		failed      string // the check that has to notice
	}{
		{"no sign-in", "GET /", page("Hello"), "the start page"},
		{"signed in as somebody", "GET /", page(`<a href="/auth/login?a"></a><form action="/auth/logout">`), "the start page"},
		{"no challenge", "POST /mcp", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }, "a client without a token"},
		{"an open endpoint", "POST /mcp", say("{}"), "a client without a token"},
		{"no authorization server", "GET /.well-known/oauth-protected-resource/mcp", say(`{"resource":"` + address + `/mcp"}`), "a client without a token"},
		{"another resource", "GET /.well-known/oauth-protected-resource/mcp", say(`{"resource":"` + address + `","authorization_servers":["` + address + `"]}`), "a client without a token"},
		{"not there", documents, http.NotFound, "the authorization server"},
		{"another issuer", documents, say(strings.Replace(metadata(""), `"issuer":"https`, `"issuer":"http`, 1)), "the authorization server"},
		{"plain challenges", documents, say(strings.Replace(metadata(""), `["S256"]`, `["plain","S256"]`, 1)), "the authorization server"},
		{"registration announced", documents, say(metadata(`,"registration_endpoint":"` + address + `/oauth/register"`)), "the authorization server"},
		{"registration open", "POST /oauth/register", say("{}"), "the authorization server"},
		{"no keys", "GET /oauth/jwks.json", say(`{"keys":[]}`), "its public keys"},
		{"private keys", "GET /oauth/jwks.json", say(`{"keys":[{"kid":"1","d":"secret"}]}`), "its public keys"},
		{"an open API", "GET /api/v1/nothing", say("{}"), "the REST API answers nobody"},
		{"a client", "GET /api/v1/clients", say(`{"items":[{"name":"x","approved":true}]}`), "an administrator signs in"},
		{"no agent", "POST /api/v1/agents", func(w http.ResponseWriter, _ *http.Request) { problem(w, 409, "conflict") }, "makes an agent"},
		{"the log is silent", "GET /api/v1/audit/events", say(`{"items":[]}`), "the token reads the audit log"},
		{"an old document", "GET /api/v1/openapi.json", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				problem(w, http.StatusUnauthorized, "unauthenticated")
				return
			}
			say(`{"openapi":"3.0.3"}`)(w, r)
		}, "the API describes itself"},
		{"a token for ever", "DELETE /api/v1/tokens/t1", gone, "a revoked token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			good, out := (&fake{change: map[string]http.HandlerFunc{c.where: c.answer}}).look(t)
			if _, first, _ := strings.Cut(out, "FAILED  "); good || !strings.HasPrefix(first, c.failed) {
				t.Errorf("want the first failure in %q:\n%s", c.failed, out)
			}
		})
	}
	t.Run("everybody may do everything", func(t *testing.T) {
		f := &fake{change: map[string]http.HandlerFunc{"POST /api/v1/agents": say(`{"id":"a1"}`), "GET /api/v1/users": say(`{"items":[]}`)}}
		if good, out := f.look(t); good || !strings.Contains(out, "FAILED  the REST API answers nobody") || !strings.Contains(out, "FAILED  the token cannot change") {
			t.Errorf("%v\n%s", good, out)
		}
	})
	t.Run("no scope", func(t *testing.T) {
		seen := 0
		f := &fake{change: map[string]http.HandlerFunc{"GET /api/v1/users": func(w http.ResponseWriter, _ *http.Request) {
			if seen++; seen == 1 {
				problem(w, http.StatusUnauthorized, "unauthenticated")
				return
			}
			say(`{"items":[]}`)(w, nil)
		}}}
		if good, out := f.look(t); good || !strings.Contains(out, "FAILED  nor a token without the scope admin") {
			t.Errorf("%v\n%s", good, out)
		}
	})
}
