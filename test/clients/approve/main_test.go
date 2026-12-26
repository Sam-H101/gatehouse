package main

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/test/clients/person"
)

// api answers as the REST API does and keeps what it was asked.
type api struct {
	*httptest.Server
	calls []string
}

func newAPI(t *testing.T, answers map[string]string) *api {
	a := &api{}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Security-Policy", "form-action 'self'") // counts for forms only, and not for the link
			if _, err := r.Cookie("session"); err != nil {
				fmt.Fprint(w, `<a href="/help">Help</a> <a class="button" href="/auth/login?provider=a&amp;return=%2F">Continue with Example</a>`)
				return
			}
			fmt.Fprint(w, `<form method="post" action="/auth/logout"><input type="hidden" name="_token" value="t1"><button>Sign out</button></form>`)
			return
		}
		if r.URL.Path == "/auth/login" {
			if r.URL.RawQuery != "provider=a&return=%2F" {
				t.Errorf("the link was changed to %q", r.URL.RawQuery)
			}
			// By way of the provider, at another address.
			http.Redirect(w, r, strings.Replace(a.URL, "127.0.0.1", "localhost", 1)+"/provider", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/provider" {
			http.Redirect(w, r, a.URL+"/auth/callback", http.StatusSeeOther)
			return
		}
		if r.URL.Path == "/auth/callback" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "s", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if _, err := r.Cookie("session"); err != nil || r.Method != http.MethodGet && (r.Header.Get("X-Form-Token") != "t1" || r.Header.Get("Origin") != "http://"+r.Host) {
			t.Errorf("%s %s came without the session or its token", r.Method, r.URL)
		}
		b, _ := io.ReadAll(r.Body)
		call := r.Method + " " + r.URL.RequestURI()
		a.calls = append(a.calls, strings.TrimSpace(call+" "+string(b)))
		answer, ok := answers[call]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"title":"Forbidden","detail":"you may not do this"}`)
			return
		}
		fmt.Fprint(w, answer)
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *api) administrator(t *testing.T) *administrator {
	t.Helper()
	b, err := person.New(person.Person{Name: "alice", Password: "secret"}, http.DefaultTransport, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	token, err := b.SignIn(t.Context(), a.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	return &administrator{browser: b, gateway: a.URL, token: token}
}

func TestApprove(t *testing.T) {
	a := newAPI(t, map[string]string{
		"POST /api/v1/agents":                      `{"id":"a1","name":"Assistant","slug":"assistant"}`,
		"GET /api/v1/roles?limit=200":              `{"items":[{"id":"r1","name":"auditor","built_in":true}],"next":"n+1"}`,
		"GET /api/v1/roles?cursor=n%2B1&limit=200": `{"items":[{"id":"r2","name":"connect"}]}`,
		"GET /api/v1/tools/files_list":             `{"name":"files_list","scopes":["files:read","mcp"]}`,
		"POST /api/v1/roles":                       `{"id":"r3","name":"clients-check"}`,
		"POST /api/v1/bindings":                    `{"id":"b1"}`,
		"POST /api/v1/clients":                     `{"id":"c1"}`,
	})
	if err := a.administrator(t).approve(t.Context(), "https://clients.example.com/", "files_list"); err != nil {
		t.Fatal(err)
	}
	var bound, approved []string
	for _, call := range a.calls {
		if s, ok := strings.CutPrefix(call, "POST /api/v1/bindings "); ok {
			var b struct {
				Role    string `json:"role"`
				Kind    string `json:"kind"`
				Subject string `json:"subject"`
			}
			if err := json.Unmarshal([]byte(s), &b); err != nil || b.Kind != "agent" || b.Subject != "a1" {
				t.Errorf("binding %s: %v", s, err)
			}
			bound = append(bound, b.Role)
		}
		if s, ok := strings.CutPrefix(call, "POST /api/v1/clients "); ok {
			var c struct {
				Kind     string   `json:"kind"`
				Agent    string   `json:"agent"`
				ClientID string   `json:"client_id"`
				Approved bool     `json:"approved"`
				Scopes   []string `json:"scopes"`
			}
			if err := json.Unmarshal([]byte(s), &c); err != nil || c.Kind != "metadata" || c.Agent != "a1" || !c.Approved ||
				!slices.Equal(c.Scopes, []string{"files:read", "mcp", "offline_access"}) {
				t.Errorf("client %s: %v", s, err)
			}
			approved = append(approved, c.ClientID)
		}
	}
	slices.Sort(approved)
	want := []string{"conformance", "go", "python", "typescript-v1", "typescript"} // and not the stranger
	for i := range want {
		want[i] = "https://clients.example.com/" + want[i] + ".json"
	}
	if !slices.Equal(bound, []string{"r2", "r3"}) || !slices.Equal(approved, want) {
		t.Errorf("roles %q, clients %q", bound, approved)
	}
}

func TestStoreAndDiscovery(t *testing.T) {
	const version = "/api/v1/collections/desk/items/greet/versions/1"
	answers := map[string]string{
		"POST /api/v1/projects":               `{"id":"p1"}`,
		"POST /api/v1/collections":            `{}`,
		"POST /api/v1/collections/desk/items": `{}`,
		"GET " + version:                      `{"revision":4}`,
		"POST " + version + "/steps":          `{"done":true}`,
		"PATCH /api/v1/agents/assistant":      `{}`,
	}
	a := newAPI(t, answers)
	who := a.administrator(t)
	if err := who.store(t.Context(), "desk_greet"); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, call := range a.calls {
		if s, ok := strings.CutPrefix(call, "POST "+version+"/steps "); ok {
			var b struct {
				Step     string `json:"step"`
				Revision int    `json:"revision"`
			}
			if err := json.Unmarshal([]byte(s), &b); err != nil || b.Revision != 4 {
				t.Errorf("%s: %v", s, err)
			}
			steps = append(steps, b.Step)
		}
	}
	if !slices.Equal(steps, []string{"submit", "publish"}) {
		t.Errorf("the steps are %q", steps)
	}
	if err := who.discovery(t.Context()); err != nil {
		t.Error(err)
	}
	if last := a.calls[len(a.calls)-1]; last != `PATCH /api/v1/agents/assistant {"discovery":true}` {
		t.Error(last)
	}
	answers["POST "+version+"/steps"] = `{"done":false,"problems":[{"message":"the executor would not run it"}]}`
	if err := who.store(t.Context(), "desk_greet"); err == nil || !strings.Contains(err.Error(), "would not run it") {
		t.Errorf("a tool that was not published: %v", err)
	}
}

func TestRequestedAndBlock(t *testing.T) {
	const id = "https://clients.example.com/go.json"
	a := newAPI(t, map[string]string{
		"GET /api/v1/client-requests?limit=200": `{"items":[{"client_id":"` + id + `","attempts":1}]}`,
		"GET /api/v1/clients?limit=200":         `{"items":[{"id":"c0","client_id":"` + id + `x"},{"id":"c1","client_id":"` + id + `"}]}`,
		"PATCH /api/v1/clients/c1":              `{"id":"c1"}`,
	})
	who := a.administrator(t)
	if err := who.requested(t.Context(), id); err != nil {
		t.Error(err)
	}
	if err := who.requested(t.Context(), id+"y"); err == nil || !strings.Contains(err.Error(), "not in /client-requests") {
		t.Errorf("somebody who never asked: %v", err)
	}
	if err := who.block(t.Context(), id); err != nil {
		t.Error(err)
	}
	if last := a.calls[len(a.calls)-1]; last != `PATCH /api/v1/clients/c1 {"approved":false}` {
		t.Error(last)
	}
	// What the server says has to reach whoever reads the output of the check.
	if err := who.approve(t.Context(), "https://clients.example.com", ""); err == nil || !strings.Contains(err.Error(), "you may not do this") {
		t.Errorf("refused: %v", err)
	}
}
