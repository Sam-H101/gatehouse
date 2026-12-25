package authn

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

func TestResourceMetadata(t *testing.T) {
	c := config.Default()
	c.PublicURL = "https://gatehouse.example.com/"
	c.Auth.External = []config.External{{Issuer: "https://as.example.com"}}
	r, err := NewResource(c)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.Routes(mux.Handle)
	want := map[string]any{
		"resource": "https://gatehouse.example.com/mcp", "authorization_servers": []any{"https://gatehouse.example.com", "https://as.example.com"},
		"bearer_methods_supported": []any{"header"}, "resource_name": "Gatehouse",
		// Clients ask for everything that stands here, before anybody knows whether they need it.
		"scopes_supported": []any{"mcp"},
	}
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: %v", path, w.Header())
		}
		// A client in a browser sends the version of the protocol along, and then the browser asks first.
		ask := httptest.NewRequest(http.MethodOptions, path, nil)
		ask.Header.Set("Origin", "https://client.example.com")
		ask.Header.Set("Access-Control-Request-Method", "GET")
		ask.Header.Set("Access-Control-Request-Headers", "mcp-protocol-version")
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, ask)
		h := w.Header()
		if w.Code != http.StatusNoContent || h.Get("Access-Control-Allow-Origin") != "*" || h.Get("Access-Control-Allow-Methods") != "GET" ||
			!strings.Contains(h.Get("Access-Control-Allow-Headers"), "MCP-Protocol-Version") || h.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: preflight %d, %v", path, w.Code, h)
		}
	}
	// offline_access belongs to the authorization server and not to the resource.
	if strings.Contains(string(r.document), core.ScopeOffline) {
		t.Error("offers offline_access")
	}
	c.OAuth.Enabled, c.Auth.External = false, nil
	if r, err = NewResource(c); err != nil || strings.Contains(string(r.document), "authorization_servers") {
		t.Errorf("without any authorization server: %s, %v", r.document, err)
	}
}

func TestChallenge(t *testing.T) {
	c := config.Default()
	c.PublicURL = "https://gatehouse.example.com"
	r, err := NewResource(c)
	if err != nil {
		t.Fatal(err)
	}
	const link = `resource_metadata="https://gatehouse.example.com/.well-known/oauth-protected-resource/mcp"`
	for want, got := range map[string]string{
		`Bearer ` + link:                                          r.Challenge(""),
		`Bearer scope="mcp", ` + link:                             r.Challenge("", "mcp"),
		`Bearer error="invalid_token", scope="mcp", ` + link:      r.Challenge("invalid_token", "mcp"),
		`Bearer error="insufficient_scope", scope="a b", ` + link: r.Challenge("insufficient_scope", "a", "b"),
		`Bearer error="x\", y=\"z", ` + link:                      r.Challenge("x\", y=\"z\r\n\x00"),
	} {
		if got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func TestBearerToken(t *testing.T) {
	for _, c := range []struct {
		headers []string
		want    string
	}{
		{[]string{"Bearer abc"}, "abc"},
		{[]string{"bearer  abc "}, "abc"},
		{nil, ""},
		{[]string{"Basic abc"}, ""},
		{[]string{"Bearer"}, ""},
		{[]string{"Bearerabc"}, ""},
		{[]string{"Bearer a", "Bearer b"}, ""},
	} {
		r := httptest.NewRequest(http.MethodPost, "/mcp?access_token=in-the-address", strings.NewReader("access_token=in-the-body"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, h := range c.headers {
			r.Header.Add("Authorization", h)
		}
		if got := BearerToken(r); got != c.want {
			t.Errorf("%q: %q", c.headers, got)
		}
	}
}
