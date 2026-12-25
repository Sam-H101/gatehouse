package authn

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
)

const wellKnownResource = "/.well-known/oauth-protected-resource"

// Resource describes the MCP endpoint to OAuth clients: its metadata document (RFC 9728) and the WWW-Authenticate header that
// points to it.
type Resource struct {
	address  string // the canonical address of the MCP endpoint, which is the audience of every access token
	path     string
	metadata string // address of the document
	document []byte
}

// NewResource takes the addresses from the configuration.
func NewResource(c *config.Config) (*Resource, error) {
	base, err := publicBase(c.PublicURL)
	if err != nil {
		return nil, err
	}
	r := &Resource{address: base + c.MCP.Path, path: c.MCP.Path, metadata: base + wellKnownResource + c.MCP.Path}
	var servers []string
	if c.OAuth.Enabled {
		servers = append(servers, base)
	}
	for _, e := range c.Auth.External {
		servers = append(servers, e.Issuer)
	}
	// Clients ask for all that stands here at the first sign-in, so it is only what the endpoint itself needs. A call that needs more says
	// so in its challenge.
	r.document, err = json.Marshal(struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers,omitempty"`
		Scopes   []string `json:"scopes_supported"`
		Methods  []string `json:"bearer_methods_supported"`
		Name     string   `json:"resource_name"`
	}{r.address, servers, []string{core.ScopeMCP}, []string{"header"}, "Gatehouse"})
	return r, err
}

// Address is the canonical address of the MCP endpoint: the "resource" of an authorization request and the audience of a token.
func (r *Resource) Address() string { return r.address }

// Routes registers the document at the address for the MCP endpoint and at the one without a path, which clients try next.
// It is public: a client reads it before it has a token.
func (r *Resource) Routes(handle func(pattern string, h http.Handler)) {
	addresses := []string{wellKnownResource}
	if r.path != "" {
		addresses = append(addresses, wellKnownResource+r.path)
	}
	for _, a := range addresses {
		handle("GET "+a, r)
		handle("OPTIONS "+a, http.HandlerFunc(preflight))
	}
}

// preflight lets clients in a browser send MCP-Protocol-Version with their request for the document. A browser asks first, because
// that is no ordinary header.
func preflight(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET")
	h.Set("Access-Control-Allow-Headers", "MCP-Protocol-Version, *")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}

func (r *Resource) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("Access-Control-Allow-Origin", "*") // clients that run in a browser read it from their own origin
	_, _ = w.Write(r.document)
}

// Challenge is the WWW-Authenticate header for a refused request. code is empty when no token came at all, "invalid_token"
// with 401 or "insufficient_scope" with 403. scopes are all that the request needs, so that a client asks once. The scope admin is left
// out: no client can get it, and an assistant that read it here would ask for it.
func (r *Resource) Challenge(code string, scopes ...string) string {
	var b strings.Builder
	b.WriteString("Bearer ")
	if code != "" {
		b.WriteString("error=" + quoted(code) + ", ")
	}
	if scopes = slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == core.ScopeAdmin }); len(scopes) > 0 {
		b.WriteString("scope=" + quoted(strings.Join(scopes, " ")) + ", ")
	}
	b.WriteString("resource_metadata=" + quoted(r.metadata))
	return b.String()
}

// quoted writes an HTTP quoted-string. Characters that cannot stand in one are left out, so no value can end the header early.
func quoted(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range []byte(s) {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c >= ' ' && c < 0x7f:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// publicBase checks public_url and returns it without a slash at the end.
func publicBase(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errorf("public_url %q must be an address without a path", s)
	}
	host := u.Hostname()
	if u.Scheme != "https" && (u.Scheme != "http" || (host != "localhost" && !strings.HasSuffix(host, ".localhost"))) {
		return "", errorf("public_url %q must start with https:// (http:// only for localhost)", s)
	}
	return strings.TrimRight(s, "/"), nil
}
