// Package authserver has an MCP server for tests that wants a person to sign in, and the authorization server that it names. By itself it does everything right and
// is strict: codes and refresh tokens count once, a refresh token that comes twice ends the whole sign-in, and PKCE, the client, the redirect address and
// the resource are checked. What real servers do otherwise, and what hostile ones would do, a test adds with the hooks.
package authserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Paths of the authorization server. They end with a slash, as those of some real ones do.
const (
	Authorize = "/as/authorize/"
	Token     = "/as/token/"
	Register  = "/as/register/"
	Revoke    = "/as/revoke/"
	MCP       = "/mcp"
)

// Site is both servers. Change its fields before the first request, or in Do.
type Site struct {
	Host string // under which it is reached: 127.0.0.1, or a name that the test resolves
	Port string
	CA   string // PEM

	// Life is what expires_in says. Until Expire, the tokens count for as long as the test runs.
	Life time.Duration
	// Account is who signs in at the page of the server.
	Account string
	// Rights are what is on offer.
	Rights []string
	// Tools is the answer to tools/list.
	Tools string
	// Rotates: whoever renews the access ends the old access token with that.
	Rotates bool
	// EndsAll: whoever gives one token back ends all access of its client, which RFC 7009 leaves to the server.
	EndsAll bool

	// The hooks change what is published or answered. A status of zero leaves it as it is.
	Description func(d map[string]any)
	Metadata    func(m map[string]any)
	Registered  func(asked, answer map[string]any) (status int)
	Given       func(form url.Values, answer map[string]any) (status int) // of the token endpoint, after everything was checked
	Challenge   func(status int) string                                   // WWW-Authenticate of the MCP server
	// Before sees every request first, and can read its body. When it is true, it has answered.
	Before func(w http.ResponseWriter, r *http.Request, form url.Values) bool

	mu       sync.Mutex
	clients  map[string]*client
	codes    map[string]*code
	refresh  map[string]*family // each refresh token that was ever given
	spent    map[string]bool
	access   map[string]*family
	ended    map[string]bool // access tokens
	requests []Request
	reused   int
}

type client struct {
	secret, method string
	redirects      []string
}

type code struct {
	client, redirect, challenge, resource string
	f                                     *family
}

// family is one sign-in with everything that came of it.
type family struct {
	account, client, resource string
	scopes                    []string
	over                      bool
}

// Request is one that arrived.
type Request struct {
	Method, Path string
	Header       http.Header
	Form         url.Values
	Body         string
}

// New starts the servers at one address. change comes before the first request.
func New(t testing.TB, change ...func(*Site)) *Site {
	t.Helper()
	s := &Site{
		Host: "127.0.0.1", Life: time.Hour, Account: "ada", Rights: []string{"songs:read", "songs:write"}, Tools: tools,
		clients: map[string]*client{}, codes: map[string]*code{}, refresh: map[string]*family{}, spent: map[string]bool{}, access: map[string]*family{}, ended: map[string]bool{},
	}
	for _, f := range change {
		f(s)
	}
	pair, ca := certificate(t, s.Host)
	s.CA = ca
	h := httptest.NewUnstartedServer(s)
	h.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	h.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	h.StartTLS()
	t.Cleanup(h.Close)
	_, s.Port, _ = net.SplitHostPort(h.Listener.Addr().String())
	return s
}

// Origin is https://host:port.
func (s *Site) Origin() string { return "https://" + s.Host + ":" + s.Port }

// Address is that of the MCP server.
func (s *Site) Address() string { return s.Origin() + MCP }

// Issuer is that of the authorization server.
func (s *Site) Issuer() string { return s.Origin() + "/as" }

// Do changes something while the servers run.
func (s *Site) Do(f func(*Site)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

// Add makes a client known, like the owners of a server do by hand.
func (s *Site) Add(id, secret string, redirects ...string) {
	method := "none"
	if secret != "" {
		method = "client_secret_basic"
	}
	s.Do(func(s *Site) { s.clients[id] = &client{secret, method, redirects} })
}

// Expire makes the server refuse all access tokens that it has given so far.
func (s *Site) Expire() {
	s.Do(func(s *Site) {
		for token := range s.access {
			s.ended[token] = true
		}
	})
}

// End ends every sign-in, as a person can do in their account.
func (s *Site) End() {
	s.Do(func(s *Site) {
		for _, f := range s.access {
			f.over = true
		}
	})
}

// Requests are those that arrived at a path, or all without one.
func (s *Site) Requests(path string) (out []Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if path == "" || r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// Refreshes counts how often a refresh token came.
func (s *Site) Refreshes() (n int) {
	for _, r := range s.Requests(Token) {
		if r.Form.Get("grant_type") == "refresh_token" {
			n++
		}
	}
	return n
}

// Reused counts the refresh tokens that came although they were used up.
func (s *Site) Reused() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reused
}

// Alive reports whether there is a sign-in that has not ended.
func (s *Site) Alive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.access {
		if !f.over {
			return true
		}
	}
	return false
}

// SignIn does what the browser of the person does with the address that Gatehouse gives: it approves, and returns where the server sends the browser then.
func (s *Site) SignIn(t testing.TB, address string) *url.URL {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, u.RequestURI(), http.NoBody)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	back, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusFound {
		t.Fatalf("the server did not lead back: %d %s", w.Code, w.Body)
	}
	return back
}

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	form := url.Values{}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		form, _ = url.ParseQuery(string(b))
	}
	s.mu.Lock()
	s.requests = append(s.requests, Request{r.Method, r.URL.Path, r.Header.Clone(), form, string(b)})
	before := s.Before
	s.mu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(b))
	if before != nil && before(w, r, form) {
		return
	}
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource" + MCP:
		s.publish(w, s.Description, map[string]any{
			"resource": s.Address(), "authorization_servers": []string{s.Issuer()}, "scopes_supported": append(slices.Clone(s.Rights), "offline_access"),
		})
	case "/.well-known/oauth-authorization-server/as":
		s.publish(w, s.Metadata, map[string]any{
			"issuer": s.Issuer(), "authorization_endpoint": s.Origin() + Authorize, "token_endpoint": s.Origin() + Token, "registration_endpoint": s.Origin() + Register,
			"revocation_endpoint": s.Origin() + Revoke, "response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"},
			"scopes_supported": []string{"admin:everything", "offline_access"},
		})
	case Register:
		s.register(w, b)
	case Authorize:
		s.authorize(w, r)
	case Token:
		s.token(w, r, form)
	case Revoke:
		s.revoke(w, form)
	case MCP:
		s.mcp(w, r, b)
	default:
		http.NotFound(w, r)
	}
}

func (s *Site) publish(w http.ResponseWriter, change func(map[string]any), doc map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if change != nil {
		change(doc)
	}
	answer(w, http.StatusOK, doc)
}

func answer(w http.ResponseWriter, status int, what map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(what)
}

func fail(w http.ResponseWriter, status int, code string) {
	answer(w, status, map[string]any{"error": code, "error_description": "planted description of " + code})
}

func (s *Site) register(w http.ResponseWriter, body []byte) {
	var asked map[string]any
	if json.Unmarshal(body, &asked) != nil {
		fail(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	redirects, _ := asked["redirect_uris"].([]any)
	if len(redirects) != 1 {
		fail(w, http.StatusBadRequest, "invalid_redirect_uri")
		return
	}
	id := "client-" + rand.Text()
	c := &client{redirects: []string{redirects[0].(string)}}
	c.method, _ = asked["token_endpoint_auth_method"].(string)
	out := map[string]any{"client_id": id, "token_endpoint_auth_method": c.method, "redirect_uris": redirects}
	if c.method != "none" {
		c.secret = "secret-" + rand.Text()
		out["client_secret"], out["client_secret_expires_at"] = c.secret, 0
	}
	status := http.StatusCreated
	if s.Registered != nil {
		if n := s.Registered(asked, out); n != 0 {
			status = n
		}
		if secret, ok := out["client_secret"].(string); ok {
			c.secret = secret
		}
		if method, ok := out["token_endpoint_auth_method"].(string); ok {
			c.method = method
		} else if c.secret != "" {
			c.method = "client_secret_basic"
		}
	}
	if status < 300 {
		s.clients[id] = c
	}
	answer(w, status, out)
}

func (s *Site) authorize(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := r.URL.Query()
	c := s.clients[q.Get("client_id")]
	for name, values := range q {
		if len(values) != 1 {
			http.Error(w, name+" is there twice", http.StatusBadRequest)
			return
		}
	}
	if c == nil || !slices.Contains(c.redirects, q.Get("redirect_uri")) {
		http.Error(w, "unknown client or redirect address", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Get("state") == "" {
		http.Error(w, "wrong request", http.StatusBadRequest)
		return
	}
	given := "code-" + rand.Text()
	s.codes[given] = &code{
		client: q.Get("client_id"), redirect: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), resource: q.Get("resource"),
		f: &family{account: s.Account, client: q.Get("client_id"), resource: q.Get("resource"), scopes: strings.Fields(q.Get("scope"))},
	}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {given}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
}

// proves checks the client of a request.
func (s *Site) proves(r *http.Request, form url.Values) (string, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = form.Get("client_id"), form.Get("client_secret")
	}
	c := s.clients[id]
	if c == nil || c.secret != secret && c.method != "none" {
		return id, false
	}
	return id, c.method != "client_secret_basic" || basic
}

func (s *Site) token(w http.ResponseWriter, r *http.Request, form url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.proves(r, form)
	if !ok {
		fail(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	var f *family
	switch form.Get("grant_type") {
	case "authorization_code":
		c := s.codes[form.Get("code")]
		delete(s.codes, form.Get("code"))
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if c == nil || c.client != id || c.redirect != form.Get("redirect_uri") || c.challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
			fail(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		if c.resource != form.Get("resource") {
			fail(w, http.StatusBadRequest, "invalid_target")
			return
		}
		f = c.f
	case "refresh_token":
		token := form.Get("refresh_token")
		f = s.refresh[token]
		if s.spent[token] {
			s.reused++
			f.over = true
		}
		if f == nil || f.over || f.client != id || form.Has("scope") || form.Get("resource") != f.resource {
			fail(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		s.spent[token] = true
		if s.Rotates {
			for old, of := range s.access {
				if of == f {
					s.ended[old] = true
				}
			}
		}
	default:
		fail(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	access := "access-" + rand.Text()
	out := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": int(s.Life.Seconds()), "scope": strings.Join(f.scopes, " ")}
	if slices.Contains(f.scopes, "offline_access") {
		out["refresh_token"] = "refresh-" + rand.Text()
	}
	status := http.StatusOK
	if s.Given != nil {
		if n := s.Given(form, out); n != 0 {
			status = n
		}
	}
	if token, ok := out["access_token"].(string); ok {
		s.access[token] = f
	}
	if token, ok := out["refresh_token"].(string); ok {
		s.refresh[token] = f
	} else if token := form.Get("refresh_token"); token != "" {
		delete(s.spent, token) // it goes on
	}
	answer(w, status, out)
}

func (s *Site) revoke(w http.ResponseWriter, form url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, all := range []map[string]*family{s.refresh, s.access} {
		if f := all[form.Get("token")]; f != nil {
			f.over = true
			for _, other := range s.access {
				if s.EndsAll && other.client == f.client {
					other.over = true
				}
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

// tools are what the MCP server offers by itself. Each of them answers with the account and its own name.
const tools = `{"tools":[{"name":"who","description":"Who am I?","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},` +
	`{"name":"make","description":"Make a song.","inputSchema":{"type":"object","properties":{"title":{"type":"string"}}}}]}`

func (s *Site) mcp(w http.ResponseWriter, r *http.Request, body []byte) {
	s.mu.Lock()
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f := s.access[token]
	good := f != nil && !f.over && !s.ended[token]
	account, offered := "", s.Tools
	if good {
		account = f.account
	}
	challenge := `Bearer resource_metadata="` + s.Origin() + "/.well-known/oauth-protected-resource" + MCP + `"`
	if s.Challenge != nil {
		challenge = s.Challenge(http.StatusUnauthorized)
	}
	s.mu.Unlock()
	if !good {
		w.Header().Set("WWW-Authenticate", challenge)
		http.Error(w, "sign in", http.StatusUnauthorized)
		return
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if r.Method != http.MethodPost || json.Unmarshal(body, &m) != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	result := `{}`
	switch m.Method {
	case "server/discover":
		http.Error(w, "unknown", http.StatusBadRequest)
		return
	case "initialize":
		result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"Songs","version":"1"}}`
	case "tools/list":
		result = offered
	case "tools/call":
		text, _ := json.Marshal("the account of " + account + " used " + m.Params.Name)
		result = `{"content":[{"type":"text","text":` + string(text) + `}]}`
	}
	if m.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+result+`}`)
}

// Secrets are all the tokens, codes and client secrets that the server has given out, for a test that looks for them where they must not be.
func (s *Site) Secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Concat(slices.Collect(maps.Keys(s.access)), slices.Collect(maps.Keys(s.refresh)), slices.Collect(maps.Keys(s.codes)))
	for _, c := range s.clients {
		if c.secret != "" {
			out = append(out, c.secret)
		}
	}
	return out
}

// certificate makes one for a name and for 127.0.0.1, and the authority that has signed it.
func certificate(t testing.TB, name string) (tls.Certificate, string) {
	t.Helper()
	root, leaf := newKey(t), newKey(t)
	from, until := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	ca := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "authority of " + name + " " + serial.String()}, NotBefore: from, NotAfter: until, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &root.PublicKey, root)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: until, DNSNames: []string{name, "localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &leaf.PublicKey, root)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leaf}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
