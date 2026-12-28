// Package connector turns the stored operations of connectors into tools: api_<connector>_<operation>. A call reaches only the address, method and
// path that somebody chose. Its arguments are encoded for their places, the credential is added last, and what the API answers is reduced, masked
// and bounded before anybody sees it. Everything goes out through the guarded client of httpx.
//
// A connector can lead to an MCP server instead. Then an operation is one of its tools, and a call is one message to the one address of the server. The
// rest is the same, so there is a client of our own for it: one that asks once and reads one answer, and that a server cannot ask anything.
//
// What an API or a server says is untrusted, and its text is passed on as text. It never decides where the next request goes, with one exception: when a person
// signs in with a browser, the server says once where (discover.go). The person sees these hosts first, and afterwards only the addresses count that were sealed with
// the sign-in (grant.go).
package connector

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/secrets"
)

// Kinds of Settings.
const (
	API = "api" // an HTTP API
	MCP = "mcp" // an MCP server
)

// Kinds of Auth.
const (
	Public      = "none"
	Header      = "header"
	Basic       = "basic"
	OAuth       = "oauth"
	Certificate = "certificate"
	Browser     = "browser" // a person has signed in, see person
)

// Limits of a connector. The database has the same.
const (
	MinTimeout = 100 * time.Millisecond
	MaxTimeout = 120 * time.Second
	MinSize    = 1 << 10
	MaxSize    = 16 << 20

	// MinCredential: a shorter credential could not be told from ordinary text when it is taken out of an answer.
	MinCredential = 8
	maxCredential = 64 << 10
	maxAddress    = 2000
	maxNetworks   = 50
	maxScopes     = 50
)

// Auth is how Gatehouse signs in at an API, as it is stored in tools.connectors.auth: everything but the credential.
type Auth struct {
	Kind     string   `json:"kind"`
	Header   string   `json:"header,omitzero"`
	Prefix   string   `json:"prefix,omitzero"`
	Username string   `json:"username,omitzero"`
	TokenURL string   `json:"token_url,omitzero"`
	ClientID string   `json:"client_id,omitzero"`
	Scopes   []string `json:"scopes,omitempty"`
}

// Settings are a connector with its credential in the clear. They stay in this process.
type Settings struct {
	ID          uuid.UUID
	Slug        string
	Name        string
	Kind        string // API or MCP
	Project     uuid.UUID
	BaseURL     string
	Auth        Auth
	Credential  Credential
	Secret      uuid.UUID // the id under which the credential is stored; zero: none
	CA          string    // PEM
	Networks    []netip.Prefix
	Timeout     time.Duration
	MaxRequest  int
	MaxResponse int
	SignIn      uuid.UUID // of a person, for Browser; zero: nobody has signed in. The tokens are read when they are needed
}

// Credential is a secret in the clear: a token, a password, a client secret, or for Certificate a chain and its key as PEM text. It is behind a
// pointer, because fmt prints fields for verbs that do not fit, whatever String says.
type Credential struct{ v *string }

// NewCredential wraps a secret.
func NewCredential(s string) Credential { return Credential{&s} }

// Empty reports whether there is none.
func (c Credential) Empty() bool { return c.reveal() == "" }

func (Credential) String() string               { return hidden }
func (Credential) GoString() string             { return hidden }
func (Credential) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// what is at the other end, in words.
func (s *Settings) what() string {
	if s.Kind == MCP {
		return "MCP server"
	}
	return "API"
}

func (c Credential) reveal() string {
	if c.v == nil {
		return ""
	}
	return *c.v
}

// fingerprint tells whether something changed that the connections, the token or the credential depend on.
func (s *Settings) fingerprint() [32]byte {
	b, err := jsonv2.Marshal(struct { // a type without String, so that nothing is left out
		A, B, C, D, E string
		F             Auth
		G             []netip.Prefix
		H             int64
		I, J          int
		K             bool
		L             uuid.UUID
	}{s.Slug, s.Name, s.BaseURL, s.Credential.reveal(), s.CA, s.Auth, s.Networks, int64(s.Timeout), s.MaxRequest, s.MaxResponse, s.Kind == MCP, s.SignIn})
	if err != nil {
		panic(err) // strings and numbers
	}
	return sha256.Sum256(b)
}

func invalid(field, format string, args ...any) *core.Error {
	return &core.Error{Kind: core.Invalid, Field: field, Message: fmt.Sprintf(format, args...)}
}

// Check says what is wrong with the settings, for whoever edits them. It connects to nobody and resolves no name.
func (s *Settings) Check(opened *httpx.Opened) error {
	if s.Kind != API && s.Kind != MCP && s.Kind != "" { // nothing said: an API, as it was before there was a choice
		return invalid("kind", "has to be api or mcp")
	}
	guard, err := httpx.NewGuard(s.Networks)
	if err != nil {
		return invalid("networks", "%s", strings.TrimPrefix(err.Error(), "allowed networks: "))
	}
	if len(s.Networks) > maxNetworks {
		return invalid("networks", "names more than %d networks", maxNetworks)
	}
	if err := opened.Check(s.Networks); err != nil {
		return invalid("networks", "%s", err)
	}
	base, err := s.address("base_url", s.BaseURL, guard)
	if err != nil {
		return err
	}
	if s.CA != "" {
		if err := checkAuthorities(s.CA); err != nil {
			return err
		}
	}
	if s.Timeout < MinTimeout || s.Timeout > MaxTimeout {
		return invalid("timeout_ms", "has to be from %d to %d", MinTimeout.Milliseconds(), MaxTimeout.Milliseconds())
	}
	if s.MaxRequest < MinSize || s.MaxRequest > MaxSize {
		return invalid("max_request", "has to be from %d to %d bytes", MinSize, MaxSize)
	}
	if s.MaxResponse < MinSize || s.MaxResponse > MaxSize {
		return invalid("max_response", "has to be from %d to %d bytes", MinSize, MaxSize)
	}
	return s.checkAuth(base, guard)
}

// address reads an address that people wrote. What it refuses, the guarded client would refuse at each call, but then with less to say.
func (s *Settings) address(field, text string, guard *httpx.Guard) (*url.URL, error) {
	like := "https://api.example.com/v1"
	if s.Kind == MCP {
		like = "https://mcp.example.com/mcp"
	}
	switch {
	case text == "":
		return nil, invalid(field, "is missing: write the address of the %s, such as %s", s.what(), like)
	case len(text) > maxAddress || strings.ContainsFunc(text, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '\\' }):
		return nil, invalid(field, "is no address: it is too long or has characters that an address cannot have")
	}
	u, err := url.Parse(text)
	switch {
	case err != nil:
		return nil, invalid(field, "is no address such as %s", like)
	case u.Scheme != "https" && u.Scheme != "http" || u.Opaque != "":
		return nil, invalid(field, "has to begin with https://")
	case u.User != nil:
		return nil, invalid(field, "has a user name or a password in it: enter them as the way to sign in, where they are kept sealed")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(text, "#"):
		return nil, invalid(field, "must end before ? and #")
	}
	host := u.Hostname()
	if err := checkHost(field, host, guard); err != nil {
		return nil, err
	}
	if p := u.Port(); strings.HasSuffix(u.Host, ":") || p == "0" {
		return nil, invalid(field, "has a colon without a port")
	}
	if u.Scheme == "http" {
		// Without TLS, everybody on the way reads the credential and the answers.
		if len(s.Networks) == 0 {
			return nil, invalid(field, "has to begin with https://. Without encryption only a private network that this connector names can be reached")
		}
		if a, err := netip.ParseAddr(host); err == nil && !within(s.Networks, a) {
			return nil, invalid(field, "has to begin with https://, because the address is in none of the named networks")
		}
	}
	return u, nil
}

// checkHost refuses the spellings of a host that programs read in different ways.
func checkHost(field, host string, guard *httpx.Guard) error {
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || a.Is4In6() {
			return invalid(field, "has an IP address in an unusual form")
		}
		if err := guard.Check(a); err != nil {
			return invalid(field, "leads to an address that is not public. If that is meant, name its network under the private networks")
		}
		return nil
	}
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return invalid(field, "has no name of a host, or one with a dot too many")
	}
	for i := range len(host) {
		c := host[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return invalid(field, "has characters that the name of a host cannot have")
		}
	}
	// 2130706433, 0177.0.0.1 and 0x7f.1 are IPv4 addresses for some programs and names for others.
	last := host[strings.LastIndexByte(host, '.')+1:]
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(strings.ToLower(last), "0x") {
		return invalid(field, "has an IP address in an unusual form: write four numbers from 0 to 255, such as 192.0.2.10")
	}
	return nil
}

func within(networks []netip.Prefix, a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	return slices.ContainsFunc(networks, func(p netip.Prefix) bool { return p.Contains(a) })
}

func checkAuthorities(text string) error {
	rest := []byte(strings.TrimSpace(text))
	for n := 0; len(rest) > 0; n++ {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil || b.Type != "CERTIFICATE" || n >= 20 {
			return invalid("ca", "has to hold certificates as PEM text, and nothing else: BEGIN CERTIFICATE")
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return invalid("ca", "has a certificate that cannot be read")
		}
		rest = []byte(strings.TrimSpace(string(rest)))
	}
	return nil
}

// NeedsCredential reports whether a way to sign in has one that somebody enters.
func (a *Auth) NeedsCredential() bool { return a.Kind != Public && a.Kind != "" && a.Kind != Browser }

func (s *Settings) checkAuth(base *url.URL, guard *httpx.Guard) error {
	a := &s.Auth
	for _, m := range []struct {
		field, value string
		kinds        []string
	}{
		{"auth.header", a.Header, []string{Header}},
		{"auth.prefix", a.Prefix, []string{Header}},
		{"auth.username", a.Username, []string{Basic}},
		{"auth.token_url", a.TokenURL, []string{OAuth}},
		{"auth.client_id", a.ClientID, []string{OAuth}},
		{"auth.scopes", strings.Join(a.Scopes, " "), []string{OAuth}},
	} {
		if m.value != "" && !slices.Contains(m.kinds, a.Kind) {
			return invalid(m.field, "means nothing for this way to sign in")
		}
		if len(m.value) > maxAddress || !utf8.ValidString(m.value) || strings.ContainsFunc(m.value, unicode.IsControl) {
			return invalid(m.field, "is too long or has characters that are not allowed")
		}
	}
	switch a.Kind {
	case Public:
		if s.Credential.reveal() != "" {
			return invalid("credential", "means nothing without a way to sign in")
		}
		return nil
	case Browser:
		if s.Kind != MCP {
			return invalid("auth.kind", "can be browser for an MCP server only: a sign-in with a browser is not possible for an HTTP API")
		}
		if s.Credential.reveal() != "" {
			return invalid("credential", "means nothing here: a person signs in at the server with a browser")
		}
		return nil
	case Header:
		if !signingHeader(a.Header) || s.Kind == MCP && protocolHeader(a.Header) {
			return invalid("auth.header", "has to be the name of a header such as Authorization or X-Api-Key")
		}
		if !visible(a.Prefix) {
			return invalid("auth.prefix", "can have ASCII characters only")
		}
	case Basic:
		if a.Username == "" || strings.Contains(a.Username, ":") {
			return invalid("auth.username", "has to be a name without a colon")
		}
	case OAuth:
		if _, err := s.address("auth.token_url", a.TokenURL, guard); err != nil {
			return err
		}
		if a.ClientID == "" {
			return invalid("auth.client_id", "is missing")
		}
		if len(a.Scopes) > maxScopes || slices.ContainsFunc(a.Scopes, func(x string) bool { return x == "" || strings.ContainsAny(x, " \"\\") || !visible(x) }) {
			return invalid("auth.scopes", "has to be a list of at most %d words", maxScopes)
		}
	case Certificate:
		if base.Scheme != "https" {
			return invalid("base_url", "has to begin with https://, because a certificate is shown while TLS begins")
		}
	default:
		return invalid("auth.kind", "has to be none, header, basic, oauth, certificate or browser")
	}
	return s.checkCredential()
}

func (s *Settings) checkCredential() error {
	c := s.Credential.reveal()
	switch {
	case c == "":
		return invalid("credential", "is missing")
	case len(c) > maxCredential:
		return invalid("credential", "is longer than %d bytes", maxCredential)
	case s.Auth.Kind == Certificate:
		if _, err := keyPair(c); err != nil {
			return invalid("credential", "%s", err)
		}
		return nil
	case len(c) < MinCredential:
		return invalid("credential", "needs at least %d characters: a shorter one could not be recognised and taken out when the %s repeats it", MinCredential, s.what())
	case s.Auth.Kind == Header && !visible(c), strings.ContainsFunc(c, unicode.IsControl), !utf8.ValidString(c):
		return invalid("credential", "has a line break or another character that cannot be sent")
	}
	return nil
}

// visible: printable ASCII and blanks, which is what a header can carry everywhere.
func visible(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// signingHeader reports whether a credential can go into the header. The ones that frame a message or say where it goes cannot.
func signingHeader(name string) bool {
	if name == "" || len(name) > 100 || strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
	}) {
		return false
	}
	return !slices.Contains([]string{
		"accept", "accept-encoding", "connection", "content-encoding", "content-length", "content-type", "expect", "forwarded", "host", "keep-alive", "te",
		"trailer", "transfer-encoding", "upgrade", "user-agent", "via", "x-request-id",
	}, strings.ToLower(name)) && !strings.HasPrefix(strings.ToLower(name), "x-forwarded-")
}

// protocolHeader reports whether the Model Context Protocol has a meaning for a header. The credential would take the place of what the server needs.
func protocolHeader(name string) bool {
	name = strings.ToLower(name)
	return slices.Contains([]string{"mcp-protocol-version", "mcp-session-id", "mcp-method", "mcp-name", "last-event-id"}, name) || strings.HasPrefix(name, "mcp-param-")
}

// ---- The process ----

// Options are what a Runtime works with. Only Box is required, and SignIns for connectors with a sign-in of a person.
type Options struct {
	Box     secrets.Box
	Proxy   string        // egress.proxy
	Opened  *httpx.Opened // egress.private_networks: what a connector may name
	Log     *slog.Logger
	Metrics prometheus.Registerer
	Tracer  trace.Tracer
	Now     func() time.Time
	SignIns SignIns
	Audit   audit.Recorder // hears of the end of a sign-in

	pause func(ctx context.Context, d time.Duration) error // between two attempts, for tests
}

// Runtime holds what lasts longer than a snapshot: the connections to the APIs, their tokens, and what is known about their health. It starts
// two kinds of goroutines: those of giveUp, which end soon, and the renewals of sign-ins, for which KeepSignIns waits. Every replica has its own.
type Runtime struct {
	o         Options
	metrics   *metrics
	answers   *httpx.Budget
	comparing chan struct{} // see compare
	renewals  renewals

	mu       sync.Mutex // before the one of person
	hosts    map[uuid.UUID]*host
	compiled map[uuid.UUID]*operation
}

// New checks the options.
func New(o Options) (*Runtime, error) {
	if o.Box == nil {
		return nil, errors.New("connector: no box for secrets")
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Tracer == nil {
		o.Tracer = noop.NewTracerProvider().Tracer("")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.pause == nil {
		o.pause = pause
	}
	m, err := newMetrics(o.Metrics)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		o: o, metrics: m, answers: httpx.NewBudget(answerMemory, answerShare), comparing: make(chan struct{}, compareAtOnce),
		renewals: renewals{stop: make(chan struct{})},
		hosts:    map[uuid.UUID]*host{}, compiled: map[uuid.UUID]*operation{},
	}, nil
}

// Close gives the idle connections back. Calls that still run keep theirs until they end.
func (r *Runtime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range r.hosts {
		h.client.CloseIdleConnections()
	}
}

// Health is what this replica has seen of an API lately.
type Health struct {
	State    string    // Working, Failing, Paused or Trying
	Failures int       // in a row
	RetryAt  time.Time // when it is tried again, for Paused
}

const (
	Working = "working" // also when nobody has called it yet
	Failing = "failing" // the last calls did not reach it
	Paused  = "paused"  // calls are refused for a while
	Trying  = "trying"  // the next call finds out whether it is back
)

// Health of a connector. One without tools has none.
func (r *Runtime) Health(id uuid.UUID) (Health, bool) {
	r.mu.Lock()
	h := r.hosts[id]
	r.mu.Unlock()
	if h == nil {
		return Health{}, false
	}
	return h.breaker.health(), true
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type metrics struct {
	requests   *prometheus.CounterVec
	seconds    *prometheus.HistogramVec
	paused     *prometheus.GaugeVec
	mismatches *prometheus.CounterVec
	signedOut  *prometheus.GaugeVec
	renewals   *prometheus.CounterVec
}

func newMetrics(r prometheus.Registerer) (*metrics, error) {
	m := &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_connector_requests_total", Help: "Requests to APIs, by the class of the answer or what went wrong.",
		}, []string{"connector", "result"}),
		seconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "gatehouse_connector_request_seconds", Help: "Time from a request to the last byte of its answer.",
			Buckets: []float64{.01, .03, .1, .3, 1, 3, 10, 30, 120},
		}, []string{"connector"}),
		paused: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatehouse_connector_paused", Help: "1 while calls to an API are refused, because it did not answer several times in a row.",
		}, []string{"connector"}),
		mismatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_connector_output_mismatches_total", Help: "Answers of APIs that did not fit the output schema of their operation. They were passed on.",
		}, []string{"connector"}),
		signedOut: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatehouse_connector_sign_in_ended", Help: "1 when the sign-in of a person at a server does not work any more and somebody has to sign in again.",
		}, []string{"connector"}),
		renewals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_connector_token_refreshes_total", Help: "Renewed sign-ins of people at servers, by what came of it: ok, refused or failed.",
		}, []string{"connector", "result"}),
	}
	if r == nil {
		return m, nil
	}
	for _, c := range []prometheus.Collector{m.requests, m.seconds, m.paused, m.mismatches, m.signedOut, m.renewals} {
		if err := r.Register(c); err != nil {
			return nil, fmt.Errorf("connector: metrics: %w", err)
		}
	}
	return m, nil
}

// signIn keeps the figure for connectors where a person signs in: whether that does not work any more. That nobody has signed in yet is no reason for an alert.
func (m *metrics) signIn(slug string, person, over bool) {
	switch {
	case !person:
		m.signedOut.DeleteLabelValues(slug)
	case over:
		m.signedOut.WithLabelValues(slug).Set(1)
	default:
		m.signedOut.WithLabelValues(slug).Set(0)
	}
}

// forget drops the figures of a connector that is gone, or the list would only grow.
func (m *metrics) forget(slug string) {
	of := prometheus.Labels{"connector": slug}
	m.requests.DeletePartialMatch(of)
	m.seconds.DeletePartialMatch(of)
	m.paused.DeletePartialMatch(of)
	m.mismatches.DeletePartialMatch(of)
	m.signedOut.DeletePartialMatch(of)
	m.renewals.DeletePartialMatch(of)
}
