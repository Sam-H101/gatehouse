package mcpserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/pathspec"
	"example.com/gatehouse/internal/snapshot"
)

func id(n byte) uuid.UUID { return uuid.UUID{15: n} }

// world is everything around the server: who exists, what they may do, what tools there are. It plays the verifier, the
// snapshot, the policy, the invoker, the approvals, the keys and the audit log.
type world struct {
	mu        sync.Mutex
	callers   map[string]*core.Principal // by token
	verifyErr error
	verified  atomic.Int64        // checks of a token
	grants    map[string][]string // tools by user name, or agent name when there is no user
	subs      map[int]func()
	nextSub   int
	snapErr   error
	cat       *catalog.Catalog
	run       map[string]func(context.Context, invoke.Request) (*catalog.Result, error)
	calls     []invoke.Request
	rows      map[uuid.UUID]*row
	standing  uuid.UUID // because of which files_delete asks nobody
	secrets   []keys.Secret
	events    []audit.Event
	auditErr  error
	waiting   atomic.Int64
	asked     atomic.Int64 // calls of the invoker, also those that it refused
}

type row struct {
	who, tool, args string
	mode            core.ConfirmMode
	status          approvals.Status
	changed         chan struct{}
}

func schema(props string) json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{` + props + `}}`)
}

func newWorld() *world {
	hour := time.Now().Add(time.Hour)
	person := func(n byte, name string, agent byte, scopes ...string) *core.Principal {
		return &core.Principal{
			UserID: id(n), UserName: name, AgentID: id(100 + agent), AgentName: fmt.Sprintf("agent-%d", agent),
			Credential: core.AccessToken, Scopes: append([]string{core.ScopeMCP}, scopes...), ExpiresAt: hour,
		}
	}
	w := &world{
		callers: map[string]*core.Principal{
			"tok-alice":  person(1, "alice", 1, core.ScopeFilesRead, core.ScopeFilesWrite),
			"tok-alice2": person(1, "alice", 2, core.ScopeFilesRead, core.ScopeFilesWrite),
			"tok-bob":    person(2, "bob", 1, core.ScopeFilesRead, core.ScopeFilesWrite),
			"tok-weak":   person(1, "alice", 1), // alice with a token that can do little
			"tok-robot": {
				AgentID: id(103), AgentName: "robot", AgentOnly: true, Credential: core.APIToken, CredentialID: id(200),
				Scopes: []string{core.ScopeMCP}, ExpiresAt: hour,
			},
			"tok-old": {
				UserID: id(1), UserName: "alice", AgentID: id(101), Credential: core.AccessToken,
				Scopes: []string{core.ScopeMCP}, ExpiresAt: time.Now().Add(-time.Minute),
			},
			"tok-noscope": {
				UserID: id(1), UserName: "alice", AgentID: id(101), Credential: core.AccessToken,
				Scopes: []string{core.ScopeFilesRead}, ExpiresAt: hour,
			},
		},
		grants: map[string][]string{
			"alice": {"api_tickets_get", "files_delete", "files_read", "files_write", "hidden", "report_weekly", "whoami"},
			"bob":   {"files_read", "whoami"},
			"robot": {"files_write", "whoami"},
		},
		subs: map[int]func(){}, rows: map[uuid.UUID]*row{},
		run:     map[string]func(context.Context, invoke.Request) (*catalog.Result, error){},
		secrets: []keys.Secret{{ID: "k1", Key: bytes.Repeat([]byte{1}, 32)}},
	}
	w.cat, _ = catalog.New(1, tools())
	return w
}

func tools() []*catalog.Tool {
	return []*catalog.Tool{
		{Name: "whoami", Title: "Who am I", Description: "Says who you are.", Family: catalog.System, InputSchema: schema(""), Scopes: []string{core.ScopeMCP}},
		{Name: "files_read", Description: "Reads a file.", Family: catalog.Files, InputSchema: schema(`"path":{"type":"string"}`), Scopes: []string{core.ScopeFilesRead}},
		{
			Name: "files_write", Description: "Writes a file.", Family: catalog.Files, Mutates: true, Scopes: []string{core.ScopeFilesWrite},
			InputSchema: schema(`"path":{"type":"string","x-mcp-header":"Path"},"content":{"type":"string"}`),
		},
		{Name: "files_delete", Description: "Deletes a file.", Family: catalog.Files, Mutates: true, Destructive: true, InputSchema: schema(`"path":{"type":"string"}`), Scopes: []string{core.ScopeFilesWrite}},
		{Name: "api_tickets_get", Family: catalog.API, OpenWorld: true, InputSchema: schema(`"id":{"type":"integer"}`), OutputSchema: json.RawMessage(`{"type":"array"}`), Scopes: []string{core.ScopeMCP}},
		{Name: "report_weekly", Family: catalog.Stored, InputSchema: schema(""), OutputSchema: schema(`"n":{"type":"integer"}`), Scopes: []string{core.ScopeMCP}},
		{Name: "hidden", Family: catalog.Stored, Hidden: true, InputSchema: schema(""), Scopes: []string{core.ScopeMCP}},
		{Name: "secret_admin", Description: "Nobody has a grant for it.", Family: catalog.System, InputSchema: schema(""), Scopes: []string{core.ScopeFilesWrite}},
	}
}

// authn.BearerVerifier

var errToken = core.Errorf(core.Unauthenticated, "the token is not valid")

func (w *world) Authenticate(_ context.Context, token string, source netip.Addr) (*core.Principal, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.verified.Add(1)
	if w.verifyErr != nil {
		return nil, w.verifyErr
	}
	p := w.callers[token]
	if p == nil {
		return nil, errToken.Because(errors.New("marker-secret: no such row in 10.0.0.7")) // neutral:allow a leak marker
	}
	c := *p
	c.SourceIP = source
	return &c, nil
}

func (w *world) revoke(token string) {
	w.mu.Lock()
	delete(w.callers, token)
	w.mu.Unlock()
	w.changed()
}

// snapshot.Source

func (w *world) Get() (*snapshot.Snapshot, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.snapErr != nil {
		return nil, w.snapErr
	}
	return &snapshot.Snapshot{Version: w.cat.Version(), Policy: policy{w}, Catalog: w.cat}, nil
}
func (w *world) Token([sha256.Size]byte) (snapshot.Token, bool) { return snapshot.Token{}, false }
func (w *world) GrantRevoked(string) bool                       { return false }

func (w *world) Subscribe(f func()) func() {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := w.nextSub
	w.nextSub++
	w.subs[n] = f
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.subs, n)
	}
}

func (w *world) changed() {
	w.mu.Lock()
	var fs []func()
	for _, f := range w.subs {
		fs = append(fs, f)
	}
	w.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

func (w *world) grant(who string, tools ...string) {
	w.mu.Lock()
	slices.Sort(tools)
	w.grants[who] = tools
	w.mu.Unlock()
	w.changed()
}

func (w *world) replace(tools []*catalog.Tool) {
	c, problems := catalog.New(w.cat.Version()+1, tools)
	if len(problems) > 0 {
		panic(problems)
	}
	w.mu.Lock()
	w.cat = c
	w.mu.Unlock()
	w.changed()
}

// authz.Authorizer

type policy struct{ w *world }

func who(p *core.Principal) string {
	if p.HasUser() {
		return p.UserName
	}
	return p.AgentName
}

func (policy) Decide(*core.Principal, *authz.Query) authz.Decision { return authz.Decision{} }

func (policy) Explain(*core.Principal, *authz.Query) authz.Explanation { return authz.Explanation{} }

func (policy) Version() int64 { return 1 }

func (policy) Values(*core.Principal, *authz.Query, string, authz.Demand) pathspec.Rules { return nil }

func (policy) Standing(*core.Principal, *authz.Query) authz.Standing { return authz.Standing{} }

func (policy) Covers(*core.Principal, []authz.Grant, uuid.UUID, time.Time) error {
	return nil
}

func (p policy) VisibleTools(c *core.Principal, _ time.Time) []string {
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	var out []string
	for _, n := range p.w.grants[who(c)] {
		t := p.w.cat.Get(n)
		if t != nil && (c.CanStepUp() || len(c.MissingScopes(t.Scopes)) == 0) {
			out = append(out, n)
		}
	}
	return out
}

// invoke.Invoker, with the checks in the order that the contract describes

func (w *world) Call(ctx context.Context, r invoke.Request) (*catalog.Result, error) {
	w.asked.Add(1)
	w.mu.Lock()
	t := w.cat.Get(r.Tool)
	granted := slices.Contains(w.grants[who(r.Principal)], r.Tool)
	run := w.run[r.Tool]
	w.mu.Unlock()
	if t == nil || !granted {
		return nil, core.Missing("tool")
	}
	if m := r.Principal.MissingScopes(t.Scopes); len(m) > 0 {
		e := core.Errorf(core.MissingScope, "the token does not allow this")
		e.Scopes = t.Scopes
		return nil, e
	}
	if r.Tool == "files_delete" {
		q := approvals.Request{Mode: core.ConfirmUser, Tool: r.Tool, Args: r.Args}
		_, ok, _ := w.Take(ctx, r.Principal, q)
		if !ok {
			_, ok, _ = w.UseStanding(ctx, r.Principal, q, 30)
		}
		if !ok {
			row, _ := w.Open(ctx, r.Principal, q)
			e := core.Errorf(core.NeedsDecision, "a person has to confirm this")
			e.Decision = &core.Pending{ID: row.String(), Mode: core.ConfirmUser, URL: "https://gatehouse.example.com/confirm/" + row.String()}
			return nil, e
		}
	}
	w.mu.Lock()
	w.calls = append(w.calls, r)
	w.mu.Unlock()
	if run != nil {
		return run(ctx, r)
	}
	return &catalog.Result{Text: r.Tool + " ran for " + who(r.Principal)}, nil
}

func (w *world) ran(tool string) (n int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.calls {
		if c.Tool == tool {
			n++
		}
	}
	return n
}

func (w *world) handle(tool string, f func(context.Context, invoke.Request) (*catalog.Result, error)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.run[tool] = f
}

// approvals.Store

func (w *world) Take(_ context.Context, p *core.Principal, r approvals.Request) (uuid.UUID, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, x := range w.rows {
		if x.who == p.Key() && x.tool == r.Tool && x.args == string(r.Args) && x.status == approvals.Approved {
			x.status = approvals.Used
			return id, true, nil
		}
	}
	return uuid.UUID{}, false, nil
}

func (w *world) UseStanding(context.Context, *core.Principal, approvals.Request, int) (uuid.UUID, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.standing, w.standing != uuid.UUID{}, nil
}

func (w *world) Open(_ context.Context, p *core.Principal, r approvals.Request) (uuid.UUID, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, x := range w.rows {
		if x.who == p.Key() && x.tool == r.Tool && x.args == string(r.Args) && x.status == approvals.Pending {
			return id, nil
		}
	}
	id := uuid.New()
	w.rows[id] = &row{who: p.Key(), tool: r.Tool, args: string(r.Args), mode: r.Mode, status: approvals.Pending, changed: make(chan struct{})}
	return id, nil
}

func (w *world) Wait(ctx context.Context, p *core.Principal, id uuid.UUID, max time.Duration) (approvals.Status, error) {
	w.mu.Lock()
	x := w.rows[id]
	w.mu.Unlock()
	if x == nil || x.who != p.Key() {
		return "", core.Missing("call")
	}
	w.waiting.Add(1)
	defer w.waiting.Add(-1)
	select {
	case <-x.changed:
	case <-time.After(max):
	case <-ctx.Done():
		return approvals.Pending, ctx.Err()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return x.status, nil
}

func (w *world) Withdraw(_ context.Context, p *core.Principal, id uuid.UUID) error {
	w.decide(id, approvals.Withdrawn)
	return nil
}

func (w *world) Refusal(_ context.Context, p *core.Principal, id uuid.UUID) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if x := w.rows[id]; x == nil || x.who != p.Key() || x.status != approvals.Denied {
		return core.Missing("call")
	}
	return core.Errorf(core.Forbidden, "a person denied this call. They wrote: not on a Friday").Because(approvals.ErrDenied)
}

func (w *world) decide(id uuid.UUID, st approvals.Status) {
	w.mu.Lock()
	defer w.mu.Unlock()
	x := w.rows[id]
	if x == nil || x.status == approvals.Used || x.status == approvals.Withdrawn {
		return
	}
	if x.status == approvals.Pending {
		close(x.changed)
	}
	x.status = st
}

func (w *world) pending() (out []uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, x := range w.rows {
		if x.status == approvals.Pending {
			out = append(out, id)
		}
	}
	return out
}

// keys.Source

func (w *world) Signer(keys.Purpose) (string, crypto.Signer, error) {
	return "", nil, errors.New("not here")
}
func (w *world) Verifiers(keys.Purpose) map[string]crypto.PublicKey { return nil }
func (w *world) Secrets(p keys.Purpose) ([]keys.Secret, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if p != keys.StateSeal {
		return nil, errors.New("wrong purpose")
	}
	return slices.Clone(w.secrets), nil
}

// audit.Recorder

func (w *world) Log(_ context.Context, e audit.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.auditErr != nil {
		return w.auditErr
	}
	w.events = append(w.events, e)
	return nil
}
func (w *world) LogSync(ctx context.Context, e audit.Event) error { return w.Log(ctx, e) }

// lockedBuffer collects the log.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(b)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func testConfig() config.MCP {
	return config.MCP{
		Path: "/mcp", MaxBody: 1 << 20, MaxDepth: 64, CallTimeout: 5 * time.Second, ConfirmWait: 300 * time.Millisecond,
		MaxOutput: 1 << 20, ListTTL: 30 * time.Second, StreamsPerUser: 10,
	}
}

func (w *world) deps(log io.Writer) Deps {
	return Deps{
		Config: testConfig(), Limits: config.Limits{CallsPerMinute: 100_000, Concurrent: 1000}, PublicURL: "https://gatehouse.example.com", Version: "test",
		Log:      slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Verifier: w, Snapshots: w, Invoker: w, Approvals: w, Keys: w, Audit: w,
		Hosts: []string{"gatehouse.example.com"}, Origins: []string{"https://app.example.com"},
	}
}

// gate is a running server with a client for it.
type gate struct {
	*world
	t   testing.TB
	s   *Server
	log *lockedBuffer
	url string
	hc  *http.Client
	ts  *httptest.Server
	// running counts the HTTP requests that have not ended.
	running atomic.Int64
}

func start(t testing.TB, change func(*Deps)) *gate {
	return startWith(t, newWorld(), "HTTP/1.1", change)
}

func startWith(t testing.TB, w *world, proto string, change func(*Deps)) *gate {
	t.Helper()
	return startTimed(t, w, proto, timing{body: 10 * time.Second, write: 10 * time.Second, recheck: time.Minute, beat: time.Minute}, change)
}

func startTimed(t testing.TB, w *world, proto string, times timing, change func(*Deps)) *gate {
	t.Helper()
	g := &gate{world: w, t: t, log: &lockedBuffer{}}
	d := w.deps(g.log)
	if change != nil {
		change(&d)
	}
	var err error
	if g.s, err = New(d); err != nil {
		t.Fatal(err)
	}
	g.s.timing = times
	g.ts = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.running.Add(1)
		defer g.running.Add(-1)
		g.s.ServeHTTP(w, r)
	}))
	tr := &http.Transport{MaxIdleConnsPerHost: 64}
	if proto == "HTTP/2" {
		g.ts.EnableHTTP2 = true
		g.ts.StartTLS()
		tr.ForceAttemptHTTP2, tr.TLSClientConfig = true, &tls.Config{InsecureSkipVerify: true}
	} else {
		g.ts.Start()
	}
	g.url, g.hc = g.ts.URL+"/mcp", &http.Client{Transport: hostRT{tr}}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := g.s.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
		tr.CloseIdleConnections()
		g.ts.Close()
	})
	return g
}

// CloseIdleConnections is what http.Client.CloseIdleConnections looks for.
func (h hostRT) CloseIdleConnections() { h.next.(*http.Transport).CloseIdleConnections() }

// hostRT sends the public host name to the test server.
type hostRT struct{ next http.RoundTripper }

func (h hostRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("X-Test-Host") == "" {
		r = r.Clone(r.Context())
		r.Host = "gatehouse.example.com"
	} else {
		r = r.Clone(r.Context())
		r.Host = r.Header.Get("X-Test-Host")
		r.Header.Del("X-Test-Host")
	}
	return h.next.RoundTrip(r)
}

// message is a raw request: everything a client sends, so that a test can change any part.
type message struct {
	verb   string
	header http.Header
	body   string
}

const (
	noCaps  = `{}`
	urlCaps = `{"elicitation":{"url":{}}}`
)

func metaFor(version, caps string) string {
	return `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + version + `","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},` +
		`"io.modelcontextprotocol/clientCapabilities":` + caps + `}`
}

// msg builds a correct request for a revision. params are members without braces.
func msg(version, method, params string) *message { return msgCaps(version, method, params, noCaps) }

func msgCaps(version, method, params, caps string) *message {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("Authorization", "Bearer tok-alice")
	h.Set("MCP-Protocol-Version", version)
	if modern(version) {
		h.Set("Mcp-Method", method)
		var p struct{ Name, URI string }
		_ = json.Unmarshal([]byte("{"+params+"}"), &p)
		switch method {
		case "tools/call", "prompts/get":
			h.Set("Mcp-Name", p.Name)
		case "resources/read":
			h.Set("Mcp-Name", p.URI)
		}
		if params != "" {
			params += ","
		}
		params += metaFor(version, caps)
	}
	return &message{"POST", h, `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + params + `}}`}
}

func call(version, tool, args string) *message {
	return msg(version, "tools/call", `"name":"`+tool+`","arguments":`+args)
}

func (m *message) as(token string) *message { return m.with("Authorization", "Bearer "+token) }

func (m *message) with(name, value string) *message {
	if value == "" {
		m.header.Del(name)
	} else {
		m.header.Set(name, value)
	}
	return m
}

func (m *message) bodyFrom(old, now string) *message {
	if !strings.Contains(m.body, old) {
		panic("not in the body: " + old)
	}
	m.body = strings.Replace(m.body, old, now, 1)
	return m
}

type reply struct {
	status int
	header http.Header
	raw    string
	all    []string // every JSON-RPC message in the body
	ID     json.RawMessage
	Result struct {
		Tools             []struct{ Name string }
		Resources         []struct{ URI string }
		ResourceTemplates []struct{ URITemplate string }
		Prompts           []struct{ Name string }
		Content           []struct{ Type, Text, MimeType, Data string }
		StructuredContent json.RawMessage
		IsError           bool
		NextCursor        string
		CacheScope        string
		TTLMs             *int
		ResultType        string
		RequestState      string
		InputRequests     map[string]struct {
			Method string
			Params struct{ Mode, URL, Message string }
		}
		ProtocolVersion   string
		SupportedVersions []string
		Capabilities      map[string]map[string]any
		Instructions      string
		Meta              map[string]any `json:"_meta"`
	}
	Error *struct {
		Code    int
		Message string
		Data    json.RawMessage
	}
}

func (r reply) code() int {
	if r.Error == nil {
		return 0
	}
	return r.Error.Code
}

func (r reply) text() string {
	if len(r.Result.Content) == 0 {
		return ""
	}
	return r.Result.Content[0].Text
}

func (g *gate) send(m *message) reply {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := g.try(ctx, m)
	if err != nil {
		g.t.Fatal(err)
	}
	return r
}

func (g *gate) try(ctx context.Context, m *message) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, m.verb, g.url, strings.NewReader(m.body))
	if err != nil {
		return reply{}, err
	}
	req.Header = m.header.Clone()
	res, err := g.hc.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return reply{}, err
	}
	out := reply{status: res.StatusCode, header: res.Header, raw: string(b)}
	last := b
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		for l := range strings.SplitSeq(string(b), "\n") {
			if d, ok := strings.CutPrefix(l, "data: "); ok {
				out.all = append(out.all, d)
				last = []byte(d)
			}
		}
	}
	if len(last) > 0 {
		if err := json.Unmarshal(last, &out); err != nil {
			return out, fmt.Errorf("the answer is not JSON (%w): %d %q", err, out.status, out.raw)
		}
	}
	return out, nil
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited in vain for %s", what)
}

func b64(s string) string { return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?=" }
