package authn

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
)

// fakeVerifier knows tokens by their text.
type fakeVerifier struct {
	known map[string]*core.Principal
	fail  error
	asked int
}

func (f *fakeVerifier) Authenticate(_ context.Context, token string, source netip.Addr) (*core.Principal, error) {
	f.asked++
	if f.fail != nil {
		return nil, f.fail
	}
	if source != caller {
		return nil, errors.New("wrong address")
	}
	if p := f.known[token]; p != nil {
		return p, nil
	}
	return nil, core.Errorf(core.Unauthenticated, badCredential)
}

type answer struct {
	*httptest.ResponseRecorder
	problem httpx.Problem
	caller  *core.Principal // whom the handler saw; nil: it was not reached
}

func TestSessionOrToken(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	cookie := b.cookie(SessionCookie)
	form := httpx.FormToken(cookie)
	tokens := &fakeVerifier{known: map[string]*core.Principal{
		"admin":     {UserID: alice, AgentID: helper, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}},
		"assistant": {UserID: alice, AgentID: helper, Credential: core.AccessToken, Scopes: core.Scopes},
	}}
	var seen *core.Principal
	h := g.sessions.SessionOrToken(tokens)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = core.PrincipalFrom(r.Context())
		w.WriteHeader(http.StatusTeapot)
	}))
	do := func(method string, headers ...string) answer {
		seen = nil
		r := httptest.NewRequest(method, "https://gatehouse.example.com/api/v1/roles", strings.NewReader(`{}`))
		for i := 0; i < len(headers); i += 2 {
			r.Header.Add(headers[i], headers[i+1])
		}
		a := answer{ResponseRecorder: httptest.NewRecorder()}
		h.ServeHTTP(a, r)
		a.caller = seen
		if a.Code != http.StatusTeapot {
			if err := json.Unmarshal(a.Body.Bytes(), &a.problem); err != nil || a.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("%s %v: no problem document: %s", method, headers, a.Body)
			}
		}
		return a
	}
	session, bearer := []string{"Cookie", SessionCookie + "=" + cookie}, []string{"Authorization", "Bearer admin"}
	with := func(a []string, more ...string) []string { return append(append([]string{}, a...), more...) }

	for name, c := range map[string]struct {
		method  string
		headers []string
		as      core.Credential
	}{
		"read with a session":         {http.MethodGet, session, core.Session},
		"change with a session":       {http.MethodPost, with(session, "X-Form-Token", form, "Sec-Fetch-Site", "same-origin"), core.Session},
		"read with a token":           {http.MethodGet, bearer, core.APIToken},
		"change with a token":         {http.MethodDelete, bearer, core.APIToken},
		"a cookie of somebody else":   {http.MethodPost, with(bearer, "Cookie", "theme=dark"), core.APIToken},
		"a token in a script's fetch": {http.MethodPost, with(bearer, "Sec-Fetch-Site", "cross-site", "Origin", "https://app.example.com"), core.APIToken},
	} {
		if a := do(c.method, c.headers...); a.Code != http.StatusTeapot || a.caller == nil || a.caller.Credential != c.as {
			t.Errorf("%s: %d %s", name, a.Code, a.Body)
		}
	}
	if a := do(http.MethodGet, session...); a.caller == nil || a.caller.UserID != g.userID("alice") || a.caller.SignedInAt.IsZero() {
		t.Errorf("the person: %+v", a.caller)
	}

	other := httpx.FormToken(strings.Repeat("A", 26))
	for name, c := range map[string]struct {
		method  string
		headers []string
		status  int
		kind    core.Kind
	}{
		"nothing":                            {http.MethodGet, nil, 401, core.Unauthenticated},
		"an unknown session":                 {http.MethodGet, []string{"Cookie", SessionCookie + "=" + strings.Repeat("A", 26)}, 401, core.Unauthenticated},
		"a session without a form token":     {http.MethodPost, session, 403, core.Forbidden},
		"the form token of another session":  {http.MethodPost, with(session, "X-Form-Token", other), 403, core.Forbidden},
		"a form token, from another site":    {http.MethodPost, with(session, "X-Form-Token", form, "Sec-Fetch-Site", "cross-site"), 403, core.Forbidden},
		"DELETE without a form token":        {http.MethodDelete, session, 403, core.Forbidden},
		"an unusual method":                  {"PURGE", session, 403, core.Forbidden},
		"both":                               {http.MethodGet, with(session, bearer...), 400, core.Invalid},
		"both, and the session is not real":  {http.MethodGet, with(bearer, "Cookie", SessionCookie+"=x"), 400, core.Invalid},
		"both, and the token is not real":    {http.MethodGet, with(session, "Authorization", "Bearer x"), 400, core.Invalid},
		"a session and an empty header":      {http.MethodGet, with(session, "Authorization", ""), 400, core.Invalid},
		"a session and a password":           {http.MethodGet, with(session, "Authorization", "Basic YTpi"), 400, core.Invalid},
		"a bad token":                        {http.MethodGet, []string{"Authorization", "Bearer x"}, 401, core.Unauthenticated},
		"a password":                         {http.MethodGet, []string{"Authorization", "Basic YTpi"}, 401, core.Unauthenticated},
		"two tokens":                         {http.MethodGet, with(bearer, bearer...), 401, core.Unauthenticated},
		"an assistant's access token":        {http.MethodGet, []string{"Authorization", "Bearer assistant"}, 403, core.MissingScope},
		"an assistant changes something":     {http.MethodPost, []string{"Authorization", "Bearer assistant"}, 403, core.MissingScope},
		"a token in the address and nothing": {http.MethodGet, []string{"X-Token", "admin"}, 401, core.Unauthenticated},
	} {
		a := do(c.method, c.headers...)
		if a.Code != c.status || a.problem.Kind != c.kind || a.caller != nil || a.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s", name, a.Code, a.Body)
		}
		challenge := a.Header().Get("WWW-Authenticate")
		if c.status == 401 && !strings.HasPrefix(challenge, "Bearer") || strings.Contains(challenge, core.ScopeAdmin) {
			t.Errorf("%s: challenge %q", name, challenge)
		}
	}

	tokens.fail = unavailable(errors.New("no snapshot"))
	if a := do(http.MethodGet, bearer...); a.Code != http.StatusServiceUnavailable || a.Header().Get("Retry-After") == "" {
		t.Errorf("tokens cannot be checked: %d", a.Code)
	}
	g.db.Pool.Close()
	if a := do(http.MethodGet, session...); a.Code != http.StatusServiceUnavailable || a.Header().Get("Retry-After") == "" || a.caller != nil {
		t.Errorf("sessions cannot be checked: %d", a.Code)
	}
}

// A page that sends its token in the body is answered before anybody reads that body.
func TestSessionOrTokenReadsNoBody(t *testing.T) {
	g, _ := fakeGateway(t, nil)
	b := g.browser()
	b.get("/auth/login")
	body := &countingBody{r: strings.NewReader(b.form().Encode())}
	r := httptest.NewRequest(http.MethodPost, "https://gatehouse.example.com/api/v1/roles", body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", SessionCookie+"="+b.cookie(SessionCookie))
	w := httptest.NewRecorder()
	g.sessions.SessionOrToken(&fakeVerifier{})(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || body.n != 0 || !strings.Contains(w.Body.String(), httpx.FormTokenHeader) {
		t.Errorf("%d after %d bytes: %s", w.Code, body.n, w.Body)
	}
}

type countingBody struct {
	r *strings.Reader
	n int
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestLimitRequests(t *testing.T) {
	clock := newClock(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	limits := ratelimit.NewMemory(clock.now)
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); limits.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-ended })

	source := caller
	h := LimitRequests(limits, config.Limits{RequestsPerMinute: 600}, func(*http.Request) netip.Addr { return source }, nil)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	do := func(p *core.Principal) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
		return w
	}
	// passes counts how many requests come through at once.
	passes := func(p *core.Principal) (n int) {
		for ; n < 1000; n++ {
			if w := do(p); w.Code != http.StatusTeapot {
				after, err := strconv.Atoi(w.Header().Get("Retry-After"))
				if w.Code != http.StatusTooManyRequests || err != nil || after < 1 || after > 60 {
					t.Errorf("refused with %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
				}
				return n
			}
		}
		return n
	}
	person, script := &core.Principal{UserID: alice}, &core.Principal{UserID: alice, AgentID: robot}
	if n := passes(person); n != 60 {
		t.Errorf("%d at once, want a tenth of the limit", n)
	}
	source = netip.MustParseAddr("198.51.100.9")
	if n := passes(person); n != 0 {
		t.Errorf("the person got %d more from another address", n)
	}
	if n := passes(script); n != 60 {
		t.Errorf("a script of the same person: %d", n)
	}
	if n := passes(nil); n != 60 {
		t.Errorf("somebody unknown from an address that people use: %d", n)
	}
	source = caller
	if n := passes(nil); n != 60 {
		t.Errorf("somebody unknown from another address: %d", n)
	}
	clock.add(10 * time.Second)
	if n := passes(person); n != 60 { // 600 a minute are 100 in ten seconds, and never more than 60 at once
		t.Errorf("after ten seconds: %d", n)
	}
}

// What a page needs must fit into a small limit as well, and the answer comes from whoever writes pages.
func TestLimitRequestsForPages(t *testing.T) {
	limits, passed := &fakeLimiter{}, 0
	refused := errors.New("not asked")
	refuse := func(w http.ResponseWriter, _ *http.Request, err error) {
		refused = err
		w.WriteHeader(http.StatusTooManyRequests)
	}
	h := LimitRequests(limits, config.Limits{RequestsPerMinute: 60}, func(*http.Request) netip.Addr { return caller }, refuse)(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed++ }))
	for range atLeast + 1 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)) // unknown: fakeLimiter fails for a key that is not marked as a stranger's
	}
	if passed != atLeast || !core.Is(refused, core.Limited) {
		t.Errorf("%d passed, then %v", passed, refused)
	}
	limits.fail = unavailable(errors.New("the table is full"))
	if h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)); passed != atLeast || !core.Is(refused, core.Unavailable) {
		t.Errorf("without a count: %v", refused)
	}
}

// Nobody but an API token carries admin, whatever a token says, whatever a client may have, and however the scopes are translated.
func TestAdminScope(t *testing.T) {
	b := newBench(t, nil)
	everything := append([]string{core.ScopeAdmin}, core.TokenScopes...)
	b.identity(theirs, "alice", alice)
	for _, issuer := range []string{"", theirs} {
		b.client(issuer, clientID, snapshot.Client{Agent: helper, Approved: true, Scopes: everything})
		b.client(issuer, "robot", snapshot.Client{Agent: robot, Approved: true, Scopes: everything})
	}
	b.v.external[theirs].cfg.ScopeMap = map[string]string{"root": core.ScopeAdmin} // NewVerifier refuses it, see TestExternalSettings
	all := strings.Join(everything, " ")
	now := b.clock.now().Unix()
	external := func(change map[string]any) string {
		return sign(t, "ES256", b.theirs, map[string]any{"kid": "e1", "typ": "at+jwt"}, merge(map[string]any{
			"iss": theirs, "aud": ourMCP, "sub": "alice", "client_id": clientID, "iat": now, "exp": now + 600,
		}, change))
	}
	for name, token := range map[string]string{
		"our own":                 b.own(map[string]any{"scope": all}),
		"our own, for a robot":    b.own(map[string]any{"scope": all, "sub": "robot", "client_id": "robot"}),
		"external":                external(map[string]any{"scope": all}),
		"external, as a list":     external(map[string]any{"scp": []string{"mcp", "admin"}}),
		"external, translated":    external(map[string]any{"scope": "mcp root"}),
		"external, for a machine": external(map[string]any{"scope": all, "sub": "robot", "client_id": "robot"}),
	} {
		p, err := b.check(token)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(p.MissingScopes([]string{core.ScopeAdmin})) == 0 || len(p.MissingScopes([]string{core.ScopeMCP})) != 0 {
			t.Errorf("%s: %v", name, p.Scopes)
		}
	}
	p, err := b.check(b.add(snapshot.Token{Agent: robot, Scopes: []string{"admin", "mcp", "root", "*"}}))
	if err != nil || strings.Join(p.Scopes, " ") != "admin mcp" {
		t.Errorf("an API token: %+v, %v", p, err)
	}
	if p, err := b.check(b.add(snapshot.Token{Agent: robot, Scopes: []string{"mcp"}})); err != nil || len(p.MissingScopes([]string{core.ScopeAdmin})) == 0 {
		t.Errorf("an API token without admin: %+v, %v", p, err)
	}
}

// Assistants ask for every scope that they read about.
func TestNobodyIsToldAboutAdmin(t *testing.T) {
	c := config.Default()
	c.PublicURL = ourIssuer
	r, err := NewResource(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(r.document), core.ScopeAdmin) {
		t.Errorf("the document: %s", r.document)
	}
	if got := r.Challenge("insufficient_scope", core.ScopeAdmin); strings.Contains(got, "scope=") || strings.Contains(got, core.ScopeAdmin) {
		t.Error(got)
	}
	if got := r.Challenge("insufficient_scope", core.ScopeAdmin, core.ScopeMCP); !strings.Contains(got, `scope="mcp"`) {
		t.Error(got)
	}
	w := httptest.NewRecorder()
	httpx.WriteError(w, httptest.NewRequest(http.MethodGet, "/", nil), &core.Error{Kind: core.MissingScope, Scopes: []string{core.ScopeAdmin}, Message: "x"})
	if got := w.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` {
		t.Error(got)
	}
}

// Every replica reads sessions from the database, so one that was ended anywhere is over everywhere at the next request.
func TestSessionsEndOnEveryReplica(t *testing.T) {
	g, op := fakeGateway(t, nil)
	other, err := NewSessions(SessionOptions{Auth: g.cfg.Auth, Pool: g.db.Pool, SourceIP: func(*http.Request) netip.Addr { return caller }, Now: g.clock.now, Log: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	works := func(s *Sessions, cookie string) bool {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		_, err := s.Authenticate(r)
		if err != nil && !core.Is(err, core.Unauthenticated) {
			t.Fatal(err)
		}
		return err == nil
	}
	var cookies []string
	for range 3 {
		b := g.browser()
		b.get("/auth/login")
		cookies = append(cookies, b.cookie(SessionCookie))
	}
	op.next(map[string]any{"sub": "bob", "name": "Bob"})
	bob := g.browser()
	bob.get("/auth/login")
	user := g.userID("alice")
	for _, c := range cookies { // so that anything a replica could remember is there
		if !works(g.sessions, c) || !works(other, c) {
			t.Fatal("a session does not work")
		}
	}
	list, err := other.List(t.Context(), user)
	if err != nil || len(list) != 3 {
		t.Fatalf("%v, %v", list, err)
	}
	if err := g.sessions.End(t.Context(), user, idOf(t, other, cookies[0])); err != nil {
		t.Fatal(err)
	}
	if works(other, cookies[0]) || !works(other, cookies[1]) {
		t.Error("ending one session")
	}
	if n, err := EndAll(t.Context(), g.db.Pool, user, idOf(t, other, cookies[1])); n != 1 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	if !works(other, cookies[1]) || works(other, cookies[2]) {
		t.Error("ending all others")
	}
	if _, err := EndAll(t.Context(), g.db.Pool, user, uuid.UUID{}); err != nil {
		t.Fatal(err)
	}
	if works(other, cookies[1]) || works(g.sessions, cookies[1]) {
		t.Error("ending all")
	}
	if !works(other, bob.cookie(SessionCookie)) {
		t.Error("the session of somebody else ended")
	}
}

func idOf(t *testing.T, s *Sessions, cookie string) uuid.UUID {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	p, err := s.Authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	return p.CredentialID
}
