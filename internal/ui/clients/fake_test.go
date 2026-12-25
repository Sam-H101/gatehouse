package clients_test

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/clients"
)

const (
	endpoint = "https://gatehouse.example.com/mcp"
	issuer   = "https://login.example.org/realms/work"
)

var (
	alice = uuid.MustParse("01890000-0000-7000-8000-000000000001")
	bob   = uuid.MustParse("01890000-0000-7000-8000-000000000002")

	helper  = admin.Ref{ID: uuid.MustParse("01890000-0000-7000-8000-0000000000a1"), Slug: "team-helper", Name: "Team helper"}
	writer  = admin.Ref{ID: uuid.MustParse("01890000-0000-7000-8000-0000000000a2"), Slug: "release-notes", Name: "Release notes"}
	nightly = admin.Ref{ID: uuid.MustParse("01890000-0000-7000-8000-0000000000a3"), Slug: "nightly", Name: "Nightly report"}
)

// store is an admin.Clients in memory. It has the few rules that the screens depend on; the real ones are tested with the real service.
type store struct {
	mu       sync.Mutex
	clients  []*admin.Client
	requests []admin.ClientRequest
	consents map[uuid.UUID][]admin.Consent
	agents   []admin.Agent
	calls    []string
	edits    []admin.ClientEdit
	fail     map[string]error // by the name of the method
	hidden   bool             // the caller may not see people and agents
}

func newStore() *store {
	s := &store{consents: map[uuid.UUID][]admin.Consent{}, fail: map[string]error{}}
	for _, r := range []admin.Ref{helper, writer, nightly} {
		s.agents = append(s.agents, admin.Agent{ID: r.ID, Slug: r.Slug, Name: r.Name, Active: true, Headless: r == nightly})
	}
	s.agents = append(s.agents, admin.Agent{ID: uuid.New(), Slug: "old-helper", Name: "Old helper"})
	return s
}

func (s *store) called(name string) error {
	s.calls = append(s.calls, name)
	return s.fail[name]
}

func (s *store) reset() { s.mu.Lock(); defer s.mu.Unlock(); s.calls, s.edits = nil, nil }

func (s *store) made() ([]string, []admin.ClientEdit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reading := []string{"Clients", "Client", "ClientRequests", "MyConsents", "UserConsents", "Agents", "User"}
	return slices.DeleteFunc(slices.Clone(s.calls), func(c string) bool { return slices.Contains(reading, c) }), slices.Clone(s.edits)
}

func (s *store) add(c admin.Client) *admin.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.ID == (uuid.UUID{}) {
		c.ID = uuid.New()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().Add(-40 * 24 * time.Hour)
	}
	if c.Agent == (admin.Ref{}) {
		c.Agent = helper
	}
	if c.Scopes == nil {
		c.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeOffline}
	}
	s.clients = append(s.clients, &c)
	return &c
}

func (s *store) try(id string, who *admin.Ref, attempts int64, ago time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.requests = append(s.requests, admin.ClientRequest{ClientID: id, FirstSeen: now.Add(-2 * ago), LastSeen: now.Add(-ago), Attempts: attempts, RequestedBy: who})
}

const perPage = 50

func page[T any](all []T, l admin.Listing) (p admin.Page[T]) {
	from := 0
	fmt.Sscan(l.After, &from)
	limit := cmp.Or(l.Limit, perPage)
	p.Items = all[min(from, len(all)):min(from+limit, len(all))]
	if from+limit < len(all) {
		p.Next = fmt.Sprint(from + limit)
	}
	return p
}

func (s *store) Clients(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Client], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("Clients"); err != nil {
		return admin.Page[admin.Client]{}, err
	}
	var fit []admin.Client
	for _, c := range s.clients {
		if strings.Contains(strings.ToLower(c.Name+" "+c.ClientID+" "+c.Agent.Slug), strings.ToLower(l.Search)) {
			fit = append(fit, *c)
		}
	}
	return page(fit, l), nil
}

func (s *store) find(id uuid.UUID) (*admin.Client, error) {
	if i := slices.IndexFunc(s.clients, func(c *admin.Client) bool { return c.ID == id }); i >= 0 {
		return s.clients[i], nil
	}
	return nil, core.Missing("client")
}

func (s *store) Client(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("Client"); err != nil {
		return nil, err
	}
	c, err := s.find(id)
	if err != nil {
		return nil, err
	}
	now := *c
	return &now, nil
}

func (s *store) apply(c *admin.Client, e admin.ClientEdit) error {
	i := slices.IndexFunc(s.agents, func(a admin.Agent) bool { return a.ID == e.Agent })
	if i < 0 {
		return &core.Error{Kind: core.Invalid, Field: "agent", Message: "there is no such agent"}
	}
	a := s.agents[i]
	c.Name, c.Agent, c.Approved, c.Scopes = e.Name, admin.Ref{ID: a.ID, Slug: a.Slug, Name: a.Name}, e.Approved, e.Scopes
	if c.Issuer == "" && c.Kind == "registered" && !strings.HasPrefix(c.ClientID, "self.") {
		c.RedirectURIs, c.GrantTypes, c.AuthMethod, c.JWKS, c.JWKSURI = e.RedirectURIs, e.GrantTypes, e.AuthMethod, e.JWKS, e.JWKSURI
	}
	return nil
}

func (s *store) CreateClient(_ context.Context, _ *core.Principal, e admin.ClientEdit) (*admin.CreatedClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edits = append(s.edits, e)
	if err := s.called("CreateClient"); err != nil {
		return nil, err
	}
	c := &admin.Client{ID: uuid.New(), Issuer: e.Issuer, ClientID: e.ClientID, Kind: e.Kind, CreatedAt: time.Now(), Revision: 1}
	if c.ClientID == "" {
		c.ClientID = "client-0123456789abcdefghijklmnop"
	}
	if slices.ContainsFunc(s.clients, func(o *admin.Client) bool { return o.ClientID == c.ClientID && o.Issuer == c.Issuer }) {
		return nil, core.Errorf(core.Conflict, "this client ID is in use already")
	}
	if err := s.apply(c, e); err != nil {
		return nil, err
	}
	s.clients = append(s.clients, c)
	s.requests = slices.DeleteFunc(s.requests, func(r admin.ClientRequest) bool { return r.ClientID == c.ClientID })
	c.HasSecret = strings.HasPrefix(e.AuthMethod, "client_secret")
	made := &admin.CreatedClient{Client: *c}
	if c.HasSecret {
		made.Secret = "ghs_" + strings.Repeat("Zm9v", 11)
	}
	return made, nil
}

func (s *store) UpdateClient(_ context.Context, _ *core.Principal, id uuid.UUID, e admin.ClientEdit) (*admin.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edits = append(s.edits, e)
	if err := s.called("UpdateClient"); err != nil {
		return nil, err
	}
	c, err := s.find(id)
	if err != nil {
		return nil, err
	}
	if c.Revision != e.Revision {
		return nil, core.Errorf(core.Conflict, "somebody has changed this client in the meantime; load it again")
	}
	if err := s.apply(c, e); err != nil {
		return nil, err
	}
	c.Revision++
	c.HasSecret = c.HasSecret && strings.HasPrefix(c.AuthMethod, "client_secret")
	now := *c
	return &now, nil
}

func (s *store) NewClientSecret(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.CreatedClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("NewClientSecret"); err != nil {
		return nil, err
	}
	c, err := s.find(id)
	if err != nil {
		return nil, err
	}
	c.Live, c.HasSecret = 0, true
	return &admin.CreatedClient{Client: *c, Secret: "ghs_" + strings.Repeat("YmFy", 11)}, nil
}

func (s *store) DeleteClient(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("DeleteClient"); err != nil {
		return err
	}
	s.clients = slices.DeleteFunc(s.clients, func(c *admin.Client) bool { return c.ID == id })
	return nil
}

func (s *store) ClientRequests(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.ClientRequest], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("ClientRequests"); err != nil {
		return admin.Page[admin.ClientRequest]{}, err
	}
	var fit []admin.ClientRequest
	for _, r := range s.requests {
		if strings.Contains(strings.ToLower(r.ClientID), strings.ToLower(l.Search)) {
			fit = append(fit, r)
		}
	}
	return page(fit, l), nil
}

func (s *store) DismissClientRequest(_ context.Context, _ *core.Principal, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("DismissClientRequest"); err != nil {
		return err
	}
	n := len(s.requests)
	if s.requests = slices.DeleteFunc(s.requests, func(r admin.ClientRequest) bool { return r.ClientID == id }); len(s.requests) == n {
		return core.Missing("app request")
	}
	return nil
}

func (s *store) UserConsents(_ context.Context, _ *core.Principal, user uuid.UUID) ([]admin.Consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.consents[user]), s.called("UserConsents")
}

func (s *store) MyConsents(_ context.Context, p *core.Principal) ([]admin.Consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.consents[p.UserID]), s.called("MyConsents")
}

func (s *store) WithdrawConsent(_ context.Context, _ *core.Principal, user uuid.UUID, id, resource string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("WithdrawConsent"); err != nil {
		return err
	}
	s.consents[user] = slices.DeleteFunc(s.consents[user], func(c admin.Consent) bool { return c.ClientID == id && c.Resource == resource })
	return nil
}

func (s *store) WithdrawMyConsent(ctx context.Context, p *core.Principal, id, resource string) error {
	s.mu.Lock()
	s.calls = append(s.calls, "WithdrawMyConsent")
	s.mu.Unlock()
	return s.WithdrawConsent(ctx, p, p.UserID, id, resource)
}

func (s *store) Agents(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Agent], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hidden {
		return admin.Page[admin.Agent]{}, core.Errorf(core.Forbidden, "you may not do this")
	}
	var fit []admin.Agent
	for _, a := range s.agents {
		if strings.Contains(strings.ToLower(a.Name+" "+a.Slug), strings.ToLower(l.Search)) {
			fit = append(fit, a)
		}
	}
	return page(fit, l), s.called("Agents")
}

func (s *store) User(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.UserDetail, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("User"); err != nil {
		return nil, err
	}
	switch {
	case s.hidden:
		return nil, core.Errorf(core.Forbidden, "you may not do this")
	case id == bob:
		return &admin.UserDetail{User: admin.User{ID: bob, Name: "Bob Example"}}, nil
	}
	return nil, core.Missing("person")
}

// app is a small application around the screens. Whoever asks for a sign-in gets one.
type app struct {
	http.Handler
	*store
	screens *clients.Screens
	ui      *ui.UI
	snap    *snapshot.Snapshot

	sessions sync.Map // token to *core.Principal
	may      []string
	extra    *http.ServeMux // for pages that a test adds
}

func newApp(t testing.TB, change ...func(*clients.Options)) *app {
	t.Helper()
	a := &app{store: newStore()}
	for _, x := range core.Actions[1:] {
		a.may = append(a.may, string(x))
	}
	var err error
	a.ui, err = ui.New(ui.Options{SignIn: a, Account: a, Menu: clients.Menu, Start: func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return a.ui.Show(w, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}})
	if err != nil {
		t.Fatal(err)
	}
	o := clients.Options{UI: a.ui, Clients: a.store, People: a.store, Snapshots: a, Endpoint: endpoint, Issuers: []string{issuer}, BuiltIn: true}
	for _, f := range change {
		f(&o)
	}
	if a.screens, err = clients.New(o); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.ui.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: a.signIn(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther) //nolint:gosec // G710: LocalPath checks it
	})
	mux.HandleFunc("/", ui.NotFound)
	a.screens.Routes(mux.Handle)
	a.extra = mux
	a.Handler = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(httpx.Routes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := a.sessions.Load(authn.SessionToken(r)); ok {
			r = r.WithContext(core.WithPrincipal(r.Context(), p.(*core.Principal)))
		}
		mux.ServeHTTP(w, r)
	}))))
	return a
}

func (a *app) signIn() string {
	token := uuid.New().String()
	a.sessions.Store(token, &core.Principal{UserID: alice, UserName: "Alice Example", Credential: core.Session, CredentialID: uuid.New(), SignedInAt: time.Now()})
	return token
}

func (a *app) Choices(back string) []authn.Choice {
	return []authn.Choice{{Name: "Example", URL: "/auth/login?return=" + url.QueryEscape(authn.LocalPath(back)), Ready: true}}
}
func (a *app) SignOutTarget(context.Context) *url.URL { return nil }
func (a *app) Me(context.Context, *core.Principal) (*admin.Me, error) {
	return &admin.Me{May: a.may}, nil
}

func (a *app) Get() (*snapshot.Snapshot, error) {
	if a.snap == nil {
		return nil, core.Errorf(core.Unavailable, "the policy cannot be read")
	}
	return a.snap, nil
}

// visitor is a browser without a screen.
type visitor struct {
	t     testing.TB
	app   *app
	token string
}

func (a *app) visitor(t testing.TB) *visitor { return &visitor{t, a, a.signIn()} }

type answer struct {
	status int
	header http.Header
	body   string
}

func (v *visitor) send(method, path string, form url.Values) answer {
	v.t.Helper()
	var body strings.Reader
	if form != nil {
		if !form.Has(httpx.FormTokenField) {
			form.Set(httpx.FormTokenField, httpx.FormToken(v.token))
		}
		body = *strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(v.t.Context(), method, "https://gatehouse.example.com"+path, &body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://gatehouse.example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: v.token})
	w := httptest.NewRecorder()
	v.app.ServeHTTP(w, r)
	return answer{w.Code, w.Header(), w.Body.String()}
}

func (v *visitor) get(path string) answer {
	v.t.Helper()
	return v.send(http.MethodGet, path, nil)
}

func (v *visitor) post(path string, pairs ...string) answer {
	v.t.Helper()
	form := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	return v.send(http.MethodPost, path, form)
}

func (a answer) has(t testing.TB, texts ...string) {
	t.Helper()
	for _, x := range texts {
		if !strings.Contains(a.body, x) {
			t.Errorf("%d without %q in:\n%s", a.status, x, main(a.body))
		}
	}
}

func (a answer) hasNot(t testing.TB, texts ...string) {
	t.Helper()
	for _, x := range texts {
		if strings.Contains(a.body, x) {
			t.Errorf("%d with %q in:\n%s", a.status, x, main(a.body))
		}
	}
}

func main(body string) string {
	if i := strings.Index(body, "<main"); i >= 0 {
		return body[i:]
	}
	return body
}

// message is what the page after a redirect will say.
func (a answer) message(t testing.TB) string {
	t.Helper()
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if !strings.HasSuffix(c.Name, "-flash") {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(c.Value)
		var f struct{ Text string }
		if err != nil || len(b) < 32 || json.Unmarshal(b[32:], &f) != nil {
			t.Fatalf("the message cannot be read: %v", err)
		}
		return f.Text
	}
	return ""
}

// self is the id of a program that registered itself.
func self(t testing.TB, name string, redirects ...string) string {
	t.Helper()
	if len(redirects) == 0 {
		redirects = []string{"http://127.0.0.1/callback"}
	}
	id, err := grants.Registration{Name: name, RedirectURIs: redirects, Refresh: true}.ClientID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var errStorage = errors.New("the database went away")

const sessionCookie = authn.SessionCookie

// withBody is the same request with a form.
func withBody(r *http.Request, f url.Values) *http.Request {
	n := httptest.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), strings.NewReader(f.Encode()))
	n.Header = r.Header.Clone()
	n.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return n
}
