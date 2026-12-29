package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

const (
	id1 = "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7"
	id2 = "019b0a4e-6f02-7c11-9d3e-2b7f1a90c4d8"

	cookie = "a-session-cookie-of-alice" // as long as a real one has to be
)

var (
	script = &core.Principal{AgentID: uuid.MustParse(id2), AgentName: "script", AgentOnly: true, Credential: core.APIToken, Scopes: []string{core.ScopeAdmin}}
	alice  = &core.Principal{UserID: uuid.MustParse(id1), UserName: "Alice", Credential: core.Session}
	moment = time.Date(2026, 12, 24, 12, 30, 0, 0, time.UTC)
)

// services is the whole service layer. It writes down what it is asked and answers with values that have every member.
type services struct {
	t       testing.TB
	mu      sync.Mutex
	calls   []string
	callers []*core.Principal
	err     error  // of every method
	failing string // set: only this method returns err
	block   func(ctx context.Context)
	export  func(w io.Writer) error
	role    func(*admin.Role)
	client  func(*admin.Client)
	version func(*admin.Version)
}

func (s *services) did(ctx context.Context, p *core.Principal, method string, args ...any) error {
	texts := make([]string, len(args))
	for i, a := range args {
		texts[i] = show(reflect.ValueOf(a))
	}
	s.mu.Lock()
	s.calls = append(s.calls, method+"("+strings.Join(texts, ", ")+")")
	s.callers = append(s.callers, p)
	s.mu.Unlock()
	if _, ok := ctx.Deadline(); !ok {
		s.t.Errorf("%s has no deadline", method)
	}
	if s.block != nil {
		s.block(ctx)
	}
	if s.failing == "" || s.failing == method {
		return s.err
	}
	return nil
}

func (s *services) took() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

// show writes an argument so that a test can name it: ids by their number, structs without zero values.
func show(v reflect.Value) string {
	if !v.IsValid() {
		return "nil"
	}
	switch x := v.Interface().(type) {
	case uuid.UUID:
		switch x.String() {
		case id1:
			return "#1"
		case id2:
			return "#2"
		}
		return x.String()
	case json.RawMessage: // has a String method that would print numbers
		return string(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339)
	case fmt.Stringer:
		return x.String()
	}
	switch v.Kind() {
	case reflect.Struct:
		var fields []string
		for f, field := range v.Fields() {
			if field.IsZero() {
				continue
			}
			text := show(field)
			if f.Anonymous {
				text = strings.Trim(text, "{}")
			} else {
				text = f.Name + ":" + text
			}
			fields = append(fields, text)
		}
		return "{" + strings.Join(fields, " ") + "}"
	case reflect.Slice:
		items := make([]string, v.Len())
		for i := range items {
			items[i] = show(v.Index(i))
		}
		return "[" + strings.Join(items, " ") + "]"
	case reflect.Pointer:
		return "&" + show(v.Elem())
	case reflect.String:
		return v.String()
	}
	return fmt.Sprintf("%v", v.Interface())
}

// full returns a value in which nothing is zero.
func full[T any]() T {
	var v T
	fill(reflect.ValueOf(&v).Elem(), "")
	return v
}

func fill(v reflect.Value, name string) {
	if all := words[v.Type()]; all != nil {
		v.SetString(all[0])
		return
	}
	switch p := v.Addr().Interface().(type) {
	case *uuid.UUID:
		*p = uuid.MustParse(id1)
		return
	case *time.Time:
		*p = moment
		return
	case *netip.Addr:
		*p = netip.MustParseAddr("192.0.2.10")
		return
	case *netip.Prefix:
		*p = netip.MustParsePrefix("192.0.2.0/24")
		return
	case *json.RawMessage:
		*p = json.RawMessage(`{"type":"object"}`)
		return
	case *time.Duration:
		*p = 1500 * time.Millisecond
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString("a " + name)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(3)
	case reflect.Uint8, reflect.Uint64:
		v.SetUint(7)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), name)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		fallthrough
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), name)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		one := reflect.New(v.Type().Elem()).Elem()
		fill(one, name)
		v.SetMapIndex(reflect.ValueOf("path"), one)
	case reflect.Struct:
		for f, field := range v.Fields() {
			if f.IsExported() && f.Tag.Get("json") != "-" { // else it is no part of an answer
				fill(field, f.Name)
			}
		}
	default:
		panic("fill: " + v.Type().String())
	}
}

func answer[T any](s *services, ctx context.Context, p *core.Principal, method string, args ...any) (T, error) {
	if err := s.did(ctx, p, method, args...); err != nil {
		var zero T
		return zero, err
	}
	return full[T](), nil
}

type ctx = context.Context

type who = *core.Principal

func (s *services) Users(c ctx, p who, l admin.Listing) (admin.Page[admin.User], error) {
	return answer[admin.Page[admin.User]](s, c, p, "People.Users", l)
}

func (s *services) User(c ctx, p who, id uuid.UUID) (*admin.UserDetail, error) {
	return answer[*admin.UserDetail](s, c, p, "People.User", id)
}

func (s *services) SetUserActive(c ctx, p who, id uuid.UUID, active bool) error {
	return s.did(c, p, "People.SetUserActive", id, active)
}

func (s *services) EndSessions(c ctx, p who, user uuid.UUID) (int, error) {
	return answer[int](s, c, p, "People.EndSessions", user)
}

func (s *services) Groups(c ctx, p who, l admin.Listing) (admin.Page[admin.Group], error) {
	return answer[admin.Page[admin.Group]](s, c, p, "People.Groups", l)
}

func (s *services) Group(c ctx, p who, id uuid.UUID) (*admin.GroupDetail, error) {
	return answer[*admin.GroupDetail](s, c, p, "People.Group", id)
}

func (s *services) CreateGroup(c ctx, p who, name, description string) (*admin.Group, error) {
	return answer[*admin.Group](s, c, p, "People.CreateGroup", name, description)
}

func (s *services) UpdateGroup(c ctx, p who, id uuid.UUID, e admin.GroupEdit) (*admin.Group, error) {
	return answer[*admin.Group](s, c, p, "People.UpdateGroup", id, e)
}

func (s *services) DeleteGroup(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "People.DeleteGroup", id)
}

func (s *services) SetMember(c ctx, p who, group, user uuid.UUID, member bool) error {
	return s.did(c, p, "People.SetMember", group, user, member)
}

func (s *services) Agents(c ctx, p who, l admin.Listing) (admin.Page[admin.Agent], error) {
	return answer[admin.Page[admin.Agent]](s, c, p, "People.Agents", l)
}

func (s *services) Agent(c ctx, p who, slug string) (*admin.AgentDetail, error) {
	return answer[*admin.AgentDetail](s, c, p, "People.Agent", slug)
}

func (s *services) CreateAgent(c ctx, p who, e admin.AgentEdit) (*admin.Agent, error) {
	return answer[*admin.Agent](s, c, p, "People.CreateAgent", e)
}

func (s *services) UpdateAgent(c ctx, p who, e admin.AgentEdit) (*admin.Agent, error) {
	return answer[*admin.Agent](s, c, p, "People.UpdateAgent", e)
}

func (s *services) DeleteAgent(c ctx, p who, slug string) error {
	return s.did(c, p, "People.DeleteAgent", slug)
}

func (s *services) Projects(c ctx, p who, l admin.Listing) (admin.Page[admin.Project], error) {
	return answer[admin.Page[admin.Project]](s, c, p, "People.Projects", l)
}

func (s *services) Project(c ctx, p who, slug string) (*admin.Project, error) {
	return answer[*admin.Project](s, c, p, "People.Project", slug)
}

func (s *services) CreateProject(c ctx, p who, e admin.Project) (*admin.Project, error) {
	return answer[*admin.Project](s, c, p, "People.CreateProject", e)
}

func (s *services) UpdateProject(c ctx, p who, e admin.Project) (*admin.Project, error) {
	return answer[*admin.Project](s, c, p, "People.UpdateProject", e)
}

func (s *services) DeleteProject(c ctx, p who, slug string) error {
	return s.did(c, p, "People.DeleteProject", slug)
}

func (s *services) Roles(c ctx, p who, l admin.Listing) (admin.Page[admin.Role], error) {
	return answer[admin.Page[admin.Role]](s, c, p, "Policy.Roles", l)
}

func (s *services) Role(c ctx, p who, id uuid.UUID) (*admin.Role, error) {
	r, err := answer[*admin.Role](s, c, p, "Policy.Role", id)
	if s.role != nil && r != nil {
		s.role(r)
	}
	return r, err
}

func (s *services) CreateRole(c ctx, p who, e admin.RoleEdit) (*admin.Role, error) {
	return answer[*admin.Role](s, c, p, "Policy.CreateRole", e)
}

func (s *services) UpdateRole(c ctx, p who, id uuid.UUID, e admin.RoleEdit) (*admin.Role, error) {
	return answer[*admin.Role](s, c, p, "Policy.UpdateRole", id, e)
}

func (s *services) DeleteRole(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Policy.DeleteRole", id)
}

func (s *services) Bindings(c ctx, p who, f admin.BindingFilter) (admin.Page[admin.Binding], error) {
	return answer[admin.Page[admin.Binding]](s, c, p, "Policy.Bindings", f)
}

func (s *services) Binding(c ctx, p who, id uuid.UUID) (*admin.Binding, error) {
	return answer[*admin.Binding](s, c, p, "Policy.Binding", id)
}

func (s *services) Bind(c ctx, p who, b admin.NewBinding) (*admin.Binding, error) {
	return answer[*admin.Binding](s, c, p, "Policy.Bind", b)
}

func (s *services) Unbind(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Policy.Unbind", id)
}

func (s *services) Simulate(c ctx, p who, q admin.Question) (*admin.Answer, error) {
	return answer[*admin.Answer](s, c, p, "Explainer.Simulate", q)
}

func (s *services) WhyDenied(c ctx, p who, event uuid.UUID) (*admin.Answer, bool, error) {
	a, err := answer[*admin.Answer](s, c, p, "Explainer.WhyDenied", event)
	return a, true, err
}

func (s *services) Matrix(c ctx, p who, kind authz.SubjectKind, l admin.Listing, tools string) (*admin.Matrix, string, error) {
	m, err := answer[*admin.Matrix](s, c, p, "Explainer.Matrix", kind, l, tools)
	return m, "more", err
}

func (s *services) Warnings(c ctx, p who, agent uuid.UUID) ([]admin.Warning, error) {
	return answer[[]admin.Warning](s, c, p, "Explainer.Warnings", agent)
}

func (s *services) Tokens(c ctx, p who, f admin.TokenFilter) (admin.Page[admin.Token], error) {
	return answer[admin.Page[admin.Token]](s, c, p, "Tokens.Tokens", f)
}

func (s *services) Token(c ctx, p who, id uuid.UUID) (*admin.Token, error) {
	return answer[*admin.Token](s, c, p, "Tokens.Token", id)
}

func (s *services) CreateToken(c ctx, p who, n admin.NewToken) (*admin.CreatedToken, error) {
	return answer[*admin.CreatedToken](s, c, p, "Tokens.CreateToken", n)
}

func (s *services) RevokeToken(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Tokens.RevokeToken", id)
}

func (s *services) Me(c ctx, p who) (*admin.Me, error) {
	return answer[*admin.Me](s, c, p, "Account.Me")
}

func (s *services) MySessions(c ctx, p who) ([]admin.Session, error) {
	return answer[[]admin.Session](s, c, p, "Account.MySessions")
}

func (s *services) EndMySession(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Account.EndMySession", id)
}

func (s *services) EndMyOtherSessions(c ctx, p who) (int, error) {
	return answer[int](s, c, p, "Account.EndMyOtherSessions")
}

func (s *services) MyTokens(c ctx, p who, f admin.TokenFilter) (admin.Page[admin.Token], error) {
	return answer[admin.Page[admin.Token]](s, c, p, "Account.MyTokens", f)
}

func (s *services) AgentsForMe(c ctx, p who) ([]admin.MyAgent, error) {
	return answer[[]admin.MyAgent](s, c, p, "Account.AgentsForMe")
}

func (s *services) CreateMyToken(c ctx, p who, n admin.NewToken) (*admin.CreatedToken, error) {
	return answer[*admin.CreatedToken](s, c, p, "Account.CreateMyToken", n)
}

func (s *services) RevokeMyToken(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Account.RevokeMyToken", id)
}

func (s *services) Events(c ctx, p who, f audit.Filter, l admin.Listing) (admin.Page[admin.AuditEvent], error) {
	return answer[admin.Page[admin.AuditEvent]](s, c, p, "AuditLog.Events", f, l)
}

func (s *services) Event(c ctx, p who, id uuid.UUID) (*admin.AuditEvent, error) {
	return answer[*admin.AuditEvent](s, c, p, "AuditLog.Event", id)
}

func (s *services) LeftOut(c ctx, p who) ([]admin.Ref, error) {
	return answer[[]admin.Ref](s, c, p, "AuditLog.LeftOut")
}

func (s *services) Export(c ctx, p who, f audit.Filter, w io.Writer) error {
	if err := s.did(c, p, "AuditLog.Export", f); err != nil {
		return err
	}
	if s.export != nil {
		return s.export(w)
	}
	_, err := io.WriteString(w, `{"type":"event"}`+"\n"+`{"type":"end"}`+"\n")
	return err
}

func (s *services) Values(c ctx, p who) ([]string, []string, error) {
	actions, err := answer[[]string](s, c, p, "AuditLog.Values")
	return actions, []string{"whoami"}, err
}

func (s *services) Queue(c ctx, p who, f approvals.Filter) (admin.Page[admin.Waiting], error) {
	return answer[admin.Page[admin.Waiting]](s, c, p, "Decisions.Queue", f)
}

func (s *services) Waiting(c ctx, p who, id uuid.UUID) (*admin.Waiting, error) {
	return answer[*admin.Waiting](s, c, p, "Decisions.Waiting", id)
}

func (s *services) Decide(c ctx, p who, id uuid.UUID, d approvals.Decision) (*admin.Waiting, error) {
	return answer[*admin.Waiting](s, c, p, "Decisions.Decide", id, d)
}

func (s *services) Standing(c ctx, p who) ([]admin.Standing, error) {
	return answer[[]admin.Standing](s, c, p, "Decisions.Standing")
}

func (s *services) EndStanding(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Decisions.EndStanding", id)
}

func (s *services) Dashboard(c ctx, p who) (*admin.Dashboard, error) {
	return answer[*admin.Dashboard](s, c, p, "System.Dashboard")
}

func (s *services) Settings(c ctx, p who) ([]config.Setting, error) {
	return answer[[]config.Setting](s, c, p, "System.Settings")
}

func (s *services) Keys(c ctx, p who) ([]admin.Key, error) {
	return answer[[]admin.Key](s, c, p, "System.Keys")
}

func (s *services) RotateKey(c ctx, p who, purpose string, immediately bool) error {
	return s.did(c, p, "System.RotateKey", purpose, immediately)
}

func (s *services) VerifyAudit(c ctx, p who, day time.Time) (*admin.Verification, error) {
	return answer[*admin.Verification](s, c, p, "System.VerifyAudit", day)
}

func (s *services) Tools(c ctx, p who, l admin.Listing) (admin.Page[admin.Tool], error) {
	return answer[admin.Page[admin.Tool]](s, c, p, "System.Tools", l)
}

func (s *services) Tool(c ctx, p who, name string) (*admin.Tool, error) {
	return answer[*admin.Tool](s, c, p, "System.Tool", name)
}

func (s *services) Clients(c ctx, p who, l admin.Listing) (admin.Page[admin.Client], error) {
	return answer[admin.Page[admin.Client]](s, c, p, "Clients.Clients", l)
}

func (s *services) Client(c ctx, p who, id uuid.UUID) (*admin.Client, error) {
	out, err := answer[*admin.Client](s, c, p, "Clients.Client", id)
	if s.client != nil && out != nil {
		s.client(out)
	}
	return out, err
}

func (s *services) CreateClient(c ctx, p who, e admin.ClientEdit) (*admin.CreatedClient, error) {
	return answer[*admin.CreatedClient](s, c, p, "Clients.CreateClient", e)
}

func (s *services) UpdateClient(c ctx, p who, id uuid.UUID, e admin.ClientEdit) (*admin.Client, error) {
	return answer[*admin.Client](s, c, p, "Clients.UpdateClient", id, e)
}

func (s *services) NewClientSecret(c ctx, p who, id uuid.UUID) (*admin.CreatedClient, error) {
	return answer[*admin.CreatedClient](s, c, p, "Clients.NewClientSecret", id)
}

func (s *services) DeleteClient(c ctx, p who, id uuid.UUID) error {
	return s.did(c, p, "Clients.DeleteClient", id)
}

func (s *services) ClientRequests(c ctx, p who, l admin.Listing) (admin.Page[admin.ClientRequest], error) {
	return answer[admin.Page[admin.ClientRequest]](s, c, p, "Clients.ClientRequests", l)
}

func (s *services) DismissClientRequest(c ctx, p who, clientID string) error {
	return s.did(c, p, "Clients.DismissClientRequest", clientID)
}

func (s *services) MyConsents(c ctx, p who) ([]admin.Consent, error) {
	return answer[[]admin.Consent](s, c, p, "Clients.MyConsents")
}

func (s *services) WithdrawMyConsent(c ctx, p who, clientID, resource string) error {
	return s.did(c, p, "Clients.WithdrawMyConsent", clientID, resource)
}

func (s *services) UserConsents(c ctx, p who, user uuid.UUID) ([]admin.Consent, error) {
	return answer[[]admin.Consent](s, c, p, "Clients.UserConsents", user)
}

func (s *services) WithdrawConsent(c ctx, p who, user uuid.UUID, clientID, resource string) error {
	return s.did(c, p, "Clients.WithdrawConsent", user, clientID, resource)
}

// world is the API in front of a fake service layer.
type world struct {
	*services
	api     *API
	handler http.Handler
	routes  []string
	atOnce  authn.AtOnce
}

// authenticate stands in for authn: a cookie is Alice at her browser, and the token "script" is an agent. It leaves the cross-site check
// out, so that the tests see the one of this package.
func authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := alice
		switch token := authn.BearerToken(r); {
		case token == "script":
			p = script
		case token != "" || authn.SessionToken(r) != cookie:
			httpx.WriteError(w, r, core.Errorf(core.Unauthenticated, "who are you?"))
			return
		}
		next.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
	})
}

// whole puts s in the place of every service. The methods that a family needs are in its own test file.
func whole(s *services) (all Services) {
	for name, part := range all.parts() {
		if !reflect.TypeOf(s).Implements(part.Type()) {
			panic("services has not every method of " + name)
		}
		part.Set(reflect.ValueOf(s))
	}
	return all
}

func newWorld(t testing.TB, way ...func(http.Handler) http.Handler) *world {
	t.Helper()
	s := &services{t: t}
	w := &world{services: s}
	way = append(way, authenticate)
	var err error
	w.api, err = New(Options{Services: whole(s), Authenticate: way[0], AtOnce: &w.atOnce})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	w.api.Routes(func(pattern string, h http.Handler) {
		w.routes = append(w.routes, pattern)
		mux.Handle(pattern, h)
	})
	w.handler = httpx.Front(httpx.FrontOptions{Log: quiet})(httpx.Routes(mux))
	return w
}

// send makes a request with the token. Headers come in pairs: they replace those that are always there, and an empty one takes them away.
func (w *world) send(method, address, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, Prefix+address, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer script")
	if body != "" {
		r.Header.Set("Content-Type", jsonType)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Del(headers[i])
	}
	for i := 0; i < len(headers); i += 2 {
		if headers[i+1] != "" {
			r.Header.Add(headers[i], headers[i+1])
		}
	}
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, r)
	return rec
}

func (w *world) op(id string) *operation {
	i := slices.IndexFunc(w.api.ops, func(op operation) bool { return op.id == id })
	if i < 0 {
		w.t.Fatalf("no operation %q", id)
	}
	return &w.api.ops[i]
}
