package access_test

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/access"
)

func id(n int) uuid.UUID { return uuid.MustParse(fmt.Sprintf("01890000-0000-7000-8000-%012d", n)) }

var alice, bob, carol = id(1), id(2), id(3)

const provider = "https://login.example.com/realms/work"

// world is the service layer in memory: all interfaces that the screens need, with the few rules that the screens depend on. The policy in it is
// the real one, so what the simulator says is what it would say. The rules themselves are tested with the real service.
type world struct {
	mu       sync.Mutex
	users    []*admin.UserDetail
	groups   []*admin.GroupDetail
	agents   []*admin.AgentDetail
	projects []*admin.Project
	roles    []*admin.Role
	bindings []*admin.Binding
	tokens   []*admin.Token
	tools    []admin.Tool
	consents map[uuid.UUID][]admin.Consent
	events   map[uuid.UUID]*admin.AuditEvent
	calls    []string
	fail     map[string]error // by the name of the method
	before   func()           // runs once, when a role is about to be stored
	next     int

	hideAgents bool // the visitor may not know what the roles of an agent say
	notThere   bool // what the arguments of a question name does not exist, or is not for the visitor
}

func newWorld() *world {
	w := &world{consents: map[uuid.UUID][]admin.Consent{}, events: map[uuid.UUID]*admin.AuditEvent{}, fail: map[string]error{}, next: 1000}
	w.role("administrator", "Everything, including people, roles, apps and keys.", authz.Grant{Action: "*", Resource: "**"}).BuiltIn = true
	w.role("member", "Signs in and manages their own tokens.", authz.Grant{Action: "account:manage", Resource: "account"}).BuiltIn = true
	return w
}

func (w *world) id() uuid.UUID { w.next++; return id(w.next) }

func (w *world) user(n uuid.UUID, name string) *admin.UserDetail {
	first, _, _ := strings.Cut(strings.ToLower(name), " ")
	u := &admin.UserDetail{User: admin.User{ID: n, Name: name, Email: first + "@example.com", Active: true, CreatedAt: time.Now().Add(-90 * 24 * time.Hour), LastSignIn: time.Now().Add(-3 * time.Hour)}}
	u.Identities = []admin.Identity{{Issuer: provider, Subject: "f:1b9d6bcd:" + first}}
	u.Sessions = 1
	w.users = append(w.users, u)
	return u
}

func (w *world) group(name, issuer string, members ...uuid.UUID) *admin.GroupDetail {
	g := &admin.GroupDetail{Group: admin.Group{ID: w.id(), Name: name, Issuer: issuer}}
	w.groups = append(w.groups, g)
	for _, m := range members {
		w.join(g, m, true)
	}
	return g
}

func (w *world) join(g *admin.GroupDetail, user uuid.UUID, in bool) {
	g.Users = slices.DeleteFunc(g.Users, func(r admin.Ref) bool { return r.ID == user })
	for _, u := range w.users {
		if u.ID != user {
			continue
		}
		u.Groups = slices.DeleteFunc(u.Groups, func(r admin.Ref) bool { return r.ID == g.ID })
		if in {
			g.Users = append(g.Users, admin.Ref{ID: u.ID, Name: u.Name})
			u.Groups = append(u.Groups, admin.Ref{ID: g.ID, Name: g.Name})
		}
	}
	g.Members = len(g.Users)
}

func (w *world) agent(slug, name string, headless bool) *admin.AgentDetail {
	a := &admin.AgentDetail{Agent: admin.Agent{ID: w.id(), Slug: slug, Name: name, Active: true, Headless: headless, CreatedAt: time.Now().Add(-60 * 24 * time.Hour)}}
	w.agents = append(w.agents, a)
	return a
}

func (w *world) project(slug, name string) *admin.Project {
	p := &admin.Project{ID: w.id(), Slug: slug, Name: name}
	w.projects = append(w.projects, p)
	return p
}

func (w *world) role(name, description string, grants ...authz.Grant) *admin.Role {
	r := &admin.Role{ID: w.id(), Name: name, Description: description, Grants: grants, Revision: 1, UpdatedAt: time.Now().Add(-5 * 24 * time.Hour)}
	w.roles = append(w.roles, r)
	return r
}

func (w *world) bind(r *admin.Role, kind authz.SubjectKind, who admin.Ref, project *admin.Project) *admin.Binding {
	b := &admin.Binding{ID: w.id(), Role: admin.Ref{ID: r.ID, Name: r.Name}, Kind: kind, Subject: who, CreatedAt: time.Now()}
	if project != nil {
		b.Project = &admin.Ref{ID: project.ID, Slug: project.Slug, Name: project.Name}
	}
	w.bindings = append(w.bindings, b)
	return b
}

func (w *world) token(name string, agent *admin.AgentDetail, user *admin.UserDetail, life time.Duration) *admin.Token {
	t := &admin.Token{
		ID: w.id(), Name: name, Hint: "x7Qp", Agent: refOf(&agent.Agent), Scopes: []string{core.ScopeMCP, core.ScopeFilesRead}, CreatedAt: time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(life),
	}
	if user != nil {
		t.User = &admin.Ref{ID: user.ID, Name: user.Name}
	}
	w.tokens = append(w.tokens, t)
	return t
}

func refOf(a *admin.Agent) admin.Ref { return admin.Ref{ID: a.ID, Slug: a.Slug, Name: a.Name} }

func (w *world) tool(name, title string, arguments ...string) {
	properties := map[string]any{}
	for _, a := range arguments {
		a, kind, ok := strings.Cut(a, ":")
		if !ok {
			kind = "string"
		}
		properties[a] = map[string]any{"type": kind, "description": "The " + a + " of it."}
	}
	schema, err := json.Marshal(map[string]any{"type": "object", "properties": properties, "additionalProperties": false})
	if err != nil {
		panic(err)
	}
	w.tools = append(w.tools, admin.Tool{Name: name, Title: title, Scopes: []string{core.ScopeMCP}, Input: schema})
}

// policy compiles what is in the world now.
func (w *world) policy() *authz.Policy {
	src := &authz.Source{Version: 7}
	for _, u := range w.users {
		src.Users = append(src.Users, authz.Subject{ID: u.ID, Name: u.Name, Disabled: !u.Active})
	}
	for _, g := range w.groups {
		src.Groups = append(src.Groups, authz.Subject{ID: g.ID, Name: g.Name})
		for _, u := range g.Users {
			src.Members = append(src.Members, authz.Member{Group: g.ID, User: u.ID})
		}
	}
	for _, a := range w.agents {
		src.Agents = append(src.Agents, authz.Subject{ID: a.ID, Name: a.Name, Disabled: !a.Active, Headless: a.Headless})
	}
	for _, r := range w.roles {
		b, err := json.Marshal(r.Grants)
		if err != nil {
			panic(err)
		}
		src.Roles = append(src.Roles, authz.Role{ID: r.ID, Name: r.Name, Grants: b})
	}
	for _, b := range w.bindings {
		x := authz.Binding{ID: b.ID, Role: b.Role.ID, Kind: b.Kind, Subject: b.Subject.ID, ExpiresAt: b.ExpiresAt}
		if b.Project != nil {
			x.Project = b.Project.ID
		}
		src.Bindings = append(src.Bindings, x)
	}
	for _, t := range w.tools {
		src.Tools = append(src.Tools, authz.Tool{Name: t.Name, Scopes: t.Scopes})
	}
	p, err := authz.Compile(src)
	if err != nil {
		panic(err)
	}
	return p
}

func (w *world) called(name string) error {
	w.calls = append(w.calls, name)
	return w.fail[name]
}

func (w *world) failing(name string, err error) { w.mu.Lock(); defer w.mu.Unlock(); w.fail[name] = err }

// changes are the calls that change something, since the last time that somebody asked.
func (w *world) changes() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := slices.DeleteFunc(slices.Clone(w.calls), func(c string) bool { return strings.HasPrefix(c, "read ") })
	w.calls = nil
	return out
}

const perPage = 50

func page[T any](w *world, name string, all []T, l admin.Listing) (p admin.Page[T], err error) {
	if err := w.called("read " + name); err != nil {
		return p, err
	}
	from := 0
	fmt.Sscan(l.After, &from)
	limit := cmp.Or(l.Limit, perPage)
	p.Items = all[min(from, len(all)):min(from+limit, len(all))]
	if from+limit < len(all) {
		p.Next = fmt.Sprint(from + limit)
	}
	return p, nil
}

func fits(l admin.Listing, texts ...string) bool {
	return strings.Contains(strings.ToLower(strings.Join(texts, " ")), strings.ToLower(l.Search))
}

func invalid(field, message string) error {
	return &core.Error{Kind: core.Invalid, Field: field, Message: message}
}

// ---- admin.People ----

func (w *world) Users(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.User], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.User
	for _, u := range w.users {
		if fits(l, u.Name, u.Email) {
			out = append(out, u.User)
		}
	}
	return page(w, "users", out, l)
}

func (w *world) User(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.UserDetail, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read user"); err != nil {
		return nil, err
	}
	for _, u := range w.users {
		if u.ID != id {
			continue
		}
		out := *u
		for _, b := range w.bindings {
			if b.Subject.ID == id || slices.ContainsFunc(u.Groups, func(g admin.Ref) bool { return g.ID == b.Subject.ID }) {
				out.Bindings = append(out.Bindings, *b)
			}
		}
		for _, t := range w.tokens {
			if t.User != nil && t.User.ID == id {
				out.Tokens++
			}
		}
		return &out, nil
	}
	return nil, core.Missing("person")
}

func (w *world) SetUserActive(_ context.Context, _ *core.Principal, id uuid.UUID, active bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called(fmt.Sprintf("SetUserActive %v", active)); err != nil {
		return err
	}
	for _, u := range w.users {
		if u.ID == id {
			u.Active = active
			return nil
		}
	}
	return core.Missing("person")
}

func (w *world) EndSessions(_ context.Context, _ *core.Principal, id uuid.UUID) (n int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("EndSessions"); err != nil {
		return 0, err
	}
	for _, u := range w.users {
		if u.ID == id {
			n, u.Sessions = u.Sessions, 0
		}
	}
	return n, nil
}

func (w *world) Groups(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Group], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Group
	for _, g := range w.groups {
		if fits(l, g.Name) {
			out = append(out, g.Group)
		}
	}
	return page(w, "groups", out, l)
}

func (w *world) findGroup(id uuid.UUID) (*admin.GroupDetail, error) {
	if i := slices.IndexFunc(w.groups, func(g *admin.GroupDetail) bool { return g.ID == id }); i >= 0 {
		return w.groups[i], nil
	}
	return nil, core.Missing("group")
}

func (w *world) Group(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.GroupDetail, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read group"); err != nil {
		return nil, err
	}
	g, err := w.findGroup(id)
	if err != nil {
		return nil, err
	}
	out := *g
	out.Bindings = w.bindingsOf(id)
	return &out, nil
}

func (w *world) bindingsOf(subject uuid.UUID) (out []admin.Binding) {
	for _, b := range w.bindings {
		if b.Subject.ID == subject {
			out = append(out, *b)
		}
	}
	return out
}

func (w *world) CreateGroup(_ context.Context, _ *core.Principal, name, description string) (*admin.Group, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("CreateGroup " + name); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(w.groups, func(g *admin.GroupDetail) bool { return g.Name == name }) {
		return nil, &core.Error{Kind: core.Conflict, Field: "name", Message: "there is a group with this name already"}
	}
	g := w.group(name, "")
	g.Description = description
	return &g.Group, nil
}

// moved is the check of a revision, and the next one.
func moved(now *int, read int) error {
	if *now != read {
		return core.Errorf(core.Conflict, "somebody has changed this in the meantime; load it again")
	}
	*now++
	return nil
}

func (w *world) UpdateGroup(_ context.Context, _ *core.Principal, id uuid.UUID, e admin.GroupEdit) (*admin.Group, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("UpdateGroup " + e.Name); err != nil {
		return nil, err
	}
	g, err := w.findGroup(id)
	if err == nil {
		err = moved(&g.Revision, e.Revision)
	}
	if err != nil {
		return nil, err
	}
	g.Name, g.Description = e.Name, e.Description
	out := g.Group
	return &out, nil
}

func (w *world) DeleteGroup(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.groups = slices.DeleteFunc(w.groups, func(g *admin.GroupDetail) bool { return g.ID == id })
	return w.called("DeleteGroup")
}

func (w *world) SetMember(_ context.Context, _ *core.Principal, group, user uuid.UUID, member bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called(fmt.Sprintf("SetMember %v", member)); err != nil {
		return err
	}
	g, err := w.findGroup(group)
	if err == nil {
		w.join(g, user, member)
	}
	return err
}

func (w *world) Agents(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Agent], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Agent
	for _, a := range w.agents {
		if fits(l, a.Name, a.Slug) {
			out = append(out, a.Agent)
		}
	}
	return page(w, "agents", out, l)
}

func (w *world) findAgent(slug string) (*admin.AgentDetail, error) {
	if i := slices.IndexFunc(w.agents, func(a *admin.AgentDetail) bool { return a.Slug == slug }); i >= 0 {
		return w.agents[i], nil
	}
	return nil, core.Missing("agent")
}

func (w *world) Agent(_ context.Context, _ *core.Principal, slug string) (*admin.AgentDetail, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read agent"); err != nil {
		return nil, err
	}
	a, err := w.findAgent(slug)
	if err != nil {
		return nil, err
	}
	out := *a
	out.Bindings = w.bindingsOf(a.ID)
	for _, t := range w.tokens {
		if t.Agent.ID == a.ID {
			out.Tokens++
		}
	}
	return &out, nil
}

func (w *world) CreateAgent(_ context.Context, _ *core.Principal, e admin.AgentEdit) (*admin.Agent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called(fmt.Sprintf("CreateAgent %+v", e)); err != nil {
		return nil, err
	}
	switch _, err := w.findAgent(e.Slug); {
	case e.Slug == "" || strings.ToLower(e.Slug) != e.Slug || strings.Contains(e.Slug, " "):
		return nil, invalid("slug", "must begin with a-z and hold only a-z, 0-9 and -, at most 63 characters")
	case err == nil:
		return nil, &core.Error{Kind: core.Conflict, Field: "slug", Message: "there is an agent with this slug already"}
	}
	a := w.agent(e.Slug, e.Name, e.Headless)
	a.Description, a.Discovery = e.Description, e.Discovery
	return &a.Agent, nil
}

func (w *world) UpdateAgent(_ context.Context, _ *core.Principal, e admin.AgentEdit) (*admin.Agent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called(fmt.Sprintf("UpdateAgent %+v", e)); err != nil {
		return nil, err
	}
	a, err := w.findAgent(e.Slug)
	if err == nil {
		err = moved(&a.Revision, e.Revision)
	}
	if err != nil {
		return nil, err
	}
	a.Name, a.Description, a.Active, a.Headless, a.Discovery = e.Name, e.Description, e.Active, e.Headless, e.Discovery
	out := a.Agent
	return &out, nil
}

func (w *world) DeleteAgent(_ context.Context, _ *core.Principal, slug string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.agents = slices.DeleteFunc(w.agents, func(a *admin.AgentDetail) bool { return a.Slug == slug })
	return w.called("DeleteAgent " + slug)
}

func (w *world) Projects(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Project], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Project
	for _, x := range w.projects {
		if fits(l, x.Name, x.Slug) {
			out = append(out, *x)
		}
	}
	return page(w, "projects", out, l)
}

func (w *world) Project(_ context.Context, _ *core.Principal, slug string) (*admin.Project, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read projects"); err != nil {
		return nil, err
	}
	for _, x := range w.projects {
		if x.Slug == slug {
			out := *x
			return &out, nil
		}
	}
	return nil, core.Missing("project")
}

func (w *world) CreateProject(_ context.Context, _ *core.Principal, e admin.Project) (*admin.Project, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("CreateProject " + e.Slug); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(w.projects, func(x *admin.Project) bool { return x.Slug == e.Slug }) {
		return nil, &core.Error{Kind: core.Conflict, Field: "slug", Message: "there is a project with this short name already"}
	}
	x := w.project(e.Slug, e.Name)
	x.Description = e.Description
	return x, nil
}

func (w *world) UpdateProject(_ context.Context, _ *core.Principal, e admin.Project) (*admin.Project, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("UpdateProject " + e.Slug); err != nil {
		return nil, err
	}
	for _, x := range w.projects {
		if x.Slug == e.Slug {
			if err := moved(&x.Revision, e.Revision); err != nil {
				return nil, err
			}
			x.Name, x.Description = e.Name, e.Description
			out := *x
			return &out, nil
		}
	}
	return nil, core.Missing("project")
}

func (w *world) DeleteProject(_ context.Context, _ *core.Principal, slug string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("DeleteProject " + slug); err != nil {
		return err
	}
	w.projects = slices.DeleteFunc(w.projects, func(x *admin.Project) bool { return x.Slug == slug })
	return nil
}

// ---- admin.Policy ----

func (w *world) Roles(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Role], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Role
	for _, r := range w.roles {
		if fits(l, r.Name) {
			out = append(out, w.shown(r))
		}
	}
	return page(w, "roles", out, l)
}

func (w *world) shown(r *admin.Role) admin.Role {
	out := *r
	for _, b := range w.bindings {
		if b.Role.ID == r.ID {
			out.Bindings++
		}
	}
	return out
}

func (w *world) findRole(id uuid.UUID) (*admin.Role, error) {
	if i := slices.IndexFunc(w.roles, func(r *admin.Role) bool { return r.ID == id }); i >= 0 {
		return w.roles[i], nil
	}
	return nil, core.Missing("role")
}

func (w *world) Role(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.Role, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read role"); err != nil {
		return nil, err
	}
	r, err := w.findRole(id)
	if err != nil {
		return nil, err
	}
	out := w.shown(r)
	return &out, nil
}

func (w *world) checkRole(e *admin.RoleEdit, self uuid.UUID) error {
	if e.Name == "" || strings.ToLower(e.Name) != e.Name || strings.Contains(e.Name, " ") {
		return invalid("name", "must begin with a-z and hold only a-z, 0-9 and -, at most 63 characters")
	}
	if slices.ContainsFunc(w.roles, func(r *admin.Role) bool { return r.Name == e.Name && r.ID != self }) {
		return &core.Error{Kind: core.Conflict, Field: "name", Message: "there is a role with this name already"}
	}
	_, err := authz.FormatGrants(e.Grants)
	return err
}

func (w *world) CreateRole(_ context.Context, _ *core.Principal, e admin.RoleEdit) (*admin.Role, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("CreateRole " + e.Name); err != nil {
		return nil, err
	}
	if err := w.checkRole(&e, uuid.UUID{}); err != nil {
		return nil, err
	}
	r := w.role(e.Name, e.Description, e.Grants...)
	for _, x := range w.projects {
		if x.ID == e.Project {
			r.Project = &admin.Ref{ID: x.ID, Slug: x.Slug, Name: x.Name}
		}
	}
	out := w.shown(r)
	return &out, nil
}

func (w *world) UpdateRole(_ context.Context, _ *core.Principal, id uuid.UUID, e admin.RoleEdit) (*admin.Role, error) {
	if f := w.before; f != nil {
		w.before = nil
		f()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called(fmt.Sprintf("UpdateRole %s %d", e.Name, e.Revision)); err != nil {
		return nil, err
	}
	r, err := w.findRole(id)
	if err != nil {
		return nil, err
	}
	if r.Revision != e.Revision {
		return nil, core.Errorf(core.Conflict, "somebody has changed this role in the meantime; load it again")
	}
	if err := w.checkRole(&e, id); err != nil {
		return nil, err
	}
	r.Name, r.Description, r.Grants, r.UpdatedAt = e.Name, e.Description, e.Grants, time.Now()
	r.Revision++
	out := w.shown(r)
	return &out, nil
}

func (w *world) DeleteRole(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.roles = slices.DeleteFunc(w.roles, func(r *admin.Role) bool { return r.ID == id })
	return w.called("DeleteRole")
}

func (w *world) Bindings(_ context.Context, _ *core.Principal, f admin.BindingFilter) (admin.Page[admin.Binding], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Binding
	for _, b := range w.bindings {
		none := uuid.UUID{}
		if f.Role != none && b.Role.ID != f.Role || f.Subject != none && b.Subject.ID != f.Subject || f.Project != none && (b.Project == nil || b.Project.ID != f.Project) ||
			!fits(f.Listing, b.Role.Name, b.Subject.Name) {
			continue
		}
		out = append(out, *b)
	}
	return page(w, "bindings", out, f.Listing)
}

func (w *world) Binding(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.Binding, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read bindings"); err != nil {
		return nil, err
	}
	for _, b := range w.bindings {
		if b.ID == id {
			out := *b
			return &out, nil
		}
	}
	return nil, core.Missing("binding")
}

func (w *world) Bind(_ context.Context, _ *core.Principal, n admin.NewBinding) (*admin.Binding, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("Bind"); err != nil {
		return nil, err
	}
	r, err := w.findRole(n.Role)
	if err != nil {
		return nil, invalid("role", "there is no such role")
	}
	if r.Project != nil && r.Project.ID != n.Project {
		return nil, invalid("project", "the role "+r.Name+" belongs to a project and can be given in that project only")
	}
	if !n.ExpiresAt.IsZero() && !n.ExpiresAt.After(time.Now()) {
		return nil, invalid("expires_at", "must be in the future")
	}
	who, found := admin.Ref{ID: n.Subject}, false
	for _, u := range w.users {
		if u.ID == n.Subject {
			who.Name, found = u.Name, true
		}
	}
	for _, g := range w.groups {
		if g.ID == n.Subject {
			who.Name, found = g.Name, true
		}
	}
	for _, a := range w.agents {
		if a.ID == n.Subject {
			who, found = refOf(&a.Agent), true
		}
	}
	if !found {
		return nil, invalid("subject", "there is no such person")
	}
	var in *admin.Project
	for _, x := range w.projects {
		if x.ID == n.Project {
			in = x
		}
	}
	b := w.bind(r, n.Kind, who, in)
	b.ExpiresAt = n.ExpiresAt
	return b, nil
}

func (w *world) Unbind(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("Unbind"); err != nil {
		return err
	}
	w.bindings = slices.DeleteFunc(w.bindings, func(b *admin.Binding) bool { return b.ID == id })
	return nil
}

// ---- admin.Explainer ----

func (w *world) Simulate(_ context.Context, _ *core.Principal, q admin.Question) (*admin.Answer, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read simulate"); err != nil {
		return nil, err
	}
	p := &core.Principal{UserID: q.User, AgentID: q.Agent, AgentOnly: q.User == uuid.UUID{}, Credential: core.APIToken, Scopes: q.Scopes, SourceIP: q.From}
	if q.Scopes == nil {
		p.Scopes = core.TokenScopes
	}
	x := authz.Query{Action: q.Action, Resource: q.Resource, Project: q.Project, Args: q.Args, Now: q.At}
	for _, t := range w.tools {
		if "tool/"+t.Name == q.Resource {
			x.Scopes = t.Scopes
		}
	}
	if w.notThere {
		return &admin.Answer{Reason: admin.NotThere, Text: "This is the sentence of the service.", PolicyVersion: 7, Steps: []admin.Step{}, AgentHidden: q.Agent != uuid.UUID{}}, nil
	}
	e := w.policy().Explain(p, &x)
	out := &admin.Answer{Allowed: e.Decision.Allowed, Reason: e.Decision.Reason, Text: "This is the sentence of the policy.", MissingScopes: e.Decision.MissingScopes, Confirm: e.Decision.Confirm, PolicyVersion: 7}
	for _, s := range e.Steps {
		if !w.hideAgents || s.Side != authz.AgentSubject {
			out.Steps = append(out.Steps, admin.Step{Side: s.Side, Via: s.Via, Role: s.Role, Grant: s.Grant, Matched: s.Matched, Why: s.Why})
		}
	}
	out.AgentHidden = w.hideAgents && q.Agent != uuid.UUID{}
	return out, nil
}

func (w *world) WhyDenied(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Answer, bool, error) {
	e, err := w.Event(ctx, p, id)
	if err != nil {
		return nil, false, err
	}
	if e.Tool == "" {
		return nil, false, core.Errorf(core.Invalid, "the policy did not decide about this event")
	}
	a, err := w.Simulate(ctx, p, admin.Question{User: e.User, Agent: e.Agent, Action: core.ToolCall, Resource: "tool/" + e.Tool})
	return a, e.PolicyVersion != 7, err
}

func (w *world) Matrix(ctx context.Context, p *core.Principal, kind authz.SubjectKind, l admin.Listing, tools string) (*admin.Matrix, string, error) {
	var refs []admin.Ref
	next := ""
	switch kind {
	case authz.UserSubject:
		x, _ := w.Users(ctx, p, l)
		for _, u := range x.Items {
			refs = append(refs, admin.Ref{ID: u.ID, Name: u.Name})
		}
		next = x.Next
	case authz.GroupSubject:
		x, _ := w.Groups(ctx, p, l)
		for _, g := range x.Items {
			refs = append(refs, admin.Ref{ID: g.ID, Name: g.Name})
		}
		next = x.Next
	case authz.AgentSubject:
		x, _ := w.Agents(ctx, p, l)
		for i := range x.Items {
			refs = append(refs, refOf(&x.Items[i]))
		}
		next = x.Next
	default:
		return nil, "", invalid("kind", "must be user, group or agent")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read matrix"); err != nil {
		return nil, "", err
	}
	policy, m := w.policy(), &admin.Matrix{}
	for _, t := range w.tools {
		switch {
		case !strings.Contains(t.Name, strings.ToLower(tools)):
		case len(m.Tools) == 100:
			m.More++
		default:
			m.Tools = append(m.Tools, t.Name)
		}
	}
	for _, r := range refs {
		row := admin.MatrixRow{Subject: r, Kind: kind}
		for _, t := range m.Tools {
			row.Cells = append(row.Cells, admin.MatrixCell(policy.Reach(kind, r.ID, t, time.Now())))
		}
		m.Rows = append(m.Rows, row)
	}
	return m, next, nil
}

func (w *world) Warnings(context.Context, *core.Principal, uuid.UUID) ([]admin.Warning, error) {
	return nil, nil
}

// ---- The rest ----

func (w *world) Tokens(_ context.Context, _ *core.Principal, f admin.TokenFilter) (admin.Page[admin.Token], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Token
	for _, t := range w.tokens {
		none := uuid.UUID{}
		if f.Agent != none && t.Agent.ID != f.Agent || f.User != none && (t.User == nil || t.User.ID != f.User) || !fits(f.Listing, t.Name, t.Hint) ||
			!f.Dead && (!t.RevokedAt.IsZero() || t.ExpiresAt.Before(time.Now())) {
			continue
		}
		out = append(out, *t)
	}
	return page(w, "tokens", out, f.Listing)
}

func (w *world) Token(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.Token, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("read tokens"); err != nil {
		return nil, err
	}
	for _, t := range w.tokens {
		if t.ID == id {
			out := *t
			return &out, nil
		}
	}
	return nil, core.Missing("token")
}

func (w *world) CreateToken(_ context.Context, _ *core.Principal, n admin.NewToken) (*admin.CreatedToken, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called(fmt.Sprintf("CreateToken %s %v %v %v", n.Name, n.Scopes, n.Networks, n.Life)); err != nil {
		return nil, err
	}
	for _, a := range w.agents {
		if a.ID == n.Agent && !a.Headless {
			return nil, invalid("agent", "works only for people, so it cannot have a token of its own")
		}
		if a.ID == n.Agent {
			t := w.token(n.Name, a, nil, n.Life)
			t.Scopes, t.Networks = n.Scopes, n.Networks
			if n.Life == 0 {
				t.ExpiresAt = n.Expires
			}
			return &admin.CreatedToken{Token: *t, Text: "ght_" + strings.Repeat("Ab3x", 10) + "x7Qp"}, nil
		}
	}
	return nil, invalid("agent", "there is no such agent")
}

func (w *world) RevokeToken(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.called("RevokeToken"); err != nil {
		return err
	}
	for _, t := range w.tokens {
		if t.ID == id {
			t.RevokedAt = time.Now()
			return nil
		}
	}
	return core.Missing("token")
}

func (w *world) Tools(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Tool], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []admin.Tool
	for _, t := range w.tools {
		if fits(l, t.Name, t.Title) {
			out = append(out, t)
		}
	}
	return page(w, "tools", out, l)
}

func (w *world) UserConsents(_ context.Context, _ *core.Principal, user uuid.UUID) ([]admin.Consent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.consents[user]), w.called("read consents")
}

func (w *world) Event(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.AuditEvent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.events[id]; e != nil {
		return e, w.called("read event")
	}
	return nil, core.Missing("audit event")
}

func (w *world) event(user, agent uuid.UUID, tool string, d audit.Decision, version int64) uuid.UUID {
	e := &admin.AuditEvent{UserName: "Bob Example", AgentName: "Release notes"}
	e.ID, e.User, e.Agent, e.Tool, e.Action, e.Resource, e.Decision, e.PolicyVersion = w.id(), user, agent, tool, string(core.ToolCall), "tool/"+tool, d, version
	e.OccurredAt, e.Reason, e.SourceIP = time.Now().Add(-20*time.Minute), "no_agent_grant", netip.MustParseAddr("192.0.2.17")
	w.events[e.ID] = e
	return e.ID
}

// ---- The application around the screens ----

type app struct {
	http.Handler
	*world
	sessions sync.Map // token to *core.Principal
	may      []string
	screens  *access.Screens
}

func newApp(t testing.TB, w *world, change ...func(*access.Options)) *app {
	t.Helper()
	a := &app{world: w}
	for _, x := range core.Actions[1:] {
		a.may = append(a.may, string(x))
	}
	var pages *ui.UI
	start := func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return pages.Show(w, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}
	pages, err := ui.New(ui.Options{SignIn: a, Start: start, Account: a, Menu: access.Menu})
	if err != nil {
		t.Fatal(err)
	}
	o := access.Options{UI: pages, People: w, Policy: w, Explainer: w, Tokens: w, Tools: w, Consents: w, Events: w, TokenMax: 365 * 24 * time.Hour}
	for _, f := range change {
		f(&o)
	}
	screens, err := access.New(o)
	if err != nil {
		t.Fatal(err)
	}
	a.screens = screens
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", pages.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: a.signIn(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther) //nolint:gosec // G710: LocalPath checks it
	})
	mux.HandleFunc("/", ui.NotFound)
	screens.Routes(mux.Handle)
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

// visitor is a browser without a screen.
type visitor struct {
	t     testing.TB
	app   *app
	token string
}

func (a *app) visitor(t testing.TB) *visitor { return &visitor{t, a, a.signIn()} }

type answer struct {
	t      testing.TB
	status int
	header http.Header
	body   string
}

func (v *visitor) send(method, path string, form url.Values) answer {
	v.t.Helper()
	body := ""
	if form != nil {
		if !form.Has(httpx.FormTokenField) {
			form.Set(httpx.FormTokenField, httpx.FormToken(v.token))
		}
		body = form.Encode()
	}
	r := httptest.NewRequestWithContext(v.t.Context(), method, "https://gatehouse.example.com"+path, strings.NewReader(body))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://gatehouse.example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: v.token})
	w := httptest.NewRecorder()
	v.app.ServeHTTP(w, r)
	return answer{v.t, w.Code, w.Header(), w.Body.String()}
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

// text is what a person reads of the page, without the markup.
func (a answer) text() string {
	body := a.body
	if i := strings.Index(body, "<main"); i >= 0 {
		body = body[i:]
	}
	return plain(body)
}

func (a answer) has(texts ...string) {
	a.t.Helper()
	text := a.text()
	for _, x := range texts {
		if !strings.Contains(text, x) && !strings.Contains(a.body, x) {
			a.t.Errorf("%d without %q in:\n%s", a.status, x, text)
		}
	}
}

func (a answer) hasNot(texts ...string) {
	a.t.Helper()
	text := a.text()
	for _, x := range texts {
		if strings.Contains(text, x) || strings.Contains(a.body, x) {
			a.t.Errorf("%d with %q in:\n%s", a.status, x, text)
		}
	}
}

// done checks that an action worked, where it led, and what the next page will say.
func (a answer) done(to, message string) {
	a.t.Helper()
	if a.status != http.StatusSeeOther || a.header.Get("Location") != to {
		a.t.Errorf("%d to %q, not to %q:\n%s", a.status, a.header.Get("Location"), to, a.text())
	}
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if !strings.HasSuffix(c.Name, "-flash") {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(c.Value)
		var f struct{ Text string }
		if err != nil || len(b) < 32 || json.Unmarshal(b[32:], &f) != nil {
			a.t.Fatalf("the message cannot be read: %v", err)
		}
		if f.Text != message {
			a.t.Errorf("says %q, not %q", f.Text, message)
		}
		return
	}
	a.t.Error("no message")
}

// small is a world like that of a small company.
func small() *world {
	w := newWorld()
	a, b, c := w.user(alice, "Alice Example"), w.user(bob, "Bob Example"), w.user(carol, "Carol Example")
	c.Active, c.Sessions, c.LastSignIn = false, 0, time.Time{}
	w.user(id(4), "Dan Sample")
	for _, t := range []struct {
		name, title string
		args        []string
	}{
		{"whoami", "Who am I", nil},
		{"files_list", "List files", []string{"workspace", "path"}},
		{"files_read", "Read a file", []string{"workspace", "path", "lines:integer"}},
		{"files_write", "Write a file", []string{"workspace", "path", "content"}},
		{"files_delete", "Delete a file", []string{"workspace", "path"}},
		{"repo_read", "Read a file of a repository", []string{"repo", "path", "ref"}},
		{"repo_search", "Search in a repository", []string{"repo", "query", "paths:array"}},
		{"jira_search", "Search for issues", []string{"query"}},
		{"jira_create", "Create an issue", []string{"project", "title", "urgent:boolean"}},
	} {
		w.tool(t.name, t.title, t.args...)
	}
	engineering := w.group("Engineering", provider, alice, bob)
	support := w.group("Support", "", bob)
	support.Description = "Answers what customers ask."
	web := w.project("web-shop", "Web shop")
	web.Description = "The shop and everything around it."
	w.project("data", "Data platform")

	notes := w.agent("release-notes", "Release notes", false)
	notes.Description = "Writes the notes for each release from the commits."
	notes.Clients = []admin.Ref{{ID: w.id(), Name: "Desk Assistant"}}
	night := w.agent("nightly", "Nightly report", true)
	night.Warnings = []admin.Warning{{Code: "unattended_changes", Text: "This agent acts without a person and can change things without a confirmation: files_write."}}
	w.agent("old-helper", "Old helper", false).Active = false

	reader := w.role("file-reader", "Reads files, and nothing else.",
		authz.Grant{Action: "tool:call", Resource: "tool/files_read"}, authz.Grant{Action: "tool:call", Resource: "tool/files_list"},
		authz.Grant{Effect: "deny", Action: "tool:call", Resource: "tool/files_*", Where: map[string]authz.OneOrMany{"path": {"private/**"}}})
	writer := w.role("draft-writer", "Writes drafts during the day.", authz.Grant{
		Action: "tool:call", Resource: "tool/files_write", Where: map[string]authz.OneOrMany{"path": {"drafts/**", "notes/*.md"}, "workspace": {"docs"}},
		Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Hours: &authz.Hours{From: "08:00", To: "18:00", Days: []string{"mon", "tue", "wed", "thu", "fri"}, Zone: "Europe/Berlin"},
		Confirm: core.ConfirmUser, Limits: &authz.Limits{PerMinute: 10, PerDay: 200},
	})
	w.role("shop-reader", "", authz.Grant{Action: "repo:read", Resource: "repo/shop/**"}).Project = &admin.Ref{ID: web.ID, Slug: web.Slug, Name: web.Name}

	w.bind(w.roles[0], authz.UserSubject, admin.Ref{ID: a.ID, Name: a.Name}, nil).Configured = true
	w.bind(reader, authz.GroupSubject, admin.Ref{ID: engineering.ID, Name: engineering.Name}, nil)
	w.bind(reader, authz.AgentSubject, refOf(&notes.Agent), nil)
	w.bind(writer, authz.UserSubject, admin.Ref{ID: b.ID, Name: b.Name}, web).ExpiresAt = time.Now().Add(20 * 24 * time.Hour)
	w.bind(writer, authz.AgentSubject, refOf(&night.Agent), nil)
	w.bind(reader, authz.UserSubject, admin.Ref{ID: b.ID, Name: b.Name}, nil).ExpiresAt = time.Now().Add(-2 * 24 * time.Hour)

	w.token("Laptop", notes, b, 60*24*time.Hour).UsedAt = time.Now().Add(-50 * time.Minute)
	x := w.token("Build server", night, nil, 5*24*time.Hour)
	x.Networks, x.UsedAt, x.UsedFrom = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, time.Now().Add(-9*time.Hour), netip.MustParseAddr("198.51.100.7")
	w.token("Old script", night, nil, -time.Hour)
	w.consents[bob] = []admin.Consent{{ClientID: "https://assistant.example/client.json", Client: "Desk Assistant", Agent: refOf(&notes.Agent), Scopes: []string{core.ScopeMCP, core.ScopeFilesRead}, UsedAt: time.Now().Add(-2 * time.Hour)}}
	return w
}

// hostile is a name that wants to be markup, does not end, and turns the direction of the text.
const hostile = "<img src=x onerror=alert(1)> \"quoted\" & \u202egnp.exe Donaudampfschiffahrtsgesellschaftskapitaenswitwe"

// awkward is a world in which nothing has a name that is easy to show.
func awkward() *world {
	w := newWorld()
	w.user(alice, hostile)
	u := w.user(bob, strings.Repeat("Longname", 20))
	u.Email = strings.Repeat("long", 40) + "@example.com"
	g := w.group(hostile, provider, alice, bob)
	w.group(strings.Repeat("x", 150), "", bob, alice).Description = strings.Repeat("An explanation that does not end. ", 25)
	a := w.agent(strings.Repeat("a", 63), hostile, true)
	a.Description, a.Clients = hostile, []admin.Ref{{ID: w.id(), Name: hostile}}
	a.Warnings = []admin.Warning{{Code: "unattended_changes", Text: "Changes things: " + strings.Repeat("a_very_long_name_of_a_tool ", 6)}}
	p := w.project(strings.Repeat("p", 63), hostile)
	p.Description = hostile
	for i := range 40 {
		w.tool(fmt.Sprintf("connector%d_%s", i, strings.Repeat("tool_", 9)), hostile, "path", strings.Repeat("argument", 6))
	}
	r := w.role(strings.Repeat("r", 63), hostile,
		authz.Grant{Action: "tool:call", Resource: "tool/connector1*", Where: map[string]authz.OneOrMany{hostile: {hostile, "**"}, "path": {strings.Repeat("folder/", 30) + "**"}}},
		authz.Grant{Effect: "deny", Action: "code:*", Resource: "code/" + strings.Repeat("c", 200) + "/**"})
	for _, x := range []struct {
		kind authz.SubjectKind
		who  admin.Ref
	}{{authz.UserSubject, admin.Ref{ID: alice, Name: hostile}}, {authz.UserSubject, admin.Ref{ID: bob, Name: u.Name}}, {authz.GroupSubject, admin.Ref{ID: g.ID, Name: hostile}}, {authz.AgentSubject, refOf(&a.Agent)}} {
		w.bind(r, x.kind, x.who, p)
	}
	t := w.token(hostile, a, u, 60*24*time.Hour)
	for i := range 8 {
		t.Networks = append(t.Networks, netip.MustParsePrefix(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%x/128", 0xfff0+i)))
	}
	t.Scopes = core.TokenScopes
	w.consents[bob] = []admin.Consent{{ClientID: "x", Client: hostile, Agent: refOf(&a.Agent), Scopes: core.TokenScopes, UsedAt: time.Now()}}
	return w
}

// crowd is a world with more than fits on a page.
func crowd() *world {
	w := small()
	for i := range 130 {
		w.user(id(100+i), fmt.Sprintf("Person %03d", i))
		w.agent(fmt.Sprintf("agent-%03d", i), fmt.Sprintf("Agent %03d", i), i%3 == 0)
	}
	for i := range 40 {
		w.tool(fmt.Sprintf("service%02d_find", i), "Find something")
	}
	r := w.named("file-reader")
	for _, u := range w.users[4:] {
		w.bind(r, authz.UserSubject, admin.Ref{ID: u.ID, Name: u.Name}, nil)
	}
	long := w.role("much", "Has more grants than anybody reads.")
	for i := range authz.MaxGrants {
		long.Grants = append(long.Grants, authz.Grant{Action: "tool:call", Resource: fmt.Sprintf("tool/service%02d_%d*", i%40, i)})
	}
	return w
}

func (w *world) binding(role, subject string) *admin.Binding {
	i := slices.IndexFunc(w.bindings, func(b *admin.Binding) bool { return b.Role.Name == role && b.Subject.Name == subject })
	return w.bindings[i]
}

// change is what somebody else does to a role in the meantime.
func (w *world) change(role string, f func(*admin.Role)) {
	r := w.named(role)
	w.mu.Lock()
	defer w.mu.Unlock()
	r.Revision++
	f(r)
}

func (w *world) named(role string) *admin.Role {
	i := slices.IndexFunc(w.roles, func(r *admin.Role) bool { return r.Name == role })
	return w.roles[i]
}
