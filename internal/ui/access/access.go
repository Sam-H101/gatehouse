// Package access holds the screens about who may do what: people, groups, agents, projects, roles, bindings and API tokens, the permission
// matrix, and the simulator, which also explains why a call was refused.
//
// The screens ask the service layer as the person who looks at them and decide nothing themselves. What they add is words: nobody should have to
// know the names of actions and scopes, or the form in which a grant is stored.
package access

import (
	"context"
	"errors"
	"net/http"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Tools is the part of admin.System that lists the tools, for suggestions and to show what a pattern fits.
type Tools interface {
	Tools(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Tool], error)
}

// Consents is the part of admin.Clients that says what a person allowed assistants to do.
type Consents interface {
	UserConsents(ctx context.Context, p *core.Principal, user uuid.UUID) ([]admin.Consent, error)
}

// Events is the part of admin.AuditLog that finds the event that somebody wants to have explained.
type Events interface {
	Event(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.AuditEvent, error)
}

// Options are the parts that the screens work with. Those up to TokenMax are required.
type Options struct {
	UI        *ui.UI
	People    admin.People
	Policy    admin.Policy
	Explainer admin.Explainer
	Tokens    admin.Tokens
	Tools     Tools
	Consents  Consents
	Events    Events
	TokenMax  time.Duration // auth.api_token_max

	// Fresh goes around the pages with forms that need a recent sign-in, so that it is asked for before somebody fills them in:
	// authn.Sessions.RequireFresh. Without it people learn it afterwards, and nothing that they entered is lost.
	Fresh func(http.Handler) http.Handler
	Now   func() time.Time
}

// Screens is the package's part of the web interface.
type Screens struct {
	Options
	ui *ui.UI
}

// New checks the options.
func New(o Options) (*Screens, error) {
	if o.UI == nil || o.People == nil || o.Policy == nil || o.Explainer == nil || o.Tokens == nil || o.Tools == nil || o.Consents == nil || o.Events == nil || o.TokenMax <= 0 {
		return nil, errors.New("ui/access: a part is missing in the options")
	}
	if o.Fresh == nil {
		o.Fresh = func(h http.Handler) http.Handler { return h }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Screens{Options: o, ui: o.UI}, nil
}

// Menu is what these screens bring to the navigation.
var Menu = []ui.Entry{
	{Area: ui.AreaAccess, Text: "People", Path: ui.PeoplePath, Icon: "person", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Groups", Path: ui.GroupsPath, Icon: "group", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Agents", Path: ui.AgentsPath, Icon: "agent", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Roles", Path: ui.RolesPath, Icon: "role", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Who has which role", Path: ui.BindingsPath, Icon: "binding", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Projects", Path: ui.ProjectsPath, Icon: "project", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "API tokens", Path: ui.TokensPath, Icon: "token", Needs: []core.Action{core.AdminTokens, core.AdminRead}},
	{Area: ui.AreaOversight, Text: "Simulator", Path: ui.SimulatorPath, Icon: "simulator", Needs: []core.Action{core.AdminRead}},
	{Area: ui.AreaOversight, Text: "Permission matrix", Path: ui.MatrixPath, Icon: "matrix", Needs: []core.Action{core.AdminRead}},
}

// Routes registers every address. All of them need a session.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	page := func(path string, h ui.Handler) { handle("GET "+path, s.ui.Handle(h)) }
	form := func(path string, show, send ui.Handler) {
		handle("GET "+path, s.ui.For(s.Fresh(s.ui.Handle(show)), nil, core.AdminAccess))
		handle("POST "+path, s.ui.Handle(send))
	}
	ask := func(path string, q asker, needs core.Action) { // see question
		h := s.ui.For(s.ui.Handle(s.ask(q)), nil, needs)
		handle("GET "+path, h)
		handle("POST "+path, h)
	}

	page(ui.PeoplePath, s.people)
	page(ui.PeoplePath+"/{id}", s.person)
	ask(ui.PeoplePath+"/{id}/disable", s.askDisablePerson, core.AdminAccess)
	ask(ui.PeoplePath+"/{id}/enable", s.askEnablePerson, core.AdminAccess)
	ask(ui.PeoplePath+"/{id}/end-sessions", s.askEndSessions, core.AdminAccess)

	page(ui.GroupsPath, s.groups)
	form(ui.NewPath("group"), s.newGroup, s.createGroup)
	page(ui.GroupsPath+"/{id}", s.group)
	form(ui.GroupsPath+"/{id}/edit", s.editGroup, s.updateGroup)
	form(ui.GroupsPath+"/{id}/add", s.addMember, s.putMember)
	ask(ui.GroupsPath+"/{id}/remove/{user}", s.askRemoveMember, core.AdminAccess)
	ask(ui.GroupsPath+"/{id}/delete", s.askDeleteGroup, core.AdminAccess)

	page(ui.AgentsPath, s.agents)
	form(ui.NewPath("agent"), s.newAgent, s.createAgent)
	page(ui.AgentsPath+"/{slug}", s.agent)
	form(ui.AgentsPath+"/{slug}/edit", s.editAgent, s.updateAgent)
	ask(ui.AgentsPath+"/{slug}/disable", s.askDisableAgent, core.AdminAccess)
	ask(ui.AgentsPath+"/{slug}/enable", s.askEnableAgent, core.AdminAccess)
	ask(ui.AgentsPath+"/{slug}/delete", s.askDeleteAgent, core.AdminAccess)

	page(ui.ProjectsPath, s.projects)
	form(ui.NewPath("project"), s.newProject, s.createProject)
	page(ui.ProjectsPath+"/{slug}", s.project)
	form(ui.ProjectsPath+"/{slug}/edit", s.editProject, s.updateProject)
	ask(ui.ProjectsPath+"/{slug}/delete", s.askDeleteProject, core.AdminAccess)

	page(ui.RolesPath, s.roles)
	form(ui.NewPath("role"), s.newRole, s.stepNewRole)
	page(ui.RolesPath+"/{id}", s.role)
	form(ui.RolesPath+"/{id}/edit", s.editRole, s.stepRole)
	ask(ui.RolesPath+"/{id}/delete", s.askDeleteRole, core.AdminAccess)
	page(checkGrantPath, s.checkGrant)
	page(checkJSONPath, s.checkJSON)

	page(ui.BindingsPath, s.bindings)
	form(ui.NewPath("binding"), s.newBinding, s.createBinding)
	ask(ui.BindingsPath+"/{id}/remove", s.askRemoveBinding, core.AdminAccess)

	page(ui.TokensPath, s.tokens)
	// Whoever cannot make a token for a program on its own can still make one for themselves.
	handle("GET "+ui.NewPath("token"), s.ui.For(s.Fresh(s.ui.Handle(s.newToken)), http.RedirectHandler(ui.MyNewTokenPath, http.StatusSeeOther), core.AdminTokens))
	handle("POST "+ui.NewPath("token"), s.ui.Handle(s.createToken))
	ask(ui.TokensPath+"/{id}/revoke", s.askRevokeToken, core.AdminTokens)

	page(ui.MatrixPath, s.matrix)
	page(ui.SimulatorPath, s.simulator)
	handle("POST "+ui.SimulatorPath, s.ui.Handle(s.simulate)) // changes nothing. The arguments of a call do not belong into an address
	page(ui.SimulatorPath+"/event/{id}", s.why)

	handle("GET "+ui.PickPath("people"), s.ui.Choices(s.findPeople))
	handle("GET "+ui.PickPath("agents"), s.ui.Choices(s.findAgents))
	handle("GET "+ui.PickPath("headless-agents"), s.ui.Choices(s.findHeadless))
	handle("GET "+ui.PickPath("subjects"), s.ui.Choices(s.findSubjects))
	handle("GET "+ui.PickPath("roles"), s.ui.Choices(s.findRoles))
	handle("GET "+ui.PickPath("projects"), s.ui.Choices(s.findProjects))
	handle("GET "+ui.PickPath("tools"), s.ui.Choices(s.findTools))
}

// question is a change that is asked about before it is made. The button for it opens a dialog on the page of the thing, and the same address shows
// the question as a page of its own: after an error, after a sign-in, and to whoever has no script.
type question struct {
	ui.Confirmation
	Page   string    // title of that page
	Crumbs []ui.Link //
	do     func(ctx context.Context) (message string, err error)
	then   string // where it leads
}

type asker func(r *http.Request, p *core.Principal) (*question, error)

func (s *Screens) ask(find asker) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		q, err := find(r, p)
		if err != nil {
			return err
		}
		v := ui.View{Title: q.Page, Crumbs: q.Crumbs, Body: ui.ConfirmPage(q.Confirmation)}
		if r.Method != http.MethodPost || ui.Again(r) {
			return s.ui.Show(w, r, v)
		}
		var in struct {
			Typed string `form:"typed"`
		}
		if err = ui.Decode(r, &in); err == nil && q.Type != "" {
			err = ui.Typed(in.Typed, q.Type)
		}
		message := ""
		if err == nil {
			message, err = q.do(r.Context())
		}
		if err != nil {
			return s.ui.Retry(w, r, err, v)
		}
		return s.ui.Done(w, r, q.then, message)
	}
}

// pathID reads an id out of the address. What is no id is the id of nothing.
func pathID(r *http.Request, name, what string) (uuid.UUID, error) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		return id, core.Missing(what)
	}
	return id, nil
}

// optional returns nothing instead of a refusal, for a part of a page that not everybody may see who sees the rest.
func optional[T any](v T, err error) (T, bool, error) {
	if core.Is(err, core.Forbidden) || core.Is(err, core.MissingScope) {
		return v, false, nil
	}
	return v, err == nil, err
}

// renamed gives the fields of an error the names that a form has for them. Two layers do not have to agree on each word.
func renamed(err error, names map[string]string) error {
	var e *core.Error
	if !errors.As(err, &e) || names[e.Field] == "" {
		return err
	}
	c := *e
	c.Field = names[e.Field]
	return &c
}

func scopeNames(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = ui.ScopeOf(n).Short
	}
	return and(out)
}
