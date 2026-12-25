// Package gallery is a small application that uses every component of package ui, with invented data. Tests drive it in a browser, and it
// is the place to look up how a component is used. The program never contains it.
package gallery

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
)

// App is the application. It has one person, Alice, and signs in whoever asks.
type App struct {
	http.Handler
	ui *ui.UI

	mu       sync.Mutex
	sessions map[string]*core.Principal
	agents   []agent
	person   string
	may      []string
	waiting  chan struct{} // see Slow
}

// Alice is who signs in.
var Alice = uuid.MustParse("01890000-0000-7000-8000-000000000001")

type agent struct {
	Slug, Name, Description string
	Active, Headless        bool
	Owner                   string
	Scopes                  []string
	Networks                []string
	Created, Used, Expires  time.Time
	Calls                   int64
}

// Menu is what the packages with the screens will bring.
var Menu = []ui.Entry{
	{Area: ui.AreaWork, Text: "Approvals", Path: ui.ApprovalsPath, Icon: "approval", Needs: []core.Action{core.AdminApprovals}},
	{Area: ui.AreaWork, Text: "Tools", Path: ui.ToolsPath, Icon: "tool"},
	{Area: ui.AreaAccess, Text: "People", Path: ui.PeoplePath, Icon: "person", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Groups", Path: ui.GroupsPath, Icon: "group", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Agents", Path: ui.AgentsPath, Icon: "agent", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Roles", Path: ui.RolesPath, Icon: "role", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Bindings", Path: ui.BindingsPath, Icon: "binding", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "Projects", Path: ui.ProjectsPath, Icon: "project", Needs: ui.SeeAccess},
	{Area: ui.AreaAccess, Text: "API tokens", Path: ui.TokensPath, Icon: "token", Needs: []core.Action{core.AdminTokens}},
	{Area: ui.AreaAccess, Text: "Clients", Path: ui.ClientsPath, Icon: "client", Needs: []core.Action{core.AdminClients}},
	{Area: ui.AreaOversight, Text: "Simulator", Path: ui.SimulatorPath, Icon: "simulator", Needs: []core.Action{core.AdminRead}},
	{Area: ui.AreaOversight, Text: "Permission matrix", Path: ui.MatrixPath, Icon: "matrix", Needs: []core.Action{core.AdminRead}},
	{Area: ui.AreaOversight, Text: "Audit log", Path: ui.AuditPath, Icon: "audit", Needs: []core.Action{core.AuditRead}},
	{Area: ui.AreaOversight, Text: "System", Path: ui.SystemPath, Icon: "settings", Needs: []core.Action{core.AdminRead}},
	{Area: ui.AreaPersonal, Text: "My account", Path: ui.AccountPath, Icon: "person"},
}

// New makes the application.
func New() (*App, error) {
	a := &App{sessions: map[string]*core.Principal{}, person: "Alice Example"}
	for _, x := range core.Actions[1:] {
		a.may = append(a.may, string(x))
	}
	start := time.Now().Add(-90 * 24 * time.Hour).Truncate(time.Minute)
	for i := range 130 {
		x := agent{
			Slug: fmt.Sprintf("agent-%03d", i+1), Name: fmt.Sprintf("%s %d", []string{"Release notes", "Support helper", "Report builder", "Code reader"}[i%4], i/4+1),
			Description: "Answers questions of its team.", Active: i%7 != 3, Headless: i%5 == 0, Owner: people[i%len(people)].ID, Scopes: []string{core.ScopeMCP},
			Created: start.Add(time.Duration(i) * 7 * time.Hour), Calls: int64((i * 7919) % 25000),
		}
		if i%3 != 0 {
			x.Used = time.Now().Add(-time.Duration(i*i) * time.Minute)
		}
		a.agents = append(a.agents, x)
	}
	a.agents[1].Name = "Helper <b>& friends</b> of the documentation team with a name that does not want to end"
	a.agents[1].Description = strings.Repeat("Long text without a reason. ", 6)
	var err error
	a.ui, err = ui.New(ui.Options{
		SignIn: a, Account: a, Menu: Menu, Start: a.start,
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	handle := func(pattern string, h ui.Handler) { mux.Handle(pattern, a.require(a.ui.Handle(h))) }
	mux.HandleFunc("GET /{$}", a.ui.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("POST /auth/logout", a.logout)
	mux.HandleFunc("/", ui.NotFound)
	handle("GET /agents", a.list)
	handle("GET /agents/{slug}", a.show)
	handle("POST /agents/{slug}/switch", a.toggle)
	handle("GET /agents/{slug}/delete", a.askDelete)
	handle("POST /agents/{slug}/delete", a.delete)
	handle("GET /new/agent", a.form)
	handle("POST /new/agent", a.create)
	handle("GET /tokens", a.tokens)
	handle("POST /tokens", a.createToken)
	handle("GET /matrix", a.matrix)
	handle("GET /parts", a.parts)
	handle("GET /people", a.empty)
	handle("GET /fail/{kind}", a.fail)
	handle("POST /fail/{kind}", a.fail)
	mux.Handle("GET /pick/people", a.require(a.ui.Choices(findPeople)))
	a.Handler = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(httpx.Routes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		p, wait := a.sessions[authn.SessionToken(r)], a.waiting
		a.mu.Unlock()
		if wait != nil && r.Header.Get("HX-Request") != "" {
			select {
			case <-wait:
			case <-r.Context().Done():
			}
		}
		if p != nil {
			r = r.WithContext(core.WithPrincipal(r.Context(), p))
		}
		mux.ServeHTTP(w, r)
	}))))
	return a, nil
}

// require is what authn.Sessions.Require does.
func (a *App) require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case core.PrincipalFrom(r.Context()) != nil:
			next.ServeHTTP(w, r)
		case r.Method == http.MethodGet:
			http.Redirect(w, r, "/?return="+url.QueryEscape(authn.LocalPath(r.URL.RequestURI())), http.StatusSeeOther)
		default:
			ui.ErrorPage(w, r, http.StatusUnauthorized, "Your session has ended. Sign in again.")
		}
	})
}

// EndSessions signs everybody out, as an administrator or the clock can do.
func (a *App) EndSessions() { a.mu.Lock(); defer a.mu.Unlock(); clear(a.sessions) }

// Age makes every sign-in too old for changes that need a fresh one.
func (a *App) Age() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, p := range a.sessions {
		old := *p
		old.SignedInAt = time.Now().Add(-time.Hour)
		a.sessions[k] = &old
	}
}

// Next is who signs in from now on.
func (a *App) Next(name string) { a.mu.Lock(); defer a.mu.Unlock(); a.person = name }

// Allow changes what everybody may do, for the navigation.
func (a *App) Allow(actions ...string) { a.mu.Lock(); defer a.mu.Unlock(); a.may = actions }

// Slow holds back what htmx asks for until the function that it returns is called.
func (a *App) Slow() (release func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := make(chan struct{})
	a.waiting = c
	return func() { a.mu.Lock(); defer a.mu.Unlock(); a.waiting = nil; close(c) }
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	token, id := uuid.New().String(), Alice
	if a.person != "Alice Example" {
		id = uuid.New()
	}
	a.sessions[token] = &core.Principal{UserID: id, UserName: a.person, Credential: core.Session, CredentialID: uuid.New(), SignedInAt: time.Now()}
	http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther) //nolint:gosec // G710: LocalPath checks it
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, authn.SessionToken(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// Choices and SignOutTarget make App a ui.SignIn.
func (a *App) Choices(back string) []authn.Choice {
	q := "/auth/login?return=" + url.QueryEscape(authn.LocalPath(back))
	return []authn.Choice{{Name: "Example", URL: q, Ready: true}, {Name: "Second provider", URL: q + "&issuer=2"}}
}
func (a *App) SignOutTarget(context.Context) *url.URL { return nil }

// Me makes App a ui.Account.
func (a *App) Me(context.Context, *core.Principal) (*admin.Me, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return &admin.Me{May: slices.Clone(a.may)}, nil
}

var people = func() []ui.Choice {
	var out []ui.Choice
	for i, n := range []string{"Alice Example", "Bob Example", "Carol Example", "Dan Sample", "Erin Sample", "Frank Sample", "Grace Placeholder", "Heidi Placeholder"} {
		out = append(out, ui.Choice{ID: fmt.Sprintf("01890000-0000-7000-8000-%012d", i+1), Text: n, Note: strings.ToLower(strings.Fields(n)[0]) + "@example.com"})
	}
	return out
}()

func findPeople(_ context.Context, _ *core.Principal, text string) ([]ui.Choice, error) {
	if text == "fail" {
		return nil, core.Errorf(core.Unavailable, "the list of people cannot be read at the moment")
	}
	var out []ui.Choice
	for _, c := range people {
		if strings.Contains(strings.ToLower(c.Text+" "+c.Note), strings.ToLower(text)) {
			out = append(out, c)
		}
	}
	return out, nil
}

func nameOf(id string) string {
	for _, c := range people {
		if c.ID == id {
			return c.Text
		}
	}
	return ""
}

func (a *App) start(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	c := ui.Chart{Title: "Calls in the last 24 hours", Series: []ui.Series{{Name: "done", Tone: ui.Plain}, {Name: "denied", Tone: ui.Warn}, {Name: "failed", Tone: ui.Bad}}}
	first := time.Now().Truncate(time.Hour).Add(-23 * time.Hour)
	for i := range 24 {
		n := int64(400 + 380*((i*5)%11)/10)
		if i < 5 {
			n = int64(i * 9)
		}
		b := ui.Bar{At: first.Add(time.Duration(i) * time.Hour), Values: []int64{n, n / 14, 0}}
		if i%6 == 5 {
			b.Values[2] = int64(1 + i)
		}
		c.Bars = append(c.Bars, b)
	}
	return a.ui.Show(w, r, ui.View{Title: "Dashboard", Lead: "The last 24 hours of the whole installation.", Body: dashboard(c)})
}

type agentFilter struct {
	State  string    `form:"state"`
	Person ui.Picked `form:"person"`
	Since  time.Time `form:"since"`
}

const perPage = 25

func (a *App) list(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	var f agentFilter
	if err := ui.DecodeQuery(r, &f); err != nil {
		return err
	}
	q := ui.Listing(r)
	a.mu.Lock()
	agents := slices.Clone(a.agents)
	a.mu.Unlock()
	var page admin.Page[agent]
	for _, x := range agents {
		if !strings.Contains(strings.ToLower(x.Name+x.Slug), strings.ToLower(q.Search)) || x.Slug <= q.After || f.State != "" && (f.State == "active") != x.Active ||
			f.Person.ID != "" && x.Owner != f.Person.ID || !f.Since.IsZero() && x.Created.Before(f.Since) {
			continue
		}
		if len(page.Items) == perPage {
			page.Next = page.Items[perPage-1].Slug
			break
		}
		page.Items = append(page.Items, x)
	}
	return a.ui.Show(w, r, ui.View{
		Title: "Agents", Lead: "Assistants and scripts act as one of these.", Actions: ui.ActionLink("New agent", ui.NewPath("agent"), "plus", true),
		Body: agentList(q, f, page, ui.Pages(r, page.Next)),
	})
}

func (a *App) find(r *http.Request) (agent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.agents, func(x agent) bool { return x.Slug == r.PathValue("slug") })
	if i < 0 {
		return agent{}, core.Missing("agent")
	}
	return a.agents[i], nil
}

func (a *App) show(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	x, err := a.find(r)
	if err != nil {
		return err
	}
	return a.ui.Show(w, r, ui.View{
		Title: x.Name, Lead: x.Description, Crumbs: []ui.Link{{Text: "Agents", Path: ui.AgentsPath}}, Actions: agentActions(x), Body: agentPage(x),
	})
}

func (a *App) toggle(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	x, err := a.find(r)
	if err != nil {
		return err
	}
	x.Active = !x.Active
	a.mu.Lock()
	for i := range a.agents {
		if a.agents[i].Slug == x.Slug {
			a.agents[i].Active = x.Active
		}
	}
	a.mu.Unlock()
	return a.ui.Done(w, r, ui.AgentPath(x.Slug), map[bool]string{true: "The agent works again.", false: "The agent is disabled."}[x.Active])
}

func deleteQuestion(x agent) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.AgentPath(x.Slug) + "/delete", Title: "Delete the agent " + x.Name + "?", Button: "Delete agent", Type: x.Slug, Cancel: ui.AgentPath(x.Slug),
		Effects: []string{"Its 3 API tokens stop working at once.", "Its roles are taken from it.", "The audit log keeps what it has done. This cannot be undone."},
	}
}

func (a *App) askDelete(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	x, err := a.find(r)
	if err != nil {
		return err
	}
	return a.ui.Show(w, r, ui.View{Title: "Delete an agent", Crumbs: []ui.Link{{Text: "Agents", Path: ui.AgentsPath}, {Text: x.Name, Path: ui.AgentPath(x.Slug)}}, Body: ui.ConfirmPage(deleteQuestion(x))})
}

func (a *App) delete(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := a.find(r)
	if err != nil {
		return err
	}
	var in struct {
		Typed string `form:"typed"`
	}
	if err := ui.Decode(r, &in); err != nil {
		return err
	}
	if err := ui.Typed(in.Typed, x.Slug); err != nil {
		return a.ui.Retry(w, r, err, ui.View{Title: "Delete an agent", Body: ui.ConfirmPage(deleteQuestion(x))})
	}
	if err := fresh(p); err != nil {
		return err
	}
	name := x.Name
	a.mu.Lock()
	a.agents = slices.DeleteFunc(a.agents, func(y agent) bool { return y.Slug == in.Typed })
	a.mu.Unlock()
	return a.ui.Done(w, r, ui.AgentsPath, "The agent "+name+" was deleted.")
}

// fresh is the rule of admin.Guard.
func fresh(p *core.Principal) error {
	if time.Since(p.SignedInAt) > 15*time.Minute {
		return core.Errorf(core.NeedsSignIn, "sign in again to make this change")
	}
	return nil
}

type agentForm struct {
	Slug        string         `form:"slug,required"`
	Name        string         `form:"name,required"`
	Description string         `form:"description"`
	Kind        string         `form:"kind"`
	Owner       ui.Picked      `form:"owner,required"`
	Headless    bool           `form:"headless"`
	Scopes      []string       `form:"scopes"`
	Networks    []netip.Prefix `form:"networks"`
	Expires     time.Time      `form:"expires"`
	Grants      string         `form:"grants,raw"`
}

func (a *App) formView(in agentForm) ui.View {
	return ui.View{
		Title: "New agent", Lead: "It can do nothing until it gets a role.", Crumbs: []ui.Link{{Text: "Agents", Path: ui.AgentsPath}}, In: ui.AgentsPath, Body: agentEdit(in),
	}
}

func (a *App) form(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return a.ui.Show(w, r, a.formView(agentForm{Kind: "team", Scopes: []string{core.ScopeMCP}}))
}

func (a *App) create(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in agentForm
	err := ui.Decode(r, &in)
	if err == nil {
		err = in.Owner.Resolve(r.Context(), p, "owner", findPeople)
	}
	if err == nil {
		err = a.store(p, in)
	}
	if err != nil {
		return a.ui.Retry(w, r, err, a.formView(in))
	}
	return a.ui.Done(w, r, ui.AgentPath(in.Slug), "The agent "+in.Name+" was created.")
}

// store does what the service layer would do.
func (a *App) store(p *core.Principal, in agentForm) error {
	if err := fresh(p); err != nil {
		return err
	}
	if !regexp.MustCompile(`^[a-z][a-z0-9-]*$`).MatchString(in.Slug) {
		return &core.Error{Kind: core.Invalid, Field: "slug", Message: "the slug may have small letters, digits and hyphens only"}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if slices.ContainsFunc(a.agents, func(x agent) bool { return x.Slug == in.Slug }) {
		return &core.Error{Kind: core.Conflict, Field: "slug", Message: "there is an agent with the slug " + in.Slug}
	}
	x := agent{
		Slug: in.Slug, Name: in.Name, Description: in.Description, Active: true, Headless: in.Headless, Owner: in.Owner.ID, Scopes: in.Scopes, Created: time.Now(), Expires: in.Expires,
	}
	for _, n := range in.Networks {
		x.Networks = append(x.Networks, n.String())
	}
	a.agents = append(a.agents, x)
	return nil
}

func (a *App) tokens(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return a.ui.Show(w, r, ui.View{Title: "API tokens", Body: tokenForm()})
}

func (a *App) createToken(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	var in struct {
		Name string `form:"name,required"`
	}
	if err := ui.Decode(r, &in); err != nil {
		return a.ui.Retry(w, r, err, ui.View{Title: "API tokens", Body: tokenForm()})
	}
	return a.ui.Show(w, r, ui.View{
		Title: "The token " + in.Name + " was created", Crumbs: []ui.Link{{Text: "API tokens", Path: ui.TokensPath}},
		Body: ui.Secret("API token", "gh_example_"+strings.Repeat("0123456789", 4), ui.TokensPath),
	})
}

func (a *App) matrix(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	tools := strings.Fields("whoami files_read files_write files_list files_search repo_search repo_read repo_log api_tickets_create api_tickets_list code_search code_run")
	return a.ui.Show(w, r, ui.View{Title: "Permission matrix", Lead: "What the roles of each agent allow by themselves. A person needs the same right.", Body: matrix(tools)})
}

func (a *App) parts(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return a.ui.Show(w, r, ui.View{Title: "All parts", Lead: "Everything that a screen is made of.", Body: parts(time.Now())})
}

func (a *App) empty(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return a.ui.Show(w, r, ui.View{Title: "People", Body: emptyPage()})
}

func (a *App) fail(_ http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	kind := core.Kind(r.PathValue("kind"))
	if kind == core.Internal {
		return fmt.Errorf("the connection to 192.0.2.1 broke")
	}
	return core.Errorf(kind, "this is an error of the kind %s", kind)
}

var sample = json.RawMessage(`{"path":"notes/2026/plan.md","text":"Hidden \u202e characters show themselves.","options":{"create":true,"mode":420}}`)
