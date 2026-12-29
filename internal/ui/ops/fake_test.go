package ops_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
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
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/ops"
)

func id(n int) uuid.UUID { return uuid.MustParse(fmt.Sprintf("01890000-0000-7000-8000-%012d", n)) }

var (
	alice, bob    = id(1), id(2)
	made          = id(850) // the standing permission that a decision makes
	helper, night = id(11), id(12)
	docs          = id(21)
)

// evil is a name as somebody with bad intentions would choose it: markup, and characters that turn or hide the text around them.
const evil = "<script>alert(1)</script>\u202egnp.exe\u2066 \u200bhidden"

const endpoint = "https://gatehouse.example.com/mcp"

// world is the service layer with invented content. Its rules are only as deep as the screens can tell.
type world struct {
	mu    sync.Mutex
	now   func() time.Time
	may   []core.Action
	fail  map[string]error // by the name of the method
	calls []string         // what was changed

	me        admin.Me
	tokens    []admin.Token
	consents  []admin.Consent
	sessions  []admin.Session
	agents    []admin.MyAgent
	leftOut   []admin.Ref // projects that are missing in the log
	waiting   []admin.Waiting
	standing  []admin.Standing
	tools     []admin.Tool
	events    []admin.AuditEvent
	keys      []admin.Key
	settings  []config.Setting
	dashboard admin.Dashboard
	checking  admin.Checking
	verify    func(ctx context.Context, day time.Time) (*admin.Verification, error)
	export    func(w io.Writer) error
	filter    audit.Filter // of the last look at the log
	made      admin.NewToken
	fresh     bool // the sign-in is recent
}

var everything = core.Actions[1:]

func (w *world) enter(name string, needs ...core.Action) (func(), error) {
	w.mu.Lock()
	if err := w.fail[name]; err != nil {
		w.mu.Unlock()
		return nil, err
	}
	for _, a := range needs {
		if slices.Contains(w.may, a) {
			return w.mu.Unlock, nil
		}
	}
	if len(needs) > 0 {
		w.mu.Unlock()
		return nil, core.Errorf(core.Forbidden, "you do not have the right to do this")
	}
	return w.mu.Unlock, nil
}

func (w *world) note(format string, args ...any) {
	w.calls = append(w.calls, fmt.Sprintf(format, args...))
}

// ---- admin.Account ----

func (w *world) Me(context.Context, *core.Principal) (*admin.Me, error) {
	done, err := w.enter("Me")
	if err != nil {
		return nil, err
	}
	defer done()
	me := w.me
	me.May = []string{}
	for _, a := range w.may {
		me.May = append(me.May, string(a))
	}
	return &me, nil
}

func (w *world) MySessions(context.Context, *core.Principal) ([]admin.Session, error) {
	done, err := w.enter("MySessions")
	if err != nil {
		return nil, err
	}
	defer done()
	return slices.Clone(w.sessions), nil
}

func (w *world) EndMySession(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	done, err := w.enter("EndMySession")
	if err != nil {
		return err
	}
	defer done()
	n := len(w.sessions)
	if w.sessions = slices.DeleteFunc(w.sessions, func(x admin.Session) bool { return x.ID == id }); len(w.sessions) == n {
		return core.Missing("session")
	}
	w.note("end %s", id)
	return nil
}

func (w *world) EndMyOtherSessions(context.Context, *core.Principal) (int, error) {
	done, err := w.enter("EndMyOtherSessions")
	if err != nil {
		return 0, err
	}
	defer done()
	n := len(w.sessions)
	w.sessions = slices.DeleteFunc(w.sessions, func(x admin.Session) bool { return !x.Current })
	return n - len(w.sessions), nil
}

func (w *world) MyTokens(_ context.Context, _ *core.Principal, f admin.TokenFilter) (out admin.Page[admin.Token], err error) {
	done, err := w.enter("MyTokens")
	if err != nil {
		return out, err
	}
	defer done()
	limit := f.Limit
	if limit == 0 {
		limit = 50
	}
	for _, t := range w.tokens {
		if !f.Dead && (!t.RevokedAt.IsZero() || !t.ExpiresAt.After(w.now())) || f.After != "" && t.ID.String() <= f.After {
			continue
		}
		if len(out.Items) == limit {
			out.Next = out.Items[limit-1].ID.String()
			break
		}
		out.Items = append(out.Items, t)
	}
	return out, nil
}

func (w *world) AgentsForMe(context.Context, *core.Principal) ([]admin.MyAgent, error) {
	done, err := w.enter("AgentsForMe")
	if err != nil {
		return nil, err
	}
	defer done()
	return slices.Clone(w.agents), nil
}

const tokenText = "ght_ExampleExampleExampleExampleExampleExample0_00000000" //nolint:gosec // G101: it opens nothing

func (w *world) CreateMyToken(_ context.Context, _ *core.Principal, n admin.NewToken) (*admin.CreatedToken, error) {
	done, err := w.enter("CreateMyToken")
	if err != nil {
		return nil, err
	}
	defer done()
	if !w.fresh {
		return nil, core.Errorf(core.NeedsSignIn, "sign in again to make this change")
	}
	if len(n.Scopes) == 0 {
		return nil, &core.Error{Kind: core.Invalid, Field: "scopes", Message: "choose at least one scope"}
	}
	if n.Life > 90*24*time.Hour {
		return nil, &core.Error{Kind: core.Invalid, Field: "life", Message: "a token can live for 2160h at most"}
	}
	w.made = n
	t := admin.Token{ID: id(900 + len(w.tokens)), Name: n.Name, Hint: "0000", Scopes: n.Scopes, Networks: n.Networks, CreatedAt: w.now(), ExpiresAt: n.Expires}
	if n.Life > 0 {
		t.ExpiresAt = w.now().Add(n.Life)
	}
	for _, a := range w.agents {
		if a.ID == n.Agent {
			t.Agent, t.Tools = a.Ref, new(a.Tools)
		}
	}
	if t.Agent.Name == "" {
		return nil, &core.Error{Kind: core.Invalid, Field: "agent", Message: "there is no such agent"}
	}
	w.tokens = append(w.tokens, t)
	return &admin.CreatedToken{Token: t, Text: tokenText}, nil
}

func (w *world) RevokeMyToken(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	done, err := w.enter("RevokeMyToken")
	if err != nil {
		return err
	}
	defer done()
	for i := range w.tokens {
		if w.tokens[i].ID == id {
			w.tokens[i].RevokedAt = w.now()
			w.note("revoke %s", id)
			return nil
		}
	}
	return core.Missing("token")
}

func (w *world) MyConsents(context.Context, *core.Principal) ([]admin.Consent, error) {
	done, err := w.enter("MyConsents")
	if err != nil {
		return nil, err
	}
	defer done()
	return w.consents, nil
}

// ---- admin.Decisions ----

func (w *world) Queue(_ context.Context, p *core.Principal, f approvals.Filter) (out admin.Page[admin.Waiting], err error) {
	done, err := w.enter("Queue")
	if err != nil {
		return out, err
	}
	defer done()
	for _, x := range w.waiting {
		asked := x.User == p.UserID && x.Mode == core.ConfirmApproval
		decides := x.User == p.UserID && x.Mode == core.ConfirmUser || x.User != p.UserID && slices.Contains(w.may, core.AdminApprovals)
		listed := asked && f.Which != approvals.ToDecide || decides && f.Which != approvals.Asked
		if !listed || f.Waiting && x.Status != approvals.Pending || f.Before != (uuid.UUID{}) && x.ID.String() >= f.Before.String() {
			continue
		}
		if len(out.Items) == f.Limit {
			out.Next = out.Items[f.Limit-1].ID.String()
			break
		}
		x.Args = nil
		out.Items = append(out.Items, x)
	}
	return out, nil
}

func (w *world) one(p *core.Principal, id uuid.UUID) (*admin.Waiting, error) {
	for i := range w.waiting {
		if x := &w.waiting[i]; x.ID == id && (x.User == p.UserID || x.Mode == core.ConfirmApproval && slices.Contains(w.may, core.AdminApprovals)) {
			return x, nil
		}
	}
	return nil, core.Missing("call")
}

func (w *world) Waiting(_ context.Context, p *core.Principal, id uuid.UUID) (*admin.Waiting, error) {
	done, err := w.enter("Waiting")
	if err != nil {
		return nil, err
	}
	defer done()
	x, err := w.one(p, id)
	if err != nil {
		return nil, err
	}
	c := *x
	return &c, nil
}

func (w *world) Standing(context.Context, *core.Principal) ([]admin.Standing, error) {
	done, err := w.enter("Standing")
	if err != nil {
		return nil, err
	}
	defer done()
	return slices.Clone(w.standing), nil
}

func (w *world) EndStanding(_ context.Context, _ *core.Principal, id uuid.UUID) error {
	done, err := w.enter("EndStanding")
	if err != nil {
		return err
	}
	defer done()
	for i, x := range w.standing {
		if x.ID == id {
			w.standing = slices.Delete(w.standing, i, i+1)
			w.note("ask again %s", id)
			return nil
		}
	}
	return core.Missing("standing permission")
}

func (w *world) Decide(_ context.Context, p *core.Principal, id uuid.UUID, d approvals.Decision) (*admin.Waiting, error) {
	done, err := w.enter("Decide")
	if err != nil {
		return nil, err
	}
	defer done()
	x, err := w.one(p, id)
	if err != nil {
		return nil, err
	}
	if x.Status != approvals.Pending {
		return nil, core.Errorf(core.Conflict, "this call no longer waits for a decision")
	}
	if len(d.Comment) > 2000 {
		return nil, &core.Error{Kind: core.Invalid, Field: "comment", Message: "a comment can have 2,000 characters at most"}
	}
	note := ""
	if d.For != 0 {
		if x.Offer == nil || !d.Approve || !slices.Contains(x.Offer.Choices, d.For) {
			return nil, &core.Error{Kind: core.Invalid, Field: "for", Message: "the time is longer than the roles allow, which is 30 days at most"}
		}
		until := w.now().Add(d.For)
		x.Made = &admin.Standing{
			ID: made, Agent: admin.Ref{ID: x.Agent, Slug: "helper", Name: x.AgentName}, Tool: x.Tool, Object: x.Offer.Object, CreatedAt: w.now(), ExpiresAt: until, State: admin.StandingActive, Until: until,
		}
		w.standing = append([]admin.Standing{*x.Made}, w.standing...)
		note = fmt.Sprintf(" and then for %s", d.For)
	}
	x.Offer = nil
	x.Status, x.DecidedAt, x.DecidedBy, x.Comment = approvals.Denied, w.now(), p.UserID, d.Comment
	if d.Approve {
		x.Status = approvals.Approved
	}
	w.note("decide %s %v %q%s", id, d.Approve, d.Comment, note)
	c := *x
	return &c, nil
}

// ---- admin.System ----

func (w *world) Dashboard(context.Context, *core.Principal) (*admin.Dashboard, error) {
	done, err := w.enter("Dashboard", core.AdminRead)
	if err != nil {
		return nil, err
	}
	defer done()
	d := w.dashboard
	return &d, nil
}

func (w *world) Settings(context.Context, *core.Principal) ([]config.Setting, error) {
	done, err := w.enter("Settings", core.AdminRead)
	if err != nil {
		return nil, err
	}
	defer done()
	return w.settings, nil
}

func (w *world) Keys(context.Context, *core.Principal) ([]admin.Key, error) {
	done, err := w.enter("Keys", core.AdminRead, core.AdminMaintenance)
	if err != nil {
		return nil, err
	}
	defer done()
	return slices.Clone(w.keys), nil
}

func (w *world) RotateKey(_ context.Context, _ *core.Principal, purpose string, immediately bool) error {
	done, err := w.enter("RotateKey", core.AdminMaintenance)
	if err != nil {
		return err
	}
	defer done()
	if !w.fresh {
		return core.Errorf(core.NeedsSignIn, "sign in again to make this change")
	}
	w.note("rotate %s %v", purpose, immediately)
	return nil
}

func (w *world) VerifyAudit(ctx context.Context, _ *core.Principal, day time.Time) (*admin.Verification, error) {
	done, err := w.enter("VerifyAudit", core.AdminMaintenance)
	if err != nil {
		return nil, err
	}
	run := w.verify
	w.checking.Running, w.checking.Day, w.checking.StartedAt = true, day, w.now()
	done()
	var v *admin.Verification
	defer w.set(func() {
		if w.checking.Running = false; v != nil {
			w.checking.Last = v
		}
	})
	v, err = run(ctx, day)
	return v, err
}

func (w *world) Checking(context.Context, *core.Principal) (*admin.Checking, error) {
	done, err := w.enter("Checking", core.AdminMaintenance)
	if err != nil {
		return nil, err
	}
	defer done()
	c := w.checking
	return &c, nil
}

func (w *world) Tools(_ context.Context, _ *core.Principal, l admin.Listing) (out admin.Page[admin.Tool], err error) {
	done, err := w.enter("Tools")
	if err != nil {
		return out, err
	}
	defer done()
	for _, t := range w.tools {
		if t.Name <= l.After || !strings.Contains(strings.ToLower(t.Name+t.Title), strings.ToLower(l.Search)) {
			continue
		}
		if len(out.Items) == 50 {
			out.Next = out.Items[49].Name
			break
		}
		out.Items = append(out.Items, t)
	}
	return out, nil
}

func (w *world) Tool(_ context.Context, _ *core.Principal, name string) (*admin.Tool, error) {
	done, err := w.enter("Tool")
	if err != nil {
		return nil, err
	}
	defer done()
	for _, t := range w.tools {
		if t.Name == name {
			return &t, nil
		}
	}
	return nil, core.Missing("tool")
}

// ---- admin.AuditLog ----

func fits(e *admin.AuditEvent, f *audit.Filter) bool {
	return (f.From.IsZero() || !e.LoggedAt.Before(f.From)) && (f.To.IsZero() || e.LoggedAt.Before(f.To)) && (f.User == uuid.UUID{} || e.User == f.User) &&
		(f.Agent == uuid.UUID{} || e.Agent == f.Agent) && (f.Project == uuid.UUID{} || e.Project == f.Project) && (f.Request == uuid.UUID{} || e.RequestID == f.Request) &&
		(f.Tool == "" || e.Tool == f.Tool) && (f.Action == "" || e.Action == f.Action) && (f.Status == "" || e.Status == f.Status) &&
		(!f.Once || e.Status != audit.Started || e.Open)
}

func (w *world) Events(_ context.Context, _ *core.Principal, f audit.Filter, l admin.Listing) (out admin.Page[admin.AuditEvent], err error) {
	done, err := w.enter("Events", core.AuditRead)
	if err != nil {
		return out, err
	}
	defer done()
	if l.Search != "" {
		return out, core.Errorf(core.Invalid, "the audit log has filters and no search")
	}
	w.filter = f
	for i := len(w.events) - 1; i >= 0; i-- { // the newest first
		if e := w.events[i]; fits(&e, &f) && (l.After == "" || e.ID.String() < l.After) {
			if len(out.Items) == 50 {
				out.Next = out.Items[49].ID.String()
				break
			}
			out.Items = append(out.Items, e)
		}
	}
	return out, nil
}

func (w *world) LeftOut(context.Context, *core.Principal) ([]admin.Ref, error) {
	done, err := w.enter("LeftOut", core.AuditRead)
	if err != nil {
		return nil, err
	}
	defer done()
	return slices.Clone(w.leftOut), nil
}

func (w *world) Follow(_ context.Context, _ *core.Principal, f audit.Filter, l admin.Listing) (out admin.Page[admin.AuditEvent], err error) {
	done, err := w.enter("Follow", core.AuditRead)
	if err != nil {
		return out, err
	}
	defer done()
	w.filter = f
	from := max(0, len(w.events)-20)
	if l.After != "" {
		if _, err := fmt.Sscanf(l.After, "at-%d", &from); err != nil {
			return out, core.Errorf(core.Invalid, "begin again")
		}
	}
	to := min(len(w.events), from+l.Limit)
	for i := to - 1; i >= from; i-- {
		if e := w.events[i]; fits(&e, &f) {
			out.Items = append(out.Items, e)
		}
	}
	out.Next = fmt.Sprintf("at-%d", to)
	return out, nil
}

func (w *world) Event(_ context.Context, _ *core.Principal, id uuid.UUID) (*admin.AuditEvent, error) {
	done, err := w.enter("Event", core.AuditRead)
	if err != nil {
		return nil, err
	}
	defer done()
	for _, e := range w.events {
		if e.ID == id {
			return &e, nil
		}
	}
	return nil, core.Missing("event")
}

func (w *world) Export(_ context.Context, _ *core.Principal, f audit.Filter, to io.Writer) error {
	done, err := w.enter("Export", core.AuditRead)
	if err != nil {
		return err
	}
	w.filter = f
	run := w.export
	done()
	return run(to)
}

func (w *world) Values(context.Context, *core.Principal) (actions, tools []string, err error) {
	done, err := w.enter("Values", core.AuditRead)
	if err != nil {
		return nil, nil, err
	}
	defer done()
	seen := map[string]bool{}
	for _, e := range w.events {
		if !seen[e.Action] {
			actions = append(actions, e.Action)
		}
		if e.Tool != "" && !seen["tool "+e.Tool] {
			tools = append(tools, e.Tool)
		}
		seen[e.Action], seen["tool "+e.Tool] = true, true
	}
	return actions, tools, nil
}

// ---- People ----

func (w *world) Users(_ context.Context, _ *core.Principal, l admin.Listing) (out admin.Page[admin.User], err error) {
	done, err := w.enter("Users", core.AdminRead)
	if err != nil {
		return out, err
	}
	defer done()
	for _, u := range []admin.User{{ID: alice, Name: "Alice Example", Email: "alice@example.com"}, {ID: bob, Name: "Bob Example", Email: "bob@example.com"}} {
		if strings.Contains(strings.ToLower(u.Name+u.Email), strings.ToLower(l.Search)) {
			out.Items = append(out.Items, u)
		}
	}
	return out, nil
}

func (w *world) Agents(_ context.Context, _ *core.Principal, l admin.Listing) (out admin.Page[admin.Agent], err error) {
	if strings.Contains("helper", l.Search) {
		out.Items = append(out.Items, admin.Agent{ID: helper, Name: "Helper", Slug: "helper"})
	}
	return out, nil
}

func (w *world) Projects(context.Context, *core.Principal, admin.Listing) (out admin.Page[admin.Project], err error) {
	return out, nil
}

// ---- What the screens stand in ----

func (*world) Choices(back string) []authn.Choice {
	return []authn.Choice{{Name: "Example", URL: "/auth/login?return=" + url.QueryEscape(authn.LocalPath(back)), Ready: true}}
}
func (*world) SignOutTarget(context.Context) *url.URL { return nil }

const cookie = "the-secret-session-of-alice"

func session(user uuid.UUID, name string) *core.Principal {
	return &core.Principal{UserID: user, UserName: name, Credential: core.Session, CredentialID: id(31), SignedInAt: time.Now()}
}

// app is the web interface with these screens and the world behind them. Everybody who asks with a cookie is Alice.
type app struct {
	http.Handler
	*world
	pages    *ui.UI
	screens  *ops.Screens
	patterns []string
}

func newApp(t testing.TB, w *world, change ...func(*ops.Options)) *app {
	t.Helper()
	a := &app{world: w}
	picks := ui.Entry{Area: ui.AreaAccess, Text: "People", Path: ui.PeoplePath, Icon: "person", Needs: ui.SeeAccess}
	pages, err := ui.New(ui.Options{
		SignIn: w, Account: w, Menu: append([]ui.Entry{picks}, ops.Menu...), Now: w.now,
		Start: func(rw http.ResponseWriter, r *http.Request, p *core.Principal) error {
			return a.screens.Start(rw, r, p)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	o := ops.Options{UI: pages, Audit: w, Decisions: w, System: w, Account: w, Endpoint: endpoint, TokenMax: 365 * 24 * time.Hour, Consents: w, People: w, OAuth: true, Now: w.now}
	for _, f := range change {
		f(&o)
	}
	if a.screens, err = ops.New(o); err != nil {
		t.Fatal(err)
	}
	a.pages = pages
	a.mount()
	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	var running sync.WaitGroup
	running.Go(func() { a.screens.Run(ctx) })
	t.Cleanup(running.Wait)
	t.Cleanup(stop)
	return a
}

// mount puts the screens and what they need of the rest of the program behind addresses.
func (a *app) mount() {
	w := a.world
	a.patterns = nil
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.pages.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(rw http.ResponseWriter, r *http.Request) {
		http.SetCookie(rw, &http.Cookie{Name: authn.SessionCookie, Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		w.mu.Lock()
		w.fresh = true
		w.mu.Unlock()
		http.Redirect(rw, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther)
	})
	mux.Handle("GET "+ui.PickPath("people"), a.pages.Choices(ops.FindUsers(w)))
	mux.Handle("GET "+ui.PickPath("agents"), a.pages.Choices(ops.FindAgents(w)))
	mux.Handle("GET "+ui.PickPath("projects"), a.pages.Choices(ops.FindProjects(w)))
	mux.HandleFunc("/", ui.NotFound)
	a.screens.Routes(func(pattern string, h http.Handler) {
		a.patterns = append(a.patterns, pattern)
		mux.Handle(pattern, h)
	})
	a.Handler = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(httpx.Routes(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if authn.SessionToken(r) == cookie {
			r = r.WithContext(core.WithPrincipal(r.Context(), session(alice, "Alice Example")))
		}
		mux.ServeHTTP(rw, r)
	}))))
}

// set changes the world while it is in use.
func (w *world) set(f func()) { w.mu.Lock(); defer w.mu.Unlock(); f() }

func (w *world) changed() []string { w.mu.Lock(); defer w.mu.Unlock(); return slices.Clone(w.calls) }

// newWorld is an installation that is in use. now is the time of all of it.
func newWorld(now time.Time) *world {
	day := 24 * time.Hour
	w := &world{now: func() time.Time { return now }, may: everything, fail: map[string]error{}, fresh: true}
	role := func(n int, name string, kind authz.SubjectKind, through string, project *admin.Ref, until time.Time) admin.Binding {
		return admin.Binding{ID: id(700 + n), Role: admin.Ref{ID: id(600 + n), Name: name}, Kind: kind, Subject: admin.Ref{ID: id(650 + n), Name: through}, Project: project, CreatedAt: now.Add(-40 * day), ExpiresAt: until}
	}
	handbook := &admin.Ref{ID: docs, Slug: "handbook", Name: "Handbook"}
	w.me = admin.Me{
		User:   admin.User{ID: alice, Name: "Alice Example", Email: "alice@example.com", Active: true, CreatedAt: now.Add(-200 * day), LastSignIn: now.Add(-time.Hour)},
		Groups: []admin.Ref{{ID: id(41), Name: "engineering"}, {ID: id(42), Name: "gatehouse-admins"}},
		Bindings: []admin.Binding{
			role(1, "administrator", authz.GroupSubject, "gatehouse-admins", nil, time.Time{}), role(2, "Handbook editor", authz.UserSubject, "Alice Example", handbook, now.Add(20*day)),
		},
	}
	for i, x := range []struct {
		name, title, text, family string
		read, destroy, open       bool
		scopes                    []string
		in, out                   string
	}{
		{"api_tickets_create", "Create a ticket", "Creates a ticket in the support system. The ticket belongs to the person who asked.", "api", false, false, true, []string{core.ScopeAPICall}, ticketSchema, `{"type":"object","required":["id"],"properties":{"id":{"type":"string","description":"The number of the ticket."}}}`},
		{"api_tickets_list", "List tickets", "Lists the tickets of a customer.", "api", true, false, true, []string{core.ScopeAPICall}, `{"type":"object","properties":{}}`, ""},
		{"code_search", "Search stored code", "Searches the names and the text of stored code.", "code", true, false, false, []string{core.ScopeCodeRead}, `{"type":"object","properties":{"query":{"type":"string"}}}`, ""},
		{"files_delete", "Delete a file", "Deletes one file from a workspace. The file is kept in the history for 30 days.", "files", false, true, false, []string{core.ScopeFilesWrite}, filesSchema, ""},
		{"files_read", "Read a file", "Reads a text file from a workspace. Large files come in parts.", "files", true, false, false, []string{core.ScopeFilesRead}, filesSchema, `{"type":"object","required":["text"],"properties":{"text":{"type":"string"}}}`},
		{"files_write", "Write a file", "Creates or replaces a text file in a workspace.", "files", false, true, false, []string{core.ScopeFilesWrite}, filesSchema, ""},
		{"repo_log", "History of a file", "Lists the last changes of a file in a repository.", "repo", true, false, false, []string{core.ScopeRepoRead}, `{"type":"object"}`, ""},
		{"repo_search", "Search a repository", "Finds text in the files of a repository. It takes a regular expression, and answers with the lines and their places, at most a hundred of them, so that the answer stays readable.", "repo", true, false, false, []string{core.ScopeRepoRead}, `{"type":"object"}`, ""},
		{"run_report", "", "Runs the monthly report.", "stored", false, false, false, []string{core.ScopeCodeRun}, `{"type":"object"}`, ""},
		{"whoami", "Who am I", "Says for whom Gatehouse takes the caller.", "system", true, false, false, nil, `{"type":"object","additionalProperties":false}`, `{"type":"object","properties":{"user":{"type":"string"}}}`},
	} {
		t := admin.Tool{Name: x.name, Title: x.title, Description: x.text, Family: x.family, ReadOnly: x.read, Destructive: x.destroy, OpenWorld: x.open, Scopes: x.scopes, Input: json.RawMessage(x.in)}
		if x.out != "" {
			t.Output = json.RawMessage(x.out)
		}
		if i == 8 {
			t.Project = handbook
		}
		w.tools = append(w.tools, t)
		w.me.Tools = append(w.me.Tools, x.name)
	}
	w.agents = []admin.MyAgent{{Ref: admin.Ref{ID: helper, Slug: "helper", Name: "Helper"}, Tools: 9}, {Ref: admin.Ref{ID: night, Slug: "night-build", Name: "Night build"}}}
	w.tokens = []admin.Token{
		{ID: id(51), Name: "Laptop", Hint: "a7Qx", Agent: w.agents[0].Ref, Tools: new(7), Scopes: []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeRepoRead}, CreatedAt: now.Add(-30 * day), ExpiresAt: now.Add(60 * day), UsedAt: now.Add(-4 * time.Minute), UsedFrom: netip.MustParseAddr("192.0.2.17")},
		{ID: id(52), Name: "Build server of the documentation team with a long name", Hint: "9fKe", Agent: w.agents[1].Ref, Tools: new(0), Scopes: []string{core.ScopeMCP}, Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:12::/48")}, CreatedAt: now.Add(-80 * day), ExpiresAt: now.Add(5 * day)},
		{ID: id(53), Name: "First try", Hint: "Zz01", Agent: w.agents[0].Ref, Scopes: []string{core.ScopeMCP}, CreatedAt: now.Add(-90 * day), ExpiresAt: now.Add(10 * day), RevokedAt: now.Add(-89 * day)},
	}
	w.sessions = []admin.Session{
		{ID: id(32), Issuer: "https://login.example.com", CreatedAt: now.Add(-20 * time.Hour), SeenAt: now.Add(-3 * time.Hour), ExpiresAt: now.Add(4 * time.Hour), SourceIP: netip.MustParseAddr("2001:db8::7:42"), UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"},
		{ID: id(31), Current: true, Issuer: "https://login.example.com", CreatedAt: now.Add(-time.Hour), SeenAt: now, ExpiresAt: now.Add(23 * time.Hour), SourceIP: netip.MustParseAddr("192.0.2.17"), UserAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:149.0) Gecko/20100101 Firefox/149.0"},
	}
	call := func(n int, mode core.ConfirmMode, status approvals.Status, user uuid.UUID, name, tool, args string, ago time.Duration) {
		x := admin.Waiting{UserName: name, AgentName: "Helper", Record: approvals.Record{
			ID: id(100 + n), Mode: mode, Status: status, User: user, Agent: helper, Tool: tool, Args: json.RawMessage(args), CreatedAt: now.Add(-ago), ExpiresAt: now.Add(15*time.Minute - ago),
		}}
		if status != approvals.Pending {
			x.DecidedAt, x.DecidedBy, x.DeciderName = now.Add(-ago/2), alice, "Alice Example"
		}
		if user == (uuid.UUID{}) {
			x.AgentName, x.Agent, x.Project, x.ProjectName = "Night build", night, docs, "Handbook"
		} else if n != 6 { // that one came with an API token
			x.Client, x.ClientName = "https://app.example.com/client.json", "Desk Assistant"
		}
		w.waiting = append(w.waiting, x)
	}
	call(9, core.ConfirmUser, approvals.Pending, alice, "Alice Example", "files_delete", `{"workspace":"handbook","path":"drafts/old plan.md"}`, 2*time.Minute)
	call(8, core.ConfirmApproval, approvals.Pending, bob, "Bob Example", "api_tickets_create", `{"title":"Printer in room 4","text":"It prints \u202e42\u202c pages of nothing.","labels":["hardware","office"],"urgent":true}`, 6*time.Minute)
	call(7, core.ConfirmApproval, approvals.Pending, uuid.UUID{}, "", "files_write", `{"path":"report.md","text":"# Report"}`, 9*time.Minute)
	call(6, core.ConfirmApproval, approvals.Pending, alice, "Alice Example", "files_write", `{"path":"a.md"}`, 9*time.Minute)
	call(5, core.ConfirmUser, approvals.Used, alice, "Alice Example", "files_write", `{"path":"notes/plan.md","text":"New"}`, 3*time.Hour)
	call(4, core.ConfirmApproval, approvals.Denied, bob, "Bob Example", "files_delete", `{"path":"handbook.md"}`, 26*time.Hour)
	call(3, core.ConfirmUser, approvals.Expired, alice, "Alice Example", "files_write", `{"path":"b.md"}`, 50*time.Hour)

	helpful := w.agents[0].Ref
	w.standing = []admin.Standing{
		{ID: id(804), Agent: helpful, Tool: "files_write", Object: "workspace/handbook", CreatedAt: now.Add(-day), ExpiresAt: now.Add(6 * day), Uses: 1204, LastUsedAt: now.Add(-4 * time.Minute), State: admin.StandingActive, Until: now.Add(6 * day)},
		{ID: id(803), Agent: helpful, Tool: "api_tickets_create", CreatedAt: now.Add(-9 * day), ExpiresAt: now.Add(81 * day), Uses: 1, LastUsedAt: now.Add(-8 * day), State: admin.StandingActive, Until: now.Add(21 * day)},
		{ID: id(802), Agent: helpful, Project: handbook, Tool: "run_report", CreatedAt: now.Add(-40 * day), ExpiresAt: now.Add(50 * day), State: admin.StandingRoles},
		{ID: id(801), Agent: admin.Ref{ID: id(19)}, Tool: "repo_gone", Object: "repo/website", CreatedAt: now.Add(-60 * day), ExpiresAt: now.Add(300 * day), Uses: 12, LastUsedAt: now.Add(-50 * day), State: admin.StandingTool},
	}

	w.events = someEvents(now, 130)
	w.dashboard = admin.Dashboard{Waiting: 2, Requests: 1, AsOf: now}
	first := now.Truncate(time.Hour).Add(-23 * time.Hour)
	for i := range 24 {
		n := int64(300 + 290*((i*5)%11)/10)
		if i < 5 {
			n = int64(i * 9)
		}
		h := admin.Hour{Start: first.Add(time.Duration(i) * time.Hour), Calls: n + n/14, Denied: n/14 - n/40, Refused: n / 40}
		if i%6 == 5 {
			h.Failed = int64(1 + i)
			h.Calls += h.Failed
		}
		w.dashboard.Hours = append(w.dashboard.Hours, h)
	}
	for i, t := range []string{"files_read", "repo_search", "files_write", "api_tickets_list", "code_search", "whoami"} {
		w.dashboard.Tools = append(w.dashboard.Tools, admin.ToolUse{Tool: t, Calls: int64(3900 / (i*i + 1)), Failed: int64(i * 7 % 5), P95: time.Duration(38+i*i*170) * time.Millisecond})
	}
	for i := len(w.events) - 1; i >= 0 && len(w.dashboard.Denials) < 6; i-- {
		if e := w.events[i]; e.Decision == audit.Deny && e.Tool != "" {
			w.dashboard.Denials = append(w.dashboard.Denials, e)
		}
	}
	w.dashboard.Replicas = []admin.Replica{
		{Name: "gateway-7c9f-x2k4p", Version: "0.1.0", StartedAt: now.Add(-9 * day), SeenAt: now.Add(-4 * time.Second)},
		{Name: "gateway-7c9f-qq81m", Version: "0.1.0", StartedAt: now.Add(-9 * day), SeenAt: now.Add(-6 * time.Minute)},
	}
	w.dashboard.Notices = []admin.Notice{{Level: "warning", Code: "replica_silent", Text: "Replicas have stopped without saying so, or cannot reach the database: gateway-7c9f-qq81m."}}

	w.keys = []admin.Key{
		{ID: "oa-2026-06", Purpose: "oauth_signing", Status: "retired", Algorithm: "ES256", CreatedAt: now.Add(-200 * day), ChangedAt: now.Add(-108 * day)},
		{ID: "oa-2026-09", Purpose: "oauth_signing", Status: "retiring", Algorithm: "ES256", CreatedAt: now.Add(-110 * day), ChangedAt: now.Add(-20 * time.Minute)},
		{ID: "oa-2026-12", Purpose: "oauth_signing", Status: "active", Algorithm: "ES256", CreatedAt: now.Add(-30 * time.Minute), ChangedAt: now.Add(-20 * time.Minute)},
		{ID: "oh-2026-09", Purpose: "oauth_hmac", Status: "active", Algorithm: "HS256", CreatedAt: now.Add(-110 * day), ChangedAt: now.Add(-110 * day)},
		{ID: "au-2026-06", Purpose: "audit_signing", Status: "active", Algorithm: "Ed25519", CreatedAt: now.Add(-200 * day), ChangedAt: now.Add(-200 * day)},
		{ID: "ma-2026-06", Purpose: "manifest_signing", Status: "active", Algorithm: "Ed25519", CreatedAt: now.Add(-200 * day), ChangedAt: now.Add(-200 * day), Public: "ma-2026-06:iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="},
		{ID: "st-2026-12", Purpose: "state_seal", Status: "active", Algorithm: "AES-256-GCM", CreatedAt: now.Add(-20 * day), ChangedAt: now.Add(-20 * day)},
	}
	c := config.Default()
	c.PublicURL, c.Database.MaxConns = "https://gatehouse.example.com", 40
	c.HTTP.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	c.Auth.Issuers = []config.Issuer{{Name: "Example login", URL: "https://login.example.com", ClientID: "gatehouse"}}
	w.settings = c.Settings()
	w.checking.Last = &admin.Verification{Day: now.Truncate(day).Add(-2 * day), Events: 182_344, Findings: []string{}, FinishedAt: now.Add(-20 * time.Hour)}
	w.verify = func(context.Context, time.Time) (*admin.Verification, error) {
		return nil, errors.New("no check was arranged")
	}
	w.export = func(to io.Writer) error {
		_, err := io.WriteString(to, `{"type":"end","events":0,"complete":true}`+"\n")
		return err
	}
	return w
}

const ticketSchema = `{"type":"object","additionalProperties":false,"required":["title","text"],"properties":{
	"title":{"type":"string","minLength":1,"maxLength":200,"description":"One line that says what is wrong."},
	"text":{"type":"string","description":"Everything that somebody needs to know."},
	"labels":{"type":"array","items":{"type":"string","enum":["hardware","software","office"]},"maxItems":5,"uniqueItems":true},
	"urgent":{"type":"boolean","default":false,"description":"Wakes somebody up."},
	"contact":{"type":"object","required":["email"],"properties":{"email":{"type":"string","format":"email"},"phone":{"type":["string","null"]}}}}}`

const filesSchema = `{"type":"object","required":["workspace","path"],"properties":{"workspace":{"type":"string","description":"The short name of the workspace."},"path":{"type":"string","description":"The path below its root, with / between the parts.","maxLength":1024}}}`

// someEvents are n events, the oldest first, as a busy hour has them.
func someEvents(now time.Time, n int) []admin.AuditEvent {
	var out []admin.AuditEvent
	for i := range n {
		at := now.Add(-time.Duration(n-i) * 27 * time.Second)
		e := admin.AuditEvent{UserName: "Alice Example", AgentName: "Helper", Entry: audit.Entry{ID: id(10_000 + i), LoggedAt: at, Chain: 7, Seq: int64(i + 1), Event: audit.Event{
			OccurredAt: at, RequestID: id(20_000 + i), User: alice, Agent: helper, Token: id(51), SourceIP: netip.MustParseAddr("192.0.2.17"), Action: "tool:call", Tool: "files_read",
			Resource: "tool/files_read", Decision: audit.Allow, Reason: "allowed", PolicyVersion: 412, Status: audit.OK, BytesIn: 212, BytesOut: 5321, Duration: time.Duration(12+i*7%400) * time.Millisecond,
			Detail: json.RawMessage(`{"args":{"workspace":"handbook","path":"plan.md"},"args_sha256":"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef","tool_version":3,"via":"mcp"}`),
		}}}
		e.Hash[0], e.Hash[31], e.TraceID[3] = byte(i), 0xff, 9
		switch i % 13 {
		case 2:
			e.User, e.UserName = bob, "Bob Example"
			e.Tool, e.Resource, e.Decision, e.Status, e.Reason = "files_delete", "tool/files_delete", audit.Deny, audit.Refused, string(authz.NoUserGrant)
		case 5:
			e.Status, e.Reason, e.Tool, e.Duration = audit.Failed, "timeout", "api_tickets_list", 30*time.Second
		case 7:
			e.Agent, e.AgentName, e.Tool, e.Action, e.Resource, e.Duration = uuid.UUID{}, "", "", "policy.role.update", "roles/"+id(601).String(), 0
			e.Detail = json.RawMessage(`{"asked":{"name":"Handbook editor"},"needed":["admin:access"]}`)
		case 9:
			e.User, e.UserName, e.Agent, e.AgentName = uuid.UUID{}, "", night, "Night build"
			e.Tool, e.Decision, e.Status, e.Reason = "run_report", audit.Deny, audit.Refused, string(authz.AgentCondition)
		case 11:
			e.User, e.UserName, e.Agent, e.AgentName, e.Tool, e.Action, e.Resource, e.Token = uuid.UUID{}, "", uuid.UUID{}, "", "", "oauth.client.blocked", "clients/https://app.example.net/client.json", uuid.UUID{}
			e.Decision, e.Status, e.Reason, e.Detail = audit.Deny, audit.Refused, "not_approved", nil
		}
		out = append(out, e)
	}
	return out
}
