// Package clients holds the screens about the programs that connect to Gatehouse: which ones there are, which agent each of them acts as, the
// requests that wait for an approval, and what people have allowed. It also draws the pages of the authorization server (oauthas.Pages), where
// a person decides whether a program may act for them.
//
// The people who read these pages decide about programs of strangers. So what a program says about itself is never mixed with what is known about
// it: the host of its description and the address that gets the answer come first, and everything from outside goes through ui.Visible.
package clients

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/ui"
)

// People is the part of admin.People that these screens need: the agents to choose from, and the name of a person.
type People interface {
	Agents(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Agent], error)
	User(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.UserDetail, error)
}

// Snapshots gives the current policy and catalogue. snapshot.Source fits.
type Snapshots interface {
	Get() (*snapshot.Snapshot, error)
}

// Options are the parts that the screens work with. Those up to Endpoint are required.
type Options struct {
	UI        *ui.UI
	Clients   admin.Clients
	People    People
	Snapshots Snapshots // for the consent page: what the agent can do at most
	Endpoint  string    // address of the MCP endpoint, for whoever sets up a program

	// Issuers are the other authorization servers whose tokens are accepted (auth.external).
	Issuers []string
	// BuiltIn says that Gatehouse signs programs in itself (oauth.enabled). Without it only those of Issuers can connect.
	BuiltIn bool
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
	if o.UI == nil || o.Clients == nil || o.People == nil || o.Snapshots == nil || o.Endpoint == "" {
		return nil, errors.New("ui/clients: a part is missing in the options")
	}
	if o.Fresh == nil {
		o.Fresh = func(h http.Handler) http.Handler { return h }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Screens{Options: o, ui: o.UI}, nil
}

// manage is what admin.Clients wants for reading.
var manage = []core.Action{core.AdminClients, core.AdminRead}

// Menu is what these screens bring to the navigation.
var Menu = []ui.Entry{
	{Area: ui.AreaAccess, Text: "Connected apps", Path: ui.ClientsPath, Icon: "client", Needs: manage},
	{Area: ui.AreaPersonal, Text: "My connected apps", Path: ui.ConsentsPath, Icon: "client"},
}

const (
	pickAgents   = "client-agents"
	pickServices = "client-services"
)

// Routes registers every address. All of them need a session.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	page := func(path string, h ui.Handler) { handle("GET "+path, s.ui.Handle(h)) }
	form := func(path string, show, send ui.Handler) {
		handle("GET "+path, s.ui.For(s.Fresh(s.ui.Handle(show)), nil, core.AdminClients))
		handle("POST "+path, s.ui.Handle(send))
	}
	ask := func(path string, find asker, needs core.Action) { // see question
		h := s.ui.For(s.ui.Handle(s.ask(find)), nil, needs)
		handle("GET "+path, h)
		handle("POST "+path, h)
	}

	page(ui.ClientsPath, s.list)
	page(ui.ClientRequestsPath, s.requests)
	form(approvePath, s.newApproval, s.approve)
	ask(dismissPath, s.askDismiss, core.AdminClients)
	for _, k := range []kind{published, given, service, foreign} {
		if k != foreign || len(s.Issuers) > 0 {
			form(newPath(k), s.newClient(k), s.create(k))
		}
	}
	page(ui.ClientsPath+"/{id}", s.show)
	form(ui.ClientsPath+"/{id}/edit", s.edit, s.update)
	ask(ui.ClientsPath+"/{id}/block", s.askBlock, core.AdminClients)
	ask(ui.ClientsPath+"/{id}/unblock", s.askUnblock, core.AdminClients)
	ask(ui.ClientsPath+"/{id}/delete", s.askDelete, core.AdminClients)
	ask(ui.ClientsPath+"/{id}/secret", s.askSecret, core.AdminClients)

	page(ui.ConsentsPath, s.myConsents)
	ask(ui.ConsentsPath+"/withdraw", s.askWithdrawMine, core.AccountManage)
	page(ui.PeoplePath+"/{id}/assistants", s.consentsOf)
	ask(ui.PeoplePath+"/{id}/assistants/withdraw", s.askWithdraw, core.AdminClients)

	handle("GET "+ui.PickPath(pickAgents), s.ui.Choices(s.findAgents(false)))
	handle("GET "+ui.PickPath(pickServices), s.ui.Choices(s.findAgents(true)))
}

const (
	approvePath = ui.ClientRequestsPath + "/approve"
	dismissPath = ui.ClientRequestsPath + "/dismiss"
)

// question is a change that is asked about before it is made. The button for it opens a dialog on the page of the thing, and the same address shows
// the question as a page of its own: after an error, after a sign-in, and to whoever has no script.
type question struct {
	ui.Confirmation
	page   string // title of that page
	crumbs []ui.Link
	do     func(ctx context.Context) (message string, err error)
	then   string // where it leads
	// answer replaces do for a change whose result can only be shown once.
	answer func(w http.ResponseWriter, r *http.Request) error
}

type asker func(r *http.Request, p *core.Principal) (*question, error)

func (s *Screens) ask(find asker) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		q, err := find(r, p)
		if err != nil {
			return err
		}
		v := ui.View{Title: q.page, Crumbs: q.crumbs, Body: ui.ConfirmPage(q.Confirmation)}
		if r.Method != http.MethodPost || ui.Again(r) {
			return s.ui.Show(w, r, v)
		}
		if q.answer != nil {
			if err = q.answer(w, r); err != nil {
				return s.ui.Retry(w, r, err, v)
			}
			return nil
		}
		message, err := q.do(r.Context())
		if err != nil {
			return s.ui.Retry(w, r, err, v)
		}
		return s.ui.Done(w, r, q.then, message)
	}
}

// values reads the hidden fields of a question: from the form, or from the address when the question is a page of its own.
func values(r *http.Request, into any) error {
	if r.Method == http.MethodPost {
		return ui.Decode(r, into)
	}
	return ui.DecodeQuery(r, into)
}

// findAgents searches the agents that a client can act as. A service works without a person, and only some agents may do that.
func (s *Screens) findAgents(headless bool) ui.Search {
	return func(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
		l := admin.Listing{Search: text, Limit: 200} // enough to find one with headless among them
		page, err := s.People.Agents(ctx, p, l)
		if core.Is(err, core.Forbidden) {
			return nil, core.Errorf(core.Forbidden, "you manage apps, but you may not see the agents. An administrator can give you a role with %s", core.AdminRead).Because(err)
		}
		if err != nil {
			return nil, err
		}
		var out []ui.Choice
		for _, a := range page.Items {
			if headless && !a.Headless {
				continue
			}
			c := ui.Choice{ID: a.ID.String(), Text: a.Name, Note: a.Slug}
			if !a.Active {
				c.Text += " (disabled)"
			}
			if s.idle(a.ID) {
				c.Note += ", has no tools"
			}
			out = append(out, c)
		}
		return out, nil
	}
}

// idle reports that no role gives an agent a tool, so that whatever acts as it can do nothing. When nobody can say, it is false.
func (s *Screens) idle(agent uuid.UUID) bool {
	snap, err := s.Snapshots.Get()
	if err != nil {
		return false
	}
	policy, ok := snap.Policy.(interface {
		Reach(kind authz.SubjectKind, id uuid.UUID, tool string, now time.Time) authz.Reach
	})
	return ok && !slices.ContainsFunc(snap.Catalog.All(), func(t *catalog.Tool) bool {
		return policy.Reach(authz.AgentSubject, agent, t.Name, s.Now()) != authz.ReachNo
	})
}

// scopeNames is a list for a cell.
func scopeNames(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = ui.ScopeOf(n).Short
	}
	return strings.Join(out, ", ")
}

// count writes a number with its word: "1 sign-in", "12 sign-ins".
func count[T ~int | ~int64](n T, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return ui.Number(n) + " " + many
}

func without(list []string, x string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == x })
}
