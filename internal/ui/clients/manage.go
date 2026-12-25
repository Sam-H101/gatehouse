package clients

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var toClients = ui.Link{Text: "Clients", Path: ui.ClientsPath}

// ---- Lists ----

// most is how many requests are counted for the number at the tab.
const most = 100

func (s *Screens) list(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.Clients.Clients(r.Context(), p, q)
	if err != nil {
		return err
	}
	tabs, err := s.tabs(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Clients", Lead: "Programs that connect to Gatehouse, and the agent that each of them acts as.",
		Actions: listActions(), Body: s.clientList(tabs, q, page, ui.Pages(r, page.Next)),
	})
}

func (s *Screens) requests(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.Clients.ClientRequests(r.Context(), p, q)
	if err != nil {
		return err
	}
	tabs, err := s.tabs(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Clients", Lead: "Programs that somebody tried to connect, and that nobody has approved yet.",
		Actions: listActions(), Body: s.requestList(tabs, q, page, ui.Pages(r, page.Next)),
	})
}

func (s *Screens) tabs(r *http.Request, p *core.Principal) ([]ui.Tab, error) {
	wait, err := s.Clients.ClientRequests(r.Context(), p, admin.Listing{Limit: most})
	if err != nil {
		return nil, err
	}
	here := r.URL.Path
	return []ui.Tab{
		{Text: "All clients", Path: ui.ClientsPath, Current: here == ui.ClientsPath},
		{Text: "Waiting for approval", Path: ui.ClientRequestsPath, Current: here == ui.ClientRequestsPath, Count: len(wait.Items), More: wait.Next != ""},
	}, nil
}

// ---- Requests ----

// searchText is as much of an id as a search takes.
func searchText(id string) string { return strings.ToValidUTF8(id[:min(len(id), 200)], "") }

// request finds what is known about somebody's try to use a client. nil: there is none, for example because somebody else was faster.
func (s *Screens) request(ctx context.Context, p *core.Principal, id string) (*admin.ClientRequest, error) {
	page, err := s.Clients.ClientRequests(ctx, p, admin.Listing{Search: searchText(id), Limit: 200})
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(page.Items, func(x admin.ClientRequest) bool { return x.ClientID == id }); i >= 0 {
		return &page.Items[i], nil
	}
	return nil, nil //nolint:nilnil // documented above
}

// known finds the client with this id, if there is one already.
func (s *Screens) known(ctx context.Context, p *core.Principal, id string) (*admin.Client, error) {
	page, err := s.Clients.Clients(ctx, p, admin.Listing{Search: searchText(id), Limit: 200})
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(page.Items, func(x admin.Client) bool { return x.ClientID == id && x.Issuer == "" }); i >= 0 {
		return &page.Items[i], nil
	}
	return nil, nil //nolint:nilnil // documented above
}

type approval struct {
	identity
	request *admin.ClientRequest // nil: nobody has tried it, or the request is gone
	form    form
}

func (s *Screens) approvalView(r *http.Request, p *core.Principal, id identity, in entry) (ui.View, error) {
	in.ClientID = id.ID
	a := approval{identity: id, form: form{
		entry: in, kind: id.kind(), action: ui.ApproveClientPath(id.ID), submit: "Approve client", cancel: ui.ClientRequestsPath,
	}}
	var err error
	if a.request, err = s.request(r.Context(), p, id.ID); err != nil {
		return ui.View{}, err
	}
	title := "Approve a client"
	if !id.approvable() {
		title = "This client cannot be approved"
	}
	return ui.View{
		Title: title, Crumbs: []ui.Link{toClients, {Text: "Waiting for approval", Path: ui.ClientRequestsPath}}, In: ui.ClientsPath, Body: approvalPage(a),
	}, nil
}

func (s *Screens) wanted(r *http.Request) (identity, error) {
	var q struct {
		ClientID string `form:"client_id,raw"`
	}
	if err := ui.DecodeQuery(r, &q); err != nil || q.ClientID == "" {
		return identity{}, core.Missing("client request")
	}
	return identify(q.ClientID), nil
}

func (s *Screens) newApproval(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := s.wanted(r)
	if err != nil {
		return err
	}
	if c, err := s.known(r.Context(), p, id.ID); err != nil {
		return err
	} else if c != nil {
		return s.ui.Done(w, r, ui.ClientPath(c.ID), "Somebody has already decided about this client.")
	}
	in := entry{Name: id.Host, Scopes: []string{core.ScopeMCP}, Stays: true}
	if id.Self != nil {
		in.Name = id.Self.Name
	}
	v, err := s.approvalView(r, p, id, in)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, v)
}

func (s *Screens) approve(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := s.wanted(r)
	if err != nil {
		return err
	}
	if !id.approvable() {
		return core.Errorf(core.Invalid, "this ID cannot be approved: make a new client, and enter its ID in the program")
	}
	in, e, err := s.read(r, p, id.kind(), nil)
	if in.ClientID != id.ID && (err == nil || core.Is(err, core.Invalid)) { // the page has shown the one in the address
		return core.Errorf(core.Invalid, "the form is about another client than the page; open the page again")
	}
	var c *admin.CreatedClient
	if err == nil {
		c, err = s.Clients.CreateClient(r.Context(), p, e)
	}
	if core.Is(err, core.Conflict) {
		if c, unknown := s.known(r.Context(), p, id.ID); unknown == nil && c != nil {
			return s.ui.Done(w, r, ui.ClientPath(c.ID), "Somebody else has just decided about this client.")
		}
	}
	if err != nil {
		v, failed := s.approvalView(r, p, id, in)
		if failed != nil {
			return failed
		}
		return s.ui.Retry(w, r, explain(err, "client_id"), v)
	}
	return s.ui.Done(w, r, ui.ClientPath(c.ID), "The client "+c.Name+" can connect now. Whoever tried it has to start again.")
}

func dismissal(id identity) ui.Confirmation {
	return ui.Confirmation{
		Action: dismissPath, Fields: []ui.Hidden{{Name: "client_id", Value: id.ID}}, Mild: true, Cancel: ui.ClientRequestsPath,
		Title: "Take " + id.name() + " off the list?", Button: "Dismiss", About: id.name(),
		Effects: []string{"The program still cannot connect.", "It comes back to this list when somebody tries it again."},
	}
}

func (s *Screens) askDismiss(r *http.Request, p *core.Principal) (*question, error) {
	var in struct {
		ClientID string `form:"client_id,raw"`
	}
	if err := values(r, &in); err != nil {
		return nil, err
	}
	if in.ClientID == "" {
		return nil, core.Missing("client request")
	}
	id := identify(in.ClientID)
	return &question{
		Confirmation: dismissal(id), page: "Dismiss a request", crumbs: []ui.Link{toClients, {Text: "Waiting for approval", Path: ui.ClientRequestsPath}},
		then: ui.ClientRequestsPath, do: func(ctx context.Context) (string, error) {
			return "The request was dismissed.", s.Clients.DismissClientRequest(ctx, p, in.ClientID)
		},
	}, nil
}

// ---- New clients ----

func (s *Screens) newView(k kind, in entry) ui.View {
	f := form{entry: in, kind: k, issuers: s.Issuers, action: newPath(k), submit: "Add client", cancel: ui.ClientsPath}
	return ui.View{
		Title: "Add a client", Lead: "Which of these fits the program?", Crumbs: []ui.Link{toClients}, In: ui.ClientsPath, Body: s.newPage(f),
	}
}

func (s *Screens) newClient(k kind) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		in := entry{Scopes: []string{core.ScopeMCP}, Stays: true}
		if k == service {
			in.Proof = basicProof
		}
		if len(s.Issuers) > 0 {
			in.Issuer = s.Issuers[0]
		}
		return s.ui.Show(w, r, s.newView(k, in))
	}
}

func (s *Screens) create(k kind) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		in, e, err := s.read(r, p, k, nil)
		if err == nil && k.here() && in.ClientID != "" { // the form has no such field
			err = ui.Faults{{Text: "Gatehouse makes the ID of this client."}}
		}
		var c *admin.CreatedClient
		if err == nil {
			c, err = s.Clients.CreateClient(r.Context(), p, e)
		}
		if err != nil {
			return s.ui.Retry(w, r, explain(err), s.newView(k, in))
		}
		if c.Secret != "" {
			return s.showSecret(w, r, c, "The client was added")
		}
		return s.ui.Done(w, r, ui.ClientPath(c.ID), "The client "+c.Name+" was added.")
	}
}

// showSecret is the answer to the form itself, because nothing keeps the secret for a page after it.
func (s *Screens) showSecret(w http.ResponseWriter, r *http.Request, c *admin.CreatedClient, title string) error {
	return s.ui.Show(w, r, ui.View{
		Title: title, Lead: "Enter these values in " + c.Name + ".", Crumbs: []ui.Link{toClients, {Text: c.Name, Path: ui.ClientPath(c.ID)}}, In: ui.ClientsPath,
		Body: secretPage(c, s.Endpoint),
	})
}

// ---- One client ----

func (s *Screens) one(r *http.Request, p *core.Principal) (*admin.Client, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return nil, core.Missing("client")
	}
	return s.Clients.Client(r.Context(), p, id)
}

func (s *Screens) show(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.one(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: c.Name, Crumbs: []ui.Link{toClients}, Actions: clientActions(c), Body: s.clientPage(c),
	})
}

func (s *Screens) editView(c *admin.Client, in entry, lost []string) ui.View {
	f := form{entry: in, kind: kindOf(c), now: c, action: ui.ClientPath(c.ID) + "/edit", submit: "Save", cancel: ui.ClientPath(c.ID), losses: lost}
	f.Ends = accepted(lost)
	if len(lost) > 0 {
		f.submit = "Save and end " + signIns(c.Live)
	}
	return ui.View{Title: "Edit " + c.Name, Crumbs: []ui.Link{toClients, {Text: c.Name, Path: ui.ClientPath(c.ID)}}, Body: editPage(f)}
}

func signIns(n int) string { return count(n, "sign-in", "sign-ins") }

func (s *Screens) edit(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.one(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, s.editView(c, entryOf(c), nil))
}

var changedMeanwhile = ui.Faults{{Text: "Somebody else has changed this client since you opened the form. What you see here is what you entered. Look at the client in another tab, and save again if yours should count."}}

func (s *Screens) update(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.one(r, p)
	if err != nil {
		return err
	}
	in, e, err := s.read(r, p, kindOf(c), c)
	if err == nil && in.Revision != c.Revision {
		in.Revision, err = c.Revision, changedMeanwhile // who saves again has read that
	}
	if err != nil {
		return s.ui.Retry(w, r, explain(err), s.editView(c, in, nil))
	}
	if lost := losses(c, &e, in.Agent.Text); c.Live > 0 && accepted(lost) != in.Ends {
		return s.ui.Show(w, r, s.editView(c, in, lost))
	}
	after, err := s.Clients.UpdateClient(r.Context(), p, c.ID, e)
	if err != nil {
		return s.ui.Retry(w, r, explain(err), s.editView(c, in, nil))
	}
	if hasSecret(e.AuthMethod) && !hasSecret(c.AuthMethod) { // until it has a secret, nobody can use it
		made, err := s.Clients.NewClientSecret(r.Context(), p, c.ID)
		if err != nil {
			why := core.Public(err)
			return s.ui.Stop(w, r, ui.ClientPath(c.ID), core.Errorf(why.Kind, "the client was changed, but it has no secret yet and cannot connect: %s", why.Message).Because(err))
		}
		return s.showSecret(w, r, made, "The client has a secret now")
	}
	return s.ui.Done(w, r, ui.ClientPath(after.ID), "The client "+after.Name+" was changed.")
}

// ---- Questions about one client ----

func blocking(c *admin.Client) ui.Confirmation {
	q := ui.Confirmation{
		Action: ui.ClientPath(c.ID) + "/block", Title: "Block " + c.Name + "?", Button: "Block client", Cancel: ui.ClientPath(c.ID), Mild: true,
		Effects: []string{"Nobody can use it until somebody unblocks it."},
	}
	q.Effects = append(ending(c), q.Effects...)
	return q
}

// ending says what happens to those who use a client now.
func ending(c *admin.Client) []string {
	switch {
	case c.Issuer != "":
		return []string{"Gatehouse does not accept its access any more, at once."}
	case c.Live == 0:
		return nil
	case c.Live == 1:
		return []string{"Its 1 sign-in ends at once."}
	}
	return []string{"Its " + signIns(c.Live) + " end at once."}
}

func unblocking(c *admin.Client) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.ClientPath(c.ID) + "/unblock", Title: "Unblock " + c.Name + "?", Button: "Unblock client", Cancel: ui.ClientPath(c.ID), Mild: true,
		Effects: []string{"People can use it again, as the agent " + c.Agent.Name + "."},
	}
}

func renewing(c *admin.Client) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.ClientPath(c.ID) + "/secret", Title: "Make a new secret for " + c.Name + "?", Button: "Make a new secret", Cancel: ui.ClientPath(c.ID),
		Effects: append([]string{"The old secret stops working at once. The program cannot connect until somebody has entered the new one."}, ending(c)...),
	}
}

func deleting(c *admin.Client) ui.Confirmation {
	q := ui.Confirmation{
		Action: ui.ClientPath(c.ID) + "/delete", Title: "Delete " + c.Name + "?", Button: "Delete client", Cancel: ui.ClientPath(c.ID), Effects: ending(c),
	}
	switch k := kindOf(c); {
	case k == published || k == itself:
		q.Effects = append(q.Effects, "What people allowed it is forgotten.", "Whoever tries it again finds that it waits for an approval. To keep it out, block it instead.")
	case k.here():
		q.Effects = append(q.Effects, "What people allowed it is forgotten.", "Its ID never comes back: a new client gets another one.")
	}
	q.Effects = append(q.Effects, "The audit log keeps its events.")
	return q
}

// about makes a question about the client of the address.
func (s *Screens) about(r *http.Request, p *core.Principal, page string, q func(*admin.Client) ui.Confirmation) (*admin.Client, *question, error) {
	c, err := s.one(r, p)
	if err != nil {
		return nil, nil, err
	}
	if r.Method == http.MethodPost {
		if err := ui.Decode(r, &struct{}{}); err != nil {
			return nil, nil, err
		}
	}
	return c, &question{
		Confirmation: q(c), page: page, crumbs: []ui.Link{toClients, {Text: c.Name, Path: ui.ClientPath(c.ID)}}, then: ui.ClientPath(c.ID),
	}, nil
}

func (s *Screens) switched(r *http.Request, p *core.Principal, page string, ask func(*admin.Client) ui.Confirmation, on bool, message string) (*question, error) {
	c, q, err := s.about(r, p, page, ask)
	if err != nil {
		return nil, err
	}
	q.do = func(ctx context.Context) (string, error) {
		e := keep(c)
		e.Approved = on
		_, err := s.Clients.UpdateClient(ctx, p, c.ID, e)
		return "The client " + c.Name + message, err
	}
	return q, nil
}

func (s *Screens) askBlock(r *http.Request, p *core.Principal) (*question, error) {
	return s.switched(r, p, "Block a client", blocking, false, " is blocked.")
}

func (s *Screens) askUnblock(r *http.Request, p *core.Principal) (*question, error) {
	return s.switched(r, p, "Unblock a client", unblocking, true, " can connect again.")
}

func (s *Screens) askDelete(r *http.Request, p *core.Principal) (*question, error) {
	c, q, err := s.about(r, p, "Delete a client", deleting)
	if err != nil {
		return nil, err
	}
	q.then = ui.ClientsPath
	q.do = func(ctx context.Context) (string, error) {
		return "The client " + c.Name + " was deleted.", s.Clients.DeleteClient(ctx, p, c.ID)
	}
	return q, nil
}

func (s *Screens) askSecret(r *http.Request, p *core.Principal) (*question, error) {
	c, q, err := s.about(r, p, "New secret", renewing)
	if err != nil {
		return nil, err
	}
	if !hasSecret(c.AuthMethod) || c.Issuer != "" {
		return nil, core.Errorf(core.Invalid, "this client does not use a secret; edit it to change how it proves who it is")
	}
	q.answer = func(w http.ResponseWriter, r *http.Request) error {
		made, err := s.Clients.NewClientSecret(r.Context(), p, c.ID)
		if err != nil {
			return err
		}
		return s.showSecret(w, r, made, "The new secret")
	}
	return q, nil
}
