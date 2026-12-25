package clients

import (
	"context"
	"net/http"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// allowed is what one person lets programs do, as the page shows it.
type allowed struct {
	list     []admin.Consent
	path     string // of the page
	own      bool   // the person looks at it themselves
	person   string // otherwise, who it is about
	endpoint string
}

// consentName is what to call a client that may be gone, and what is known about where it comes from.
func consentName(c *admin.Consent) (name, from string) {
	i := identify(c.ClientID)
	if name = c.Client; i.Host != "" {
		from = i.Host
	}
	if c.Client != c.ClientID {
		return ui.Visible(name), from
	}
	if i.Self != nil {
		name = i.Self.Name
	} else if i.Host != "" {
		name = i.Host
	}
	if name == "" {
		name = "A program without a name"
	}
	return ui.Visible(shorten(name, 80)), "Not registered here any more"
}

func (s *Screens) myConsents(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.Clients.MyConsents(r.Context(), p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "My assistants", Lead: "Programs that you have allowed to act for you.", Actions: consentsActions(),
		Body: consentList(allowed{list: list, path: ui.ConsentsPath, own: true, endpoint: s.Endpoint}),
	})
}

// somebody finds the person of the address. Whoever may manage clients may not see everybody, and then the page goes without the name.
func (s *Screens) somebody(r *http.Request, p *core.Principal) (id uuid.UUID, name string, crumbs []ui.Link, err error) {
	if id, err = uuid.Parse(r.PathValue("id")); err != nil {
		return id, "", nil, core.Missing("person")
	}
	u, err := s.People.User(r.Context(), p, id)
	switch {
	case err == nil:
		return id, u.Name, []ui.Link{{Text: "People", Path: ui.PeoplePath}, {Text: u.Name, Path: ui.PersonPath(id)}}, nil
	case core.Is(err, core.Forbidden):
		return id, "this person", nil, nil
	}
	return id, "", nil, err
}

func (s *Screens) consentsOf(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, name, crumbs, err := s.somebody(r, p)
	if err != nil {
		return err
	}
	list, err := s.Clients.UserConsents(r.Context(), p, id)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Assistants of " + name, Lead: "Programs that " + name + " has allowed to act for them.", Crumbs: crumbs, In: ui.PeoplePath,
		Body: consentList(allowed{list: list, path: ui.PersonConsentsPath(id), person: name, endpoint: s.Endpoint}),
	})
}

func withdrawal(a allowed, c *admin.Consent) ui.Confirmation {
	name, _ := consentName(c)
	q := ui.Confirmation{
		Action: a.path + "/withdraw", Fields: []ui.Hidden{{Name: "client_id", Value: c.ClientID}, {Name: "resource", Value: c.Resource}}, Cancel: a.path,
		Title: "Withdraw what you allowed " + name + "?", Button: "Withdraw", About: name, Mild: true,
		Effects: []string{"It is signed out at once and cannot act for you any more.", "When you use it again, it has to ask you again."},
	}
	if !a.own {
		q.Title = "Withdraw what " + a.person + " allowed " + name + "?"
		q.Effects = []string{"It is signed out at once and cannot act for " + a.person + " any more.", "They can allow it again. To keep it out for everybody, block the client."}
	}
	return q
}

// withdraw is the question about one line of the list.
func (s *Screens) withdraw(r *http.Request, a allowed, take func(ctx context.Context, clientID, resource string) error) (*question, error) {
	var in struct {
		ClientID string `form:"client_id,raw"`
		Resource string `form:"resource,raw"`
	}
	if err := values(r, &in); err != nil {
		return nil, err
	}
	for i := range a.list {
		c := &a.list[i]
		if c.ClientID != in.ClientID || c.Resource != in.Resource {
			continue
		}
		name, _ := consentName(c)
		return &question{
			Confirmation: withdrawal(a, c), page: "Withdraw", then: a.path,
			do: func(ctx context.Context) (string, error) {
				return name + " cannot act for " + map[bool]string{true: "you", false: a.person}[a.own] + " any more.", take(ctx, in.ClientID, in.Resource)
			},
		}, nil
	}
	return nil, core.Missing("assistant in this list")
}

func (s *Screens) askWithdrawMine(r *http.Request, p *core.Principal) (*question, error) {
	list, err := s.Clients.MyConsents(r.Context(), p)
	if err != nil {
		return nil, err
	}
	q, err := s.withdraw(r, allowed{list: list, path: ui.ConsentsPath, own: true}, func(ctx context.Context, clientID, resource string) error {
		return s.Clients.WithdrawMyConsent(ctx, p, clientID, resource)
	})
	if err == nil {
		q.crumbs = []ui.Link{{Text: "My assistants", Path: ui.ConsentsPath}}
	}
	return q, err
}

func (s *Screens) askWithdraw(r *http.Request, p *core.Principal) (*question, error) {
	id, name, crumbs, err := s.somebody(r, p)
	if err != nil {
		return nil, err
	}
	list, err := s.Clients.UserConsents(r.Context(), p, id)
	if err != nil {
		return nil, err
	}
	path := ui.PersonConsentsPath(id)
	q, err := s.withdraw(r, allowed{list: list, path: path, person: name}, func(ctx context.Context, clientID, resource string) error {
		return s.Clients.WithdrawConsent(ctx, p, id, clientID, resource)
	})
	if err == nil {
		q.crumbs = append(crumbs, ui.Link{Text: "Assistants", Path: path})
	}
	return q, err
}
