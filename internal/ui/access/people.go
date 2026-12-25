package access

import (
	"context"
	"net/http"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var peopleCrumb = ui.Link{Text: "People", Path: ui.PeoplePath}

func (s *Screens) people(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.People.Users(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "People", Lead: "Everybody who has signed in. Your sign-in provider says who they are, and here you decide what they may do.",
		Body: peopleList(q, page, ui.Pages(r, page.Next)),
	})
}

// personPage is everything on the page of a person. Tokens and Consents are there for those who may see them.
type personPage struct {
	*admin.UserDetail
	Self         bool
	Tokens       []admin.Token
	SeesTokens   bool
	Consents     []admin.Consent
	SeesConsents bool
}

const fewOf = 10 // rows of a list that has a page of its own

func (s *Screens) person(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	id, err := pathID(r, "id", "person")
	if err != nil {
		return err
	}
	x := personPage{Self: id == p.UserID}
	if x.UserDetail, err = s.People.User(r.Context(), p, id); err != nil {
		return err
	}
	tokens, sees, err := optional(s.Tokens.Tokens(r.Context(), p, admin.TokenFilter{User: id, Listing: admin.Listing{Limit: fewOf}}))
	if err != nil {
		return err
	}
	x.Tokens, x.SeesTokens = tokens.Items, sees
	if x.Consents, x.SeesConsents, err = optional(s.Consents.UserConsents(r.Context(), p, id)); err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: ui.Visible(x.Name), Lead: ui.Visible(x.Email), Crumbs: []ui.Link{peopleCrumb}, Actions: personActions(x), Body: personBody(x)})
}

func disablePerson(u *admin.User) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.PersonPath(u.ID) + "/disable", Title: "Disable " + ui.Visible(u.Name) + "?", Button: "Disable", Cancel: ui.PersonPath(u.ID),
		Effects: []string{
			"They are signed out everywhere, and cannot sign in again.", "Assistants can no longer work for them, and their API tokens stop working.",
			"Their roles and groups stay as they are, so you can enable them again later.",
		},
	}
}

func enablePerson(u *admin.User) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.PersonPath(u.ID) + "/enable", Title: "Enable " + ui.Visible(u.Name) + " again?", Button: "Enable", Mild: true, Cancel: ui.PersonPath(u.ID),
		Effects: []string{"They can sign in again and have all of their roles.", "Those of their API tokens that have not expired work again at once."},
	}
}

func endSessions(u *admin.User) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.PersonPath(u.ID) + "/end-sessions", Title: "Sign " + ui.Visible(u.Name) + " out everywhere?", Button: "Sign out everywhere", Mild: true, Cancel: ui.PersonPath(u.ID),
		Effects: []string{"All of their browsers are signed out. They can sign in again.", "Their assistants and API tokens go on working. To stop those as well, disable the person."},
	}
}

// askPerson makes a question about a person.
func (s *Screens) askPerson(r *http.Request, p *core.Principal, page string, ask func(*admin.User) ui.Confirmation, do func(context.Context, *admin.User) (string, error)) (*question, error) {
	id, err := pathID(r, "id", "person")
	if err != nil {
		return nil, err
	}
	u, err := s.People.User(r.Context(), p, id)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: ask(&u.User), Page: page, Crumbs: []ui.Link{peopleCrumb, {Text: ui.Visible(u.Name), Path: ui.PersonPath(id)}}, then: ui.PersonPath(id),
		do: func(ctx context.Context) (string, error) { return do(ctx, &u.User) },
	}, nil
}

func (s *Screens) askDisablePerson(r *http.Request, p *core.Principal) (*question, error) {
	return s.askPerson(r, p, "Disable a person", disablePerson, func(ctx context.Context, u *admin.User) (string, error) {
		return ui.Visible(u.Name) + " is disabled and signed out everywhere.", s.People.SetUserActive(ctx, p, u.ID, false)
	})
}

func (s *Screens) askEnablePerson(r *http.Request, p *core.Principal) (*question, error) {
	return s.askPerson(r, p, "Enable a person", enablePerson, func(ctx context.Context, u *admin.User) (string, error) {
		return ui.Visible(u.Name) + " can sign in again.", s.People.SetUserActive(ctx, p, u.ID, true)
	})
}

func (s *Screens) askEndSessions(r *http.Request, p *core.Principal) (*question, error) {
	return s.askPerson(r, p, "Sign a person out", endSessions, func(ctx context.Context, u *admin.User) (string, error) {
		n, err := s.People.EndSessions(ctx, p, u.ID)
		if n == 0 {
			return ui.Visible(u.Name) + " was not signed in anywhere.", err
		}
		return ui.Visible(u.Name) + " was signed out of " + count(n, "browser") + ".", err
	})
}

// subjectPath is the page of whoever has a role.
func subjectPath(kind authz.SubjectKind, x admin.Ref) string {
	switch kind {
	case authz.UserSubject:
		return ui.PersonPath(x.ID)
	case authz.GroupSubject:
		return ui.GroupPath(x.ID)
	}
	return ui.AgentPath(x.Slug)
}

func kindName(kind authz.SubjectKind) string {
	switch kind {
	case authz.UserSubject:
		return "Person"
	case authz.GroupSubject:
		return "Group"
	}
	return "Agent"
}
