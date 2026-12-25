package access

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var groupsCrumb = ui.Link{Text: "Groups", Path: ui.GroupsPath}

func (s *Screens) groups(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.People.Groups(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Groups", Lead: "Assign a role to a group, and everybody in it has the role.", Actions: groupsActions(), Body: groupList(q, page, ui.Pages(r, page.Next)),
	})
}

type groupForm struct {
	Name        string `form:"name,required"`
	Description string `form:"description"`
	Revision    int    `form:"revision"` // of the group when the form was drawn
}

func newGroupView(in groupForm) ui.View {
	return ui.View{
		Title: "New group", Lead: "You decide who is in it. Groups of your sign-in provider appear by themselves.", Crumbs: []ui.Link{groupsCrumb}, In: ui.GroupsPath,
		Body: groupEdit(ui.NewPath("group"), "Create group", ui.GroupsPath, in, true),
	}
}

func (s *Screens) newGroup(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return s.ui.Show(w, r, newGroupView(groupForm{}))
}

func (s *Screens) createGroup(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in groupForm
	err := ui.Decode(r, &in)
	var g *admin.Group
	if err == nil {
		g, err = s.People.CreateGroup(r.Context(), p, in.Name, in.Description)
	}
	if err != nil {
		return s.ui.Retry(w, r, err, newGroupView(in))
	}
	return s.ui.Done(w, r, ui.GroupPath(g.ID), "The group "+ui.Visible(g.Name)+" was created. Add its members next.")
}

func (s *Screens) findGroup(r *http.Request, p *core.Principal) (*admin.GroupDetail, error) {
	id, err := pathID(r, "id", "group")
	if err != nil {
		return nil, err
	}
	return s.People.Group(r.Context(), p, id)
}

func (s *Screens) group(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	g, err := s.findGroup(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, groupView(g, ui.Picked{}))
}

func groupView(g *admin.GroupDetail, add ui.Picked) ui.View {
	return ui.View{Title: ui.Visible(g.Name), Lead: ui.Visible(g.Description), Crumbs: []ui.Link{groupsCrumb}, Actions: groupActions(g), Body: groupBody(g, add)}
}

func groupCrumbs(g *admin.GroupDetail) []ui.Link {
	return []ui.Link{groupsCrumb, {Text: ui.Visible(g.Name), Path: ui.GroupPath(g.ID)}}
}

func editGroupView(g *admin.GroupDetail, in groupForm) ui.View {
	return ui.View{Title: "Edit group", Crumbs: groupCrumbs(g), Body: groupEdit(ui.GroupPath(g.ID)+"/edit", "Save", ui.GroupPath(g.ID), in, false)}
}

func (s *Screens) editGroup(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	g, err := s.findGroup(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editGroupView(g, groupForm{g.Name, g.Description, g.Revision}))
}

func (s *Screens) updateGroup(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	g, err := s.findGroup(r, p)
	if err != nil {
		return err
	}
	var in groupForm
	if err = ui.Decode(r, &in); err == nil {
		err = sameStill(&in.Revision, g.Revision, "group")
	}
	if err == nil {
		_, err = s.People.UpdateGroup(r.Context(), p, g.ID, admin.GroupEdit(in))
	}
	if err != nil {
		return s.ui.Retry(w, r, err, editGroupView(g, in))
	}
	return s.ui.Done(w, r, ui.GroupPath(g.ID), "The group was changed.")
}

// addMember is where a sign-in leads back to. The form itself is on the page of the group.
func (s *Screens) addMember(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	return s.group(w, r, p)
}

func (s *Screens) putMember(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	g, err := s.findGroup(r, p)
	if err != nil {
		return err
	}
	var in struct {
		Person ui.Picked `form:"person,required"`
	}
	err = ui.Decode(r, &in)
	var id uuid.UUID
	if err == nil {
		id, err = pickID(r.Context(), p, &in.Person, "person", s.findPeople)
	}
	if err == nil && slices.ContainsFunc(g.Users, func(u admin.Ref) bool { return u.ID == id }) {
		err = ui.Faults{{Field: "person", Text: in.Person.Text + " is in this group already."}}
	}
	if err == nil {
		err = s.People.SetMember(r.Context(), p, g.ID, id, true)
	}
	if err != nil {
		return s.ui.Retry(w, r, renamed(err, map[string]string{"user": "person"}), groupView(g, in.Person))
	}
	return s.ui.Done(w, r, ui.GroupPath(g.ID), ui.Visible(in.Person.Text)+" is now in the group "+ui.Visible(g.Name)+".")
}

func removeMember(g *admin.GroupDetail, u admin.Ref) ui.Confirmation {
	c := ui.Confirmation{
		Action: ui.GroupPath(g.ID) + "/remove/" + u.ID.String(), Title: "Take " + ui.Visible(u.Name) + " out of the group " + ui.Visible(g.Name) + "?", Button: "Remove", About: ui.Visible(u.Name), Mild: true,
		Cancel: ui.GroupPath(g.ID),
	}
	if n := len(g.Bindings); n > 0 {
		c.Effects = []string{"They lose what they may do through this group: " + count(n, "role") + "."}
	} else {
		c.Effects = []string{"The group has no roles, so this changes nothing about what they may do."}
	}
	return c
}

func (s *Screens) askRemoveMember(r *http.Request, p *core.Principal) (*question, error) {
	g, err := s.findGroup(r, p)
	if err != nil {
		return nil, err
	}
	user, err := pathID(r, "user", "person")
	if err != nil {
		return nil, err
	}
	who := admin.Ref{ID: user}
	if i := slices.IndexFunc(g.Users, func(u admin.Ref) bool { return u.ID == user }); i >= 0 {
		who = g.Users[i]
	} else if u, err := s.People.User(r.Context(), p, user); err == nil { // the page of a large group does not have everybody
		who.Name = u.Name
	} else {
		return nil, err
	}
	return &question{
		Confirmation: removeMember(g, who), Page: "Remove a member", Crumbs: groupCrumbs(g), then: ui.GroupPath(g.ID),
		do: func(ctx context.Context) (string, error) {
			return ui.Visible(who.Name) + " is no longer in the group " + ui.Visible(g.Name) + ".", s.People.SetMember(ctx, p, g.ID, user, false)
		},
	}, nil
}

func deleteGroup(g *admin.GroupDetail) ui.Confirmation {
	c := ui.Confirmation{
		Action: ui.GroupPath(g.ID) + "/delete", Title: "Delete the group " + ui.Visible(g.Name) + "?", Button: "Delete group", Cancel: ui.GroupPath(g.ID),
		Effects: []string{count(g.Members, "person") + " lose what they may do through it: " + count(len(g.Bindings), "role") + "."},
	}
	if g.Members == 1 {
		c.Effects[0] = "1 person loses what they may do through it: " + count(len(g.Bindings), "role") + "."
	}
	if g.Issuer != "" {
		c.Effects = append(c.Effects, "The group comes back, without its roles, when one of its members signs in the next time.")
	} else {
		c.Effects = append(c.Effects, "This cannot be undone.")
	}
	return c
}

func (s *Screens) askDeleteGroup(r *http.Request, p *core.Principal) (*question, error) {
	g, err := s.findGroup(r, p)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: deleteGroup(g), Page: "Delete a group", Crumbs: groupCrumbs(g), then: ui.GroupsPath,
		do: func(ctx context.Context) (string, error) {
			return "The group " + ui.Visible(g.Name) + " was deleted.", s.People.DeleteGroup(ctx, p, g.ID)
		},
	}, nil
}

// host is the part of an address of a provider that people recognise.
func host(issuer string) string {
	if u, err := url.Parse(issuer); err == nil && u.Host != "" {
		return u.Host
	}
	return issuer
}
