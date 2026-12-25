package access

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

const bindingsTitle = "Who has which role"

var bindingsCrumb = ui.Link{Text: bindingsTitle, Path: ui.BindingsPath}

type bindingFilter struct {
	Who     ui.Picked `form:"who"`
	Role    ui.Picked `form:"role"`
	Project ui.Picked `form:"project"`
}

func (f *bindingFilter) active() bool {
	return f.Who.ID+f.Who.Text+f.Role.ID+f.Role.Text+f.Project.ID+f.Project.Text != ""
}

// resolve looks for the names that somebody typed and did not choose, and makes the filter for the service.
func (s *Screens) resolveBindings(ctx context.Context, p *core.Principal, f *bindingFilter, l admin.Listing) (q admin.BindingFilter, err error) {
	q.Listing = l
	if err = f.Who.Resolve(ctx, p, "who", s.findSubjects); err != nil {
		return q, err
	}
	if f.Who.ID != "" {
		var ok bool
		if _, q.Subject, ok = subjectOf(f.Who.ID); !ok {
			return q, ui.Faults{{Field: "who", Text: "Choose one from the list."}}
		}
	}
	if q.Role, err = pickID(ctx, p, &f.Role, "role", s.findRoles); err != nil {
		return q, err
	}
	q.Project, err = pickID(ctx, p, &f.Project, "project", s.findProjects)
	return q, err
}

func (s *Screens) bindings(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f bindingFilter
	if err := ui.DecodeQuery(r, &f); err != nil {
		return err
	}
	view := func(page admin.Page[admin.Binding], wrong string) ui.View {
		return ui.View{
			Title: bindingsTitle, Lead: "A person, a group or an agent has a role everywhere or in one project. The newest are first.", Actions: bindingsActions(),
			Body: bindingList(ui.Listing(r), f, page, ui.Pages(r, page.Next), wrong),
		}
	}
	q, err := s.resolveBindings(r.Context(), p, &f, ui.Listing(r))
	if err != nil {
		return s.ui.Retry(w, r, err, view(admin.Page[admin.Binding]{}, sentences(err)))
	}
	page, err := s.Policy.Bindings(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, view(page, ""))
}

type bindingForm struct {
	Who     ui.Picked `form:"who,required"`
	Role    ui.Picked `form:"role,required"`
	Where   string    `form:"where,required"`
	Project ui.Picked `form:"project"`
	Until   time.Time `form:"until"`
}

const (
	everywhere = "everywhere"
	inProject  = "project"
)

func newBindingView(in bindingForm) ui.View {
	return ui.View{
		Title: "Give a role", Lead: "It counts within seconds, also for assistants that are connected already.", Crumbs: []ui.Link{bindingsCrumb}, In: ui.BindingsPath, Body: bindingEdit(in),
	}
}

// newBinding fills in what a link names. The names are looked up here: a link must not be able to show one person and mean another.
func (s *Screens) newBinding(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	ctx, q := r.Context(), r.URL.Query()
	in := bindingForm{Where: everywhere}
	if who := q.Get("who"); who != "" {
		var err error
		if in.Who, err = s.subject(ctx, p, who); err != nil {
			return err
		}
	}
	if id, err := uuid.Parse(q.Get("role")); err == nil {
		role, err := s.Policy.Role(ctx, p, id)
		if err != nil {
			return err
		}
		in.Role = ui.Picked{ID: role.ID.String(), Text: role.Name}
		if role.Project != nil {
			in.Where, in.Project = inProject, ui.Picked{ID: role.Project.ID.String(), Text: role.Project.Name}
		}
	}
	if slug := q.Get("project"); slug != "" {
		project, err := s.People.Project(ctx, p, slug)
		if err != nil {
			return err
		}
		in.Where, in.Project = inProject, ui.Picked{ID: project.ID.String(), Text: project.Name}
	}
	return s.ui.Show(w, r, newBindingView(in))
}

// giveTo is the address of the form for somebody. An agent is named by its slug, because it cannot be looked up by its id.
func giveTo(kind authz.SubjectKind, name string) string {
	return ui.With(ui.NewPath("binding"), url.Values{"who": {string(kind) + ":" + name}})
}

// subject looks up whoever giveTo names.
func (s *Screens) subject(ctx context.Context, p *core.Principal, who string) (ui.Picked, error) {
	picked := func(kind authz.SubjectKind, id uuid.UUID, name string) (ui.Picked, error) {
		return ui.Picked{ID: string(kind) + ":" + id.String(), Text: name}, nil
	}
	if slug, ok := strings.CutPrefix(who, string(authz.AgentSubject)+":"); ok {
		a, err := s.People.Agent(ctx, p, slug)
		if err != nil {
			return ui.Picked{}, err
		}
		return picked(authz.AgentSubject, a.ID, a.Name)
	}
	kind, id, ok := subjectOf(who)
	switch {
	case !ok:
		return ui.Picked{}, core.Missing("person")
	case kind == authz.GroupSubject:
		g, err := s.People.Group(ctx, p, id)
		if err != nil {
			return ui.Picked{}, err
		}
		return picked(kind, id, g.Name)
	}
	u, err := s.People.User(ctx, p, id)
	if err != nil {
		return ui.Picked{}, err
	}
	return picked(kind, id, u.Name)
}

func (s *Screens) createBinding(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	ctx := r.Context()
	var in bindingForm
	err := ui.Decode(r, &in)
	b := admin.NewBinding{ExpiresAt: in.Until}
	if err == nil {
		err = in.Who.Resolve(ctx, p, "who", s.findSubjects)
	}
	if err == nil {
		var ok bool
		if b.Kind, b.Subject, ok = subjectOf(in.Who.ID); !ok {
			err = ui.Faults{{Field: "who", Text: "Choose one from the list."}}
		}
	}
	if err == nil {
		b.Role, err = pickID(ctx, p, &in.Role, "role", s.findRoles)
	}
	names := map[string]string{"kind": "who", "subject": "who", "expires_at": "until"}
	switch {
	case err != nil:
	case in.Where == inProject:
		if b.Project, err = pickID(ctx, p, &in.Project, "project", s.findProjects); err == nil && b.Project == core.NoProject {
			err = ui.Faults{{Field: "project", Text: "Choose the project."}}
		}
	case in.Where == everywhere:
		names["project"] = "where" // the field of the project is not to be seen
	default:
		err = ui.Faults{{Field: "where", Text: "Choose where the role counts."}}
	}
	if err == nil && ui.Again(r) {
		return s.ui.Show(w, r, newBindingView(in))
	}
	var made *admin.Binding
	if err == nil {
		made, err = s.Policy.Bind(ctx, p, b)
	}
	if err != nil {
		return s.ui.Retry(w, r, renamed(err, names), newBindingView(in))
	}
	return s.ui.Done(w, r, subjectPath(made.Kind, made.Subject), ui.Visible(made.Subject.Name)+" now has the role "+made.Role.Name+placeOf(made)+".")
}

func placeOf(b *admin.Binding) string {
	if b.Project == nil {
		return ""
	}
	return " in the project " + ui.Visible(b.Project.Name)
}

// takeAway is the question before a role is taken from somebody. to is the page that the button is on.
func takeAway(b *admin.Binding, to string) ui.Confirmation {
	c := ui.Confirmation{
		Action: ui.With(ui.BindingsPath+"/"+b.ID.String()+"/remove", url.Values{"to": {to}}),
		Title:  "Take the role " + b.Role.Name + " from " + ui.Visible(b.Subject.Name) + "?", Button: "Take away", About: b.Role.Name + " from " + ui.Visible(b.Subject.Name), Cancel: to,
	}
	switch b.Kind {
	case authz.GroupSubject:
		c.Effects = []string{"Everybody in this group loses what the role allows" + placeOf(b) + "."}
	case authz.AgentSubject:
		c.Effects = []string{"The agent loses what the role allows" + placeOf(b) + ", for everybody who uses it."}
	default:
		c.Effects = []string{"They lose what the role allows" + placeOf(b) + ", unless they have it another way."}
	}
	c.Effects = append(c.Effects, "What the role forbids is no longer forbidden to them.")
	return c
}

func (s *Screens) askRemoveBinding(r *http.Request, p *core.Principal) (*question, error) {
	id, err := pathID(r, "id", "role of this person")
	if err != nil {
		return nil, err
	}
	b, err := s.Policy.Binding(r.Context(), p, id)
	if err != nil {
		return nil, err
	}
	to := r.URL.Query().Get("to")
	if to == "" || authn.LocalPath(to) != to {
		to = subjectPath(b.Kind, b.Subject)
	}
	return &question{
		Confirmation: takeAway(b, to), Page: "Take a role away", Crumbs: []ui.Link{bindingsCrumb}, then: to,
		do: func(ctx context.Context) (string, error) {
			return ui.Visible(b.Subject.Name) + " no longer has the role " + b.Role.Name + placeOf(b) + ".", s.Policy.Unbind(ctx, p, id)
		},
	}, nil
}

// ended reports whether something with an end has reached it.
func ended(ctx context.Context, end time.Time) bool { return !end.IsZero() && !end.After(ui.Now(ctx)) }
