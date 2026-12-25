package access

import (
	"context"
	"net/url"
	"strings"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// offered is how many things a search looks for. A PickField shows 20, and one more says that there are others.
const offered = 21

func choices[T any](page admin.Page[T], err error, choice func(*T) ui.Choice) ([]ui.Choice, error) {
	if err != nil {
		return nil, err
	}
	out := make([]ui.Choice, len(page.Items))
	for i := range page.Items {
		out[i] = choice(&page.Items[i])
	}
	return out, nil
}

func (s *Screens) findPeople(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	page, err := s.People.Users(ctx, p, admin.Listing{Search: text, Limit: offered})
	return choices(page, err, func(u *admin.User) ui.Choice {
		return ui.Choice{ID: u.ID.String(), Text: u.Name, Note: u.Email}
	})
}

func (s *Screens) findAgents(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	page, err := s.People.Agents(ctx, p, admin.Listing{Search: text, Limit: offered})
	return choices(page, err, agentChoice)
}

func agentChoice(a *admin.Agent) ui.Choice {
	return ui.Choice{ID: a.ID.String(), Text: a.Name, Note: a.Slug}
}

// findHeadless finds agents that can have a token of their own. The others are in the same list, so it may take some pages to fill one.
func (s *Screens) findHeadless(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	const pages = 5
	var out []ui.Choice
	l := admin.Listing{Search: text, Limit: 200}
	for range pages {
		page, err := s.People.Agents(ctx, p, l)
		if err != nil {
			return nil, err
		}
		for i := range page.Items {
			if a := &page.Items[i]; a.Headless && a.Active {
				if out = append(out, agentChoice(a)); len(out) == offered {
					return out, nil
				}
			}
		}
		if l.After = page.Next; l.After == "" {
			break
		}
	}
	return out, nil
}

func (s *Screens) findGroups(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	page, err := s.People.Groups(ctx, p, admin.Listing{Search: text, Limit: offered})
	return choices(page, err, func(g *admin.Group) ui.Choice {
		return ui.Choice{ID: g.ID.String(), Text: g.Name, Note: shorten(g.Description, 120)}
	})
}

// findSubjects finds everybody who can have a role. The id says what it is: "group:0189…".
func (s *Screens) findSubjects(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	var lists [3][]ui.Choice
	for i, kind := range []struct {
		kind authz.SubjectKind
		note string
		find ui.Search
	}{{authz.UserSubject, "Person", s.findPeople}, {authz.GroupSubject, "Group", s.findGroups}, {authz.AgentSubject, "Agent", s.findAgents}} {
		list, err := kind.find(ctx, p, text)
		if err != nil {
			return nil, err
		}
		for j := range list {
			list[j].ID = string(kind.kind) + ":" + list[j].ID
			if kind.note = strings.TrimSpace(kind.note); list[j].Note != "" {
				list[j].Note = kind.note + ", " + list[j].Note
			} else {
				list[j].Note = kind.note
			}
		}
		lists[i] = list
	}
	// Many people with a fitting name must not push the one group out of the list.
	var out []ui.Choice
	for len(out) < offered {
		before := len(out)
		for i := range lists {
			if len(lists[i]) > 0 {
				out, lists[i] = append(out, lists[i][0]), lists[i][1:]
			}
		}
		if len(out) == before {
			break
		}
	}
	return out, nil
}

// subjectOf reads the id of a choice of findSubjects.
func subjectOf(id string) (kind authz.SubjectKind, subject uuid.UUID, ok bool) {
	k, rest, _ := strings.Cut(id, ":")
	subject, err := uuid.Parse(rest)
	kind = authz.SubjectKind(k)
	return kind, subject, err == nil && (kind == authz.UserSubject || kind == authz.GroupSubject || kind == authz.AgentSubject)
}

func (s *Screens) findRoles(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	page, err := s.Policy.Roles(ctx, p, admin.Listing{Search: text, Limit: offered})
	return choices(page, err, func(r *admin.Role) ui.Choice {
		c := ui.Choice{ID: r.ID.String(), Text: r.Name, Note: shorten(r.Description, 120)}
		if r.Project != nil {
			c.Note = strings.TrimSpace("Only in the project " + r.Project.Name + ". " + c.Note)
		}
		return c
	})
}

func (s *Screens) findProjects(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	page, err := s.People.Projects(ctx, p, admin.Listing{Search: text, Limit: offered})
	return choices(page, err, func(x *admin.Project) ui.Choice {
		return ui.Choice{ID: x.ID.String(), Text: x.Name, Note: x.Slug}
	})
}

func (s *Screens) findTools(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	page, err := s.Tools.Tools(ctx, p, admin.Listing{Search: text, Limit: offered})
	return choices(page, err, func(t *admin.Tool) ui.Choice {
		return ui.Choice{ID: t.Name, Text: t.Name, Note: shorten(t.Title, 120)}
	})
}

// chosen is the part of an address that fills in a PickField of a filter. A form that changes something is never filled in like this: a link could
// then show one name and mean another. Such a form gets the id alone and looks up the name.
func chosen(field string, id uuid.UUID, text string) url.Values {
	return url.Values{field: {id.String()}, field + "_text": {text}, field + "_for": {text}}
}

// idOf is the id of something that was picked. Zero when nothing was; not ok when it is no id.
func idOf(c ui.Picked) (id uuid.UUID, ok bool) {
	if c.ID == "" {
		return id, true
	}
	id, err := uuid.Parse(c.ID)
	return id, err == nil
}

// pickID resolves a PickField and reads its id.
func pickID(ctx context.Context, p *core.Principal, c *ui.Picked, field string, find ui.Search) (uuid.UUID, error) {
	if err := c.Resolve(ctx, p, field, find); err != nil {
		return uuid.UUID{}, err
	}
	id, ok := idOf(*c)
	if !ok {
		return id, ui.Faults{{Field: field, Text: "Choose one from the list."}}
	}
	return id, nil
}

// allTools reads the names of all tools, as many as a pattern can sensibly be compared with. Nobody is kept from their work when it fails.
func (s *Screens) allTools(ctx context.Context, p *core.Principal) []admin.Tool {
	const pages = 10
	var out []admin.Tool
	l := admin.Listing{Limit: 200}
	for range pages {
		page, err := s.Tools.Tools(ctx, p, l)
		if err != nil {
			return out
		}
		out = append(out, page.Items...)
		if l.After = page.Next; l.After == "" {
			break
		}
	}
	return out
}
