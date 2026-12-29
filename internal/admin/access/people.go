package access

import (
	"context"
	"fmt"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
)

// about is what the audit log says about most changes. The columns of an event hold who made it.
type about struct {
	ID          *uuid.UUID `json:"id,omitempty"`
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	Group       *uuid.UUID `json:"group,omitempty"`
	User        *uuid.UUID `json:"user,omitempty"`
}

// ended is what somebody lost.
type ended struct {
	Sessions int64 `json:"ended_sessions"`
	Grants   int64 `json:"revoked_grants"`
	Standing int64 `json:"ended_standing_permissions,omitempty"`
}

func userOf(r *db.UsersRow) admin.User {
	return admin.User{ID: r.ID, Name: r.DisplayName, Email: r.Email, Active: r.Active, CreatedAt: r.CreatedAt, LastSignIn: r.LastSignIn}
}

// Users lists people by name. LastSignIn is zero for somebody who last signed in before Gatehouse kept that time.
func (s *Service) Users(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.User], error) {
	if err := s.reads(p, "users", core.NoProject); err != nil {
		return admin.Page[admin.User]{}, err
	}
	at, err := listing(l)
	if err != nil {
		return admin.Page[admin.User]{}, err
	}
	rows, err := s.q.Users(ctx, db.UsersParams{Pattern: at.pattern, AfterName: at.name, AfterID: at.id, MaxRows: at.rows()})
	if err != nil {
		return admin.Page[admin.User]{}, fmt.Errorf("list people: %w", err)
	}
	return page(&at, rows, userOf, func(r *db.UsersRow) string { return place(r.SortName, r.ID) }), nil
}

// User shows one person with the roles that they have themselves and through groups.
func (s *Service) User(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.UserDetail, error) {
	if err := s.reads(p, "users/"+id.String(), core.NoProject); err != nil {
		return nil, err
	}
	rows, err := s.q.Users(ctx, db.UsersParams{ID: &id, Pattern: "%", MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a person: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("person")
	}
	out := &admin.UserDetail{User: userOf(&rows[0]), Identities: []admin.Identity{}}
	identities, err := s.q.Identities(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("read a person: %w", err)
	}
	for _, i := range identities {
		out.Identities = append(out.Identities, admin.Identity(i))
	}
	if out.Groups, out.Bindings, err = s.belongings(ctx, id); err != nil {
		return nil, err
	}
	sessions, err := s.o.Sessions.List(ctx, id)
	if err != nil {
		return nil, err
	}
	out.Sessions = len(sessions)
	tokens, err := s.q.CountTokens(ctx, db.CountTokensParams{UserID: &id, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("count the tokens of a person: %w", err)
	}
	out.Tokens = int(tokens)
	return out, nil
}

// belongings are the groups of a person, and the bindings of the person and of these groups.
func (s *Service) belongings(ctx context.Context, id uuid.UUID) ([]admin.Ref, []admin.Binding, error) {
	rows, err := s.q.GroupsOf(ctx, db.GroupsOfParams{UserID: id, MaxRows: 2000}) // as many as a sign-in takes from a provider
	if err != nil {
		return nil, nil, fmt.Errorf("read the groups of a person: %w", err)
	}
	groups, subjects := make([]admin.Ref, len(rows)), []uuid.UUID{id}
	for i, g := range rows {
		groups[i] = admin.Ref{ID: g.ID, Name: g.Name}
		subjects = append(subjects, g.ID)
	}
	bindings, err := s.bindingsOf(ctx, subjects...)
	return groups, bindings, err
}

// SetUserActive disables or enables a person.
//
// Enabling gives the person back what their roles allow, and makes their API tokens work again, so it needs what giving them these roles needs.
// Sessions and grants end then as well: a sign-in that was under way when the person was disabled may have left one.
func (s *Service) SetUserActive(ctx context.Context, p *core.Principal, id uuid.UUID, active bool) error {
	c := admin.Change{Event: "iam.user.disable", Action: core.AdminAccess, Resource: "users/" + id.String(), Routine: true}
	reason := "person disabled"
	if active {
		c.Event, c.Routine, reason = "iam.user.enable", false, "person enabled again"
	}
	return s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.q.LockUser(ctx, id)
		if now, err = found(now, err, "person"); err != nil {
			return nil, err
		}
		x.names.Kind, x.names.Subject = authz.UserSubject, &admin.Ref{ID: id, Name: now.DisplayName}
		if now.Active == active {
			return "was so already", nil
		}
		set := func() error {
			if err := x.q.SetUserStatus(ctx, db.SetUserStatusParams{ID: id, Active: active}); err != nil {
				return fmt.Errorf("store: %w", err)
			}
			return nil
		}
		if active {
			gifts, err := x.given(id)
			if err == nil {
				err = x.covers(gifts...)
			}
			if err == nil {
				err = set()
			}
			if err != nil {
				return nil, err
			}
		} else if err := x.keepsAdministrator(set); err != nil {
			return nil, err
		}
		var out ended
		if out.Sessions, err = authn.EndAll(ctx, x.tx, id, uuid.Nil()); err != nil {
			return nil, err
		}
		if out.Grants, err = grants.Revoke(ctx, x.tx, grants.Which{User: id}, reason); err != nil {
			return nil, err
		}
		if out.Standing, err = approvals.EndStandingOf(ctx, x.tx, approvals.Whose{User: id}, x.p.UserID); err != nil {
			return nil, err
		}
		return out, nil
	})
}

// EndSessions signs a person out everywhere, in browsers and not in assistants.
func (s *Service) EndSessions(ctx context.Context, p *core.Principal, user uuid.UUID) (int, error) {
	c := admin.Change{Event: "iam.user.end_sessions", Action: core.AdminAccess, Resource: "users/" + user.String(), Routine: true}
	var n int64
	err := s.change(ctx, p, c, func(x *change) (any, error) {
		row, err := x.q.LockUser(ctx, user)
		if row, err = found(row, err, "person"); err != nil {
			return nil, err
		}
		x.names.Kind, x.names.Subject = authz.UserSubject, &admin.Ref{ID: user, Name: row.DisplayName}
		n, err = authn.EndAll(ctx, x.tx, user, uuid.Nil())
		return map[string]int64{"ended_sessions": n}, err
	})
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// ---- Groups ----

func groupOf(r *db.GroupsRow) admin.Group {
	return admin.Group{ID: r.ID, Name: r.Name, Description: r.Description, Issuer: r.Issuer, ClaimValue: r.ClaimValue, Members: int(r.Members), Revision: int(r.Revision)}
}

// Groups lists groups by name.
func (s *Service) Groups(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Group], error) {
	if err := s.reads(p, "groups", core.NoProject); err != nil {
		return admin.Page[admin.Group]{}, err
	}
	at, err := listing(l)
	if err != nil {
		return admin.Page[admin.Group]{}, err
	}
	rows, err := s.q.Groups(ctx, db.GroupsParams{Pattern: at.pattern, AfterName: at.name, AfterID: at.id, MaxRows: at.rows()})
	if err != nil {
		return admin.Page[admin.Group]{}, fmt.Errorf("list groups: %w", err)
	}
	return page(&at, rows, groupOf, func(r *db.GroupsRow) string { return place(r.SortName, r.ID) }), nil
}

// Group shows one group.
func (s *Service) Group(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.GroupDetail, error) {
	if err := s.reads(p, "groups/"+id.String(), core.NoProject); err != nil {
		return nil, err
	}
	rows, err := s.q.Groups(ctx, db.GroupsParams{ID: &id, Pattern: "%", MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a group: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("group")
	}
	members, err := s.q.MembersOf(ctx, db.MembersOfParams{GroupID: id, MaxRows: mostShown})
	if err != nil {
		return nil, fmt.Errorf("read the members of a group: %w", err)
	}
	out := &admin.GroupDetail{Group: groupOf(&rows[0]), Users: make([]admin.Ref, len(members))}
	for i, m := range members {
		out.Users[i] = admin.Ref{ID: m.ID, Name: m.DisplayName}
	}
	out.Bindings, err = s.bindingsOf(ctx, id)
	return out, err
}

// CreateGroup makes a group whose members are chosen here.
func (s *Service) CreateGroup(ctx context.Context, p *core.Principal, groupName, text string) (*admin.Group, error) {
	out := &admin.Group{ID: uuid.NewV7(), Revision: 1}
	var err error
	if out.Name, err = name("name", groupName); err != nil {
		return nil, err
	}
	if out.Description, err = description(text); err != nil {
		return nil, err
	}
	c := admin.Change{
		Event: "iam.group.create", Action: core.AdminAccess, Resource: "groups/" + out.ID.String(), Detail: about{Name: out.Name, Description: out.Description},
	}
	err = s.change(ctx, p, c, func(x *change) (any, error) {
		x.names.Group = &admin.Ref{ID: out.ID, Name: out.Name}
		if err := x.q.InsertGroup(ctx, db.InsertGroupParams{ID: out.ID, Name: out.Name, Description: out.Description}); err != nil {
			return nil, taken(err, "name", "there is a group with this name already")
		}
		return nil, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateGroup changes how a group is called and described. A group of a provider is still found by its claim value.
func (s *Service) UpdateGroup(ctx context.Context, p *core.Principal, id uuid.UUID, e admin.GroupEdit) (*admin.Group, error) {
	var err error
	if e.Name, err = name("name", e.Name); err != nil {
		return nil, err
	}
	if e.Description, err = description(e.Description); err != nil {
		return nil, err
	}
	var out admin.Group
	c := admin.Change{Event: "iam.group.update", Action: core.AdminAccess, Resource: "groups/" + id.String(), Detail: e}
	err = s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.q.LockGroup(ctx, id)
		if now, err = found(now, err, "group"); err != nil {
			return nil, err
		}
		x.names.Group = &admin.Ref{ID: id, Name: now.Name}
		if int(now.Revision) != e.Revision {
			return nil, lost("group")
		}
		if err := x.q.UpdateGroup(ctx, db.UpdateGroupParams{ID: id, Name: e.Name, Description: e.Description}); err != nil {
			return nil, taken(err, "name", "there is a group with this name already")
		}
		rows, err := x.q.Groups(ctx, db.GroupsParams{ID: &id, Pattern: "%", MaxRows: 1})
		if err != nil || len(rows) == 0 {
			return nil, fmt.Errorf("read a group: %w", err)
		}
		out = groupOf(&rows[0])
		return map[string]about{"before": {Name: now.Name, Description: now.Description}}, nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteGroup removes a group with its bindings. One that a provider names comes back with the next sign-in of a member, without the bindings.
func (s *Service) DeleteGroup(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	c := admin.Change{Event: "iam.group.delete", Action: core.AdminAccess, Resource: "groups/" + id.String()}
	return s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.q.LockGroup(ctx, id)
		if now, err = found(now, err, "group"); err != nil {
			return nil, err
		}
		x.names.Group = &admin.Ref{ID: id, Name: now.Name}
		roles, err := x.q.Given(ctx, db.GivenParams{Subject: &id, Now: x.now})
		if err != nil {
			return nil, fmt.Errorf("read the roles of a group: %w", err)
		}
		for _, r := range roles {
			if r.Configured {
				return nil, conflict("the configuration makes this group an administrator; take it out of auth.administrators first")
			}
			if err := x.covers(lifted(r.Name, r.Grants, value(r.ProjectID), r.ExpiresAt)); err != nil {
				return nil, err
			}
		}
		out := removed{"name": now.Name, "description": now.Description, "issuer": now.Issuer}
		if err := x.bindings(out, db.BindingsLostParams{GroupID: &id}, roomLost); err != nil {
			return nil, err
		}
		if err := x.members(out, id); err != nil {
			return nil, err
		}
		if err := x.keepsAdministrator(func() error {
			if err := x.q.DeleteGroup(ctx, id); err != nil {
				return fmt.Errorf("delete a group: %w", err)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		return out, nil
	})
}

// SetMember puts a person into a group or takes them out.
func (s *Service) SetMember(ctx context.Context, p *core.Principal, group, user uuid.UUID, member bool) error {
	c := admin.Change{Event: "iam.membership.delete", Action: core.AdminAccess, Resource: "groups/" + group.String(), Detail: about{User: &user}}
	if member {
		c.Event = "iam.membership.create"
	} else if s.guard.Can(p, c.Action, c.Resource, core.NoProject) {
		// Without the roles of the group a person has fewer rights, unless one of the roles refuses something.
		gives, err := s.refusesSomething(ctx, group)
		if err != nil {
			return err
		}
		c.Routine = !gives
	}
	return s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.q.LockGroup(ctx, group)
		if now, err = found(now, err, "group"); err != nil {
			return nil, err
		}
		x.names.Group = &admin.Ref{ID: group, Name: now.Name}
		if now.Issuer != "" {
			return nil, conflict("the sign-in provider decides who is in this group")
		}
		row, err := x.q.LockUser(ctx, user)
		if row, err = found(row, err, "person"); err != nil {
			return nil, err
		}
		x.names.Kind, x.names.Subject = authz.UserSubject, &admin.Ref{ID: user, Name: row.DisplayName}
		var gifts []gift
		if member {
			if gifts, err = x.given(group); err != nil {
				return nil, err
			}
		} else {
			roles, err := x.q.Given(ctx, db.GivenParams{Subject: &group, Now: x.now})
			if err != nil {
				return nil, fmt.Errorf("read the roles of a group: %w", err)
			}
			for _, r := range roles {
				g := lifted(r.Name, r.Grants, value(r.ProjectID), r.ExpiresAt)
				if c.Routine && len(g.grants) > 0 {
					return nil, justChanged()
				}
				gifts = append(gifts, g)
			}
		}
		var n int64
		err = x.keepsAdministrator(func() (err error) {
			if member {
				n, err = x.q.AddMember(ctx, db.AddMemberParams{GroupID: group, UserID: user})
			} else {
				n, err = x.q.RemoveMember(ctx, db.RemoveMemberParams{GroupID: group, UserID: user})
			}
			if err != nil {
				return fmt.Errorf("store: %w", err)
			}
			if n == 0 { // a second click gives and takes nothing
				return nil
			}
			if err := x.covers(gifts...); err != nil {
				return err
			}
			for _, g := range gifts {
				if !member {
					break
				}
				if err := x.keepsLogOpen(g.role, g.grants); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"changed": n > 0, "group": now.Name}, nil
	})
}

// justChanged: a change that only took something away when it was asked for would give something by now.
func justChanged() error {
	return conflict("somebody has just changed a role that this is about; look at it again")
}

// refusesSomething reports whether a person, group or agent has a role with a deny, or one that nobody can read.
func (s *Service) refusesSomething(ctx context.Context, subject uuid.UUID) (bool, error) {
	rows, err := s.q.Given(ctx, db.GivenParams{Subject: &subject, Now: s.now()})
	if err != nil {
		return false, fmt.Errorf("read the roles of somebody: %w", err)
	}
	for _, r := range rows {
		if len(lifted(r.Name, r.Grants, core.NoProject, r.ExpiresAt).grants) > 0 {
			return true, nil
		}
	}
	return false, nil
}
