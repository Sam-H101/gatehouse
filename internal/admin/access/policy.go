package access

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
)

func roleOf(r *db.RolesRow) admin.Role {
	out := admin.Role{
		ID: r.ID, Name: r.Name, Description: r.Description, BuiltIn: r.BuiltIn, Revision: int(r.Revision), UpdatedAt: r.UpdatedAt, Bindings: int(r.Bindings),
	}
	if r.ProjectID != nil {
		out.Project = &admin.Ref{ID: *r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName}
	}
	var err error
	if out.Grants, err = authz.ParseGrants(r.Grants); err != nil {
		out.Broken = core.Public(err).Message
		if e := core.Public(err); e.Field != "" {
			out.Broken = e.Field + ": " + e.Message
		}
		// Whoever repairs the role wants to see as much of it as there is.
		if json.Unmarshal(r.Grants, &out.Grants) != nil {
			out.Grants = nil
		}
	}
	if out.Grants == nil {
		out.Grants = []authz.Grant{}
	}
	return out
}

// Roles lists the roles for every project and those of the projects that the caller may see, by name.
func (s *Service) Roles(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Role], error) {
	everywhere, visible, err := s.readable(p, "roles")
	if err != nil {
		return admin.Page[admin.Role]{}, err
	}
	at, err := listing(l)
	if err != nil {
		return admin.Page[admin.Role]{}, err
	}
	q := db.RolesParams{Everywhere: everywhere, Visible: visible, Pattern: at.pattern, AfterName: at.name, AfterID: at.id, MaxRows: at.rows()}
	if q.CountsEverywhere, q.Counts, err = s.counts(p); err != nil {
		return admin.Page[admin.Role]{}, err
	}
	rows, err := s.q.Roles(ctx, q)
	if err != nil {
		return admin.Page[admin.Role]{}, fmt.Errorf("list roles: %w", err)
	}
	return page(&at, rows, roleOf, func(r *db.RolesRow) string { return place(r.Name, r.ID) }), nil
}

// Role shows one role, also one whose grants cannot be read: then Broken says why, and Grants has what could be made out.
func (s *Service) Role(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Role, error) {
	everywhere, visible, err := s.readable(p, "roles")
	if err != nil {
		return nil, err
	}
	return s.role(ctx, s.q, p, id, everywhere, visible)
}

// counts says which bindings count for the number that a role is shown with: those that the caller finds in the list of bindings. More would tell
// somebody of one project how others use the role.
func (s *Service) counts(p *core.Principal) (everywhere bool, projects []uuid.UUID, err error) {
	everywhere, projects, err = s.readable(p, "bindings")
	if core.Is(err, core.Forbidden) {
		return false, []uuid.UUID{}, nil
	}
	return everywhere, projects, err
}

func (s *Service) role(ctx context.Context, q *db.Queries, p *core.Principal, id uuid.UUID, everywhere bool, visible []uuid.UUID) (*admin.Role, error) {
	asked := db.RolesParams{ID: &id, Everywhere: everywhere, Visible: visible, Pattern: "%", MaxRows: 1}
	var err error
	if asked.CountsEverywhere, asked.Counts, err = s.counts(p); err != nil {
		return nil, err
	}
	rows, err := q.Roles(ctx, asked)
	if err != nil {
		return nil, fmt.Errorf("read a role: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("role")
	}
	out := roleOf(&rows[0])
	return &out, nil
}

func cleanRole(e *admin.RoleEdit) (grants json.RawMessage, err error) {
	if e.Name, err = slug("name", e.Name); err != nil {
		return nil, err
	}
	if e.Description, err = description(e.Description); err != nil {
		return nil, err
	}
	if e.Grants == nil {
		e.Grants = []authz.Grant{}
	}
	return authz.FormatGrants(e.Grants)
}

// CreateRole makes a role from what the caller may do.
func (s *Service) CreateRole(ctx context.Context, p *core.Principal, e admin.RoleEdit) (*admin.Role, error) {
	stored, err := cleanRole(&e)
	if err != nil {
		return nil, err
	}
	id := uuid.NewV7()
	var out *admin.Role
	c := admin.Change{Event: "policy.role.create", Action: core.AdminAccess, Resource: "roles/" + e.Name, Project: e.Project, Detail: e}
	err = s.change(ctx, p, c, func(x *change) (any, error) {
		if e.Project != core.NoProject {
			if _, err := x.project(e.Project); err != nil {
				return nil, err
			}
			// Two roles that look the same in a list, and one of them is everything.
			if isBuiltIn(e.Name) {
				return nil, builtInName()
			}
		}
		if err := x.covers(gift{grants: e.Grants, project: e.Project, until: x.now.Add(time.Microsecond)}); err != nil {
			return nil, err
		}
		if err := x.keepsLogOpen("", e.Grants); err != nil {
			return nil, err
		}
		if err := x.q.InsertRole(ctx, db.InsertRoleParams{
			ID: id, ProjectID: optional(e.Project), Name: e.Name, Description: e.Description, Grants: stored, UpdatedAt: x.now,
		}); err != nil {
			return nil, taken(err, "name", "there is a role with this name already")
		}
		out, err = x.role(ctx, x.q, p, id, true, nil)
		return about{ID: &id}, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func builtInName() error {
	e := core.Errorf(core.Conflict, "this is the name of a built-in role")
	e.Field = "name"
	return e
}

func isBuiltIn(name string) bool {
	return slices.ContainsFunc(builtInRoles, func(r builtInRole) bool { return r.name == name })
}

func (x *change) project(id uuid.UUID) (db.ProjectByIDRow, error) {
	row, err := x.q.ProjectByID(x.ctx, id)
	if row, err = found(row, err, "project"); core.Is(err, core.NotFound) {
		return row, invalid("project", "there is no such project")
	}
	return row, err
}

// lookUpRole finds out in which project a role is and how it is called, which the question for the right needs.
func (s *Service) lookUpRole(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Role, error) {
	everywhere, visible, err := s.readable(p, "roles")
	if err != nil {
		return nil, err
	}
	return s.role(ctx, s.q, p, id, everywhere, visible)
}

// lockRole reads a role again and makes sure that it is still the one that the caller was asked about.
func (x *change) lockRole(seen *admin.Role) (db.LockRoleRow, error) {
	now, err := x.q.LockRole(x.ctx, seen.ID)
	if now, err = found(now, err, "role"); err != nil {
		return now, err
	}
	if now.Name != seen.Name {
		return now, lost("role")
	}
	if now.BuiltIn {
		return now, core.Errorf(core.Forbidden, "built-in roles cannot be changed; make a role of your own")
	}
	return now, nil
}

// lost is the answer to an edit of something that has another revision by now.
func lost(what string) error {
	return conflict("somebody has changed this %s in the meantime; load it again", what)
}

// UpdateRole replaces a role. Its project stays.
//
// The caller has to hold everything that the role allows after the change, for as long as somebody has it, and also everything that the role
// refused and does not refuse any more. A role that cannot be read refuses everything.
func (s *Service) UpdateRole(ctx context.Context, p *core.Principal, id uuid.UUID, e admin.RoleEdit) (*admin.Role, error) {
	seen, err := s.lookUpRole(ctx, p, id)
	if err != nil {
		return nil, err
	}
	stored, err := cleanRole(&e)
	if err != nil {
		return nil, err
	}
	project := core.NoProject
	if seen.Project != nil {
		project = seen.Project.ID
	}
	if e.Project != core.NoProject && e.Project != project {
		return nil, invalid("project", "a role stays in its project; make a new one")
	}
	e.Project = project
	var out *admin.Role
	c := admin.Change{Event: "policy.role.update", Action: core.AdminAccess, Resource: "roles/" + seen.Name, Project: project, Detail: e}
	err = s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.lockRole(seen)
		if err != nil {
			return nil, err
		}
		if int(now.Revision) != e.Revision {
			return nil, lost("role")
		}
		if e.Name != now.Name {
			if err := x.may(c.Action, "roles/"+e.Name, project); err != nil {
				return nil, err
			}
			if project != core.NoProject && isBuiltIn(e.Name) {
				return nil, builtInName()
			}
		}
		gifts, err := x.giftsOfEdit(&now, stored, e.Grants)
		if err != nil {
			return nil, err
		}
		if err := x.covers(gifts...); err != nil {
			return nil, err
		}
		if len(gifts) > 0 {
			if err := x.keepsLogOpen("", e.Grants); err != nil {
				return nil, err
			}
		}
		if err := x.keepsAdministrator(func() error {
			if err := x.q.UpdateRole(ctx, db.UpdateRoleParams{ID: id, Name: e.Name, Description: e.Description, Grants: stored, UpdatedAt: x.now}); err != nil {
				return taken(err, "name", "there is a role with this name already")
			}
			return nil
		}); err != nil {
			return nil, err
		}
		out, err = x.role(ctx, x.q, p, id, true, nil)
		before := map[string]any{"name": now.Name, "description": now.Description, "revision": now.Revision}
		if len(gifts) > 0 { // the grants are others now
			before["grants"] = now.Grants
		}
		return map[string]any{"id": id, "before": before}, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// giftsOfEdit is what an edit of a role gives to those who have it, or will.
func (x *change) giftsOfEdit(now *db.LockRoleRow, stored json.RawMessage, grants []authz.Grant) ([]gift, error) {
	old, broken := authz.ParseGrants(now.Grants)
	if broken == nil {
		if same, err := authz.FormatGrants(old); err == nil && bytes.Equal(same, stored) {
			return nil, nil // a new description gives nothing
		}
	}
	places, err := x.q.PlacesOf(x.ctx, db.PlacesOfParams{RoleID: now.ID, Now: x.now})
	if err != nil {
		return nil, fmt.Errorf("read where a role is given: %w", err)
	}
	back := everything
	if broken == nil {
		back = authz.Lifted(old, grants)
	}
	whole := gift{grants: grants, project: value(now.ProjectID), until: x.now.Add(time.Microsecond)} // as for a new role
	var gifts []gift
	for _, b := range places {
		until := b.Until
		if b.Forever {
			until = time.Time{}
		}
		if whole.until = later(whole.until, until); len(back) > 0 {
			gifts = append(gifts, gift{back, value(b.ProjectID), until, now.Name})
		}
	}
	return append([]gift{whole}, gifts...), nil
}

// later compares two ends of a right. Zero is no end.
func later(a, b time.Time) time.Time {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	}
	if a.After(b) {
		return a
	}
	return b
}

// DeleteRole takes a role from everybody who has it.
func (s *Service) DeleteRole(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	seen, err := s.lookUpRole(ctx, p, id)
	if err != nil {
		return err
	}
	project := core.NoProject
	if seen.Project != nil {
		project = seen.Project.ID
	}
	c := admin.Change{Event: "policy.role.delete", Action: core.AdminAccess, Resource: "roles/" + seen.Name, Project: project, Detail: about{ID: &id}}
	return s.change(ctx, p, c, func(x *change) (any, error) {
		now, err := x.lockRole(seen)
		if err != nil {
			return nil, err
		}
		places, err := x.q.PlacesOf(ctx, db.PlacesOfParams{RoleID: id, Now: x.now})
		if err != nil {
			return nil, fmt.Errorf("read where a role is given: %w", err)
		}
		for _, b := range places {
			until := b.Until
			if b.Forever {
				until = time.Time{}
			}
			if err := x.covers(lifted(now.Name, now.Grants, value(b.ProjectID), until)); err != nil {
				return nil, err
			}
		}
		out := removed{"description": now.Description, "grants": now.Grants}
		if err := x.bindings(out, db.BindingsLostParams{RoleID: &id}, roomBesides); err != nil {
			return nil, err
		}
		if err := x.q.DeleteRole(ctx, id); err != nil {
			return nil, fmt.Errorf("delete a role: %w", err)
		}
		return out, nil
	})
}

// ---- Bindings ----

func bindingOf(r *db.BindingsRow) admin.Binding {
	kind, subject := subjectOf(r.UserID, r.GroupID, r.AgentID)
	out := admin.Binding{
		ID: r.ID, Role: admin.Ref{ID: r.RoleID, Name: r.RoleName}, Kind: kind, Subject: admin.Ref{ID: subject, Slug: r.SubjectSlug, Name: r.SubjectName},
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Configured: r.Configured,
	}
	if r.ProjectID != nil {
		out.Project = &admin.Ref{ID: *r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName}
	}
	if r.CreatedBy != nil {
		out.CreatedBy = &admin.Ref{ID: *r.CreatedBy, Name: r.CreatedByName}
	}
	if out.ExpiresAt.IsZero() {
		out.ExpiresAt = time.Time{} // without the time zone that the database added
	}
	return out
}

// namesOf is how the audit log names a binding.
func namesOf(b *admin.Binding) admin.Names {
	return admin.Names{Role: &b.Role, Kind: b.Kind, Subject: &b.Subject, Project: b.Project, Until: b.ExpiresAt}
}

// bindingsOf are the newest bindings of some people, groups and agents.
func (s *Service) bindingsOf(ctx context.Context, subjects ...uuid.UUID) ([]admin.Binding, error) {
	rows, err := s.q.Bindings(ctx, db.BindingsParams{Subjects: subjects, Everywhere: true, Visible: nil, Pattern: "%", BeforeID: uuid.Max(), MaxRows: mostShown})
	if err != nil {
		return nil, fmt.Errorf("read bindings: %w", err)
	}
	out := make([]admin.Binding, len(rows))
	for i := range rows {
		out[i] = bindingOf(&rows[i])
	}
	return out, nil
}

// Bindings lists the bindings that the caller may see, the newest first. Those that have expired are among them until somebody removes them.
func (s *Service) Bindings(ctx context.Context, p *core.Principal, f admin.BindingFilter) (admin.Page[admin.Binding], error) {
	everywhere, visible, err := s.readable(p, "bindings")
	if err != nil {
		return admin.Page[admin.Binding]{}, err
	}
	at, err := listing(f.Listing)
	if err != nil {
		return admin.Page[admin.Binding]{}, err
	}
	q := db.BindingsParams{
		RoleID: optional(f.Role), ProjectID: optional(f.Project), Subjects: []uuid.UUID{}, Everywhere: everywhere, Visible: visible, Pattern: at.pattern,
		BeforeID: at.descending(), MaxRows: at.rows(),
	}
	if f.Subject != (uuid.UUID{}) {
		q.Subjects = append(q.Subjects, f.Subject)
	}
	rows, err := s.q.Bindings(ctx, q)
	if err != nil {
		return admin.Page[admin.Binding]{}, fmt.Errorf("list bindings: %w", err)
	}
	return page(&at, rows, bindingOf, func(r *db.BindingsRow) string { return place("", r.ID) }), nil
}

// Binding shows one binding that the caller may see.
func (s *Service) Binding(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Binding, error) {
	everywhere, visible, err := s.readable(p, "bindings")
	if err != nil {
		return nil, err
	}
	rows, err := s.q.Bindings(ctx, db.BindingsParams{
		ID: &id, Subjects: []uuid.UUID{}, Everywhere: everywhere, Visible: visible, Pattern: "%", BeforeID: uuid.Max(), MaxRows: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("read a binding: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("binding")
	}
	out := bindingOf(&rows[0])
	return &out, nil
}

// Bind gives a role to a person, a group or an agent. When they have it already in the same place, until another time, that time is changed.
func (s *Service) Bind(ctx context.Context, p *core.Principal, b admin.NewBinding) (*admin.Binding, error) {
	var user, group, agent *uuid.UUID
	switch b.Kind {
	case authz.UserSubject:
		user = &b.Subject
	case authz.GroupSubject:
		group = &b.Subject
	case authz.AgentSubject:
		agent = &b.Subject
	default:
		return nil, invalid("kind", "must be user, group or agent")
	}
	if !b.ExpiresAt.IsZero() {
		if b.ExpiresAt = asStored(b.ExpiresAt); !b.ExpiresAt.After(s.now()) {
			return nil, invalid("expires_at", "must be in the future")
		}
		if !b.ExpiresAt.Before(authz.Forever) {
			return nil, invalid("expires_at", "is too far away; leave it out for a role without an end")
		}
	}
	var out admin.Binding
	c := admin.Change{Event: "policy.binding.create", Action: core.AdminAccess, Resource: "bindings", Project: b.Project, Detail: b}
	err := s.change(ctx, p, c, func(x *change) (any, error) {
		x.names.Until = b.ExpiresAt
		if b.Project != core.NoProject {
			project, err := x.project(b.Project)
			if err != nil {
				return nil, err
			}
			x.names.Project = &admin.Ref{ID: project.ID, Slug: project.Slug, Name: project.Name}
		}
		role, err := x.q.LockRole(ctx, b.Role)
		role, err = found(role, err, "role")
		if core.Is(err, core.NotFound) || err == nil && role.ProjectID != nil && *role.ProjectID != b.Project && x.reads(p, "roles", *role.ProjectID) != nil {
			return nil, invalid("role", "there is no such role")
		}
		if err != nil {
			return nil, err
		}
		x.names.Role = &admin.Ref{ID: role.ID, Name: role.Name}
		if role.ProjectID != nil && *role.ProjectID != b.Project {
			return nil, invalid("project", "the role %s belongs to a project and can be given in that project only", role.Name)
		}
		if err := x.subject(b.Kind, b.Subject); err != nil {
			return nil, err
		}
		grants, err := readable(role.Name, role.Grants)
		if err != nil {
			return nil, err
		}
		if err := x.covers(gift{grants, b.Project, b.ExpiresAt, role.Name}); err != nil {
			return nil, err
		}
		if err := x.keepsLogOpen(role.Name, grants); err != nil {
			return nil, err
		}

		before, err := x.q.SameBinding(ctx, db.SameBindingParams{RoleID: b.Role, ProjectID: optional(b.Project), UserID: user, GroupID: group, AgentID: agent})
		before, err = found(before, err, "binding")
		id, outcome := before.ID, map[string]any{"role": role.Name}
		switch {
		case core.Is(err, core.NotFound):
			id = uuid.NewV7()
			err = x.keepsAdministrator(func() error { // a role can refuse something
				if err := x.q.InsertBinding(ctx, db.InsertBindingParams{
					ID: id, RoleID: b.Role, ProjectID: optional(b.Project), UserID: user, GroupID: group, AgentID: agent, CreatedBy: person(p), CreatedAt: x.now,
					ExpiresAt: moment(b.ExpiresAt),
				}); err != nil {
					return fmt.Errorf("store: %w", err)
				}
				return nil
			})
		case err != nil:
		case before.ExpiresAt.Equal(b.ExpiresAt):
			return nil, conflict("they have the role %s there already", role.Name)
		default:
			outcome["until_before"] = before.ExpiresAt
			if later(before.ExpiresAt, b.ExpiresAt).Equal(before.ExpiresAt) { // what the role refuses ends sooner as well
				if err := x.covers(lifted(role.Name, role.Grants, b.Project, before.ExpiresAt)); err != nil {
					return nil, err
				}
			}
			err = x.keepsAdministrator(func() error {
				if err := x.q.MoveBinding(ctx, db.MoveBindingParams{ID: id, ExpiresAt: moment(b.ExpiresAt)}); err != nil {
					return fmt.Errorf("store: %w", err)
				}
				return nil
			})
		}
		if err != nil {
			return nil, err
		}
		rows, err := x.q.Bindings(ctx, db.BindingsParams{ID: &id, Subjects: []uuid.UUID{}, Everywhere: true, Pattern: "%", BeforeID: uuid.Max(), MaxRows: 1})
		row, err := only(rows, err, "binding")
		if err != nil {
			return nil, err
		}
		out, outcome["id"] = bindingOf(row), id
		return outcome, nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// subject makes sure that there is somebody to give a role to, and that they stay until the end of the change.
func (x *change) subject(kind authz.SubjectKind, id uuid.UUID) (err error) {
	who := &admin.Ref{ID: id}
	switch kind {
	case authz.UserSubject:
		var row db.LockUserRow
		row, err = x.q.LockUser(x.ctx, id)
		who.Name = row.DisplayName
	case authz.GroupSubject:
		var row db.LockGroupRow
		row, err = x.q.LockGroup(x.ctx, id)
		who.Name = row.Name
	case authz.AgentSubject:
		var row db.LockAgentByIDRow
		row, err = x.q.LockAgentByID(x.ctx, id)
		who.Slug, who.Name = row.Slug, row.Name
	}
	if _, err = found(0, err, "subject"); core.Is(err, core.NotFound) {
		return invalid("subject", "there is no such %s", map[authz.SubjectKind]string{authz.UserSubject: "person", authz.GroupSubject: "group", authz.AgentSubject: "agent"}[kind])
	}
	if err == nil {
		x.names.Kind, x.names.Subject = kind, who
	}
	return err
}

// Unbind takes a role from somebody.
func (s *Service) Unbind(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	everywhere, visible, err := s.readable(p, "bindings")
	if err != nil {
		return err
	}
	rows, err := s.q.Bindings(ctx, db.BindingsParams{ID: &id, Subjects: []uuid.UUID{}, Everywhere: everywhere, Visible: visible, Pattern: "%", BeforeID: uuid.Max(), MaxRows: 1})
	if err != nil {
		return fmt.Errorf("read a binding: %w", err)
	}
	if len(rows) == 0 {
		return core.Missing("binding")
	}
	seen := bindingOf(&rows[0])
	role, err := s.role(ctx, s.q, p, seen.Role.ID, true, nil)
	if err != nil {
		return err
	}
	project := value(rows[0].ProjectID)
	c := admin.Change{
		Event: "policy.binding.delete", Action: core.AdminAccess, Resource: "bindings", Project: project,
		Detail: map[string]any{"id": id, "role": seen.Role.Name, "kind": seen.Kind, "subject": seen.Subject.ID, "expires_at": moment(seen.ExpiresAt)},
		// It only takes something away, unless the role refuses something.
		Routine: role.Broken == "" && !slices.ContainsFunc(role.Grants, func(g authz.Grant) bool { return g.Effect == "deny" }),
	}
	return s.change(ctx, p, c, func(x *change) (any, error) {
		*x.names = namesOf(&seen)
		b, err := x.q.LockBinding(ctx, id)
		if b, err = found(b, err, "binding"); err != nil {
			return nil, err
		}
		if b.Configured {
			return nil, conflict("this binding comes from the configuration; take it out of auth.administrators")
		}
		now, err := x.q.LockRole(ctx, b.RoleID)
		if err != nil {
			return nil, fmt.Errorf("read a role: %w", err)
		}
		if back := lifted(now.Name, now.Grants, value(b.ProjectID), b.ExpiresAt); len(back.grants) > 0 {
			if c.Routine {
				return nil, justChanged()
			}
			if err := x.covers(back); err != nil {
				return nil, err
			}
		}
		return nil, x.keepsAdministrator(func() error {
			if err := x.q.DeleteBinding(ctx, id); err != nil {
				return fmt.Errorf("delete a binding: %w", err)
			}
			return nil
		})
	})
}
