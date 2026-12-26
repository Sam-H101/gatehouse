package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/tools/files"
)

// asking is how long a page waits for a number of the datanode that it can do without.
const asking = 5 * time.Second

// page collects what a caller sees of a list, in the order of the slugs. read brings the rows behind a slug, at most maxPage.
func page[Row, Item any](s *Service, p *core.Principal, k *kind, f admin.ResourceFilter, read func(search, after string) ([]Row, error),
	about func(*Row) (slug string, project uuid.UUID), make func(*viewer, *Row, sight) Item,
) (admin.Page[Item], error) {
	out := admin.Page[Item]{Items: []Item{}}
	search, limit, err := listing(f.Listing)
	if err != nil {
		return out, err
	}
	v, err := s.viewer(p)
	if err != nil {
		return out, err
	}
	last := ""
	for after := f.After; ; {
		rows, err := read(search, after)
		if err != nil {
			return out, err
		}
		for i := range rows {
			slug, project := about(&rows[i])
			after = slug
			how, err := v.sees(k, slug, project)
			if err != nil {
				return out, err
			}
			if how == hidden {
				continue
			}
			if len(out.Items) == limit {
				out.Next = last
				return out, nil
			}
			out.Items, last = append(out.Items, make(v, &rows[i], how)), slug
		}
		if len(rows) < maxPage {
			return out, nil
		}
	}
}

// Workspaces lists the workspaces that the caller may see by slug. Search looks at the name and the slug.
func (s *Service) Workspaces(ctx context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Workspace], error) {
	return page(s, p, workspaces, f, func(search, after string) ([]db.WorkspacesRow, error) {
		rows, err := s.q.Workspaces(ctx, db.WorkspacesParams{Search: search, After: after, Project: inProject(f.Project), MaxRows: maxPage})
		if err != nil {
			return nil, fmt.Errorf("read workspaces: %w", err)
		}
		return rows, nil
	}, func(r *db.WorkspacesRow) (string, uuid.UUID) { return r.Slug, r.ProjectID },
		func(_ *viewer, r *db.WorkspacesRow, how sight) admin.Workspace { return *workspace(r, how) })
}

func inProject(id uuid.UUID) *uuid.UUID {
	if id == core.NoProject {
		return nil
	}
	return &id
}

func person(id *uuid.UUID, name *string) *admin.Ref {
	if id == nil {
		return nil
	}
	return &admin.Ref{ID: *id, Name: value(name)}
}

func by(p *core.Principal) *uuid.UUID {
	if !p.HasUser() {
		return nil
	}
	return &p.UserID
}

func workspace(r *db.WorkspacesRow, how sight) *admin.Workspace {
	w := &admin.Workspace{
		ID: r.ID, Slug: r.Slug, Name: r.Name, Description: r.Description, Project: admin.Ref{ID: r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName},
		ReadOnly: r.ReadOnly, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Revision: int(r.Revision), Deny: []string{},
	}
	if how == whole {
		w.Mount, w.MaxBytes, w.MaxFiles, w.MaxFileSize, w.TrashDays = r.Mount, r.MaxBytes, int(r.MaxFiles), r.MaxFileSize, int(r.TrashDays)
		w.Deny, w.UpdatedBy = append(w.Deny, r.Deny...), person(r.UpdatedBy, r.UpdatedByName)
	}
	return w
}

// workspaceRow finds a workspace, whoever asks.
func (s *Service) workspaceRow(ctx context.Context, q *db.Queries, slug string) (*db.WorkspacesRow, error) {
	if !slugRule.MatchString(slug) {
		return nil, workspaces.missing
	}
	rows, err := q.Workspaces(ctx, db.WorkspacesParams{One: slug, MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a workspace: %w", err)
	}
	if len(rows) == 0 {
		return nil, workspaces.missing
	}
	return &rows[0], nil
}

// findWorkspace finds a workspace for a caller who sees it.
func (s *Service) findWorkspace(ctx context.Context, p *core.Principal, slug string) (*db.WorkspacesRow, *viewer, sight, error) {
	v, err := s.viewer(p)
	if err != nil {
		return nil, nil, hidden, err
	}
	r, err := s.workspaceRow(ctx, s.q, slug)
	if err != nil {
		return nil, nil, hidden, err
	}
	how, err := v.sees(workspaces, r.Slug, r.ProjectID)
	if err == nil && how == hidden {
		err = workspaces.missing
	}
	return r, v, how, err
}

// Workspace returns one workspace, with what the caller can do there.
func (s *Service) Workspace(ctx context.Context, p *core.Principal, slug string) (*admin.WorkspaceDetail, error) {
	r, v, how, err := s.findWorkspace(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	d := &admin.WorkspaceDetail{Workspace: *workspace(r, how)}
	q := v.query(workspaces, r.Slug, r.ProjectID)
	d.May = admin.WorkspaceRights{Settings: how == whole, Manage: s.guard.Can(p, core.AdminTools, workspaces.prefix+r.Slug, r.ProjectID)}
	if s.node == nil {
		d.Problem = core.Public(s.datanode()).Message
		return d, nil
	}
	d.May.Browse, d.May.Paths = v.can(files.List, q), v.paths(files.List, q)
	d.May.Trash = v.can(files.Trash, q)
	if !r.ReadOnly {
		for _, x := range []struct {
			tool string
			may  *bool
			on   *pathspec.Rules
		}{
			{files.Write, &d.May.Write, &d.May.On.Write},
			{files.MakeDirectory, &d.May.MakeFolder, &d.May.On.MakeFolder},
			{files.Move, &d.May.Move, &d.May.On.Move},
			{files.Delete, &d.May.Delete, &d.May.On.Delete},
			{files.Restore, &d.May.Restore, &d.May.On.Restore},
			{files.Purge, &d.May.Purge, &d.May.On.Purge},
		} {
			*x.may, *x.on = v.can(x.tool, q), v.rules(x.tool, q)
		}
		d.May.WritePaths = v.paths(files.Write, q)
	}
	if how == whole {
		d.Usage, d.Problem = s.usage(ctx, r)
	}
	return d, nil
}

func message(r *db.WorkspacesRow) *datanodev1.Workspace {
	return files.Message(&files.Settings{
		ID: r.ID, Mount: r.Mount, MaxBytes: r.MaxBytes, MaxFiles: r.MaxFiles, MaxFileSize: r.MaxFileSize, Deny: r.Deny, ReadOnly: r.ReadOnly,
	})
}

// usage asks how full a workspace is. A page that shows its settings must not fail because the datanode is away.
func (s *Service) usage(ctx context.Context, r *db.WorkspacesRow) (*admin.Usage, string) {
	ctx, cancel := context.WithTimeout(ctx, asking)
	defer cancel()
	u, err := s.node.Usage(ctx, datanodev1.UsageRequest_builder{Workspace: message(r)}.Build())
	if err != nil {
		return nil, core.Public(err).Message
	}
	return &admin.Usage{Bytes: u.GetBytes(), TrashBytes: u.GetTrashBytes(), Files: int(u.GetFiles())}, ""
}

// Mounts lists the shares of the datanode for a new workspace.
func (s *Service) Mounts(ctx context.Context, p *core.Principal) ([]string, error) {
	places, err := s.projects(p, workspaces)
	if err != nil {
		return nil, err
	}
	if len(places) == 0 {
		return nil, core.Errorf(core.Forbidden, "you do not have the right to do this")
	}
	list, err := s.mounts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(list))
	for i, m := range list {
		out[i] = m.GetName()
	}
	slices.Sort(out)
	return out, nil
}

func (s *Service) mounts(ctx context.Context) ([]*datanodev1.Mount, error) {
	if err := s.datanode(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, asking)
	defer cancel()
	res, err := s.node.Mounts(ctx, &datanodev1.MountsRequest{})
	if err != nil {
		return nil, err
	}
	return res.GetMounts(), nil
}

// WorkspaceProjects lists the projects for the form.
func (s *Service) WorkspaceProjects(_ context.Context, p *core.Principal) ([]admin.Ref, error) {
	return s.projects(p, workspaces)
}

// share checks the share of a new workspace. The datanode knows it, and nobody else.
func (s *Service) share(ctx context.Context, e *admin.WorkspaceEdit) error {
	if e.Mount == "" {
		return nil
	}
	list, err := s.mounts(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(m *datanodev1.Mount) bool { return m.GetName() == e.Mount })
	if i < 0 {
		return invalid("mount", "there is no share with this name in the settings of the datanode (datanode.mounts)")
	}
	if list[i].GetReadOnly() && !e.ReadOnly {
		return invalid("read_only", "the datanode may only read this share, so the workspace has to be read-only")
	}
	return nil
}

// project makes sure that the project of a new thing exists and stays while the transaction runs.
func project(ctx context.Context, q *db.Queries, id uuid.UUID, names *admin.Names) error {
	x, err := q.Project(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("project", "there is no such project")
	}
	if err != nil {
		return fmt.Errorf("read a project: %w", err)
	}
	names.Project = &admin.Ref{ID: x.ID, Slug: x.Slug, Name: x.Name}
	return nil
}

func (s *Service) CreateWorkspace(ctx context.Context, p *core.Principal, e admin.WorkspaceEdit) (*admin.Workspace, error) {
	if !slugRule.MatchString(e.Slug) {
		return nil, badSlug()
	}
	if e.Project == core.NoProject {
		return nil, invalid("project", "is missing")
	}
	c := admin.Change{Event: admin.EventWorkspaceCreate, Action: core.AdminTools, Resource: workspaces.prefix + e.Slug, Project: e.Project}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	if err := cleanWorkspace(&e, true); err != nil {
		return nil, err
	}
	if err := s.share(ctx, &e); err != nil {
		return nil, err
	}
	id := uuid.NewV7()
	c.Detail, c.Names = e, &admin.Names{Workspace: &admin.Ref{ID: id, Slug: e.Slug, Name: e.Name}}
	var made *admin.Workspace
	if err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := s.q.WithTx(tx)
		if err := project(ctx, q, e.Project, c.Names); err != nil {
			return nil, err
		}
		if err := q.InsertWorkspace(ctx, db.InsertWorkspaceParams{
			ID: id, ProjectID: e.Project, Slug: e.Slug, Name: e.Name, Description: e.Description, Mount: e.Mount, MaxBytes: e.MaxBytes,
			MaxFiles: int32(e.MaxFiles), MaxFileSize: e.MaxFileSize, Deny: e.Deny, ReadOnly: e.ReadOnly, TrashDays: int32(e.TrashDays), UpdatedBy: by(p), //nolint:gosec // G115: cleanWorkspace
		}); err != nil {
			return nil, taken(fmt.Errorf("store a workspace: %w", err))
		}
		r, err := s.workspaceRow(ctx, q, e.Slug)
		if err == nil {
			made = workspace(r, whole)
		}
		return nil, err
	}); err != nil {
		return nil, err
	}
	return made, nil
}

// changing finds a thing that somebody wants to change, and asks whether they may. Whoever does not see it hears that it is not there.
func (s *Service) changing(ctx context.Context, p *core.Principal, c *admin.Change, k *kind, slug string, id, project uuid.UUID, name, projectSlug, projectName string) error {
	c.Resource, c.Project = k.prefix+slug, project
	ref := &admin.Ref{ID: id, Slug: slug, Name: name}
	c.Names = &admin.Names{Project: &admin.Ref{ID: project, Slug: projectSlug, Name: projectName}}
	if k == workspaces {
		c.Names.Workspace = ref
	} else {
		c.Names.Repository = ref
	}
	return s.may(ctx, p, *c)
}

// locked reads a row again inside of the transaction, after nobody else can change it any more.
func locked[Row any](ctx context.Context, slug string, id uuid.UUID, lock func(context.Context, string) (uuid.UUID, error), read func() (*Row, error), missing error) (*Row, error) {
	switch now, err := lock(ctx, slug); {
	case errors.Is(err, pgx.ErrNoRows), err == nil && now != id: // deleted, or deleted and made again
		return nil, missing
	case err != nil:
		return nil, fmt.Errorf("lock %s: %w", slug, err)
	}
	return read()
}

func stale() error {
	return core.Errorf(core.Conflict, "somebody else has changed this in the meantime; look at it again before you save")
}

func (s *Service) UpdateWorkspace(ctx context.Context, p *core.Principal, slug string, e admin.WorkspaceEdit) (*admin.Workspace, error) {
	r, _, _, err := s.findWorkspace(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	e.Slug, e.Project, e.Mount = r.Slug, r.ProjectID, r.Mount
	c := admin.Change{Event: admin.EventWorkspaceUpdate, Action: core.AdminTools}
	if err := s.changing(ctx, p, &c, workspaces, r.Slug, r.ID, r.ProjectID, r.Name, r.ProjectSlug, r.ProjectName); err != nil {
		return nil, err
	}
	if err := cleanWorkspace(&e, false); err != nil {
		return nil, err
	}
	c.Detail = e
	var now *admin.Workspace
	if err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := s.q.WithTx(tx)
		old, err := locked(ctx, slug, r.ID, q.LockWorkspace, func() (*db.WorkspacesRow, error) { return s.workspaceRow(ctx, q, slug) }, workspaces.missing)
		if err != nil {
			return nil, err
		}
		if int(old.Revision) != e.Revision {
			return nil, stale()
		}
		if err := q.UpdateWorkspace(ctx, db.UpdateWorkspaceParams{
			ID: r.ID, Name: e.Name, Description: e.Description, MaxBytes: e.MaxBytes, MaxFiles: int32(e.MaxFiles), MaxFileSize: e.MaxFileSize, //nolint:gosec // G115: cleanWorkspace
			Deny: e.Deny, ReadOnly: e.ReadOnly, TrashDays: int32(e.TrashDays), UpdatedBy: by(p), //nolint:gosec // G115: cleanWorkspace
		}); err != nil {
			return nil, fmt.Errorf("store a workspace: %w", err)
		}
		r, err := s.workspaceRow(ctx, q, slug)
		if err != nil {
			return nil, err
		}
		now = workspace(r, whole)
		b := before{}
		b.add("name", old.Name, e.Name)
		b.add("description", old.Description, e.Description)
		b.add("max_bytes", old.MaxBytes, e.MaxBytes)
		b.add("max_files", int(old.MaxFiles), e.MaxFiles)
		b.add("max_file_size", old.MaxFileSize, e.MaxFileSize)
		b.add("read_only", old.ReadOnly, e.ReadOnly)
		b.add("trash_days", int(old.TrashDays), e.TrashDays)
		if !slices.Equal(old.Deny, e.Deny) {
			b["deny"] = old.Deny
		}
		return b.outcome(), nil
	}); err != nil {
		return nil, err
	}
	return now, nil
}

// before has the values that a change has replaced, for the audit log.
type before map[string]any

func (b before) add(name string, old, now any) {
	if old != now {
		b[name] = old
	}
}

func (b before) outcome() any { return map[string]any{"before": b} }

// was has something that has been deleted, for the audit log: nothing else remembers it.
func was(e any) any { return map[string]any{"was": e} }

func (s *Service) DeleteWorkspace(ctx context.Context, p *core.Principal, slug string) error {
	r, _, _, err := s.findWorkspace(ctx, p, slug)
	if err != nil {
		return err
	}
	c := admin.Change{Event: admin.EventWorkspaceDelete, Action: core.AdminTools}
	if err := s.changing(ctx, p, &c, workspaces, r.Slug, r.ID, r.ProjectID, r.Name, r.ProjectSlug, r.ProjectName); err != nil {
		return err
	}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := s.q.WithTx(tx)
		old, err := locked(ctx, slug, r.ID, q.LockWorkspace, func() (*db.WorkspacesRow, error) { return s.workspaceRow(ctx, q, slug) }, workspaces.missing)
		if err != nil {
			return nil, err
		}
		if r.Mount == "" { // what is on a share belongs to whoever put it there
			if err := q.Leftover(ctx, db.LeftoverParams{Kind: kindWorkspace, ObjectID: r.ID, Slug: r.Slug}); err != nil {
				return nil, fmt.Errorf("note the files of a workspace for removal: %w", err)
			}
		}
		if err := q.DeleteWorkspace(ctx, r.ID); err != nil {
			return nil, fmt.Errorf("delete a workspace: %w", err)
		}
		return was(admin.WorkspaceEdit{
			Slug: old.Slug, Name: old.Name, Description: old.Description, Project: old.ProjectID, Mount: old.Mount, MaxBytes: old.MaxBytes,
			MaxFiles: int(old.MaxFiles), MaxFileSize: old.MaxFileSize, Deny: old.Deny, ReadOnly: old.ReadOnly, TrashDays: int(old.TrashDays), Revision: int(old.Revision),
		}), nil
	})
}
