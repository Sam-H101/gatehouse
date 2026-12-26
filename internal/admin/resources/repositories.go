package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/repo"
)

// Kinds of tools.removals.
const (
	kindWorkspace  = "workspace"
	kindRepository = "repository"
)

// secretLabel binds a sealed credential to its row, so that nobody who can write to the table can put it into another place.
func secretLabel(id uuid.UUID) string { return "tools.secrets/" + id.String() }

// Repositories lists the repositories that the caller may see by slug. Search looks at the name and the slug.
func (s *Service) Repositories(ctx context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Repository], error) {
	return page(s, p, repositories, f, func(search, after string) ([]db.RepositoriesRow, error) {
		rows, err := s.q.Repositories(ctx, db.RepositoriesParams{Search: search, After: after, Project: inProject(f.Project), MaxRows: maxPage})
		if err != nil {
			return nil, fmt.Errorf("read repositories: %w", err)
		}
		return rows, nil
	}, func(r *db.RepositoriesRow) (string, uuid.UUID) { return r.Slug, r.ProjectID },
		func(v *viewer, r *db.RepositoriesRow, how sight) admin.Repository { return *s.repository(v, r, how) })
}

func (s *Service) repository(v *viewer, r *db.RepositoriesRow, how sight) *admin.Repository {
	q, resource := v.query(repositories, r.Slug, r.ProjectID), repositories.prefix+r.Slug
	x := &admin.Repository{
		ID: r.ID, Slug: r.Slug, Name: r.Name, Description: r.Description, Project: admin.Ref{ID: r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName},
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, Revision: int(r.Revision), Networks: nil, Sync: syncOf(r),
		May: admin.RepositoryRights{Settings: how == whole, Manage: s.guard.Can(v.p, core.AdminTools, resource, r.ProjectID)},
	}
	x.May.Sync = x.May.Manage || s.guard.Can(v.p, core.AdminMaintenance, resource, r.ProjectID)
	if s.node != nil {
		x.May.Browse, x.May.Paths = v.can(repo.Tree, q), v.paths(repo.Tree, q)
	}
	if how != whole {
		// How fresh the mirror is, everybody who uses it has to know. Why a sync has failed is about the settings.
		x.Sync.Error, x.Sync.Failures = "", 0
		return x
	}
	x.URL, x.Auth, x.Username, x.HasCredential, x.HostKey, x.CA = r.Url, admin.RepositoryAuth(r.AuthKind), r.Username, r.SecretID != nil, value(r.HostKey), value(r.CaPem)
	x.Networks, x.SyncMinutes, x.MaxBytes, x.UpdatedBy = r.AllowNetworks, int(r.SyncMinutes), r.MaxBytes, person(r.UpdatedBy, r.UpdatedByName)
	return x
}

func syncOf(r *db.RepositoriesRow) admin.RepositorySync {
	y := admin.RepositorySync{
		State: admin.SyncNever, StartedAt: value(r.StartedAt), FinishedAt: value(r.FinishedAt), SucceededAt: value(r.SucceededAt), NextAt: value(r.NextAt), Error: value(r.Error),
		Failures: int(value(r.Failures)), DefaultRef: value(r.DefaultRef), Refs: int(value(r.Refs)), Bytes: value(r.SizeBytes),
	}
	switch {
	case r.Running:
		y.State = admin.SyncRunning
	case r.Due:
		y.State = admin.SyncWaiting
	case y.Error != "":
		y.State = admin.SyncFailed
	case !y.SucceededAt.IsZero():
		y.State = admin.SyncOK
	}
	return y
}

func (s *Service) repositoryRow(ctx context.Context, q *db.Queries, slug string) (*db.RepositoriesRow, error) {
	if !slugRule.MatchString(slug) {
		return nil, repositories.missing
	}
	rows, err := q.Repositories(ctx, db.RepositoriesParams{One: slug, MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a repository: %w", err)
	}
	if len(rows) == 0 {
		return nil, repositories.missing
	}
	return &rows[0], nil
}

func (s *Service) findRepository(ctx context.Context, p *core.Principal, slug string) (*db.RepositoriesRow, *viewer, sight, error) {
	v, err := s.viewer(p)
	if err != nil {
		return nil, nil, hidden, err
	}
	r, err := s.repositoryRow(ctx, s.q, slug)
	if err != nil {
		return nil, nil, hidden, err
	}
	how, err := v.sees(repositories, r.Slug, r.ProjectID)
	if err == nil && how == hidden {
		err = repositories.missing
	}
	return r, v, how, err
}

func (s *Service) Repository(ctx context.Context, p *core.Principal, slug string) (*admin.Repository, error) {
	r, v, how, err := s.findRepository(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	return s.repository(v, r, how), nil
}

// RepositoryProjects lists the projects for the form.
func (s *Service) RepositoryProjects(_ context.Context, p *core.Principal) ([]admin.Ref, error) {
	return s.projects(p, repositories)
}

// asked is what the audit log keeps of an edit. Certificates stand there as a hash, which tells whether they were exchanged.
type asked struct {
	admin.RepositoryEdit
	CA         string `json:"ca,omitzero"`
	Credential string `json:"credential,omitzero"` // "new", "removed" or nothing
}

func fingerprint(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// secret seals a new credential under an id of its own, so that a sealed one never belongs to two states of a repository.
func (s *Service) secret(ctx context.Context, c *admin.Secret) (*uuid.UUID, []byte, error) {
	if c == nil {
		return nil, nil, nil
	}
	id := uuid.NewV7()
	sealed, err := s.o.Box.Seal(ctx, secretLabel(id), []byte(c.Reveal()))
	if err != nil {
		return nil, nil, fmt.Errorf("seal a credential: %w", err)
	}
	return &id, sealed, nil
}

func needsCredential(e *admin.RepositoryEdit) error {
	switch e.Auth {
	case admin.RepositoryBasic:
		return invalid("credential", "enter the password or the access token")
	case admin.RepositoryKey:
		return invalid("credential", "enter the private key")
	case admin.RepositoryPublic:
	}
	return nil
}

func (s *Service) CreateRepository(ctx context.Context, p *core.Principal, e admin.RepositoryEdit) (*admin.Repository, error) {
	if !slugRule.MatchString(e.Slug) {
		return nil, badSlug()
	}
	if e.Project == core.NoProject {
		return nil, invalid("project", "is missing")
	}
	c := admin.Change{Event: admin.EventRepositoryCreate, Action: core.AdminTools, Resource: repositories.prefix + e.Slug, Project: e.Project}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	if err := cleanRepository(&e, s.o.Opened, true); err != nil {
		return nil, err
	}
	if e.Credential == nil {
		if err := needsCredential(&e); err != nil {
			return nil, err
		}
	}
	secret, sealed, err := s.secret(ctx, e.Credential)
	if err != nil {
		return nil, err
	}
	id, detail := uuid.NewV7(), asked{RepositoryEdit: e, CA: fingerprint(e.CA)}
	if secret != nil {
		detail.Credential = "new"
	}
	c.Detail, c.Names = detail, &admin.Names{Repository: &admin.Ref{ID: id, Slug: e.Slug, Name: e.Name}}
	if err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := s.q.WithTx(tx)
		if err := project(ctx, q, e.Project, c.Names); err != nil {
			return nil, err
		}
		if secret != nil {
			if err := q.InsertSecret(ctx, db.InsertSecretParams{ID: *secret, ProjectID: e.Project, Sealed: sealed, UpdatedBy: by(p)}); err != nil {
				return nil, fmt.Errorf("store a credential: %w", err)
			}
		}
		if err := q.InsertRepository(ctx, db.InsertRepositoryParams{
			ID: id, ProjectID: e.Project, Slug: e.Slug, Name: e.Name, Description: e.Description, Url: e.URL, AuthKind: string(e.Auth), Username: e.Username,
			SecretID: secret, HostKey: optional(e.HostKey), CaPem: optional(e.CA), AllowNetworks: e.Networks, SyncMinutes: int32(e.SyncMinutes), //nolint:gosec // G115: cleanRepository
			MaxBytes: e.MaxBytes, UpdatedBy: by(p),
		}); err != nil {
			return nil, taken(fmt.Errorf("store a repository: %w", err))
		}
		if err := q.InsertSync(ctx, id); err != nil {
			return nil, fmt.Errorf("ask for the first sync: %w", err)
		}
		return nil, nil
	}); err != nil {
		return nil, err
	}
	s.o.Wake()
	return s.afterwards(ctx, p, e.Slug)
}

// afterwards shows a repository to whoever has just changed it. The change stands, so their rights are those of the change.
func (s *Service) afterwards(ctx context.Context, p *core.Principal, slug string) (*admin.Repository, error) {
	v, err := s.viewer(p)
	if err != nil {
		return nil, err
	}
	r, err := s.repositoryRow(ctx, s.q, slug)
	if err != nil {
		return nil, err
	}
	return s.repository(v, r, whole), nil
}

func (s *Service) UpdateRepository(ctx context.Context, p *core.Principal, slug string, e admin.RepositoryEdit) (*admin.Repository, error) {
	r, _, _, err := s.findRepository(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	e.Slug, e.Project = r.Slug, r.ProjectID
	c := admin.Change{Event: admin.EventRepositoryUpdate, Action: core.AdminTools}
	if err := s.changing(ctx, p, &c, repositories, r.Slug, r.ID, r.ProjectID, r.Name, r.ProjectSlug, r.ProjectName); err != nil {
		return nil, err
	}
	if err := cleanRepository(&e, s.o.Opened, false); err != nil {
		return nil, err
	}
	secret, sealed, err := s.secret(ctx, e.Credential)
	if err != nil {
		return nil, err
	}
	detail := asked{RepositoryEdit: e, CA: fingerprint(e.CA)}
	switch {
	case secret != nil:
		detail.Credential = "new"
	case e.Auth == admin.RepositoryPublic && r.SecretID != nil:
		detail.Credential = "removed"
	}
	c.Detail = detail
	again := false
	if err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := s.q.WithTx(tx)
		old, err := locked(ctx, slug, r.ID, q.LockRepository, func() (*db.RepositoriesRow, error) { return s.repositoryRow(ctx, q, slug) }, repositories.missing)
		if err != nil {
			return nil, err
		}
		if int(old.Revision) != e.Revision {
			return nil, stale()
		}
		b := before{}
		b.add("url", old.Url, e.URL)
		b.add("auth", old.AuthKind, string(e.Auth))
		b.add("username", old.Username, e.Username)
		b.add("host_key", value(old.HostKey), e.HostKey)
		b.add("ca", fingerprint(value(old.CaPem)), fingerprint(e.CA))
		if !slices.Equal(old.AllowNetworks, e.Networks) {
			b["networks"] = old.AllowNetworks
		}
		elsewhere := len(b) > 0
		keep := secret
		if secret == nil && e.Auth != admin.RepositoryPublic {
			// The stored credential was entered for exactly this place. Whoever may edit must not be able to send it to a host of their choice.
			switch keep = old.SecretID; {
			case keep == nil:
				return nil, needsCredential(&e)
			case elsewhere:
				return nil, invalid("credential", "enter the credential again: it was given for the address, the way to sign in, the key of the host, the certificates and the networks as they were")
			}
		}
		if secret != nil {
			if err := q.InsertSecret(ctx, db.InsertSecretParams{ID: *secret, ProjectID: r.ProjectID, Sealed: sealed, UpdatedBy: by(p)}); err != nil {
				return nil, fmt.Errorf("store a credential: %w", err)
			}
		}
		if err := q.UpdateRepository(ctx, db.UpdateRepositoryParams{
			ID: r.ID, Name: e.Name, Description: e.Description, Url: e.URL, AuthKind: string(e.Auth), Username: e.Username, SecretID: keep,
			HostKey: optional(e.HostKey), CaPem: optional(e.CA), AllowNetworks: e.Networks, SyncMinutes: int32(e.SyncMinutes), MaxBytes: e.MaxBytes, UpdatedBy: by(p), //nolint:gosec // G115: cleanRepository
		}); err != nil {
			return nil, fmt.Errorf("store a repository: %w", err)
		}
		if old.SecretID != nil && (keep == nil || *keep != *old.SecretID) {
			if err := q.DeleteSecret(ctx, *old.SecretID); err != nil {
				return nil, fmt.Errorf("delete the old credential: %w", err)
			}
		}
		b.add("name", old.Name, e.Name)
		b.add("description", old.Description, e.Description)
		b.add("sync_minutes", int(old.SyncMinutes), e.SyncMinutes)
		b.add("max_bytes", old.MaxBytes, e.MaxBytes)
		if again = elsewhere || secret != nil || old.MaxBytes != e.MaxBytes || int(old.SyncMinutes) > e.SyncMinutes; again {
			if _, err := q.RequestSync(ctx, db.RequestSyncParams{RepositoryID: r.ID, Again: true}); err != nil {
				return nil, fmt.Errorf("ask for a sync: %w", err)
			}
		}
		return b.outcome(), nil
	}); err != nil {
		return nil, err
	}
	if again {
		s.o.Wake()
	}
	return s.afterwards(ctx, p, slug)
}

func (s *Service) DeleteRepository(ctx context.Context, p *core.Principal, slug string) error {
	r, _, _, err := s.findRepository(ctx, p, slug)
	if err != nil {
		return err
	}
	c := admin.Change{Event: admin.EventRepositoryDelete, Action: core.AdminTools}
	if err := s.changing(ctx, p, &c, repositories, r.Slug, r.ID, r.ProjectID, r.Name, r.ProjectSlug, r.ProjectName); err != nil {
		return err
	}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := s.q.WithTx(tx)
		old, err := locked(ctx, slug, r.ID, q.LockRepository, func() (*db.RepositoriesRow, error) { return s.repositoryRow(ctx, q, slug) }, repositories.missing)
		if err != nil {
			return nil, err
		}
		if err := q.Leftover(ctx, db.LeftoverParams{Kind: kindRepository, ObjectID: r.ID, Slug: r.Slug}); err != nil {
			return nil, fmt.Errorf("note a mirror for removal: %w", err)
		}
		if err := q.DeleteRepository(ctx, r.ID); err != nil { // and its line in repository_sync: whoever syncs it notices
			return nil, fmt.Errorf("delete a repository: %w", err)
		}
		if old.SecretID != nil {
			if err := q.DeleteSecret(ctx, *old.SecretID); err != nil {
				return nil, fmt.Errorf("delete a credential: %w", err)
			}
		}
		return was(asked{CA: fingerprint(value(old.CaPem)), RepositoryEdit: admin.RepositoryEdit{
			Slug: old.Slug, Name: old.Name, Description: old.Description, Project: old.ProjectID, URL: old.Url, Auth: admin.RepositoryAuth(old.AuthKind), Username: old.Username,
			HostKey: value(old.HostKey), Networks: old.AllowNetworks, SyncMinutes: int(old.SyncMinutes), MaxBytes: old.MaxBytes, Revision: int(old.Revision),
		}}), nil
	})
}

// SyncRepository makes a repository due. Whoever keeps the installation running may do it without seeing the settings.
func (s *Service) SyncRepository(ctx context.Context, p *core.Principal, slug string) error {
	v, err := s.viewer(p)
	if err != nil {
		return err
	}
	r, err := s.repositoryRow(ctx, s.q, slug)
	if err != nil {
		return err
	}
	c := admin.Change{Event: admin.EventRepositorySync, Action: core.AdminTools, Routine: true}
	resource := repositories.prefix + r.Slug
	if s.guard.Can(p, core.AdminMaintenance, resource, r.ProjectID) {
		c.Action = core.AdminMaintenance
	} else if how, err := v.sees(repositories, r.Slug, r.ProjectID); err != nil {
		return err
	} else if how == hidden {
		return repositories.missing
	}
	if err := s.changing(ctx, p, &c, repositories, r.Slug, r.ID, r.ProjectID, r.Name, r.ProjectSlug, r.ProjectName); err != nil {
		return err
	}
	if err := s.datanode(); err != nil {
		return err
	}
	if err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		n, err := s.q.WithTx(tx).RequestSync(ctx, db.RequestSyncParams{RepositoryID: r.ID})
		if err != nil {
			return nil, fmt.Errorf("ask for a sync: %w", err)
		}
		return map[string]any{"waiting_already": n == 0}, nil
	}); err != nil {
		return err
	}
	s.o.Wake()
	return nil
}
