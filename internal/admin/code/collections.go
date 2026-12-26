package code

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/telemetry"
	tools "example.com/gatehouse/internal/tools/code"
)

// shelves answers for one caller what they see of collections.
type shelves struct {
	s           *Service
	p           *core.Principal
	d           *codestore.Directory
	sight       *tools.Sight
	whole, read codestore.Reach
}

func (s *Service) shelves(p *core.Principal) (*shelves, error) {
	d, sight, err := s.sight(p)
	if err != nil {
		return nil, err
	}
	return &shelves{s, p, d, sight, sight.Reach(d, changing, []core.Action{core.AdminRead}), sight.Readable(d)}, nil
}

// see makes what the caller gets of a collection, or nil when they do not see it.
func (v *shelves) see(r *db.CollectionsRow) *admin.Collection {
	c := &admin.Collection{
		ID: r.ID, Slug: r.Slug, Name: r.Name, Description: r.Description, Project: admin.Ref{ID: r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName},
		RequireReview: r.RequireReview, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, UpdatedBy: ref(r.UpdatedBy, r.UpdatedByName), Revision: int(r.Revision),
	}
	manage := v.sight.May(core.AdminTools, r.Slug, "", r.ProjectID)
	c.May = admin.CollectionRights{Manage: manage && v.p.HasUser(), Write: v.p.HasUser() && v.sight.MayAll(core.CodeWrite, r.Slug, r.ProjectID)}
	seen := manage || v.sight.May(core.AdminRead, r.Slug, "", r.ProjectID) || v.sight.MayAll(core.CodeWrite, r.Slug, r.ProjectID) ||
		contains(&v.whole, r.ID, uuid.UUID{}) || contains(&v.read, r.ID, uuid.UUID{})
	if shelf := v.d.Collection(r.Slug); shelf != nil {
		for i := range shelf.Items {
			x := &shelf.Items[i]
			switch {
			case contains(&v.whole, shelf.ID, x.ID), x.Open && contains(&v.read, shelf.ID, x.ID):
				c.Items++
				seen = true
			case contains(&v.read, shelf.ID, x.ID): // has the right to something that is not published
				seen = true
			}
		}
	}
	if !seen {
		return nil
	}
	return c
}

// Collections lists those that the caller sees, by slug. Search looks at the name and the slug.
func (s *Service) Collections(ctx context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Collection], error) {
	page := admin.Page[admin.Collection]{Items: []admin.Collection{}}
	search, limit, err := listing(f.Listing)
	if err != nil {
		return page, err
	}
	if f.After != "" && !codestore.ValidCollection(f.After) {
		return page, badPlace
	}
	v, err := s.shelves(p)
	if err != nil {
		return page, err
	}
	params := db.CollectionsParams{Search: search, After: f.After, MaxRows: maxPage}
	if f.Project != core.NoProject {
		params.Project = &f.Project
	}
	for {
		rows, err := s.q.Collections(ctx, params)
		if err != nil {
			return page, fmt.Errorf("read collections: %w", err)
		}
		for i := range rows {
			c := v.see(&rows[i])
			if c == nil {
				continue
			}
			if len(page.Items) == limit {
				page.Next = page.Items[limit-1].Slug
				return page, nil
			}
			page.Items = append(page.Items, *c)
		}
		if len(rows) < maxPage {
			break
		}
		params.After = rows[len(rows)-1].Slug
	}
	if len(page.Items) == 0 && f.After == "" && search == "" {
		return page, unscoped(p)
	}
	return page, nil
}

// Collection returns one collection.
func (s *Service) Collection(ctx context.Context, p *core.Principal, slug string) (*admin.Collection, error) {
	r, err := s.collection(ctx, s.q, slug)
	if err != nil {
		return nil, err
	}
	v, err := s.shelves(p)
	if err != nil {
		return nil, err
	}
	if c := v.see(r); c != nil {
		return c, nil
	}
	if err := unscoped(p); err != nil {
		return nil, err
	}
	return nil, missingCollection
}

func (s *Service) collection(ctx context.Context, q *db.Queries, slug string) (*db.CollectionsRow, error) {
	if !codestore.ValidCollection(slug) {
		return nil, missingCollection
	}
	rows, err := q.Collections(ctx, db.CollectionsParams{One: slug, MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a collection: %w", err)
	}
	if len(rows) == 0 {
		return nil, missingCollection
	}
	return &rows[0], nil
}

// aboutCollection is what the audit log keeps of a collection.
type aboutCollection struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitzero"`
	RequireReview bool   `json:"require_review"`
}

// CreateCollection makes a collection without items.
func (s *Service) CreateCollection(ctx context.Context, p *core.Principal, e admin.CollectionEdit) (*admin.Collection, error) {
	if !codestore.ValidCollection(e.Slug) {
		return nil, invalid("slug", "has small letters and digits only, begins with a letter and has at most 24 characters, because it is part of the names of the tools; "+
			"api, code, files, repo, tool and whoami are taken")
	}
	c := admin.Change{Event: admin.EventCollectionCreate, Action: core.AdminTools, Resource: codestore.Resource(e.Slug, ""), Project: e.Project}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	if err := tidy(&e); err != nil {
		return nil, err
	}
	id := uuid.NewV7()
	c.Detail, c.Names = aboutCollection{e.Name, e.Description, e.RequireReview}, &admin.Names{Collection: &admin.Ref{ID: id, Slug: e.Slug, Name: e.Name}}
	err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		if err := s.still(ctx, q, p, c); err != nil {
			return nil, err
		}
		project, err := q.Project(ctx, e.Project)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, invalid("project", "there is no such project")
		}
		if err != nil {
			return nil, fmt.Errorf("read a project: %w", err)
		}
		c.Names.Project = &admin.Ref{ID: project.ID, Slug: project.Slug, Name: project.Name}
		err = q.InsertCollection(ctx, db.InsertCollectionParams{
			ID: id, ProjectID: e.Project, Slug: e.Slug, Name: e.Name, Description: e.Description, RequireReview: e.RequireReview, UpdatedBy: &p.UserID,
		})
		if constraint(err, uniqueViolation) {
			return nil, &core.Error{Kind: core.Conflict, Field: "slug", Message: "a collection with this short name exists already", Cause: err}
		}
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return s.Collection(ctx, p, e.Slug)
}

func tidy(e *admin.CollectionEdit) (err error) {
	if e.Name, err = line("name", e.Name, true); err != nil {
		return err
	}
	e.Description, err = lines("description", e.Description, maxDescription)
	return err
}

// aimCollection reads a collection and makes sure that the caller may manage it.
func (s *Service) aimCollection(ctx context.Context, p *core.Principal, slug, event string) (*db.CollectionsRow, admin.Change, error) {
	c := admin.Change{Event: event, Action: core.AdminTools, Resource: codestore.Resource(slug, "")}
	r, err := s.collection(ctx, s.q, slug)
	if err != nil {
		return nil, c, err
	}
	c.Project, c.Names = r.ProjectID, &admin.Names{Collection: &admin.Ref{ID: r.ID, Slug: r.Slug, Name: r.Name}}
	if err := s.may(ctx, p, c); err != nil {
		if core.Is(err, core.Forbidden) {
			if v, unknown := s.shelves(p); unknown == nil && v.see(r) == nil {
				err = missingCollection
			}
		}
		return nil, c, err
	}
	return r, c, nil
}

// UpdateCollection changes the name, the description and whether publishing needs a review. The slug and the project stay.
func (s *Service) UpdateCollection(ctx context.Context, p *core.Principal, slug string, e admin.CollectionEdit) (*admin.Collection, error) {
	r, c, err := s.aimCollection(ctx, p, slug, admin.EventCollectionUpdate)
	if err != nil {
		return nil, err
	}
	if err := tidy(&e); err != nil {
		return nil, err
	}
	c.Detail = aboutCollection{e.Name, e.Description, e.RequireReview}
	off := false
	err = s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		now, err := q.LockCollection(ctx, slug)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (now.ID != r.ID || int(now.Revision) != e.Revision) {
			return nil, stale
		}
		if err != nil {
			return nil, fmt.Errorf("lock a collection: %w", err)
		}
		if err := s.still(ctx, q, p, c); err != nil {
			return nil, err
		}
		off = now.RequireReview && !e.RequireReview
		if err := q.UpdateCollection(ctx, db.UpdateCollectionParams{ID: r.ID, Name: e.Name, Description: e.Description, RequireReview: e.RequireReview, UpdatedBy: &p.UserID}); err != nil {
			return nil, err
		}
		return map[string]any{"before": aboutCollection{r.Name, r.Description, now.RequireReview}}, nil
	})
	if err != nil {
		return nil, err
	}
	if off {
		s.reviewOff(ctx, p, &c)
	}
	return s.Collection(ctx, p, slug)
}

// reviewOff writes an event of its own, because whoever looks for a weak spot later searches for exactly this and not for every changed description. The
// change is done by now, and the event of it says the same, so a log that does not take this one is no reason to tell the caller about a failure.
func (s *Service) reviewOff(ctx context.Context, p *core.Principal, c *admin.Change) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := s.guard.Audit.LogSync(ctx, audit.Event{
		OccurredAt: s.now(), RequestID: telemetry.RequestID(ctx), Project: c.Project, Action: admin.EventCollectionReviewOff, Resource: c.Resource, Decision: audit.Allow, Status: audit.OK,
	}.By(p))
	if err != nil && s.guard.Log != nil {
		s.guard.Log.ErrorContext(ctx, "the audit log has no event of its own for a review that was switched off", "collection", c.Resource, "error", err)
	}
}

// DeleteCollection removes an empty collection, and the store of its tools with it.
func (s *Service) DeleteCollection(ctx context.Context, p *core.Principal, slug string) error {
	r, c, err := s.aimCollection(ctx, p, slug, admin.EventCollectionDelete)
	if err != nil {
		return err
	}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		now, err := q.LockCollection(ctx, slug)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && now.ID != r.ID {
			return nil, stale
		}
		if err != nil {
			return nil, fmt.Errorf("lock a collection: %w", err)
		}
		if err := s.still(ctx, q, p, c); err != nil {
			return nil, err
		}
		n, err := q.CountItems(ctx, r.ID)
		if err != nil {
			return nil, fmt.Errorf("count items: %w", err)
		}
		if n > 0 {
			// The caller can be somebody who does not see the items, and has a reason to know why nothing happens.
			return nil, core.Errorf(core.Conflict, "the collection still has items, also revoked ones count; only an empty one can be deleted")
		}
		return nil, q.DeleteCollection(ctx, r.ID)
	})
}
