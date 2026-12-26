package codestore

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"uuid"

	"example.com/gatehouse/internal/codestore/db"
)

// Directory is every item that there is, by name. The policy decides by names and projects, and the queries take ids, so somebody has to know both. A
// replica reads it with each snapshot. The names, the kind and the project of an id never change, so an old directory can miss an item and is never wrong
// about one.
type Directory struct {
	Collections []*Shelf // by slug
}

// Shelf is a collection with its items.
type Shelf struct {
	ID, Project uuid.UUID
	Slug        string
	Items       []Entry // by slug
}

// Entry is an item.
type Entry struct {
	ID         uuid.UUID
	Slug       string
	Kind       Kind
	Open       bool              // it has a version that is published or deprecated
	Hash       [sha256.Size]byte // of its current version; zero: there is none
	Deprecated bool              // the current one is
}

// Current reports whether callers get a version of the item.
func (e *Entry) Current() bool { return e.Hash != [sha256.Size]byte{} }

// ReadDirectory reads it. q can be the transaction of a snapshot.
func ReadDirectory(ctx context.Context, q db.DBTX) (*Directory, error) {
	rows, err := db.New(q).Directory(ctx)
	if err != nil {
		return nil, fmt.Errorf("the directory of stored code: %w", err)
	}
	d := &Directory{}
	var last *Shelf
	for _, r := range rows {
		if last == nil || last.ID != r.CollectionID {
			last = &Shelf{ID: r.CollectionID, Project: r.ProjectID, Slug: r.Collection}
			d.Collections = append(d.Collections, last)
		}
		if r.ItemID == nil || r.Item == nil || r.Kind == nil {
			continue
		}
		e := Entry{ID: *r.ItemID, Slug: *r.Item, Kind: Kind(*r.Kind), Open: r.Open, Deprecated: r.Deprecated}
		copy(e.Hash[:], r.ContentHash)
		last.Items = append(last.Items, e)
	}
	return d, nil
}

// RevokedModules says which of some versions do not work, because a module that they load was revoked. It counts for tools and for modules.
func RevokedModules(ctx context.Context, q db.DBTX, versions []uuid.UUID) (map[uuid.UUID][]Load, error) {
	if len(versions) == 0 {
		return nil, nil
	}
	rows, err := db.New(q).RevokedModules(ctx, versions)
	if err != nil {
		return nil, fmt.Errorf("look for revoked modules: %w", err)
	}
	out := map[uuid.UUID][]Load{}
	for _, r := range rows {
		out[r.VersionID] = append(out[r.VersionID], Load{Module: Path(r.Collection, r.Item), Version: int(r.Number)})
	}
	return out, nil
}

// Collection finds one by its slug.
func (d *Directory) Collection(slug string) *Shelf {
	i, ok := slices.BinarySearchFunc(d.Collections, slug, func(s *Shelf, slug string) int { return strings.Compare(s.Slug, slug) })
	if !ok {
		return nil
	}
	return d.Collections[i]
}

// Reach is the items that somebody may see, as the queries take them. Whoever makes one has asked the policy.
type Reach struct {
	Everything  bool        // also what this replica has not heard of yet
	Collections []uuid.UUID // with all of their items
	Items       []uuid.UUID // single ones of other collections
}

// Empty reports whether nothing can be seen.
func (r *Reach) Empty() bool { return !r.Everything && len(r.Collections) == 0 && len(r.Items) == 0 }

// In is the part of a Reach in one collection. nil is a collection that does not exist.
func (r *Reach) In(s *Shelf) Reach {
	switch {
	case s == nil:
		return Reach{}
	case r.Everything || slices.Contains(r.Collections, s.ID):
		return Reach{Collections: []uuid.UUID{s.ID}}
	}
	var out Reach
	for i := range s.Items {
		if slices.Contains(r.Items, s.Items[i].ID) {
			out.Items = append(out.Items, s.Items[i].ID)
		}
	}
	return out
}
