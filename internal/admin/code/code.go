// Package code implements admin.Code: what people do with stored code. The rules are in package codestore, and here is where they hold.
//
// Every step is checked twice. Before the transaction comes what takes time: compiling, the test cases, the signature. Inside of it, with the item
// locked, comes everything again that somebody could have changed meanwhile: the content, the state, the authors, the approval, the setting of the
// collection, the modules, and whether the person is still there. So what is published is what was reviewed, to the byte, whatever happens at the same
// time. The database keeps the most important of these rules once more by itself (0022_code.sql).
//
// Whoever may not see something hears that it is not there. The audit log knows better.
package code

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	tools "example.com/gatehouse/internal/tools/code"
)

// Options are what a Service needs besides the Guard.
type Options struct {
	Library *tools.Library // the search and the names of everything that there is
	Opener  *codestore.Opener
	Keys    keys.Source
	Runner  codestore.Runner // nil: this installation has no executor, and programs cannot be submitted
}

// Service implements admin.Code.
type Service struct {
	guard *admin.Guard
	q     *db.Queries
	o     Options
}

var _ admin.Code = (*Service)(nil)

// New needs all options but Runner.
func New(g *admin.Guard, o Options) (*Service, error) {
	if o.Library == nil || o.Opener == nil || o.Keys == nil {
		return nil, errors.New("code: the library, the opener of signed versions or the keys are missing")
	}
	return &Service{guard: g, q: db.New(g.Pool), o: o}, nil
}

func (s *Service) now() time.Time {
	if s.guard.Now == nil {
		return time.Now()
	}
	return s.guard.Now()
}

var (
	missing           = core.Missing("item")
	missingCollection = core.Missing("collection")
	stale             = core.Errorf(core.Conflict, "somebody has changed this in the meantime; load it again")
	changedRights     = core.Errorf(core.Conflict, "your rights have just changed; try again")
	noPerson          = core.Errorf(core.Forbidden, "only a person can do this: at a browser, or with a token that acts for them")
)

// ---- Who sees what ----

// rights are what a caller may do with an item.
type rights struct {
	read, write, review, publish bool
	whole                        bool  // sees every version, and not only those that are published or deprecated
	scope                        error // when only the scope of a token is in the way of more
}

// sees reports whether the caller may see a version in this state.
func (r *rights) sees(status string) bool {
	return r.whole || r.read && codestore.Status(status).Open()
}

// hidden is the answer for what the caller does not see.
func (r *rights) hidden() error {
	if r.scope != nil {
		return r.scope
	}
	return missing
}

// rights asks the policy. The error is there when the caller sees nothing of the item, or when nobody can say.
func (s *Service) rights(p *core.Principal, collection, item string, project uuid.UUID) (rights, error) {
	var r rights
	var failed error
	ask := func(a core.Action, resource string) bool {
		err := s.guard.May(p, a, resource, project)
		switch {
		case err == nil:
			return true
		case core.Is(err, core.MissingScope):
			r.scope = err
		case !core.Is(err, core.Forbidden):
			failed = err // the policy cannot be read, or nobody has signed in
		}
		return false
	}
	name := codestore.Resource(collection, item)
	r.read, r.write, r.review, r.publish = ask(core.CodeRead, name), ask(core.CodeWrite, name), ask(core.CodeReview, name), ask(core.CodePublish, name)
	r.whole = r.write || r.review || r.publish || ask(core.AdminRead, codestore.Resource(collection, ""))
	switch {
	case failed != nil:
		return r, failed
	case !r.read && !r.whole:
		return r, r.hidden()
	}
	return r, nil
}

// may are the steps that somebody can take now, by the life cycle and by their rights.
func (r *rights) may(p *core.Principal, state codestore.State) []codestore.Step {
	out := []codestore.Step{}
	if !p.HasUser() {
		return out
	}
	for _, step := range codestore.Possible(state) {
		rule := codestore.RuleOf(step)
		if step != codestore.SignAgain && (r.has(rule.Need) || r.has(rule.Or)) {
			out = append(out, step)
		}
	}
	return out
}

func (r *rights) has(a core.Action) bool {
	switch a {
	case core.CodeWrite:
		return r.write
	case core.CodeReview:
		return r.review
	case core.CodePublish:
		return r.publish
	}
	return false
}

func (r *rights) item(p *core.Principal) admin.ItemRights {
	person := p.HasUser()
	return admin.ItemRights{Write: r.write && person, Review: r.review && person, Publish: r.publish && person}
}

// sight is for lists: what there is, and what the caller may do with all of it.
func (s *Service) sight(p *core.Principal) (*codestore.Directory, *tools.Sight, error) {
	if p == nil {
		return nil, nil, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, nil, err
	}
	d, err := s.o.Library.Directory()
	if err != nil {
		return nil, nil, err
	}
	return d, tools.Look(snap.Policy, p, s.now()), nil
}

// changing are the rights with which somebody sees every version.
var changing = []core.Action{core.CodeWrite, core.CodeReview, core.CodePublish}

// unscoped is the answer instead of an empty list, when the token has no scope for reading: an empty list would say that there is nothing.
func unscoped(p *core.Principal) error {
	if need := p.MissingScopes(core.CodeRead.Scopes()); len(need) > 0 {
		return &core.Error{Kind: core.MissingScope, Scopes: need, Message: "the token does not have the scope for this"}
	}
	return nil
}

// ---- Finding one ----

func (s *Service) row(ctx context.Context, collection, item string) (*db.ItemRow, error) {
	if !codestore.ValidCollection(collection) || !codestore.ValidItem(item) {
		return nil, missing
	}
	x, err := s.q.Item(ctx, db.ItemParams{Collection: collection, Item: item})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, missing
	}
	if err != nil {
		return nil, fmt.Errorf("read an item: %w", err)
	}
	return &x, nil
}

// find reads an item for a caller who sees it.
func (s *Service) find(ctx context.Context, p *core.Principal, collection, item string) (*db.ItemRow, rights, error) {
	x, err := s.row(ctx, collection, item)
	if err != nil {
		return nil, rights{}, err
	}
	r, err := s.of(p, x)
	return x, r, err
}

// of are the rights to an item. For whoever only reads, one of which nothing is published is not there.
func (s *Service) of(p *core.Principal, x *db.ItemRow) (rights, error) {
	r, err := s.rights(p, x.Collection, x.Slug, x.ProjectID)
	if err == nil && !r.whole && !x.Open {
		err = r.hidden()
	}
	return r, err
}

// version reads one that the caller sees. Number 0 is the current one.
func (s *Service) version(ctx context.Context, x *db.ItemRow, r *rights, number int) (*db.VersionRow, error) {
	if number < 0 || number > maxNumber {
		return nil, missing
	}
	v, err := s.q.Version(ctx, db.VersionParams{ItemID: x.ID, Number: int32(number)})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !r.sees(v.Status) {
		return nil, r.hidden()
	}
	if err != nil {
		return nil, fmt.Errorf("read a version: %w", err)
	}
	return &v, nil
}

const maxNumber = 1 << 30

func identity(x *db.ItemRow, number int32) codestore.Identity {
	return codestore.Identity{Collection: x.Collection, Item: x.Slug, Kind: codestore.Kind(x.Kind), Number: int(number)}
}

// ---- Changing one ----

// act describes a change of an item.
type act struct {
	event  string
	action core.Action
	detail any
	fresh  bool // needs a sign-in of a short time ago
}

// aim reads the item and makes sure that the caller may change it, before anything that takes time.
func (s *Service) aim(ctx context.Context, p *core.Principal, collection, item string, a act) (*db.ItemRow, rights, admin.Change, error) {
	x, err := s.row(ctx, collection, item)
	if err != nil {
		return nil, rights{}, admin.Change{}, err
	}
	c := admin.Change{
		Event: a.event, Action: a.action, Resource: codestore.Resource(x.Collection, x.Slug), Project: x.ProjectID, Detail: a.detail, Routine: !a.fresh,
		Names: &admin.Names{Collection: &admin.Ref{ID: x.CollectionID, Slug: x.Collection, Name: x.Collection}, Item: &admin.Ref{ID: x.ID, Slug: x.Slug, Name: x.Slug}},
	}
	refused := s.may(ctx, p, c)
	r, unseen := s.of(p, x)
	switch {
	case core.Is(refused, core.Forbidden) && core.Is(unseen, core.NotFound):
		return nil, r, c, unseen
	case refused != nil:
		return nil, r, c, refused
	}
	return x, r, c, unseen
}

// may asks the policy and for a fresh sign-in, if the change needs one. A refusal goes through Change, which writes it into the log.
func (s *Service) may(ctx context.Context, p *core.Principal, c admin.Change) error {
	if p != nil && !p.HasUser() {
		return s.refuse(ctx, p, c, noPerson)
	}
	fresh := c.Routine || p == nil || p.Credential != core.Session || s.now().Sub(p.SignedInAt).Abs() <= s.guard.Fresh
	if fresh && s.guard.Can(p, c.Action, c.Resource, c.Project) {
		return nil
	}
	return s.refuse(ctx, p, c, changedRights)
}

// refuse puts an attempt into the audit log and returns why it failed. When the policy has a reason of its own, that one comes first.
func (s *Service) refuse(ctx context.Context, p *core.Principal, c admin.Change, why error) error {
	return s.guard.Change(ctx, p, c, func(context.Context, pgx.Tx) (any, error) { return nil, why })
}

// change runs do with the item locked and its collection held as it is. By then the caller can have lost the right, and the person can be gone.
func (s *Service) change(ctx context.Context, p *core.Principal, c admin.Change, x *db.ItemRow, do func(ctx context.Context, q *db.Queries, wantsReview bool) (any, error)) error {
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		collection, err := q.HoldCollection(ctx, x.CollectionID)
		if err == nil {
			_, err = q.LockItem(ctx, x.ID)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, core.Errorf(core.Conflict, "the item was deleted in the meantime")
		}
		if err != nil {
			return nil, fmt.Errorf("lock an item: %w", err)
		}
		if err := s.still(ctx, q, p, c); err != nil {
			return nil, err
		}
		return do(ctx, q, collection.RequireReview)
	})
}

// still makes sure that the person is active, until the end of the transaction, and has the right after the wait for the lock.
func (s *Service) still(ctx context.Context, q *db.Queries, p *core.Principal, c admin.Change) error {
	if !p.HasUser() {
		return noPerson
	}
	if _, err := q.ActivePerson(ctx, p.UserID); errors.Is(err, pgx.ErrNoRows) {
		return core.Errorf(core.Forbidden, "your account was disabled")
	} else if err != nil {
		return fmt.Errorf("look for a person: %w", err)
	}
	return s.guard.May(p, c.Action, c.Resource, c.Project)
}

func ref(id *uuid.UUID, name *string) *admin.Ref {
	if id == nil {
		return nil
	}
	return &admin.Ref{ID: *id, Name: value(name)}
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// contains is for the few entries of a Reach that a page has to look up.
func contains(r *codestore.Reach, collection, item uuid.UUID) bool {
	return r.Everything || slices.Contains(r.Collections, collection) || slices.Contains(r.Items, item)
}
