package code

import (
	"slices"
	"time"
	"uuid"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

// Sight says what one caller may do with stored code at one moment. The tools, the resources, the prompts, the search and the pages all ask it, so nobody
// finds in one of them what another hides.
type Sight struct {
	policy authz.Authorizer
	p      *core.Principal
	now    time.Time
}

// Look makes the Sight of a caller.
func Look(policy authz.Authorizer, p *core.Principal, now time.Time) *Sight {
	return &Sight{policy, p, now}
}

// scoped reports whether the credential carries an action at all. A token of an OAuth client never has the scope admin; see admin.Ask.
func (s *Sight) scoped(action core.Action) bool {
	scopes := action.Scopes()
	return len(s.p.MissingScopes(scopes)) == 0 &&
		(s.p.Credential == core.Session || s.p.Credential == core.APIToken || !slices.Contains(scopes, core.ScopeAdmin))
}

// May reports whether the caller has a right to an item, or with an empty item to the collection. A grant that demands a confirmation or has a limit does
// not count, because only the path of a tool call can keep that promise.
func (s *Sight) May(action core.Action, collection, item string, project uuid.UUID) bool {
	d := s.policy.Decide(s.p, &authz.Query{Action: action, Resource: codestore.Resource(collection, item), Project: project, Scopes: action.Scopes(), Now: s.now})
	return d.Allowed && d.Confirm == core.ConfirmNone && len(d.Limits) == 0 && s.scoped(action)
}

// Reach finds everything to which the caller has at least one of some rights. ofCollection are rights that are asked for a collection and count for all
// that is in it, such as admin:read.
func (s *Sight) Reach(d *codestore.Directory, ofItem, ofCollection []core.Action) codestore.Reach {
	ofItem = slices.DeleteFunc(slices.Clone(ofItem), func(a core.Action) bool { return !s.scoped(a) })
	ofCollection = slices.DeleteFunc(slices.Clone(ofCollection), func(a core.Action) bool { return !s.scoped(a) })
	// Most callers have a right to everything, or to whole collections. That is one question, and not one for each item.
	if slices.ContainsFunc(ofItem, func(a core.Action) bool { return s.covers(a, "code/*/*", core.NoProject) }) ||
		slices.ContainsFunc(ofCollection, func(a core.Action) bool { return s.covers(a, "code/*", core.NoProject) }) {
		return codestore.Reach{Everything: true}
	}
	var r codestore.Reach
	for _, c := range d.Collections {
		if slices.ContainsFunc(ofCollection, func(a core.Action) bool { return s.May(a, c.Slug, "", c.Project) }) ||
			slices.ContainsFunc(ofItem, func(a core.Action) bool { return s.covers(a, codestore.Resource(c.Slug, "*"), c.Project) }) {
			r.Collections = append(r.Collections, c.ID)
			continue
		}
		for i := range c.Items {
			if slices.ContainsFunc(ofItem, func(a core.Action) bool { return s.May(a, c.Slug, c.Items[i].Slug, c.Project) }) {
				r.Items = append(r.Items, c.Items[i].ID)
			}
		}
	}
	return r
}

// covers reports whether the caller has a right to all that a pattern stands for, without looking at each.
func (s *Sight) covers(a core.Action, resource string, project uuid.UUID) bool {
	return s.scoped(a) && s.policy.Covers(s.p, []authz.Grant{{Action: string(a), Resource: resource}}, project, s.now) == nil
}

// reads makes the question whether the caller may read an item, for a walk through the directory: it asks about a collection first, and about its items
// only where that is not enough.
func (s *Sight) reads() func(*codestore.Shelf, *codestore.Entry) bool {
	if !s.scoped(core.CodeRead) {
		return func(*codestore.Shelf, *codestore.Entry) bool { return false }
	}
	everything := s.covers(core.CodeRead, "code/*/*", core.NoProject)
	var last *codestore.Shelf
	var whole bool
	return func(c *codestore.Shelf, x *codestore.Entry) bool {
		if !everything && c != last {
			last, whole = c, s.covers(core.CodeRead, codestore.Resource(c.Slug, "*"), c.Project)
		}
		return everything || whole || s.May(core.CodeRead, c.Slug, x.Slug, c.Project)
	}
}

// Readable is what the caller may read with code:read: the versions that are published or deprecated.
func (s *Sight) Readable(d *codestore.Directory) codestore.Reach {
	return s.Reach(d, []core.Action{core.CodeRead}, nil)
}

// read asks for one item. The error tells about a missing scope only where the policy allows the reading, so it says nothing about what there is.
func (s *Sight) read(collection, item string, project uuid.UUID) error {
	if s.May(core.CodeRead, collection, item, project) {
		return nil
	}
	d := s.policy.Decide(s.p, &authz.Query{Action: core.CodeRead, Resource: codestore.Resource(collection, item), Project: project, Scopes: core.CodeRead.Scopes(), Now: s.now})
	if len(d.MissingScopes) > 0 {
		return &core.Error{Kind: core.MissingScope, Scopes: d.MissingScopes, Message: "the token does not have the scope for this"}
	}
	return missing()
}

// MayAll reports whether the caller has a right to every item of a collection, also to one that does not exist yet.
func (s *Sight) MayAll(action core.Action, collection string, project uuid.UUID) bool {
	return s.covers(action, codestore.Resource(collection, "*"), project)
}
