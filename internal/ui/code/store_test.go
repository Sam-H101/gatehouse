package code_test

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

func ref(last, slug, name string) admin.Ref {
	return admin.Ref{ID: uuid.MustParse("01890000-0000-7000-8000-0000000000" + last), Slug: slug, Name: name}
}

var (
	alice   = ref("01", "", "Alice Example")
	bob     = ref("02", "", "Bob Example")
	carol   = ref("03", "", "Carol Example") // reads what is published, and nothing else
	support = ref("b1", "support", "Customer support")
	billing = ref("b2", "billing", "Billing")
)

// store is an admin.Code in memory. It goes along codestore.Rules, because the pages show and hide what those say; the real one has tests of its own.
type store struct {
	mu          sync.Mutex
	collections []*admin.Collection
	items       []*item
	may         map[uuid.UUID][]core.Action
	calls       []string
	fail        map[string]error // by the name of the method
	problems    []codestore.Problem
	closed      bool // the right to write is for something else than these items
	lenient     bool // the check finds nothing
	run         func(admin.VersionRef, codestore.Trial) *codestore.Tried
	last        codestore.Trial
	signatures  []admin.SignedWith
	refused     []admin.VersionRef
	now         time.Time

	before        []admin.Tool     // tools whose names come before the others
	hidden        []string         // workspaces and repositories that nobody can open
	closedModules []codestore.Load // nor these modules
	limits        codestore.Limits // of the installation
}

type item struct {
	admin.Item
	versions []*admin.Version
	approved map[int]bool
	tests    []admin.Test
}

func newStore() *store {
	return &store{
		fail: map[string]error{}, now: time.Now().Add(-50 * 24 * time.Hour),
		may: map[uuid.UUID][]core.Action{
			alice.ID: core.Actions[1:], bob.ID: core.Actions[1:], carol.ID: {core.CodeRead},
		},
	}
}

func (s *store) can(p *core.Principal, any ...core.Action) bool {
	return slices.ContainsFunc(any, func(a core.Action) bool { return a != "" && slices.Contains(s.may[p.UserID], a) })
}

// inside sees versions that are not published.
func (s *store) inside(p *core.Principal) bool {
	return s.can(p, core.CodeWrite, core.CodeReview, core.CodePublish, core.AdminRead)
}

// called writes down what changes something. Whoever calls it has the lock.
func (s *store) called(name string, args ...any) error {
	s.calls = append(s.calls, strings.TrimSpace(name+" "+fmt.Sprintln(args...)))
	return s.fail[name]
}

// made are the calls that change something, since the last time.
func (s *store) made() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

func (s *store) time() time.Time {
	s.now = s.now.Add(time.Hour)
	return s.now
}

func who(p *core.Principal) admin.Ref { return admin.Ref{ID: p.UserID, Name: p.UserName} }

func page[T any](all []T, l admin.Listing) (p admin.Page[T]) {
	from := 0
	_, _ = fmt.Sscan(l.After, &from)
	limit := cmp.Or(l.Limit, 50)
	p.Items = all[min(from, len(all)):min(from+limit, len(all))]
	if from+limit < len(all) {
		p.Next = fmt.Sprint(from + limit)
	}
	return p
}

func contains(search string, texts ...string) bool {
	return strings.Contains(strings.ToLower(strings.Join(texts, "\n")), strings.ToLower(search))
}

func broken(field, format string, args ...any) error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}

// ---- Collections ----

func (s *store) of(slug string) (*admin.Collection, error) {
	i := slices.IndexFunc(s.collections, func(c *admin.Collection) bool { return c.Slug == slug })
	if i < 0 {
		return nil, core.Missing("collection")
	}
	return s.collections[i], nil
}

func (s *store) collectionFor(p *core.Principal, c *admin.Collection) admin.Collection {
	now := *c
	now.Items = 0
	for _, x := range s.items {
		if x.Collection == c.Slug {
			now.Items++
		}
	}
	now.May = admin.CollectionRights{Manage: s.can(p, core.AdminTools), Write: s.can(p, core.CodeWrite)}
	return now
}

func (s *store) Collections(_ context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Collection], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []admin.Collection
	for _, c := range s.collections {
		out = append(out, s.collectionFor(p, c))
	}
	return page(out, f.Listing), s.fail["Collections"]
}

func (s *store) Collection(_ context.Context, p *core.Principal, slug string) (*admin.Collection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.of(slug)
	if err != nil {
		return nil, err
	}
	now := s.collectionFor(p, c)
	return &now, s.fail["Collection"]
}

func (s *store) CreateCollection(_ context.Context, p *core.Principal, e admin.CollectionEdit) (*admin.Collection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !codestore.ValidCollection(e.Slug) {
		return nil, broken("slug", "needs 1 to 24 small letters and digits, beginning with a letter")
	}
	if _, err := s.of(e.Slug); err == nil {
		return nil, broken("slug", "is taken by another collection")
	}
	if err := s.called("CreateCollection", e.Slug, e.RequireReview); err != nil {
		return nil, err
	}
	project := support
	if e.Project == billing.ID {
		project = billing
	}
	return s.collect(admin.Collection{Slug: e.Slug, Name: e.Name, Description: e.Description, Project: project, RequireReview: e.RequireReview}, who(p)), nil
}

func (s *store) collect(c admin.Collection, by admin.Ref) *admin.Collection {
	c.ID, c.Revision, c.CreatedAt, c.UpdatedBy = uuid.New(), 1, s.time(), &by
	c.UpdatedAt = c.CreatedAt
	c.Project = cmp.Or(c.Project, support)
	s.collections = append(s.collections, &c)
	return &c
}

func (s *store) UpdateCollection(_ context.Context, p *core.Principal, slug string, e admin.CollectionEdit) (*admin.Collection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.of(slug)
	if err != nil {
		return nil, err
	}
	if err = s.called("UpdateCollection", slug, e.RequireReview); err != nil {
		return nil, err
	}
	if e.Revision != c.Revision {
		return nil, core.Errorf(core.Conflict, "somebody else has changed this collection in the meantime")
	}
	by := who(p)
	c.Name, c.Description, c.RequireReview, c.Revision, c.UpdatedAt, c.UpdatedBy = e.Name, e.Description, e.RequireReview, c.Revision+1, s.time(), &by
	return c, nil
}

func (s *store) DeleteCollection(_ context.Context, _ *core.Principal, slug string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("DeleteCollection", slug); err != nil {
		return err
	}
	if slices.ContainsFunc(s.items, func(x *item) bool { return x.Collection == slug }) {
		return core.Errorf(core.Conflict, "the collection still has items")
	}
	s.collections = slices.DeleteFunc(s.collections, func(c *admin.Collection) bool { return c.Slug == slug })
	return nil
}

func (s *store) CollectionProjects(context.Context, *core.Principal) ([]admin.Ref, error) {
	return []admin.Ref{billing, support}, s.fail["CollectionProjects"]
}

// ---- Items and versions ----

func (s *store) itemOf(collection, slug string) (*item, error) {
	i := slices.IndexFunc(s.items, func(x *item) bool { return x.Collection == collection && x.Slug == slug })
	if i < 0 {
		return nil, core.Missing("item")
	}
	return s.items[i], nil
}

func (s *store) itemFor(p *core.Principal, x *item) admin.Item {
	now := x.Item
	now.Current, now.Open = nil, nil
	now.May = admin.ItemRights{Write: s.can(p, core.CodeWrite) && !s.closed, Review: s.can(p, core.CodeReview), Publish: s.can(p, core.CodePublish)}
	for _, v := range x.versions {
		if !v.Status.Open() && !s.inside(p) {
			continue
		}
		sum := s.summary(x, v)
		if now.Current == nil {
			now.Title, now.Description = v.Spec.Title, v.Spec.Description
		}
		if v.Current {
			now.Current = &sum
		}
		if v.Status == codestore.Draft || v.Status == codestore.Review {
			now.Open = &sum
		}
	}
	return now
}

func (s *store) Items(_ context.Context, p *core.Principal, f admin.ItemFilter) (admin.Page[admin.Item], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []admin.Item
	for _, x := range s.items {
		now := s.itemFor(p, x)
		if f.Collection != "" && x.Collection != f.Collection || f.Kind != "" && x.Kind != f.Kind || !contains(f.Search, x.Slug, now.Title, now.Description) {
			continue
		}
		if f.Status != "" && !slices.ContainsFunc(x.versions, func(v *admin.Version) bool { return v.Status == f.Status }) {
			continue
		}
		out = append(out, now)
	}
	return page(out, f.Listing), s.fail["Items"]
}

func (s *store) Item(_ context.Context, p *core.Principal, collection, slug string) (*admin.Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return nil, err
	}
	now := s.itemFor(p, x)
	return &now, s.fail["Item"]
}

func (s *store) CreateItem(_ context.Context, p *core.Principal, collection string, e admin.ItemEdit) (*admin.Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.of(collection)
	if err != nil {
		return nil, err
	}
	if !codestore.ValidItem(e.Slug) {
		return nil, broken("slug", "needs 1 to 38 small letters, digits and underscores, beginning with a letter")
	}
	if _, err := s.itemOf(collection, e.Slug); err == nil {
		return nil, broken("slug", "is taken by another item of this collection")
	}
	x := &item{Item: admin.Item{ID: uuid.New(), Collection: collection, Slug: e.Slug, Kind: e.Kind, Project: c.Project}, approved: map[int]bool{}}
	x.CreatedAt = s.time()
	if e.Kind == codestore.Tool {
		x.Tool = codestore.ToolName(collection, e.Slug)
	}
	v, err := s.save(x, who(p), e.Draft)
	if err != nil {
		return nil, err
	}
	if err = s.called("CreateItem", collection, e.Slug, e.Kind); err != nil {
		return nil, err
	}
	s.items = append(s.items, x)
	return s.versionFor(p, x, v), nil
}

func (s *store) find(r admin.VersionRef) (*item, *admin.Version, error) {
	x, err := s.itemOf(r.Collection, r.Item)
	if err != nil {
		return nil, nil, err
	}
	for _, v := range x.versions {
		if v.Number == r.Number || r.Number == 0 && v.Current {
			return x, v, nil
		}
	}
	return nil, nil, core.Missing("version")
}

func (s *store) state(p *core.Principal, x *item, v *admin.Version) codestore.State {
	c, _ := s.of(x.Collection)
	author := slices.ContainsFunc(v.Authors, func(a admin.Ref) bool { return a.ID == p.UserID })
	return codestore.State{
		Status: v.Status, Current: v.Current, Author: author, Review: c.RequireReview, Approved: x.approved[v.Number],
		Given: slices.ContainsFunc(approvedBy(x, v), func(a admin.Ref) bool { return a.ID == p.UserID }),
	}
}

func approvedBy(x *item, v *admin.Version) (out []admin.Ref) {
	for _, d := range v.History {
		if x.approved[v.Number] && d.Step == codestore.Approve && !d.Outdated {
			out = append(out, *d.By)
		}
	}
	return out
}

// summary adds what a list says about a version beside its content.
func (s *store) summary(x *item, v *admin.Version) admin.VersionSummary {
	out := v.VersionSummary
	out.Approved = x.approved[v.Number]
	for _, l := range v.Modules {
		collection, slug, _ := codestore.SplitPath(l.Module)
		if _, m, err := s.find(at(collection, slug, l.Version)); err == nil && m.Status == codestore.Revoked && v.Status != codestore.Draft {
			out.RevokedModules = append(out.RevokedModules, l)
		}
	}
	return out
}

func (s *store) versionFor(p *core.Principal, x *item, v *admin.Version) *admin.Version {
	now := *v
	state := s.state(p, x, v)
	now.VersionSummary, now.WantsReview, now.ApprovedBy, now.May, now.Closed = s.summary(x, v), state.Review, approvedBy(x, v), nil, s.closedModules
	if p.UserID == carol.ID && v.BasedOn > 0 {
		now.BasedOn = 0
	}
	for _, l := range v.Modules {
		collection, slug, _ := codestore.SplitPath(l.Module)
		if other, m, err := s.find(at(collection, slug, l.Version)); err == nil && !other.approved[m.Number] {
			now.Unreviewed = append(now.Unreviewed, l)
			if slices.ContainsFunc(m.Authors, func(a admin.Ref) bool { return a.ID == p.UserID }) {
				now.OwnModule, state.Wrote = &l, l
			}
		}
	}
	if v.Kind == codestore.Tool && s.limits != (codestore.Limits{}) {
		now.Limits = v.Spec.Limits.Lower(s.limits)
	}
	for _, step := range codestore.Possible(state) {
		if rule := codestore.RuleOf(step); s.can(p, rule.Need, rule.Or) {
			now.May = append(now.May, step)
		}
	}
	if x.Kind == codestore.Module {
		for _, other := range s.items {
			for _, o := range other.versions {
				if o.Status.Open() && slices.Contains(o.Spec.Loads, codestore.Load{Module: codestore.Path(x.Collection, x.Slug), Version: v.Number}) {
					now.LoadedBy = append(now.LoadedBy, admin.VersionRef{Collection: other.Collection, Item: other.Slug, Number: o.Number})
				}
			}
		}
	}
	return &now
}

func (s *store) Versions(_ context.Context, p *core.Principal, collection, slug string, l admin.Listing) (admin.Page[admin.VersionSummary], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return admin.Page[admin.VersionSummary]{}, err
	}
	var out []admin.VersionSummary
	for _, v := range slices.Backward(x.versions) {
		if v.Status.Open() || s.inside(p) {
			out = append(out, s.summary(x, v))
		}
	}
	return page(out, l), s.fail["Versions"]
}

func (s *store) Version(_ context.Context, p *core.Principal, r admin.VersionRef) (*admin.Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, v, err := s.find(r)
	if err != nil {
		return nil, err
	}
	if !v.Status.Open() && !s.inside(p) {
		return nil, core.Missing("version")
	}
	return s.versionFor(p, x, v), s.fail["Version"]
}

func (s *store) modules(loads []codestore.Load) (mods []codestore.ModuleCode) {
	for _, l := range loads {
		collection, slug, _ := codestore.SplitPath(l.Module)
		if _, m, err := s.find(at(collection, slug, l.Version)); err == nil {
			mods = append(append(mods, codestore.ModuleCode{Load: l, Code: m.Code}), s.modules(m.Spec.Loads)...)
		}
	}
	return mods
}

// save puts a draft into the item. It is the open one, or a new one.
func (s *store) save(x *item, by admin.Ref, d admin.Draft) (*admin.Version, error) {
	i := slices.IndexFunc(x.versions, func(v *admin.Version) bool { return v.Status == codestore.Draft || v.Status == codestore.Review })
	var v *admin.Version
	switch {
	case i < 0 && d.Revision != 0:
		return nil, core.Errorf(core.Conflict, "this draft is no longer there")
	case i >= 0 && x.versions[i].Status == codestore.Review:
		return nil, core.Errorf(core.Conflict, "version %d is in review, so it cannot be changed", x.versions[i].Number)
	case i >= 0 && x.versions[i].Revision != d.Revision:
		return nil, core.Errorf(core.Conflict, "somebody else has saved this draft in the meantime")
	case i >= 0:
		v = x.versions[i]
	default:
		v = &admin.Version{Collection: x.Collection, Item: x.Slug, Kind: x.Kind, BasedOn: d.BasedOn}
		v.Number, v.Status, v.CreatedAt, v.CreatedBy = len(x.versions)+1, codestore.Draft, s.time(), &by
	}
	mods := s.modules(d.Spec.Loads)
	built, err := codestore.Build(codestore.Identity{Collection: x.Collection, Item: x.Slug, Kind: x.Kind, Number: v.Number}, d.Spec, d.Code, mods)
	if err != nil {
		return nil, err
	}
	v.Code, v.Spec, v.Manifest, v.Hash, v.Modules = d.Code, built.Spec, built.Raw, hex.EncodeToString(built.Hash[:]), nil
	for _, m := range mods {
		v.Modules = append(v.Modules, m.Load)
	}
	v.Title, v.UpdatedAt = built.Title, s.time()
	v.Revision++
	delete(x.approved, v.Number)
	if !slices.Contains(v.Authors, by) {
		v.Authors = append(v.Authors, by)
	}
	v.History = append(v.History, admin.Deed{Step: codestore.Save, By: &by, At: v.UpdatedAt})
	if i < 0 {
		x.versions = append(x.versions, v)
	}
	return v, nil
}

func (s *store) SaveDraft(_ context.Context, p *core.Principal, collection, slug string, d admin.Draft) (*admin.Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return nil, err
	}
	if err = s.fail["SaveDraft"]; err != nil {
		return nil, err
	}
	v, err := s.save(x, who(p), d)
	if err != nil {
		return nil, err
	}
	return s.versionFor(p, x, v), s.called("SaveDraft", collection, slug, v.Number)
}

func (s *store) DeleteDraft(_ context.Context, _ *core.Principal, r admin.VersionRef, revision int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, v, err := s.find(r)
	if err != nil {
		return err
	}
	if v.Revision != revision {
		return core.Errorf(core.Conflict, "somebody else has saved this draft in the meantime")
	}
	x.versions = slices.DeleteFunc(x.versions, func(o *admin.Version) bool { return o == v })
	if len(x.versions) == 0 {
		s.items = slices.DeleteFunc(s.items, func(o *item) bool { return o == x })
	}
	return s.called("DeleteDraft", r.Collection, r.Item, r.Number)
}

func (s *store) check(x *item, number int, d admin.Draft) ([]codestore.Problem, error) {
	built, err := codestore.Build(codestore.Identity{Collection: x.Collection, Item: x.Slug, Kind: x.Kind, Number: max(number, 1)}, d.Spec, d.Code, s.modules(d.Spec.Loads))
	if err != nil {
		return nil, err
	}
	if s.lenient {
		return nil, nil
	}
	return append(built.Problems(d.Code), s.problems...), nil
}

func (s *store) CheckDraft(_ context.Context, p *core.Principal, collection, slug string, d admin.Draft) ([]codestore.Problem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.can(p, core.CodeWrite) {
		return nil, core.Errorf(core.Forbidden, "you do not have the right to write in this item")
	}
	if err := s.fail["CheckDraft"]; err != nil {
		return nil, err
	}
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return nil, err
	}
	return s.check(x, 1, d)
}

func (s *store) CheckVersion(_ context.Context, p *core.Principal, r admin.VersionRef) ([]codestore.Problem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.can(p, core.CodeWrite) && !s.can(p, core.CodeReview) && !s.can(p, core.CodePublish) {
		return nil, core.Errorf(core.Forbidden, "the checks are for those who write, review or publish code here")
	}
	if err := s.fail["CheckVersion"]; err != nil {
		return nil, err
	}
	x, err := s.itemOf(r.Collection, r.Item)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(x.versions, func(v *admin.Version) bool { return v.Number == r.Number })
	if i < 0 {
		return nil, core.Missing("version")
	}
	return s.check(x, r.Number, admin.Draft{Code: x.versions[i].Code, Spec: x.versions[i].Spec})
}

func (s *store) TakeStep(_ context.Context, p *core.Principal, r admin.VersionRef, q admin.StepRequest) (*admin.StepResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, v, err := s.find(r)
	if err != nil {
		return nil, err
	}
	if err = s.called("TakeStep", q.Step, codestore.Path(r.Collection, r.Item), r.Number); err != nil {
		return nil, err
	}
	rule := codestore.RuleOf(q.Step)
	if rule == nil || !s.can(p, rule.Need, rule.Or) {
		return nil, core.Errorf(core.Forbidden, "you do not have the right to do this")
	}
	if err = codestore.Allow(q.Step, s.state(p, x, v)); err != nil {
		return nil, err
	}
	if q.Revision != v.Revision {
		return nil, core.Errorf(core.Conflict, "this version was changed after you have opened the page. Look at it again")
	}
	result := admin.StepResult{Done: true}
	if q.Step == codestore.Submit || q.Step == codestore.Publish {
		if result.Problems, err = s.check(x, v.Number, admin.Draft{Code: v.Code, Spec: v.Spec}); err != nil {
			return nil, err
		}
		result.Done = !codestore.Blocking(result.Problems)
	}
	if result.Done {
		s.take(x, v, who(p), q)
	}
	result.Version = s.versionFor(p, x, v)
	return &result, nil
}

func (s *store) take(x *item, v *admin.Version, by admin.Ref, q admin.StepRequest) {
	at := s.time()
	v.History = append(v.History, admin.Deed{Step: q.Step, By: &by, At: at, Comment: q.Comment})
	if q.Step != codestore.Comment {
		v.Revision++
	}
	v.Status = cmp.Or(codestore.RuleOf(q.Step).To, v.Status)
	switch q.Step {
	case codestore.Submit:
		v.SubmittedAt = at
	case codestore.Approve:
		x.approved[v.Number] = true
	case codestore.Publish, codestore.MakeCurrent:
		if q.Step == codestore.Publish {
			v.PublishedAt, v.SigningKey = at, "manifest-2026-11"
		}
		for _, o := range x.versions {
			o.Current = o == v
		}
	case codestore.Revoke:
		v.Current = false
	}
}

func (s *store) CompareVersions(_ context.Context, _ *core.Principal, collection, slug string, from, to int) (*codestore.Diff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, v, err := s.find(at(collection, slug, to))
	if err != nil {
		return nil, err
	}
	if c, _ := s.of(collection); from == 0 && c.RequireReview && !v.Status.Open() { // the newest one that somebody has approved
		from = -1
		for _, o := range x.versions {
			if o.Number != to && o.Status.Open() && x.approved[o.Number] {
				from = o.Number
			}
		}
	}
	side := func(number int) (codestore.Side, error) {
		_, v, err := s.find(admin.VersionRef{Collection: collection, Item: slug, Number: number})
		if err != nil {
			return codestore.Side{}, err
		}
		m, err := codestore.Read(v.Manifest)
		return codestore.Side{Manifest: m, Code: v.Code}, err
	}
	after, err := side(to)
	if err != nil {
		return nil, err
	}
	before, err := side(from)
	if err != nil && from > 0 {
		return nil, err
	}
	return codestore.Compare(before, after), s.fail["CompareVersions"]
}

func (s *store) Reviews(_ context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.InReview], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []admin.InReview
	for _, x := range s.items {
		for _, v := range x.versions {
			if v.Status == codestore.Review {
				now := s.versionFor(p, x, v)
				out = append(out, admin.InReview{
					VersionRef: admin.VersionRef{Collection: x.Collection, Item: x.Slug, Number: v.Number}, Kind: x.Kind, Title: v.Title, Authors: v.Authors,
					SubmittedAt: v.SubmittedAt, Approved: now.Approved, May: now.May,
				})
			}
		}
	}
	return page(out, l), s.fail["Reviews"]
}

// ---- Tests and runs ----

func (s *store) Tests(_ context.Context, _ *core.Principal, collection, slug string) ([]admin.Test, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return nil, err
	}
	return slices.Clone(x.tests), s.fail["Tests"]
}

func (s *store) SaveTest(_ context.Context, p *core.Principal, collection, slug string, id uuid.UUID, e admin.TestEdit) (*admin.Test, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return nil, err
	}
	if err = s.called("SaveTest", codestore.Path(collection, slug), e.Name); err != nil {
		return nil, err
	}
	by := who(p)
	t := admin.Test{ID: id, TestEdit: e, UpdatedAt: s.time(), UpdatedBy: &by}
	if id == (uuid.UUID{}) {
		t.ID, t.Revision = uuid.New(), 1
		x.tests = append(x.tests, t)
		return &t, nil
	}
	i := slices.IndexFunc(x.tests, func(o admin.Test) bool { return o.ID == id })
	if i < 0 {
		return nil, core.Missing("test case")
	}
	if x.tests[i].Revision != e.Revision {
		return nil, core.Errorf(core.Conflict, "somebody else has changed this test case in the meantime")
	}
	t.Revision++
	x.tests[i] = t
	return &t, nil
}

func (s *store) DeleteTest(_ context.Context, _ *core.Principal, collection, slug string, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.itemOf(collection, slug)
	if err != nil {
		return err
	}
	x.tests = slices.DeleteFunc(x.tests, func(t admin.Test) bool { return t.ID == id })
	return s.called("DeleteTest", codestore.Path(collection, slug))
}

func (s *store) TryVersion(_ context.Context, _ *core.Principal, r admin.VersionRef, t codestore.Trial) (*codestore.Tried, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("TryVersion", codestore.Path(r.Collection, r.Item), r.Number); err != nil {
		return nil, err
	}
	s.last = t
	return s.run(r, t), nil
}

func (s *store) RunTests(_ context.Context, _ *core.Principal, r admin.VersionRef) ([]admin.TestResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, v, err := s.find(r)
	if err != nil {
		return nil, err
	}
	if err = s.called("RunTests", codestore.Path(r.Collection, r.Item), r.Number); err != nil {
		return nil, err
	}
	out := []admin.TestResult{}
	for i, t := range x.tests {
		tried := s.run(r, t.Trial)
		result := admin.TestResult{Test: admin.Ref{ID: t.ID, Name: t.Name}, Run: tried, Passed: tried.Outcome == codestore.Finished}
		if result.Passed && len(t.Expect) > 0 && string(t.Expect) != string(tried.Output) {
			result.Passed, result.Reason = false, "the output is another one at /title"
		}
		out = append(out, result)
		x.tests[i].LastRun = &admin.TestRun{Hash: v.Hash, At: s.time(), Passed: result.Passed, Reason: result.Reason}
	}
	return out, nil
}

// ---- Search and signatures ----

func (s *store) SearchCode(_ context.Context, _ *core.Principal, q admin.CodeQuery) (admin.Page[admin.CodeHit], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(q.Text) < 2 {
		return admin.Page[admin.CodeHit]{}, broken("text", "write at least two letters")
	}
	var out []admin.CodeHit
	for _, x := range s.items {
		for _, v := range x.versions {
			if !v.Current || len(q.Kinds) > 0 && !slices.Contains(q.Kinds, x.Kind) || !contains(q.Text, x.Slug, v.Title, v.Spec.Description, v.Code) {
				continue
			}
			h := admin.CodeHit{VersionRef: admin.VersionRef{Collection: x.Collection, Item: x.Slug, Number: v.Number}, Kind: x.Kind, Title: v.Title, Description: v.Spec.Description, Tool: x.Tool, RevokedModules: s.summary(x, v).RevokedModules}
			for i, line := range strings.Split(v.Code, "\n") {
				if contains(q.Text, line) && len(h.Lines) < 5 {
					h.Lines = append(h.Lines, admin.CodeLine{Line: i + 1, Text: line})
				}
			}
			out = append(out, h)
		}
	}
	return page(out, admin.Listing{After: q.After, Limit: q.Limit}), s.fail["SearchCode"]
}

func (s *store) Signatures(context.Context, *core.Principal) ([]admin.SignedWith, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.signatures), s.fail["Signatures"]
}

func (s *store) SignAgain(_ context.Context, _ *core.Principal, key string) (*admin.SignedAgain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("SignAgain", key); err != nil {
		return nil, err
	}
	out := admin.SignedAgain{Refused: s.refused}
	for i := range s.signatures {
		if x := &s.signatures[i]; x.Key == key {
			out.Signed = min(x.Versions-len(s.refused), 500)
			x.Versions -= out.Signed
			out.Left = x.Versions
		}
	}
	return &out, nil
}

// ---- What a program can use ----

func (s *store) allTools() []admin.Tool {
	empty := json.RawMessage(`{"type":"object"}`)
	return append(slices.Clone(s.before), []admin.Tool{
		{Name: "api_tickets_get_ticket", Title: "Read a ticket", ReadOnly: true, OpenWorld: true, Input: empty},
		{Name: "api_tickets_delete_ticket", Title: "Delete a ticket", Destructive: true, OpenWorld: true, Input: empty},
		{Name: "files_read", Title: "Read a file", ReadOnly: true, Input: empty},
		{Name: "repo_log", Title: "Commits", ReadOnly: true, Input: empty},
	}...)
}

func (s *store) Tools(_ context.Context, _ *core.Principal, l admin.Listing) (admin.Page[admin.Tool], error) {
	return page(s.allTools(), l), s.fail["Tools"]
}

func (s *store) ToolsNamed(_ context.Context, p *core.Principal, names []string) (out []admin.Tool, err error) {
	for _, t := range s.allTools() {
		if slices.Contains(names, t.Name) && p.UserID != carol.ID {
			out = append(out, t)
		}
	}
	return out, s.fail["Tools"]
}

// Visible hides what the test has put into hidden, and everything from Carol.
func (s *store) Visible(_ context.Context, p *core.Principal, workspaces, repositories []string) (seenWorkspaces, seenRepositories []string, err error) {
	hidden := func(slug string) bool { return p.UserID == carol.ID || slices.Contains(s.hidden, slug) }
	return slices.DeleteFunc(slices.Clone(workspaces), hidden), slices.DeleteFunc(slices.Clone(repositories), hidden), s.fail["Visible"]
}

func (s *store) Workspaces(context.Context, *core.Principal, admin.ResourceFilter) (admin.Page[admin.Workspace], error) {
	return admin.Page[admin.Workspace]{Items: []admin.Workspace{{Slug: "handbook", Name: "Handbook"}, {Slug: "drafts", Name: "Drafts"}}}, s.fail["Workspaces"]
}

func (s *store) Repositories(context.Context, *core.Principal, admin.ResourceFilter) (admin.Page[admin.Repository], error) {
	return admin.Page[admin.Repository]{Items: []admin.Repository{{Slug: "website", Name: "Website"}}}, s.fail["Repositories"]
}

// ---- What the tests begin with ----

const trimCode = `def trim(text, most):
    """Cuts a text at a word."""
    if len(text) <= most:
        return text
    return text[:most].rsplit(" ", 1)[0] + "..."
`

const summaryCode = `load("ops/text", "trim")

def main(input):
    page = files.read(workspace="handbook", path=input["path"])
    lines = page["content"].split("\n")
    title = lines[0].lstrip("# ")
    return {"title": title, "text": trim(" ".join(lines[1:]), 600)}
`

const summaryAfter = `load("ops/text", "trim")

MOST = 900

def main(input):
    page = files.read(workspace="handbook", path=input["path"])
    lines = page["content"].split("\n")
    title = lines[0].lstrip("# ").strip()
    kv.set("last", input["path"], ttl=3600)
    return {"title": title, "text": trim(" ".join(lines[1:]), MOST)}
`

func summarySpec() codestore.Spec {
	return codestore.Spec{
		Title: "Summary of a page", Description: "Reads one page of the handbook and returns its title and the beginning of its text. Use it before you quote the handbook.",
		Input:        json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"The page, such as onboarding/first-day.md"}},"required":["path"],"additionalProperties":false}`),
		Output:       json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"},"text":{"type":"string"}},"required":["title","text"],"additionalProperties":false}`),
		Capabilities: codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"handbook"}},
		Loads:        []codestore.Load{{Module: "ops/text", Version: 1}},
	}
}

func at(collection, item string, number int) admin.VersionRef {
	return admin.VersionRef{Collection: collection, Item: item, Number: number}
}

func person(r admin.Ref) *core.Principal { return &core.Principal{UserID: r.ID, UserName: r.Name} }

// step takes steps for the tests, which the store does not write down.
func (s *store) step(t testing.TB, r admin.VersionRef, by admin.Ref, steps ...codestore.Step) {
	t.Helper()
	for _, step := range steps {
		v, err := s.Version(t.Context(), person(by), r)
		if err != nil {
			t.Fatal(err)
		}
		q := admin.StepRequest{Step: step, Revision: v.Revision}
		if codestore.RuleOf(step).Why {
			q.Comment = "The reason for this step."
		}
		if done, err := s.TakeStep(t.Context(), person(by), r, q); err != nil || !done.Done {
			t.Fatalf("%s of %v: %v %+v", step, r, err, done)
		}
	}
	s.made()
}

func (s *store) publish(t testing.TB, r admin.VersionRef) {
	t.Helper()
	s.step(t, r, alice, codestore.Submit)
	s.step(t, r, bob, codestore.Approve, codestore.Publish)
}

func (s *store) create(t testing.TB, collection, slug string, kind codestore.Kind, code string, spec codestore.Spec) {
	t.Helper()
	if _, err := s.CreateItem(t.Context(), person(alice), collection, admin.ItemEdit{Slug: slug, Kind: kind, Draft: admin.Draft{Code: code, Spec: spec}}); err != nil {
		t.Fatal(err)
	}
	s.made()
}

func (s *store) draft(t testing.TB, r admin.VersionRef, by admin.Ref, code string, spec codestore.Spec) {
	t.Helper()
	d := admin.Draft{Code: code, Spec: spec, BasedOn: r.Number - 1}
	if v, err := s.Version(t.Context(), person(by), r); err == nil {
		d.Revision = v.Revision
	}
	if v, err := s.SaveDraft(t.Context(), person(by), r.Collection, r.Item, d); err != nil || v.Number != r.Number {
		t.Fatal(v, err)
	}
	s.made()
}

// fill makes a collection with one item of each kind. The tool has a second version, which waits for a review.
func (s *store) fill(t testing.TB) {
	t.Helper()
	s.collect(admin.Collection{Slug: "ops", Name: "Operations", Description: "What the people in operations use every day.", RequireReview: true}, alice)
	s.collect(admin.Collection{Slug: "lab", Name: "Laboratory", Project: billing}, bob)
	s.create(t, "ops", "text", codestore.Module, trimCode, codestore.Spec{Title: "Texts", Description: "Functions for texts."})
	s.publish(t, at("ops", "text", 1))
	s.create(t, "ops", "handbook_summary", codestore.Tool, summaryCode, summarySpec())
	s.publish(t, at("ops", "handbook_summary", 1))
	s.create(t, "ops", "close_ticket", codestore.Tool, "", codestore.Spec{
		Title: "Close a ticket", Description: "Deletes a ticket of the test system.", Runtime: codestore.Declarative, Destructive: true, Mutates: true, OpenWorld: true,
		Input: json.RawMessage(`{"type":"object","properties":{"number":{"type":"integer","description":"The number of the ticket"}},"required":["number"],"additionalProperties":false}`),
		Call:  &codestore.Fixed{Tool: "api_tickets_delete_ticket", Args: map[string]codestore.Value{"id": {From: "number"}, "reason": {Value: json.RawMessage(`"done"`)}}},
	})
	s.create(t, "ops", "answer_customer", codestore.Prompt, "Write an answer to {{customer}}.\n\nBe brief.", codestore.Spec{
		Title: "Answer a customer", Description: "A friendly answer in our tone.",
		Arguments: []codestore.Argument{{Name: "customer", Title: "Customer", Description: "Name and question", Required: true}},
	})
	s.create(t, "ops", "house_style", codestore.Document, "# House style\n\nShort sentences.\n", codestore.Spec{Title: "House style", Description: "How we write."})
	s.publish(t, at("ops", "house_style", 1))

	spec := summarySpec()
	spec.Description = "Reads one page of the handbook and returns its title and more of its text. Use it before you quote the handbook."
	spec.Capabilities.KV, spec.Mutates = true, true
	spec.Capabilities.Workspaces = []string{"handbook", "drafts"}
	s.draft(t, at("ops", "handbook_summary", 2), alice, summaryAfter, spec)
	s.step(t, at("ops", "handbook_summary", 2), alice, codestore.Submit)
	s.run = tried
}

// tried is a run of the tool above: it wants the answer to a call first.
func tried(_ admin.VersionRef, t codestore.Trial) *codestore.Tried {
	call := codestore.TriedCall{Function: "files.read", Args: map[string]json.RawMessage{"workspace": json.RawMessage(`"handbook"`), "path": json.RawMessage(`"onboarding/first-day.md"`)}}
	out := codestore.Tried{TookMS: 12, Steps: 345, At: time.Now()}
	if len(t.Answers) == 0 {
		out.Outcome, out.Calls = codestore.Failed, []codestore.TriedCall{call}
		out.Error = "Traceback:\n  handbook_summary:4:22: in main\nError: no answer fits files.read(path=\"onboarding/first-day.md\", workspace=\"handbook\")"
		return &out
	}
	call.Answered, call.Result = true, t.Answers[0].Result
	out.Outcome, out.Calls, out.Log = codestore.Finished, []codestore.TriedCall{call}, "read the page\n"
	out.Output = json.RawMessage(`{"title":"The first day","text":"Get your badge at the front desk."}`)
	out.OutputBytes = len(out.Output)
	return &out
}

// publish2 is for a collection that needs no review.
func (s *store) publish2(t testing.TB, r admin.VersionRef) {
	t.Helper()
	s.step(t, r, alice, codestore.Submit, codestore.Publish)
}

var (
	empty = admin.Collection{Slug: "empty", Name: "Nothing in it"}
	ids   = [1]uuid.UUID{} // of what is new
)
