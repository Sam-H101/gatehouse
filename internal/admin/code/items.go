package code

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

const (
	maxHistory  = 200
	maxLoadedBy = 100
	atOnce      = 20 // manifests in memory together, for lists
)

// spot is where an item is, for the policy.
type spot struct {
	resource string
	project  uuid.UUID
}

func (s *Service) spot(x *db.ItemRow) spot {
	return spot{codestore.Resource(x.Collection, x.Slug), x.ProjectID}
}

// counting reads the approvals of some versions that are good for what comes next. Until a version is published, the person has to be active and still have
// the right to review it: whoever takes that right from somebody does not want to publish on their word. The hours and networks of a role do not matter,
// because the approval was given when they were right. After that the review is done, and the way back to a version must not depend on who works here.
func (s *Service) counting(ctx context.Context, q *db.Queries, ids []uuid.UUID, of func(id uuid.UUID) (codestore.Status, spot)) (map[uuid.UUID][]db.ApprovalsRow, error) {
	rows, err := q.Approvals(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read the approvals of versions: %w", err)
	}
	out := map[uuid.UUID][]db.ApprovalsRow{}
	if len(rows) == 0 {
		return out, nil
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	for _, a := range rows {
		status, at := of(a.VersionID)
		if status == codestore.Draft || status == codestore.Review {
			d := snap.Policy.Decide(&core.Principal{UserID: a.ID, Credential: core.Session}, &authz.Query{Action: core.CodeReview, Resource: at.resource, Project: at.project, Now: s.now()})
			if !a.Active || !d.Visible {
				continue
			}
		}
		out[a.VersionID] = append(out[a.VersionID], a)
	}
	return out, nil
}

// summaries makes what lists show of versions.
func (s *Service) summaries(ctx context.Context, rows []db.VersionsRow, at func(item uuid.UUID) spot) (func(r *db.VersionsRow) admin.VersionSummary, error) {
	ids, byID := make([]uuid.UUID, len(rows)), make(map[uuid.UUID]*db.VersionsRow, len(rows))
	for i := range rows {
		ids[i], byID[rows[i].ID] = rows[i].ID, &rows[i]
	}
	approvals, err := s.counting(ctx, s.q, ids, func(id uuid.UUID) (codestore.Status, spot) {
		return codestore.Status(byID[id].Status), at(byID[id].ItemID)
	})
	if err != nil {
		return nil, err
	}
	revoked, err := codestore.RevokedModules(ctx, s.guard.Pool, ids)
	if err != nil {
		return nil, err
	}
	return func(r *db.VersionsRow) admin.VersionSummary {
		out := summary(r)
		out.Approved = len(approvals[r.ID]) > 0
		if codestore.Status(r.Status) != codestore.Draft { // the check says it of a draft, and the next save can change it
			out.RevokedModules = revoked[r.ID]
		}
		return out
	}, nil
}

// modulesOf looks at the modules that a version loads: which ones nobody has approved, which ones were revoked, and which ones the caller cannot open.
func (s *Service) modulesOf(ctx context.Context, p *core.Principal, m *codestore.Manifest) (unreviewed, revoked, closed []codestore.Load, err error) {
	if len(m.Versions) == 0 {
		return nil, nil, nil, nil
	}
	var names db.ModulesParams
	for _, name := range slices.Sorted(maps.Keys(m.Versions)) {
		collection, item, _ := codestore.SplitPath(name)
		names.Collections, names.Items = append(names.Collections, collection), append(names.Items, item)
		names.Numbers = append(names.Numbers, int32(m.Versions[name])) //nolint:gosec // G115: it is the number of a version
	}
	rows, err := s.q.Modules(ctx, names)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("look at the modules of a version: %w", err)
	}
	for _, r := range rows {
		l := codestore.Load{Module: codestore.Path(r.Collection, r.Item), Version: int(r.Number)}
		if rights, err := s.rights(p, r.Collection, r.Item, r.ProjectID); err != nil || !rights.sees(r.Status) {
			closed = append(closed, l)
		}
		if !r.Approved {
			unreviewed = append(unreviewed, l)
		}
		if codestore.Status(r.Status) == codestore.Revoked {
			revoked = append(revoked, l)
		}
	}
	byName := func(a, b codestore.Load) int { return strings.Compare(a.Module, b.Module) }
	slices.SortFunc(unreviewed, byName)
	slices.SortFunc(revoked, byName)
	slices.SortFunc(closed, byName)
	return unreviewed, revoked, closed, nil
}

func summary(r *db.VersionsRow) admin.VersionSummary {
	return admin.VersionSummary{
		Number: int(r.Number), Status: codestore.Status(r.Status), Current: r.Current, Title: value(r.Title), Hash: hex.EncodeToString(r.ContentHash), CreatedAt: r.CreatedAt,
		CreatedBy: ref(r.AuthorID, r.AuthorName), UpdatedAt: r.UpdatedAt, SubmittedAt: value(r.SubmittedAt), PublishedAt: value(r.PublishedAt), Revision: int(r.Revision),
	}
}

// place finds a version in a map.
type place struct {
	item   uuid.UUID
	number int32
}

// texts takes title and description of published versions from what was signed. The columns are for searching: somebody who can write into the database
// can change them. A version that is not what was signed has no title here, and there was an alarm.
func (s *Service) texts(ctx context.Context, rows []db.VersionsRow, of func(item uuid.UUID) codestore.Identity) error {
	published := map[place]*db.VersionsRow{}
	var items []uuid.UUID
	var numbers []int32
	for i := range rows {
		if r := &rows[i]; codestore.Status(r.Status).Open() {
			r.Title, r.Description = nil, nil
			published[place{r.ItemID, r.Number}] = r
			items, numbers = append(items, r.ItemID), append(numbers, r.Number)
		}
	}
	for len(items) > 0 {
		n := min(atOnce, len(items))
		found, err := s.q.Signed(ctx, db.SignedParams{Items: items[:n], Numbers: numbers[:n]})
		if err != nil {
			return fmt.Errorf("read signed versions: %w", err)
		}
		items, numbers = items[n:], numbers[n:]
		for i := range found {
			f := &found[i]
			r := published[place{f.ItemID, f.Number}]
			if r == nil { // the same number of another item on this page
				continue
			}
			id := of(f.ItemID)
			id.Number = int(f.Number)
			m, err := s.o.Opener.Open(ctx, &codestore.Row{Identity: id, Manifest: f.Manifest, ContentHash: f.ContentHash, Signature: f.Signature, SigningKey: f.SigningKey})
			if err == nil {
				r.Title, r.Description = &m.Title, &m.Description
			}
		}
	}
	return nil
}

// Items lists items by path.
func (s *Service) Items(ctx context.Context, p *core.Principal, f admin.ItemFilter) (admin.Page[admin.Item], error) {
	page := admin.Page[admin.Item]{Items: []admin.Item{}}
	search, limit, err := listing(f.Listing)
	if err != nil {
		return page, err
	}
	switch {
	case f.Kind != "" && !slices.Contains(codestore.Kinds, f.Kind):
		return page, invalid("kind", "there are tool, module, prompt and document")
	case f.Status != "" && !slices.Contains(codestore.Statuses, f.Status):
		return page, invalid("status", "there is no such state")
	}
	params := db.ItemsParams{Collection: f.Collection, Kind: string(f.Kind), Status: string(f.Status), Search: search, MaxRows: int32(limit + 1)} //nolint:gosec // G115: at most maxPage
	if f.After != "" {
		var ok bool
		if params.AfterCollection, params.AfterItem, ok = codestore.SplitPath(f.After); !ok {
			return page, badPlace
		}
	}
	d, sight, err := s.sight(p)
	if err != nil {
		return page, err
	}
	whole, read := sight.Reach(d, changing, []core.Action{core.AdminRead}), sight.Readable(d)
	params.WholeEverything, params.WholeCollections, params.WholeItems = whole.Everything, whole.Collections, whole.Items
	params.OpenEverything, params.OpenCollections, params.OpenItems = read.Everything, read.Collections, read.Items
	rows, err := s.q.Items(ctx, params)
	if err != nil {
		return page, fmt.Errorf("read items: %w", err)
	}
	if len(rows) == 0 && f.After == "" && search == "" {
		return page, unscoped(p)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		page.Next = codestore.Path(rows[limit-1].Collection, rows[limit-1].Slug)
	}
	page.Items, err = s.items(ctx, p, rows)
	return page, err
}

// items fills in what a list shows of each item.
func (s *Service) items(ctx context.Context, p *core.Principal, rows []db.ItemsRow) ([]admin.Item, error) {
	ids, byID := make([]uuid.UUID, len(rows)), make(map[uuid.UUID]*db.ItemsRow, len(rows))
	for i := range rows {
		ids[i], byID[rows[i].ID] = rows[i].ID, &rows[i]
	}
	shown, err := s.q.Shown(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("read the versions of items: %w", err)
	}
	versions := make([]db.VersionsRow, len(shown))
	for i, v := range shown {
		versions[i] = db.VersionsRow(v)
	}
	if err := s.texts(ctx, versions, func(id uuid.UUID) codestore.Identity {
		return codestore.Identity{Collection: byID[id].Collection, Item: byID[id].Slug, Kind: codestore.Kind(byID[id].Kind)}
	}); err != nil {
		return nil, err
	}
	summary, err := s.summaries(ctx, versions, func(id uuid.UUID) spot {
		return spot{codestore.Resource(byID[id].Collection, byID[id].Slug), byID[id].ProjectID}
	})
	if err != nil {
		return nil, err
	}
	of := map[uuid.UUID][]*db.VersionsRow{} // the newest first
	for i := range versions {
		of[versions[i].ItemID] = append(of[versions[i].ItemID], &versions[i])
	}
	out := make([]admin.Item, len(rows))
	for i := range rows {
		x := &rows[i]
		r, err := s.rights(p, x.Collection, x.Slug, x.ProjectID)
		if err != nil && !core.Is(err, core.NotFound) && !core.Is(err, core.MissingScope) { // the rights can have changed since the query
			return nil, err
		}
		item := admin.Item{
			ID: x.ID, Collection: x.Collection, Slug: x.Slug, Kind: codestore.Kind(x.Kind), Project: admin.Ref{ID: x.ProjectID, Slug: x.ProjectSlug, Name: x.ProjectName},
			CreatedAt: x.CreatedAt, CreatedBy: ref(x.CreatedBy, x.CreatedByName), May: r.item(p),
		}
		if item.Kind == codestore.Tool {
			item.Tool = codestore.ToolName(x.Collection, x.Slug)
		}
		var told *db.VersionsRow // whose title it is
		for _, v := range of[x.ID] {
			status := codestore.Status(v.Status)
			if !x.Whole && !status.Open() {
				continue
			}
			switch {
			case v.Current:
				item.Current, told = new(summary(v)), v
			case status == codestore.Draft || status == codestore.Review:
				item.Open = new(summary(v))
			}
			if told == nil {
				told = v
			}
		}
		if told != nil {
			item.Title, item.Description = value(told.Title), value(told.Description)
		}
		out[i] = item
	}
	return out, nil
}

// Item returns one item.
func (s *Service) Item(ctx context.Context, p *core.Principal, collection, item string) (*admin.Item, error) {
	x, r, err := s.find(ctx, p, collection, item)
	if err != nil {
		return nil, err
	}
	out, err := s.items(ctx, p, []db.ItemsRow{{
		ID: x.ID, Slug: x.Slug, Kind: x.Kind, CreatedAt: x.CreatedAt, CreatedBy: x.CreatedBy, CreatedByName: x.CreatedByName, Collection: x.Collection, ProjectID: x.ProjectID,
		ProjectSlug: x.ProjectSlug, ProjectName: x.ProjectName, Whole: r.whole,
	}})
	if err != nil {
		return nil, err
	}
	return &out[0], nil
}

// Versions lists those of an item that the caller sees, the newest first. Search looks at the title.
func (s *Service) Versions(ctx context.Context, p *core.Principal, collection, item string, l admin.Listing) (admin.Page[admin.VersionSummary], error) {
	page := admin.Page[admin.VersionSummary]{Items: []admin.VersionSummary{}}
	search, limit, err := listing(l)
	if err != nil {
		return page, err
	}
	before := 0
	if l.After != "" {
		if before, err = strconv.Atoi(l.After); err != nil || before < 1 || before > maxNumber {
			return page, badPlace
		}
	}
	x, r, err := s.find(ctx, p, collection, item)
	if err != nil {
		return page, err
	}
	rows, err := s.q.Versions(ctx, db.VersionsParams{ItemID: x.ID, Whole: r.whole, Before: int32(before), Search: search, MaxRows: int32(limit + 1)}) //nolint:gosec // G115: bounded above
	if err != nil {
		return page, fmt.Errorf("read versions: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		page.Next = strconv.Itoa(int(rows[limit-1].Number))
	}
	if err := s.texts(ctx, rows, func(uuid.UUID) codestore.Identity { return identity(x, 0) }); err != nil {
		return page, err
	}
	summary, err := s.summaries(ctx, rows, func(uuid.UUID) spot { return s.spot(x) })
	if err != nil {
		return page, err
	}
	for i := range rows {
		page.Items = append(page.Items, summary(&rows[i]))
	}
	return page, nil
}

// content reads the manifest of a version and makes sure that manifest and code are what they should be: for a published version what was signed, for
// one in review what was submitted.
func (s *Service) content(ctx context.Context, x *db.ItemRow, v *db.VersionRow) (*codestore.Manifest, error) {
	row := &codestore.Row{Identity: identity(x, v.Number), Manifest: v.Manifest, ContentHash: v.ContentHash, Signature: v.Signature, SigningKey: v.SigningKey}
	if codestore.Status(v.Status).Open() {
		m, err := s.o.Opener.Open(ctx, row)
		if err != nil {
			return nil, err
		}
		if !m.Is(v.Code) {
			return nil, s.o.Opener.Alarm(ctx, row, codestore.ErrOtherCode)
		}
		return m, nil
	}
	m, err := row.Unsigned(v.Code)
	if err != nil {
		return nil, core.Errorf(core.Conflict, "this version is not what was saved: somebody has changed it outside of Gatehouse. Tell an administrator").Because(err)
	}
	return m, nil
}

// Version returns one with everything in it.
func (s *Service) Version(ctx context.Context, p *core.Principal, v admin.VersionRef) (*admin.Version, error) {
	x, r, err := s.find(ctx, p, v.Collection, v.Item)
	if err != nil {
		return nil, err
	}
	row, err := s.version(ctx, x, &r, v.Number)
	if err != nil {
		return nil, err
	}
	m, err := s.content(ctx, x, row)
	if err != nil {
		return nil, err
	}
	return s.view(ctx, p, x, &r, row, m)
}

// standing is what the life cycle looks at, and who is behind it.
type standing struct {
	codestore.State
	authors   []admin.Ref
	approvals []db.ApprovalsRow // that count
}

// state asks the database who has written in a version and whose approval counts.
func (s *Service) state(ctx context.Context, q *db.Queries, p *core.Principal, x *db.ItemRow, wantsReview bool, id uuid.UUID, status string, current bool) (*standing, error) {
	out := &standing{State: codestore.State{Status: codestore.Status(status), Current: current, Review: wantsReview}}
	authors, err := q.Authors(ctx, []uuid.UUID{id})
	if err != nil {
		return nil, fmt.Errorf("read the authors of a version: %w", err)
	}
	out.authors = make([]admin.Ref, len(authors))
	for i, a := range authors {
		out.authors[i] = admin.Ref{ID: a.ID, Name: a.Name}
		out.Author = out.Author || a.ID == p.UserID
	}
	if p.HasUser() && out.Status != codestore.Draft { // what a draft loads can change, and is written down when it is submitted
		written, err := q.Written(ctx, db.WrittenParams{Versions: []uuid.UUID{id}, UserID: p.UserID})
		if err != nil {
			return nil, fmt.Errorf("read who has written the modules of a version: %w", err)
		}
		if len(written) > 0 {
			out.Wrote = codestore.Load{Module: codestore.Path(written[0].Collection, written[0].Item), Version: int(written[0].Number)}
		}
	}
	approvals, err := s.counting(ctx, q, []uuid.UUID{id}, func(uuid.UUID) (codestore.Status, spot) { return out.Status, s.spot(x) })
	if err != nil {
		return nil, err
	}
	out.approvals = approvals[id]
	out.Approved = len(out.approvals) > 0
	out.Given = p.HasUser() && slices.ContainsFunc(out.approvals, func(a db.ApprovalsRow) bool { return a.ID == p.UserID })
	return out, nil
}

// view makes what the caller gets of a version. Without a manifest, because it is not what was signed, there is only what the summary has.
func (s *Service) view(ctx context.Context, p *core.Principal, x *db.ItemRow, r *rights, v *db.VersionRow, m *codestore.Manifest) (*admin.Version, error) {
	state, err := s.state(ctx, s.q, p, x, x.RequireReview, v.ID, v.Status, v.Current)
	if err != nil {
		return nil, err
	}
	out := &admin.Version{
		VersionSummary: admin.VersionSummary{
			Number: int(v.Number), Status: codestore.Status(v.Status), Current: v.Current, Hash: hex.EncodeToString(v.ContentHash), CreatedAt: v.CreatedAt,
			CreatedBy: ref(v.AuthorID, v.AuthorName), UpdatedAt: v.UpdatedAt, SubmittedAt: value(v.SubmittedAt), PublishedAt: value(v.PublishedAt), Revision: int(v.Revision),
			Approved: state.Approved,
		},
		Collection: x.Collection, Item: x.Slug, Kind: codestore.Kind(x.Kind), Modules: []codestore.Load{}, LoadedBy: []admin.VersionRef{}, SigningKey: v.SigningKey,
		BasedOn: int(value(v.BasedOn)), Authors: state.authors, WantsReview: x.RequireReview, ApprovedBy: make([]admin.Ref, len(state.approvals)), May: r.may(p, state.State),
	}
	for i, a := range state.approvals {
		out.ApprovedBy[i] = admin.Ref{ID: a.ID, Name: a.Name}
	}
	if state.Wrote != (codestore.Load{}) {
		out.OwnModule = &state.Wrote
	}
	if m != nil {
		out.Title, out.Code, out.Spec, out.Manifest = m.Title, v.Code, m.Spec, v.Manifest
		for _, name := range slices.Sorted(maps.Keys(m.Versions)) {
			out.Modules = append(out.Modules, codestore.Load{Module: name, Version: m.Versions[name]})
		}
		var revoked []codestore.Load
		if out.Unreviewed, revoked, out.Closed, err = s.modulesOf(ctx, p, m); err != nil {
			return nil, err
		}
		if out.Status != codestore.Draft { // the check says it of a draft, and the next save can change it
			out.RevokedModules = revoked
		}
		if m.Kind == codestore.Tool && m.Runtime == codestore.Starlark && s.o.Runner != nil {
			if theirs, err := s.o.Runner.Limits(ctx); err == nil { // the page is there without them as well
				out.Limits = m.Limits.Lower(theirs)
			}
		}
	}
	if out.BasedOn > 0 && !r.whole { // somebody who sees only what was published
		if _, err := s.version(ctx, x, r, out.BasedOn); core.Is(err, core.NotFound) || core.Is(err, core.MissingScope) {
			out.BasedOn = 0
		} else if err != nil {
			return nil, err
		}
	}
	if out.History, err = s.history(ctx, v); err != nil {
		return nil, err
	}
	if out.Kind == codestore.Module && codestore.Status(v.Status) != codestore.Draft {
		if out.LoadedBy, err = s.loadedBy(ctx, p, x.ID, v.Number); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Service) history(ctx context.Context, v *db.VersionRow) ([]admin.Deed, error) {
	rows, err := s.q.History(ctx, db.HistoryParams{VersionID: v.ID, MaxRows: maxHistory})
	if err != nil {
		return nil, fmt.Errorf("read the history of a version: %w", err)
	}
	out := make([]admin.Deed, len(rows))
	for i, h := range slices.Backward(rows) {
		out[len(rows)-1-i] = admin.Deed{
			Step: codestore.Step(h.Step), By: ref(h.UserID, h.UserName), At: h.CreatedAt, Comment: h.Comment, Outdated: string(h.ContentHash) != string(v.ContentHash),
		}
	}
	return out, nil
}

// loadedBy finds the published versions that load a module and that the caller can see.
func (s *Service) loadedBy(ctx context.Context, p *core.Principal, item uuid.UUID, number int32) ([]admin.VersionRef, error) {
	out := []admin.VersionRef{}
	params := db.LoadedByParams{ItemID: item, Number: number, MaxRows: maxPage}
	for {
		rows, err := s.q.LoadedBy(ctx, params)
		if err != nil {
			return nil, fmt.Errorf("read what loads a module: %w", err)
		}
		for _, x := range rows {
			if _, err := s.rights(p, x.Collection, x.Item, x.ProjectID); err != nil {
				continue
			}
			if out = append(out, admin.VersionRef{Collection: x.Collection, Item: x.Item, Number: int(x.Number)}); len(out) == maxLoadedBy {
				return out, nil
			}
		}
		if len(rows) < maxPage {
			return out, nil
		}
		last := rows[len(rows)-1]
		params.AfterCollection, params.AfterItem, params.AfterNumber = last.Collection, last.Item, last.Number
	}
}

// CompareVersions says what is different in to.
func (s *Service) CompareVersions(ctx context.Context, p *core.Principal, collection, item string, from, to int) (*codestore.Diff, error) {
	x, r, err := s.find(ctx, p, collection, item)
	if err != nil {
		return nil, err
	}
	side := func(number int) (codestore.Side, codestore.Status, error) {
		v, err := s.version(ctx, x, &r, number)
		if err != nil {
			return codestore.Side{}, "", err
		}
		m, err := s.content(ctx, x, v)
		return codestore.Side{Manifest: m, Code: v.Code}, codestore.Status(v.Status), err
	}
	if to < 1 {
		return nil, invalid("to", "needs the number of a version")
	}
	b, status, err := side(to)
	if err != nil {
		return nil, err
	}
	if from == 0 && !status.Open() && status != codestore.Revoked {
		base, err := s.q.Base(ctx, db.BaseParams{ItemID: x.ID, Number: int32(to), Reviewed: x.RequireReview}) //nolint:gosec // G115: side has found it
		if errors.Is(err, pgx.ErrNoRows) {
			return codestore.Compare(codestore.Side{}, b), nil
		}
		if err != nil {
			return nil, fmt.Errorf("look for a version to compare with: %w", err)
		}
		from = int(base)
	}
	a, _, err := side(from)
	if from == 0 && core.Is(err, core.NotFound) {
		a, err = codestore.Side{}, nil
	}
	if err != nil {
		return nil, err
	}
	return codestore.Compare(a, b), nil
}

// Reviews lists what waits for a decision, the oldest first.
func (s *Service) Reviews(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.InReview], error) {
	page := admin.Page[admin.InReview]{Items: []admin.InReview{}}
	search, limit, err := listing(l)
	if err != nil {
		return page, err
	}
	params := db.ReviewsParams{Search: search, MaxRows: int32(limit + 1)} //nolint:gosec // G115: at most maxPage
	if l.After != "" {
		at, id, ok := strings.Cut(l.After, "_")
		micros, err := strconv.ParseInt(at, 10, 64)
		if params.AfterID, _ = uuid.Parse(id); !ok || err != nil || params.AfterID == (uuid.UUID{}) || micros < 0 || micros > 1<<53 {
			return page, badPlace
		}
		params.AfterTime = time.UnixMicro(micros)
	}
	d, sight, err := s.sight(p)
	if err != nil {
		return page, err
	}
	reach := sight.Reach(d, changing, nil)
	params.Everything, params.Collections, params.Items = reach.Everything, reach.Collections, reach.Items
	rows, err := s.q.Reviews(ctx, params)
	if err != nil {
		return page, fmt.Errorf("read versions in review: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		page.Next = strconv.FormatInt(value(rows[limit-1].SubmittedAt).UnixMicro(), 10) + "_" + rows[limit-1].ID.String()
	}
	ids := make([]uuid.UUID, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	authors, err := s.q.Authors(ctx, ids)
	if err != nil {
		return page, fmt.Errorf("read the authors of versions: %w", err)
	}
	approvals, err := s.counting(ctx, s.q, ids, func(id uuid.UUID) (codestore.Status, spot) {
		x := &rows[slices.Index(ids, id)]
		return codestore.Review, spot{codestore.Resource(x.Collection, x.Item), x.ProjectID}
	})
	if err != nil {
		return page, err
	}
	written, err := s.q.Written(ctx, db.WrittenParams{Versions: ids, UserID: p.UserID})
	if err != nil {
		return page, fmt.Errorf("read who has written the modules of versions: %w", err)
	}
	for i := range rows {
		x := &rows[i]
		r, err := s.rights(p, x.Collection, x.Item, x.ProjectID)
		if err != nil {
			continue // the rights have changed since the query
		}
		state := codestore.State{Status: codestore.Review, Review: x.RequireReview}
		in := admin.InReview{
			VersionRef: admin.VersionRef{Collection: x.Collection, Item: x.Item, Number: int(x.Number)}, Kind: codestore.Kind(x.Kind), Title: value(x.Title), Authors: []admin.Ref{},
			SubmittedAt: value(x.SubmittedAt), SubmittedBy: ref(x.SubmittedBy, x.SubmittedByName),
		}
		for _, a := range authors {
			if a.VersionID == x.ID {
				in.Authors = append(in.Authors, admin.Ref{ID: a.ID, Name: a.Name})
				state.Author = state.Author || a.ID == p.UserID
			}
		}
		state.Approved = len(approvals[x.ID]) > 0
		state.Given = slices.ContainsFunc(approvals[x.ID], func(a db.ApprovalsRow) bool { return a.ID == p.UserID })
		if i := slices.IndexFunc(written, func(w db.WrittenRow) bool { return w.VersionID == x.ID }); i >= 0 {
			state.Wrote = codestore.Load{Module: codestore.Path(written[i].Collection, written[i].Item), Version: int(written[i].Number)}
		}
		in.Approved, in.May = state.Approved, r.may(p, state)
		page.Items = append(page.Items, in)
	}
	return page, nil
}

// SearchCode asks the same search as the tool code_search.
func (s *Service) SearchCode(ctx context.Context, p *core.Principal, q admin.CodeQuery) (admin.Page[admin.CodeHit], error) {
	page := admin.Page[admin.CodeHit]{Items: []admin.CodeHit{}}
	if p == nil {
		return page, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	if err := unscoped(p); err != nil {
		return page, err
	}
	found, err := s.o.Library.Search(ctx, p, q.Collection, codestore.Query{Text: q.Text, Kinds: q.Kinds, After: q.After, Limit: q.Limit})
	if err != nil {
		return page, err
	}
	page.Next = found.Next
	for _, h := range found.Hits {
		x := admin.CodeHit{
			VersionRef: admin.VersionRef{Collection: h.Collection, Item: h.Item, Number: h.Number}, Kind: h.Kind, Title: h.Title, Description: h.Description,
			Lines: make([]admin.CodeLine, len(h.Lines)), Partial: h.Partial, RevokedModules: h.RevokedModules,
		}
		if h.Kind == codestore.Tool {
			x.Tool = codestore.ToolName(h.Collection, h.Item)
		}
		for i, l := range h.Lines {
			x.Lines[i] = admin.CodeLine{Line: l.Number, Text: l.Text}
		}
		page.Items = append(page.Items, x)
	}
	return page, nil
}
