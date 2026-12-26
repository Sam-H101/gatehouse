package code

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/code/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/files"
	"example.com/gatehouse/internal/tools/repo"
	"example.com/gatehouse/internal/tools/toolkit"
)

const checking = 30 * time.Second // the most that an executor may take to compile a program or to look at a signature

// program is a version with everything that it loads.
type program struct {
	*codestore.Built
	code    string
	mods    map[string]string
	ids     []uuid.UUID // of the versions of the modules, with their items and numbers
	items   []uuid.UUID
	numbers []int32
	reads   []right             // that somebody needs who judges it
	notes   []codestore.Problem // about modules that cannot be loaded
}

type right struct {
	module, resource string
	project          uuid.UUID
}

func (x *program) runs() codestore.Program {
	return codestore.Program{Manifest: x.Manifest, Code: x.code, Mods: x.mods}
}

// runs is the program for a trial, which refuses the arguments that a tool would refuse. Only tools that the person can see are asked: the schema of
// another one would tell them about it. The checks say that such a tool is not there.
func (s *Service) runs(p *core.Principal, x *program) (codestore.Program, error) {
	out := x.runs()
	find, err := s.catalogue(p, false)
	if err != nil {
		return out, err
	}
	out.Fits = func(tool string, args json.RawMessage) error {
		t := find(tool)
		if t == nil || t.Input == nil {
			return nil
		}
		_, err := t.Input.Decode(args)
		return err
	}
	return out, nil
}

// compiles reports whether an executor has to look at it.
func (x *program) compiles() bool {
	return x.Kind == codestore.Module || x.Kind == codestore.Tool && x.Runtime == codestore.Starlark
}

func (x *program) add(name string, m *db.ModuleRow) {
	collection, item, _ := codestore.SplitPath(name)
	x.mods[name] = m.Code
	x.ids, x.items, x.numbers = append(x.ids, m.ID), append(x.items, m.ItemID), append(x.numbers, m.Number)
	x.reads = append(x.reads, right{name, codestore.Resource(collection, item), m.ProjectID})
}

func (x *program) note(field, format string, args ...any) {
	x.notes = append(x.notes, codestore.Problem{Field: field, Message: fmt.Sprintf(format, args...)})
}

// module reads a published module that is what was signed. Without an error and without a row there is none.
func (s *Service) module(ctx context.Context, load codestore.Load) (*db.ModuleRow, *codestore.Manifest, error) {
	collection, item, ok := codestore.SplitPath(load.Module)
	if !ok || load.Version < 1 || load.Version > maxNumber {
		return nil, nil, nil
	}
	r, err := s.q.Module(ctx, db.ModuleParams{Collection: collection, Item: item, Number: int32(load.Version)}) //nolint:gosec // G115: at most maxNumber
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read a module: %w", err)
	}
	row := &codestore.Row{
		Identity: codestore.Identity{Collection: collection, Item: item, Kind: codestore.Module, Number: load.Version},
		Manifest: r.Manifest, ContentHash: r.ContentHash, Signature: r.Signature, SigningKey: r.SigningKey,
	}
	m, err := s.o.Opener.Open(ctx, row)
	if err == nil && !m.Is(r.Code) {
		err = s.o.Opener.Alarm(ctx, row, codestore.ErrOtherCode)
	}
	return &r, m, err
}

// resolve finds everything that a draft loads, for somebody who can read all of it, and makes the manifest. A module that they may not read is not there for
// them. The error is about a draft that cannot be stored at all; the rest is in the notes and in Manifest.Problems.
func (s *Service) resolve(ctx context.Context, p *core.Principal, id codestore.Identity, spec codestore.Spec, code string) (*program, error) {
	x := &program{code: code, mods: map[string]string{}}
	type wanted struct {
		codestore.Load
		by string // the module that loads it; empty: the draft itself
	}
	var queue []wanted
	for _, l := range spec.Loads[:min(len(spec.Loads), codestore.MaxLoads+1)] { // Build refuses more
		queue = append(queue, wanted{l, ""})
	}
	own, size, seen := codestore.Path(id.Collection, id.Item), len(code), map[codestore.Load]bool{}
	var list []codestore.ModuleCode
	for len(queue) > 0 && len(list) <= codestore.MaxModules && size <= codestore.MaxSource {
		w := queue[0]
		if queue = queue[1:]; seen[w.Load] {
			continue
		}
		seen[w.Load] = true
		if w.Module == own {
			if w.by != "" {
				x.note("loads", "The module %s loads version %d of this item, so nothing could load the two together.", w.by, w.Version)
			}
			continue
		}
		r, m, err := s.module(ctx, w.Load)
		switch {
		case err != nil && !core.Is(err, core.Conflict):
			return nil, err
		case err != nil:
			x.note("loads", "Version %d of the module %s is not what was published, so nothing can load it. Tell an administrator.", w.Version, w.Module)
			continue
		case r != nil && !s.readable(p, w.Module, r.ProjectID):
			r = nil
		}
		if r == nil {
			if w.by != "" { // Manifest.Problems says it about the others
				x.note("loads", "The module %s loads version %d of %s, which was revoked or which you cannot read.", w.by, w.Version, w.Module)
			}
			continue
		}
		if w.by == "" && codestore.Status(r.Status) == codestore.Deprecated {
			x.notes = append(x.notes, codestore.Problem{Field: "loads", Message: fmt.Sprintf("Version %d of the module %s is deprecated and will go away.", w.Version, w.Module), Warning: true})
		}
		for _, name := range undeclared(&spec, m) {
			x.note("capabilities", "The module %s needs %s, so it has to be declared here as well.", w.Module, name)
		}
		size += len(r.Code)
		list = append(list, codestore.ModuleCode{Load: w.Load, Code: r.Code})
		x.add(w.Module, r)
		for _, l := range m.Loads {
			queue = append(queue, wanted{l, w.Module})
		}
	}
	var err error
	if x.Built, err = codestore.Build(id, spec, code, list); err != nil {
		return nil, err
	}
	for _, l := range x.Loads {
		if v := x.Versions[l.Module]; v != 0 && v != l.Version { // another module loads a version that is there, and the one that is named here is not
			x.note("loads", "There is no published module %s with a version %d that you can read.", l.Module, l.Version)
		}
	}
	return x, nil
}

func (s *Service) readable(p *core.Principal, module string, project uuid.UUID) bool {
	collection, item, _ := codestore.SplitPath(module)
	return s.guard.Can(p, core.CodeRead, codestore.Resource(collection, item), project)
}

// undeclared are the capabilities of a module that the draft does not declare. A person who looks at a tool has to see in its own manifest what it can reach.
func undeclared(spec *codestore.Spec, m *codestore.Manifest) (out []string) {
	have, need := &spec.Capabilities, &m.Capabilities
	for _, x := range []struct {
		what       string
		have, need []string
	}{{"the tool ", have.Tools, need.Tools}, {"the workspace ", have.Workspaces, need.Workspaces}, {"the repository ", have.Repos, need.Repos}} {
		for _, name := range x.need {
			if !slices.Contains(x.have, name) {
				out = append(out, x.what+name)
			}
		}
	}
	if need.KV && !have.KV {
		out = append(out, "the store of the collection (kv)")
	}
	return out
}

// loaded reads the modules of a version that nobody can change any more: those that its manifest pins, and no others.
func (s *Service) loaded(ctx context.Context, m *codestore.Manifest, code string) (*program, error) {
	x := &program{Built: &codestore.Built{Manifest: m}, code: code, mods: map[string]string{}}
	for _, name := range slices.Sorted(maps.Keys(m.Versions)) {
		r, _, err := s.module(ctx, codestore.Load{Module: name, Version: m.Versions[name]})
		switch {
		case err != nil:
			return nil, err
		case r == nil:
			return nil, core.Errorf(core.Conflict, "this version loads version %d of the module %s, which was revoked. Make a new version that loads another one", m.Versions[name], name)
		}
		x.add(name, r)
	}
	if err := m.Fits(code, x.mods); err != nil {
		return nil, core.Errorf(core.Conflict, "the modules that this version loads are not those that it was written with. Tell an administrator").Because(err)
	}
	return x, nil
}

// judges makes sure that somebody can read all that a version loads. Else they would answer for code that they have never seen.
func (s *Service) judges(p *core.Principal, x *program) error {
	for _, r := range x.reads {
		if err := s.guard.May(p, core.CodeRead, r.resource, r.project); core.Is(err, core.Forbidden) {
			return core.Errorf(core.Forbidden, "this version loads the module %s, and you cannot read that", r.module)
		} else if err != nil {
			return err
		}
	}
	return nil
}

// ---- Checking ----

// catalogue finds tools. For an author these are the ones that they could call themselves, so that a draft is no way to ask which others there are.
func (s *Service) catalogue(p *core.Principal, all bool) (func(name string) *catalog.Tool, error) {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	if snap.Catalog == nil {
		return nil, core.Errorf(core.Unavailable, "the tools are not read yet; try again in a moment")
	}
	if all {
		return snap.Catalog.Get, nil
	}
	visible := snap.Policy.VisibleTools(anyApp(p), s.now())
	return func(name string) *catalog.Tool {
		if _, ok := slices.BinarySearch(visible, name); !ok {
			return nil
		}
		return snap.Catalog.Get(name)
	}, nil
}

// anyApp is what the apps of a person could do, whatever the token is for with which the person comes.
func anyApp(p *core.Principal) *core.Principal {
	if p.Credential != core.Session && p.Credential != core.APIToken {
		return p
	}
	return &core.Principal{UserID: p.UserID, Credential: core.APIToken, Scopes: core.TokenScopes, SourceIP: p.SourceIP}
}

// checked says how a version is looked at.
type checked struct {
	by *core.Principal
	// stored is the id of a version that was submitted. It is checked with the eyes of its authors: it names only tools that they could use, and what a
	// reviewer cannot see is no mistake in it. nil: a draft, which can name anything, so it must not tell its author what there is.
	stored *uuid.UUID
	review bool // its collection wants an approval
}

// problems finds everything that is wrong with a version, but for the test cases.
func (s *Service) problems(ctx context.Context, x *program, how checked) ([]codestore.Problem, error) {
	find, err := s.catalogue(how.by, how.stored != nil)
	if err != nil {
		return nil, err
	}
	out := slices.Concat(x.Problems(x.code), x.notes, x.Against(find))
	places, err := s.nowhere(ctx, x, how)
	if err != nil {
		return nil, err
	}
	out = append(out, places...)
	if how.review {
		unreviewed, _, _, err := s.modulesOf(ctx, how.by, x.Manifest)
		if err != nil {
			return nil, err
		}
		for _, l := range unreviewed {
			out = append(out, codestore.Problem{Field: "loads", Warning: true, Message: fmt.Sprintf(
				"Nobody has approved version %d of the module %s. Whoever approves this version answers for its program as well, and its authors cannot do that.", l.Version, l.Module)})
		}
	}
	if x.Kind == codestore.Tool {
		snap, err := s.guard.Snapshots.Get()
		if err != nil {
			return nil, err
		}
		name := codestore.ToolName(x.Collection, x.Item)
		if t := snap.Catalog.Get(name); t != nil && t.Family != catalog.Stored {
			out = append(out, codestore.Problem{Message: "This installation has another tool with the name " + name + ". Give the item another one."})
		}
	}
	if !x.compiles() {
		return out, nil
	}
	if s.o.Runner == nil {
		return append(out, codestore.Problem{Message: "This installation has no executor, so it cannot check or run programs. An administrator can add one."}), nil
	}
	if strings.TrimSpace(x.code) == "" {
		return out, nil // that has been said
	}
	ctx, cancel := context.WithTimeout(ctx, checking)
	defer cancel()
	found, err := s.o.Runner.Check(ctx, x.runs())
	if err != nil {
		return nil, fmt.Errorf("check a program: %w", err)
	}
	if out = append(out, found.Problems...); !found.Partial { // else it would seem to use nothing
		out = append(out, idle(x.Manifest, found.Used)...)
	}
	if x.Kind == codestore.Tool {
		out = append(out, x.Limits.Above(found.Limits)...)
	}
	return out, nil
}

// nowhere warns about workspaces and repositories that a version declares and that are not there: most likely their names are written wrong. Whoever
// checks a draft hears the same about one that they cannot see. The rights of a tool can name a workspace, so those count as well.
func (s *Service) nowhere(ctx context.Context, x *program, how checked) (out []codestore.Problem, err error) {
	c := &x.Capabilities
	if len(c.Workspaces)+len(c.Repos) == 0 {
		return nil, nil
	}
	who, may := []*core.Principal{anyApp(how.by)}, "or you may not see it"
	if how.stored != nil {
		authors, err := s.q.Authors(ctx, []uuid.UUID{*how.stored})
		if err != nil {
			return nil, fmt.Errorf("read the authors of a version: %w", err)
		}
		who, may = nil, "or its authors may not see it"
		for _, a := range authors {
			who = append(who, &core.Principal{UserID: a.ID, Credential: core.APIToken, Scopes: core.TokenScopes})
		}
	}
	rows, err := s.q.Places(ctx, db.PlacesParams{Workspaces: c.Workspaces, Repos: c.Repos})
	if err != nil {
		return nil, fmt.Errorf("look for workspaces and repositories: %w", err)
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	for _, k := range []struct {
		kind, word, field string
		names, reading    []string
		see               core.Action
	}{
		{"workspace", "workspace", "capabilities.workspaces", c.Workspaces, files.Reading, core.WorkspaceRead},
		{"repo", "repository", "capabilities.repos", c.Repos, repo.Reading, core.RepoRead},
	} {
		tools := slices.Concat(k.reading, c.Tools)
		for _, name := range k.names {
			i := slices.IndexFunc(rows, func(r db.PlacesRow) bool { return r.Kind == k.kind && r.Slug == name })
			if i >= 0 && slices.ContainsFunc(who, func(p *core.Principal) bool {
				project := rows[i].ProjectID
				return slices.ContainsFunc([]core.Action{k.see, core.AdminRead, core.AdminTools}, func(a core.Action) bool { return s.guard.Can(p, a, k.kind+"/"+name, project) }) ||
					toolkit.Usable(snap.Policy, p, authz.Query{Project: project, Args: map[string]any{k.kind: name}, Now: s.now()}, tools...)
			}) {
				continue
			}
			out = append(out, codestore.Problem{Field: k.field, Message: fmt.Sprintf("There is no %s %s, %s.", k.word, name, may), Warning: true})
		}
	}
	return out, nil
}

// idle warns about what a program declares and does not use. Less is better: a reviewer has to think about each.
func idle(m *codestore.Manifest, used []string) (out []codestore.Problem) {
	if m.Kind != codestore.Tool {
		return nil // a module can declare something for a tool that loads it
	}
	warn := func(field, format string, args ...any) {
		out = append(out, codestore.Problem{Field: field, Message: fmt.Sprintf(format, args...), Warning: true})
	}
	api, kv := slices.Contains(used, "http.call"), slices.ContainsFunc(used, func(f string) bool { return strings.HasPrefix(f, "kv.") })
	for _, name := range m.Capabilities.Tools {
		uses := func(f codestore.Function) bool { return f.Tool == name && slices.Contains(used, f.Name) }
		if slices.Contains(used, codestore.SearchOf[name]) { // the search needs the right to read
			continue
		}
		if known := slices.ContainsFunc(codestore.Functions, func(f codestore.Function) bool { return f.Tool == name }); known && !slices.ContainsFunc(codestore.Functions, uses) || !known && !api {
			warn("capabilities.tools", "The program does not use the tool %s.", name)
		}
	}
	if m.Capabilities.KV && !kv {
		warn("capabilities.kv", "The program does not use the store of the collection.")
	}
	return out
}

// CheckDraft finds the problems of a text as it stands in the editor.
func (s *Service) CheckDraft(ctx context.Context, p *core.Principal, collection, item string, d admin.Draft) ([]codestore.Problem, error) {
	x, err := s.writes(ctx, p, collection, item)
	if err != nil {
		return nil, err
	}
	number, err := s.q.LastNumber(ctx, x.ID)
	if err != nil {
		return nil, fmt.Errorf("read the last number of an item: %w", err)
	}
	if d.Revision == 0 {
		number++
	}
	y, err := s.resolve(ctx, p, identity(x, max(number, 1)), tidied(d.Spec), unix(d.Code))
	if public, ok := errors.AsType[*core.Error](err); ok && public.Kind == core.Invalid { // in the editor this is a problem like others
		return []codestore.Problem{{Field: public.Field, Message: strings.ToUpper(public.Message[:1]) + public.Message[1:] + "."}}, nil
	}
	if err != nil {
		return nil, err
	}
	out, err := s.problems(ctx, y, checked{by: p, review: x.RequireReview})
	if out == nil {
		out = []codestore.Problem{}
	}
	return out, err
}

// CheckVersion finds what the checks say about a stored version.
func (s *Service) CheckVersion(ctx context.Context, p *core.Principal, ref admin.VersionRef) ([]codestore.Problem, error) {
	x, r, err := s.find(ctx, p, ref.Collection, ref.Item)
	switch {
	case err != nil:
		return nil, err
	case !p.HasUser():
		return nil, noPerson
	case !r.write && !r.review && !r.publish:
		return nil, core.Errorf(core.Forbidden, "the checks are for those who write, review or publish code here")
	case ref.Number < 1:
		return nil, missing
	}
	v, err := s.version(ctx, x, &r, ref.Number)
	if err != nil {
		return nil, err
	}
	m, err := s.content(ctx, x, v)
	if err != nil {
		return nil, err
	}
	y, err := s.loaded(ctx, m, v.Code)
	if err != nil {
		return nil, err
	}
	if err := s.judges(p, y); err != nil { // a problem in a module says what stands there
		return nil, err
	}
	how := checked{by: p, review: x.RequireReview}
	if codestore.Status(v.Status) != codestore.Draft {
		how.stored = &v.ID
	}
	out, err := s.problems(ctx, y, how)
	if out == nil {
		out = []codestore.Problem{}
	}
	return out, err
}

// writes finds an item for somebody who may write in it, for what is no change and has no event in the audit log.
func (s *Service) writes(ctx context.Context, p *core.Principal, collection, item string) (*db.ItemRow, error) {
	x, r, err := s.find(ctx, p, collection, item)
	switch {
	case err != nil:
		return nil, err
	case !p.HasUser():
		return nil, noPerson
	case !r.write:
		return nil, s.unwritable(p, x)
	}
	return x, nil
}

// tidied gives the texts of a spec one form of line ends, like the code.
func tidied(spec codestore.Spec) codestore.Spec {
	spec.Title, spec.Description, spec.Arguments = strings.TrimSpace(spec.Title), unix(spec.Description), slices.Clone(spec.Arguments)
	for i := range spec.Arguments {
		spec.Arguments[i].Description = unix(spec.Arguments[i].Description)
	}
	return spec
}

// ---- Saving ----

// aboutDraft is what the audit log keeps of a saved text. The text itself is not in there: somebody can have typed in a secret by mistake.
type aboutDraft struct {
	Number  int            `json:"number"`
	Kind    codestore.Kind `json:"kind,omitzero"`
	Hash    string         `json:"hash"`
	Source  string         `json:"source"`
	Bytes   int            `json:"bytes"`
	Title   string         `json:"title,omitzero"`
	BasedOn int            `json:"based_on,omitzero"`
}

func about(b *codestore.Built, code string, basedOn int) aboutDraft {
	return aboutDraft{Number: b.Version, Hash: hex.EncodeToString(b.Hash[:]), Source: b.Source, Bytes: len(code), Title: b.Title, BasedOn: basedOn}
}

func actOf(step codestore.Step) act {
	r := codestore.RuleOf(step)
	return act{event: r.Event, action: r.Need, fresh: r.Fresh}
}

func ptr[T comparable](v T) *T {
	if v == *new(T) {
		return nil
	}
	return &v
}

// CreateItem makes an item with its first draft.
func (s *Service) CreateItem(ctx context.Context, p *core.Principal, collection string, e admin.ItemEdit) (*admin.Version, error) {
	in, err := s.collection(ctx, s.q, collection)
	if err != nil {
		return nil, err
	}
	v, err := s.shelves(p)
	if err != nil {
		return nil, err
	}
	seen := v.see(in) != nil
	if !codestore.ValidItem(e.Slug) {
		if !seen {
			return nil, cmp.Or(unscoped(p), error(missingCollection))
		}
		return nil, invalid("slug", "has small letters, digits and underscores, begins with a letter and has at most 38 characters, because it is a part of the name of a tool")
	}
	names := &admin.Names{Collection: &admin.Ref{ID: in.ID, Slug: in.Slug, Name: in.Name}}
	c := admin.Change{Event: admin.EventItemCreate, Action: core.CodeWrite, Resource: codestore.Resource(in.Slug, e.Slug), Project: in.ProjectID, Routine: true, Names: names}
	if err := s.may(ctx, p, c); err != nil {
		if core.Is(err, core.Forbidden) && !seen {
			err = missingCollection
		}
		return nil, err
	}
	switch {
	case !slices.Contains(codestore.Kinds, e.Kind):
		return nil, invalid("kind", "there are tool, module, prompt and document")
	case e.Revision != 0 || e.BasedOn != 0:
		return nil, invalid("based_on", "a new item has no version yet with which its first draft could begin")
	}
	e.Code = unix(e.Code)
	y, err := s.resolve(ctx, p, codestore.Identity{Collection: in.Slug, Item: e.Slug, Kind: e.Kind, Number: 1}, tidied(e.Spec), e.Code)
	if err != nil {
		return nil, err
	}
	id, version, detail := uuid.NewV7(), uuid.NewV7(), about(y.Built, e.Code, 0)
	detail.Kind = e.Kind
	c.Detail, names.Item = detail, &admin.Ref{ID: id, Slug: e.Slug, Name: e.Slug}
	err = s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		if _, err := q.HoldCollection(ctx, in.ID); errors.Is(err, pgx.ErrNoRows) {
			return nil, core.Errorf(core.Conflict, "the collection was deleted in the meantime")
		} else if err != nil {
			return nil, fmt.Errorf("hold a collection: %w", err)
		}
		if err := s.still(ctx, q, p, c); err != nil {
			return nil, err
		}
		err := q.InsertItem(ctx, db.InsertItemParams{ID: id, CollectionID: in.ID, Slug: e.Slug, Kind: string(e.Kind), CreatedBy: &p.UserID})
		if constraint(err, uniqueViolation) {
			return nil, &core.Error{Kind: core.Conflict, Field: "slug", Message: "the collection has an item with this name already", Cause: err}
		}
		if err != nil {
			return nil, err
		}
		return nil, s.insert(ctx, q, p, version, id, in.ID, y, 0)
	})
	if err != nil {
		return nil, err
	}
	return s.Version(ctx, p, admin.VersionRef{Collection: in.Slug, Item: e.Slug, Number: 1})
}

// insert stores a new draft. Whoever saves it is its first author.
func (s *Service) insert(ctx context.Context, q *db.Queries, p *core.Principal, id, item, collection uuid.UUID, y *program, basedOn int) error {
	if err := q.InsertDraft(ctx, db.InsertDraftParams{
		ID: id, ItemID: item, CollectionID: collection, Number: int32(y.Version), Name: y.Item, Code: y.code, Manifest: y.Raw, ContentHash: y.Hash[:], AuthorID: &p.UserID, BasedOn: ptr(int32(basedOn)), //nolint:gosec // G115: numbers of versions
	}); err != nil {
		return err
	}
	return s.authors(ctx, q, p, id, item, y, basedOn)
}

func (s *Service) authors(ctx context.Context, q *db.Queries, p *core.Principal, version, item uuid.UUID, y *program, basedOn int) error {
	if err := q.AddAuthor(ctx, db.AddAuthorParams{VersionID: version, UserID: p.UserID}); err != nil {
		return err
	}
	return q.TakeOverAuthors(ctx, db.TakeOverAuthorsParams{VersionID: version, ItemID: item, BasedOn: int32(basedOn), Code: y.code, Manifest: string(y.Raw)}) //nolint:gosec // G115: the number of a version
}

// SaveDraft stores the text of a draft, or begins a new one.
func (s *Service) SaveDraft(ctx context.Context, p *core.Principal, collection, item string, d admin.Draft) (*admin.Version, error) {
	x, _, c, err := s.aim(ctx, p, collection, item, actOf(codestore.Save))
	if err != nil {
		return nil, err
	}
	open, err := s.q.OpenVersion(ctx, x.ID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("look for a draft: %w", err)
	}
	fresh, found := d.Revision == 0, err == nil
	number := open.Number
	switch {
	case fresh && found:
		return nil, core.Errorf(core.Conflict, "version %d of this item is a draft or in review already, and there is one at a time", open.Number)
	case fresh:
		last, err := s.q.LastNumber(ctx, x.ID)
		if err != nil {
			return nil, fmt.Errorf("read the last number of an item: %w", err)
		}
		number = last + 1
		if d.BasedOn < 0 || d.BasedOn > int(last) {
			return nil, invalid("based_on", "there is no such version")
		}
	case !found:
		return nil, stale
	default:
		if err := codestore.Allow(codestore.Save, codestore.State{Status: codestore.Status(open.Status)}); err != nil {
			return nil, err
		}
		if int(open.Revision) != d.Revision {
			return nil, stale
		}
		d.BasedOn = 0 // that stays as it was
	}
	d.Code = unix(d.Code)
	y, err := s.resolve(ctx, p, identity(x, number), tidied(d.Spec), d.Code)
	if err != nil {
		return nil, err
	}
	c.Detail = about(y.Built, d.Code, d.BasedOn)
	err = s.change(ctx, p, c, x, func(ctx context.Context, q *db.Queries, _ bool) (any, error) {
		now, err := q.OpenVersion(ctx, x.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("look for a draft: %w", err)
		}
		if fresh {
			last, failed := q.LastNumber(ctx, x.ID)
			if failed != nil {
				return nil, fmt.Errorf("read the last number of an item: %w", failed)
			}
			if err == nil || last+1 != number {
				return nil, stale
			}
			if d.BasedOn > 0 {
				if _, err := q.LockVersion(ctx, db.LockVersionParams{ItemID: x.ID, Number: int32(d.BasedOn)}); errors.Is(err, pgx.ErrNoRows) { //nolint:gosec // G115: at most last
					return nil, invalid("based_on", "there is no such version")
				} else if err != nil {
					return nil, fmt.Errorf("lock a version: %w", err)
				}
			}
			return nil, s.insert(ctx, q, p, uuid.NewV7(), x.ID, x.CollectionID, y, d.BasedOn)
		}
		if err != nil || now.ID != open.ID || int(now.Revision) != d.Revision || codestore.Status(now.Status) != codestore.Draft {
			return nil, stale
		}
		if err := q.UpdateDraft(ctx, db.UpdateDraftParams{ID: now.ID, Code: d.Code, Manifest: y.Raw, ContentHash: y.Hash[:]}); err != nil {
			return nil, err
		}
		return nil, s.authors(ctx, q, p, now.ID, x.ID, y, 0)
	})
	if err != nil {
		return nil, err
	}
	return s.Version(ctx, p, admin.VersionRef{Collection: x.Collection, Item: x.Slug, Number: int(number)})
}

// DeleteDraft removes a draft, and the item when it has no other version.
func (s *Service) DeleteDraft(ctx context.Context, p *core.Principal, v admin.VersionRef, revision int) error {
	a := actOf(codestore.Delete)
	a.detail = map[string]any{"number": v.Number}
	x, r, c, err := s.aim(ctx, p, v.Collection, v.Item, a)
	if err != nil {
		return err
	}
	if v.Number < 1 {
		return missing
	}
	if _, err := s.version(ctx, x, &r, v.Number); err != nil {
		return err
	}
	return s.change(ctx, p, c, x, func(ctx context.Context, q *db.Queries, _ bool) (any, error) {
		now, err := q.LockVersion(ctx, db.LockVersionParams{ItemID: x.ID, Number: int32(v.Number)}) //nolint:gosec // G115: version has looked at it
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, stale
		}
		if err != nil {
			return nil, fmt.Errorf("lock a version: %w", err)
		}
		if err := codestore.Allow(codestore.Delete, codestore.State{Status: codestore.Status(now.Status)}); err != nil {
			return nil, err
		}
		if int(now.Revision) != revision {
			return nil, stale
		}
		if err := q.DeleteVersion(ctx, now.ID); err != nil {
			return nil, err
		}
		last, err := q.LastNumber(ctx, x.ID)
		if err != nil {
			return nil, fmt.Errorf("read the last number of an item: %w", err)
		}
		if last == 0 {
			err = q.DeleteItem(ctx, x.ID)
		}
		return map[string]any{"hash": hex.EncodeToString(now.ContentHash), "item_deleted": last == 0}, err
	})
}

// unwritable is the reason why somebody cannot write in an item.
func (s *Service) unwritable(p *core.Principal, x *db.ItemRow) error {
	if err := s.guard.May(p, core.CodeWrite, codestore.Resource(x.Collection, x.Slug), x.ProjectID); err != nil {
		return err
	}
	return changedRights
}
