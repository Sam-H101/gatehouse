package code

import (
	"cmp"
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// The steps of the editor. Only stepSave and stepTry store something.
const (
	stepSave    = "save"
	stepTry     = "try" // save, and go to the page for a test run
	stepCheck   = "check"
	stepInJSON  = "in-json"
	stepInForm  = "in-form"
	stepOutJSON = "out-json"
	stepOutForm = "out-form"
)

// draftInput is what the form sends.
type draftInput struct {
	Do       string `form:"do"`
	Slug     string `form:"slug"` // of a new item
	Revision int    `form:"revision"`
	BasedOn  int    `form:"based_on"`
	fields
}

// draftForm is everything that the editor sends with each step. What somebody has written is never thrown away: a refusal shows the form again with it,
// and our script keeps it in the tab when the session has ended.
type draftForm struct {
	draftInput

	kind       codestore.Kind
	collection string
	item       *admin.Item // nil for a new one
	open       *admin.VersionSummary

	restored bool
	checked  bool
	problems []codestore.Problem
	theirs   *admin.Version // what somebody else has saved in the meantime
	conflict *codestore.Diff
	gone     string // why the draft cannot be saved as it was, and what saving does now

	tools        []admin.Tool
	workspaces   []admin.Workspace
	repositories []admin.Repository
	modules      []admin.Item
	runs         bool
}

func (f *draftForm) isNew() bool { return f.item == nil }

func (f *draftForm) action() string {
	if f.isNew() {
		return newItemPath(f.collection, f.kind)
	}
	return ui.EditorPath(f.collection, f.item.Slug)
}

func (f *draftForm) back() string {
	switch {
	case f.isNew():
		return ui.CollectionPath(f.collection)
	case f.open != nil:
		return ui.VersionPath(f.collection, f.item.Slug, f.open.Number)
	}
	return ui.ItemPath(f.collection, f.item.Slug)
}

func (f *draftForm) language() ui.Language {
	if f.kind == codestore.Prompt || f.kind == codestore.Document {
		return ui.Markdown
	}
	return ui.Starlark
}

func (f *draftForm) view() ui.View {
	v := ui.View{Body: draftPage(f)}
	switch {
	case f.isNew():
		v.Title, v.Crumbs = "New "+strings.ToLower(kindName(f.kind)), inCollection(f.collection)
	case f.open != nil:
		v.Title, v.Crumbs = "Edit version "+strconv.Itoa(f.open.Number), inItem(f.collection, f.item.Slug)
	default:
		v.Title, v.Crumbs = "New version", inItem(f.collection, f.item.Slug)
	}
	return v
}

// starters are what a new item begins with, so that nobody starts at an empty page.
var starters = map[codestore.Kind]string{
	codestore.Tool: `def main(input):
    # input is a dict with the arguments. What main returns is the result.
    return {"greeting": "Hello, " + input["name"]}
`,
	codestore.Module: `def trim(text, most):
    # Programs get this with load("<collection>/<item>", "trim").
    return text if len(text) <= most else text[:most] + "..."
`,
}

// mostKnown is how many tools, workspaces, repositories and modules the editor offers. Beyond that people type.
const mostKnown = 200

// lookUp gets what the form offers to choose from. What the author may not see is not there, and can be typed.
func (s *Screens) lookUp(ctx context.Context, p *core.Principal, f *draftForm) error {
	f.runs = s.Runs
	if f.kind != codestore.Tool && f.kind != codestore.Module {
		return nil
	}
	tools, err := s.Tools.Tools(ctx, p, admin.Listing{Limit: mostKnown})
	if err != nil && !core.Is(err, core.Forbidden) {
		return err
	}
	f.tools = tools.Items
	all := admin.ResourceFilter{Listing: admin.Listing{Limit: mostKnown}}
	if s.Workspaces != nil {
		page, err := s.Workspaces.Workspaces(ctx, p, all)
		if err != nil && !core.Is(err, core.Forbidden) {
			return err
		}
		f.workspaces = page.Items
	}
	if s.Repositories != nil {
		page, err := s.Repositories.Repositories(ctx, p, all)
		if err != nil && !core.Is(err, core.Forbidden) {
			return err
		}
		f.repositories = page.Items
	}
	page, err := s.Code.Items(ctx, p, admin.ItemFilter{Listing: admin.Listing{Limit: mostKnown}, Kind: codestore.Module})
	if err != nil {
		return err
	}
	f.modules = page.Items
	return nil
}

// ---- A new item ----

func (s *Screens) newItem(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.writable(r, p)
	if err != nil {
		return err
	}
	kind := kindOf(r.URL.Query().Get("kind"))
	if kind == "" {
		return s.ui.Show(w, r, ui.View{Title: "New item", Crumbs: inCollection(c.Slug), Body: chooseKind(c.Slug)})
	}
	f := draftForm{kind: kind, collection: c.Slug}
	f.Code, f.Runtime, f.Effect = starters[kind], codestore.Starlark, reads
	if kind == codestore.Tool {
		f.InNames, f.InTypes, f.InAbout, f.InNeeded = []string{"name"}, []string{"text"}, []string{"Who is greeted"}, []string{"yes"}
	}
	if err = s.lookUp(r.Context(), p, &f); err != nil {
		return err
	}
	return s.ui.Show(w, r, f.view())
}

func (s *Screens) writable(r *http.Request, p *core.Principal) (*admin.Collection, error) {
	c, err := s.Code.Collection(r.Context(), p, r.PathValue("collection"))
	if err == nil && !c.May.Write {
		return nil, core.Errorf(core.Forbidden, "you do not have the right to make an item in this collection")
	}
	return c, err
}

func (s *Screens) createItem(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f := draftForm{kind: kindOf(r.URL.Query().Get("kind")), collection: r.PathValue("collection")}
	if f.kind == "" {
		return core.Missing("kind of item")
	}
	if done, err := s.step(w, r, p, &f); done || err != nil {
		return err
	}
	d, err := f.draft()
	var v *admin.Version
	if err == nil {
		v, err = s.Code.CreateItem(r.Context(), p, f.collection, admin.ItemEdit{Slug: f.Slug, Kind: f.kind, Draft: d})
	}
	if err != nil {
		return s.ui.Retry(w, r, explained(err), f.view())
	}
	return s.saved(w, r, &f, v)
}

// ---- The editor ----

func (s *Screens) editor(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	it, err := s.Code.Item(r.Context(), p, r.PathValue("collection"), r.PathValue("item"))
	if err != nil {
		return err
	}
	if !it.May.Write {
		return core.Errorf(core.Forbidden, "you do not have the right to write in this item")
	}
	f := draftForm{kind: it.Kind, collection: it.Collection, item: it, open: it.Open}
	switch {
	case it.Open != nil && it.Open.Status == codestore.Review:
		return s.ui.Show(w, r, ui.View{Title: "In review", Crumbs: inItem(it.Collection, it.Slug), Body: lockedPage(it)})
	case it.Open != nil:
		v, err := s.Code.Version(r.Context(), p, admin.VersionRef{Collection: it.Collection, Item: it.Slug, Number: it.Open.Number})
		if err != nil {
			return err
		}
		f.fill(it.Kind, v.Code, &v.Spec)
		f.Revision, f.BasedOn = v.Revision, v.BasedOn
	default:
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		if from < 1 && it.Current != nil {
			from = it.Current.Number
		}
		if from > 0 {
			v, err := s.Code.Version(r.Context(), p, admin.VersionRef{Collection: it.Collection, Item: it.Slug, Number: from})
			if err != nil {
				return err
			}
			f.fill(it.Kind, v.Code, &v.Spec)
			f.BasedOn = v.Number
		} else {
			f.fill(it.Kind, starters[it.Kind], &codestore.Spec{})
		}
	}
	if err := s.lookUp(r.Context(), p, &f); err != nil {
		return err
	}
	return s.ui.Show(w, r, f.view())
}

func (s *Screens) saveDraft(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	it, err := s.Code.Item(r.Context(), p, r.PathValue("collection"), r.PathValue("item"))
	if err != nil {
		return err
	}
	f := draftForm{kind: it.Kind, collection: it.Collection, item: it, open: it.Open}
	if !it.May.Write { // the right can be gone since the page was opened, and what was written is not
		if err = ui.Decode(r, &f.draftInput); err == nil {
			err = core.Errorf(core.Forbidden, "you do not have the right to write in this item")
		}
		return s.ui.Retry(w, r, err, f.view())
	}
	if done, err := s.step(w, r, p, &f); done || err != nil {
		return err
	}
	d, err := f.draft()
	var v *admin.Version
	if err == nil {
		v, err = s.Code.SaveDraft(r.Context(), p, it.Collection, it.Slug, d)
	}
	if core.Is(err, core.Conflict) {
		return s.overtaken(w, r, p, &f, err)
	}
	if err != nil {
		return s.ui.Retry(w, r, explained(err), f.view())
	}
	return s.saved(w, r, &f, v)
}

func (s *Screens) saved(w http.ResponseWriter, r *http.Request, f *draftForm, v *admin.Version) error {
	if f.Do == stepTry {
		return s.ui.Done(w, r, tryPath(refTo(v)), versionName(v.Number)+" was saved. Now try it.")
	}
	return s.ui.Done(w, r, ui.EditorPath(v.Collection, v.Item), versionName(v.Number)+" was saved. Nobody uses it before it is published.")
}

// step reads the form and does everything that does not store it. done: the page was sent.
func (s *Screens) step(w http.ResponseWriter, r *http.Request, p *core.Principal, f *draftForm) (done bool, err error) {
	faults := ui.Decode(r, &f.draftInput)
	if err := s.lookUp(r.Context(), p, f); err != nil {
		return false, err
	}
	if faults != nil {
		return true, s.ui.Retry(w, r, explained(faults), f.view())
	}
	switch f.Do {
	case stepSave, stepTry:
		return false, nil
	case ui.StepRestored:
		f.restored = true
	case stepInJSON:
		err = toJSON(&f.InAs, f.in(), &f.Input, "in")
	case stepOutJSON:
		err = toJSON(&f.OutAs, f.out(), &f.Output, "out")
	case stepInForm:
		err = toForm(&f.InAs, f.Input, "input_schema", func(x rows) { f.InNames, f.InTypes, f.InAbout, f.InNeeded = x.Names, x.Types, x.About, x.Needed })
	case stepOutForm:
		err = toForm(&f.OutAs, f.Output, "output_schema", func(x rows) { f.OutNames, f.OutTypes, f.OutAbout, f.OutNeeded = x.Names, x.Types, x.About, x.Needed })
	case stepCheck:
		err = s.check(r.Context(), p, f)
	default:
		err = core.Errorf(core.Invalid, "the page does not know this button. Load it again")
	}
	if err != nil {
		return true, s.ui.Retry(w, r, explained(err), f.view())
	}
	return true, s.ui.Show(w, r, f.view())
}

func toJSON(as *string, x *rows, text *string, field string) error {
	schema, err := x.schema(field)
	if err != nil {
		return err
	}
	*as, *text = asJSON, ui.Pretty(schema)
	return nil
}

func toForm(as *string, text, field string, put func(rows)) error {
	if strings.TrimSpace(text) == "" {
		*as = asForm
		put(rows{})
		return nil
	}
	if err := validJSON(text); err != nil {
		return ui.Faults{{Field: field, Text: err.Error()}}
	}
	x, ok := rowsOf([]byte(text))
	if !ok {
		return ui.Faults{{Field: field, Text: "This schema has something that the form cannot show, such as a list of values or a field in a field. It stays as JSON."}}
	}
	*as = asForm
	put(x)
	return nil
}

// draft is what is stored.
func (f *draftForm) draft() (admin.Draft, error) {
	d := admin.Draft{Code: f.Code, Revision: f.Revision, BasedOn: f.BasedOn}
	if f.kind == codestore.Tool && f.Runtime == codestore.Declarative {
		if strings.TrimSpace(f.Code) != "" && f.Code != starters[codestore.Tool] {
			return d, ui.Faults{{Field: "runtime", Text: "There is still a program, and it would be lost. A tool that only calls another one has none. Choose “A program”, empty its text, and choose this again."}}
		}
		d.Code = ""
	}
	spec, faults := f.spec(f.kind)
	if len(faults) > 0 {
		return d, faults
	}
	d.Spec = spec
	return d, nil
}

func (s *Screens) check(ctx context.Context, p *core.Principal, f *draftForm) error {
	if f.item == nil { // the check knows only items that exist, and the page of a new one has no button for it
		return core.Errorf(core.Invalid, "create the item first. A draft need not be right yet")
	}
	d, err := f.draft()
	if err != nil {
		return err
	}
	if f.problems, err = s.Code.CheckDraft(ctx, p, f.collection, f.item.Slug, d); err != nil {
		return err
	}
	f.checked = true
	return nil
}

// overtaken shows what happened to the draft while somebody was writing. The text stays, and saving again is a decision that the person makes with open
// eyes: the form has the new revision now.
func (s *Screens) overtaken(w http.ResponseWriter, r *http.Request, p *core.Principal, f *draftForm, cause error) error {
	it, err := s.Code.Item(r.Context(), p, f.collection, f.item.Slug)
	if err != nil {
		return err
	}
	f.item, f.open = it, it.Open
	switch {
	case it.Open == nil:
		if f.Revision == 0 {
			return s.ui.Retry(w, r, cause, f.view())
		}
		f.Revision, f.BasedOn = 0, 0
		if it.Current != nil {
			f.BasedOn = it.Current.Number
		}
		f.gone = "The draft is no longer there: it was decided about, or somebody has deleted it. What you have written is still here. Saving it now makes a new draft."
	case it.Open.Status == codestore.Review:
		f.gone = "This version was submitted for review in the meantime, so it cannot be changed. What you have written is still here. Take the version back from the review in another tab, and save then."
	default:
		v, err := s.Code.Version(r.Context(), p, admin.VersionRef{Collection: it.Collection, Item: it.Slug, Number: it.Open.Number})
		if err != nil {
			return err
		}
		if v.Revision == f.Revision { // it was about something else
			return s.ui.Retry(w, r, cause, f.view())
		}
		f.theirs, f.Revision = v, v.Revision
		f.conflict = between(v, f)
	}
	view := f.view()
	view.Status = http.StatusConflict
	return s.ui.Show(w, r, view)
}

// between compares what somebody else has saved with what is in the form, as the review page compares two versions.
func between(v *admin.Version, f *draftForm) *codestore.Diff {
	mine, _ := f.spec(f.kind)
	id := codestore.Identity{Collection: v.Collection, Item: v.Item, Kind: v.Kind, Number: v.Number}
	if built, err := codestore.Build(id, mine, f.Code, nil); err == nil { // in the form in which it would be stored
		mine = built.Spec
	}
	return codestore.Compare(
		codestore.Side{Manifest: &codestore.Manifest{Version: v.Number, Spec: v.Spec}, Code: v.Code},
		codestore.Side{Manifest: &codestore.Manifest{Version: v.Number, Spec: mine}, Code: f.Code},
	)
}

// ---- What the page offers ----

func (f *draftForm) workspaceOptions() []ui.Option {
	var out []ui.Option
	for _, x := range f.workspaces {
		out = append(out, ui.Option{Value: x.Slug, Text: ui.Visible(x.Name)})
	}
	return out
}

func (f *draftForm) repositoryOptions() []ui.Option {
	var out []ui.Option
	for _, x := range f.repositories {
		out = append(out, ui.Option{Value: x.Slug, Text: ui.Visible(x.Name)})
	}
	return out
}

// toolOptions are tools that can be typed: for a program the operations of connectors, because the others have a box, and for a single call all.
func (f *draftForm) toolOptions(all bool) []ui.Option {
	var out []ui.Option
	for _, t := range f.tools {
		if strings.HasPrefix(t.Name, "api_") || all && boxed(t.Name) {
			out = append(out, ui.Option{Value: t.Name, Text: first(cmp.Or(t.Title, t.Description), 80)})
		}
	}
	return out
}

func (f *draftForm) moduleOptions() []ui.Option {
	var out []ui.Option
	for _, x := range f.modules {
		if x.Current != nil && !broken(x.Current) {
			out = append(out, ui.Option{Value: codestore.Path(x.Collection, x.Slug), Text: "version " + strconv.Itoa(x.Current.Number) + ", " + titleOf(x.Title, x.Slug)})
		}
	}
	return out
}

// functions are those that the program gets with what is chosen now.
func (f *draftForm) functions() []*codestore.Function {
	c := codestore.Capabilities{Tools: slices.Concat(f.Tools, f.Others), KV: f.KV}
	var out []*codestore.Function
	for _, name := range codestore.FunctionsOf(c, f.kind == codestore.Module || f.Effect != reads) {
		out = append(out, codestore.FunctionOf(name))
	}
	return out
}

func lineFault(x codestore.Problem) ui.LineFault {
	return ui.LineFault{Line: x.Line, Column: x.Column, Text: ui.Visible(x.Message), Warning: x.Warning}
}

// lineFaults are the problems that belong to a line of the program in the editor.
func (f *draftForm) lineFaults() []ui.LineFault {
	var out []ui.LineFault
	for _, x := range f.problems {
		if x.Line > 0 && x.File == "" {
			out = append(out, lineFault(x))
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
