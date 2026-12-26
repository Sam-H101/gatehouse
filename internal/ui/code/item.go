package code

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// known is what the reader can open of the tools, workspaces and repositories that a version names. What it may do is told with this, and only what is
// here becomes a link.
type known struct {
	tools                    []admin.Tool
	workspaces, repositories []string
}

func (k *known) tool(name string) *admin.Tool {
	if i := slices.IndexFunc(k.tools, func(t admin.Tool) bool { return t.Name == name }); i >= 0 {
		return &k.tools[i]
	}
	return nil
}

// known asks for exactly the names of the version: in a list of all tools, one that can delete would be missing behind enough others.
func (s *Screens) known(ctx context.Context, p *core.Principal, spec *codestore.Spec) (*known, error) {
	var k known
	var err error
	names := spec.Capabilities.Tools
	if spec.Call != nil {
		names = append(slices.Clone(names), spec.Call.Tool)
	}
	if k.tools, err = s.Tools.ToolsNamed(ctx, p, names); err != nil && !core.Is(err, core.Forbidden) {
		return nil, err
	}
	if s.Places != nil {
		k.workspaces, k.repositories, err = s.Places.Visible(ctx, p, spec.Capabilities.Workspaces, spec.Capabilities.Repos)
		if err != nil && !core.Is(err, core.Forbidden) {
			return nil, err
		}
	}
	return &k, nil
}

type itemView struct {
	*admin.Item
	current  *admin.Version // nil when there is none
	uses     []use
	versions admin.Page[admin.VersionSummary]
	pages    ui.Paging
	// Without a current version: the number of the last one that was published and is revoked now, and of one that the reader can put in its place.
	revoked, older int
}

// without finds out why there is no current version, and what could be one.
func (s *Screens) without(ctx context.Context, p *core.Principal, x *itemView) error {
	var last time.Time
	var open []admin.VersionSummary
	for _, v := range x.versions.Items { // the newest first
		switch {
		case v.Status.Open():
			open = append(open, v)
		case v.Status == codestore.Revoked && v.PublishedAt.After(last):
			x.revoked, last = v.Number, v.PublishedAt
		}
	}
	if !x.May.Publish {
		return nil
	}
	slices.SortStableFunc(open, func(a, b admin.VersionSummary) int { return yesFirst(a.Approved, b.Approved) })
	for _, v := range open[:min(len(open), 3)] { // the life cycle decides, and a click should not end in a refusal
		whole, err := s.Code.Version(ctx, p, admin.VersionRef{Collection: x.Collection, Item: x.Slug, Number: v.Number})
		if err != nil {
			return err
		}
		if slices.Contains(whole.May, codestore.MakeCurrent) && len(whole.RevokedModules) == 0 {
			x.older = v.Number
			return nil
		}
	}
	return nil
}

func yesFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// published says who made this version the one that callers get, and when.
func published(v *admin.Version) *admin.Deed {
	for i := range slices.Backward(v.History) {
		if s := v.History[i].Step; s == codestore.Publish || s == codestore.MakeCurrent {
			return &v.History[i]
		}
	}
	return nil
}

func (s *Screens) item(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	it, err := s.Code.Item(r.Context(), p, r.PathValue("collection"), r.PathValue("item"))
	if err != nil {
		return err
	}
	x := itemView{Item: it}
	if x.versions, err = s.Code.Versions(r.Context(), p, it.Collection, it.Slug, ui.Listing(r)); err != nil {
		return err
	}
	x.pages = ui.Pages(r, x.versions.Next)
	if it.Current != nil {
		if x.current, err = s.Code.Version(r.Context(), p, admin.VersionRef{Collection: it.Collection, Item: it.Slug, Number: it.Current.Number}); err != nil {
			return err
		}
		k, err := s.known(r.Context(), p, &x.current.Spec)
		if err != nil {
			return err
		}
		x.uses = usesOf(it.Collection, &x.current.Spec, k)
	} else if err = s.without(r.Context(), p, &x); err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: titleOf(it.Title, it.Slug), Crumbs: inCollection(it.Collection), Actions: itemActions(it), Body: itemPage(&x),
	})
}

type versionView struct {
	*admin.Version
	item  *admin.Item
	known *known
	uses  []use
	piece ui.Piece
	odd   []ui.Oddity
}

func (x *versionView) ref() admin.VersionRef { return refTo(x.Version) }

func (x *versionView) may(s codestore.Step) bool { return slices.Contains(x.May, s) }

// stateOf is what the life cycle looks at.
func stateOf(v *admin.Version, p *core.Principal) codestore.State {
	me := func(a admin.Ref) bool { return a.ID == p.UserID }
	out := codestore.State{
		Status: v.Status, Current: v.Current, Review: v.WantsReview, Approved: v.Approved,
		Author: slices.ContainsFunc(v.Authors, me), Given: slices.ContainsFunc(v.ApprovedBy, me),
	}
	if v.OwnModule != nil {
		out.Wrote = *v.OwnModule
	}
	return out
}

// steps are the buttons of a version, without those that have a place of their own: the draft is saved in the editor, and the review page has the
// decision about a version. What cannot be undone comes last.
func (x *versionView) steps() (out []codestore.Step) {
	last := func(s codestore.Step) bool { return s == codestore.Delete || s == codestore.Revoke }
	for _, end := range []bool{false, true} {
		for _, s := range x.May {
			if _, asks := stepWords[s]; asks && last(s) == end {
				out = append(out, s)
			}
		}
	}
	return out
}

// decides says that the person can take part in the review.
func (x *versionView) decides() bool {
	return x.may(codestore.Approve) || x.may(codestore.Reject) || x.may(codestore.Comment)
}

func (s *Screens) version(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	ref, err := refOf(r)
	if err != nil {
		return err
	}
	x, err := s.versionView(r.Context(), p, ref)
	if err != nil {
		return err
	}
	x.piece, x.odd = ui.PieceOf(x.Code, partOf(r)), ui.Oddities(x.Code)
	return s.ui.Show(w, r, ui.View{
		Title: versionTitle(x.Version), Crumbs: inItem(ref.Collection, ref.Item), Actions: versionActions(x), Body: versionPage(x),
	})
}

func versionTitle(v *admin.Version) string {
	return first(cmp.Or(v.Title, v.Spec.Title, v.Item), 120) + ", version " + strconv.Itoa(v.Number)
}

func (s *Screens) versionView(ctx context.Context, p *core.Principal, ref admin.VersionRef) (*versionView, error) {
	v, err := s.Code.Version(ctx, p, ref)
	if err != nil {
		return nil, err
	}
	x := versionView{Version: v}
	if x.item, err = s.Code.Item(ctx, p, ref.Collection, ref.Item); err != nil {
		return nil, err
	}
	if x.known, err = s.known(ctx, p, &v.Spec); err != nil {
		return nil, err
	}
	x.uses = usesOf(ref.Collection, &v.Spec, x.known)
	return &x, nil
}

// broken says that apps do not get a version although its state says so, because a module was revoked.
func broken(v *admin.VersionSummary) bool {
	return len(v.RevokedModules) > 0 && (v.Status.Open() || v.Status == codestore.Review)
}

// revokedText names the modules that were revoked: "Version 1 of the module desk/text was revoked."
func revokedText(list []codestore.Load) string {
	return sentence(loadsText(list) + map[bool]string{true: " was", false: " were"}[len(list) == 1] + " revoked")
}

func loadsText(list []codestore.Load) string {
	names := make([]string, len(list))
	for i, l := range list {
		names[i] = "version " + strconv.Itoa(l.Version) + " of the module " + ui.Visible(l.Module)
	}
	return and(names)
}

// module is a module of a version, as the page says it.
type module struct {
	codestore.Load
	Through    bool // another module loads it
	Closed     bool // the reader cannot open it
	Unreviewed bool // nobody has approved it, and the collection wants that
	Revoked    bool
}

// modulesOf are all modules whose text runs as a part of a version, the ones that it names itself first.
func modulesOf(v *admin.Version) []module {
	var out []module
	add := func(l codestore.Load, through bool) {
		out = append(out, module{
			Load: l, Through: through, Closed: slices.Contains(v.Closed, l), Unreviewed: v.WantsReview && slices.Contains(v.Unreviewed, l), Revoked: slices.Contains(v.RevokedModules, l),
		})
	}
	for _, l := range v.Spec.Loads {
		add(l, false)
	}
	for _, l := range v.Modules {
		if !slices.Contains(v.Spec.Loads, l) {
			add(l, true)
		}
	}
	return out
}

// versionTabs are the pages of a version. Only authors can try it.
func versionTabs(x *versionView, at string) []ui.Tab {
	ref := x.ref()
	changes := "Changes"
	if x.Status == codestore.Review {
		changes = "Review"
	}
	tabs := []ui.Tab{
		{Text: "Version", Path: versionPath(ref), Current: at == ""},
		{Text: changes, Path: ui.ChangesPath(ref.Collection, ref.Item, 0, ref.Number), Current: at == "changes"},
	}
	if x.item.May.Write && x.Kind == codestore.Tool {
		tabs = append(tabs, ui.Tab{Text: "Try it", Path: tryPath(ref), Current: at == "try"})
	}
	return tabs
}

// ---- Steps ----

// stepWords are the questions before a step, for the page that asks.
var stepWords = map[codestore.Step]struct {
	Button, Title string
	Done          string // what is said afterwards, behind "Version 3 "
	Mild          bool
}{
	codestore.Delete:      {"Delete draft", "Delete this draft?", "was deleted.", false},
	codestore.Submit:      {"Submit for review", "Submit this draft for review?", "is in review.", true},
	codestore.Withdraw:    {"Take it back", "Take this version back from the review?", "is a draft again.", true},
	codestore.Publish:     {"Publish", "Publish this version?", "is published. Apps get it from now on.", true},
	codestore.MakeCurrent: {"Make it current", "Make this the current version?", "is the current one.", true},
	codestore.Deprecate:   {"Deprecate", "Mark this version as deprecated?", "is deprecated. It still works.", true},
	codestore.Undeprecate: {"No longer deprecated", "Take back that this version is deprecated?", "is no longer deprecated.", true},
	codestore.Revoke:      {"Revoke", "Revoke this version for ever?", "is revoked. It works nowhere any more.", false},
}

type stepView struct {
	*versionView
	step     codestore.Step
	effects  []string
	comment  string
	revision int
	problems []codestore.Problem // what kept it from being done
}

func (x *stepView) action() string { return stepPath(x.ref(), x.step) }
func (x *stepView) why() bool      { return codestore.RuleOf(x.step).Why }

func (x *stepView) view() ui.View {
	words := stepWords[x.step]
	return ui.View{Title: words.Title, Lead: titleOf(x.Title, x.item.Slug) + ", version " + strconv.Itoa(x.Number), Crumbs: inVersion(x.ref()), Body: stepPage(x)}
}

// askStep asks before a step, and takes it. The revision that the person saw goes along: when somebody has changed the version since, nothing happens.
func (s *Screens) askStep(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	step := stepOf(r)
	if _, ok := stepWords[step]; !ok {
		return core.Missing("step")
	}
	ref, err := refOf(r)
	if err != nil {
		return err
	}
	v, err := s.versionView(r.Context(), p, ref)
	if err != nil {
		return err
	}
	x := stepView{versionView: v, step: step, revision: v.Revision}
	if !x.may(step) && r.Method != http.MethodPost { // who sends it nevertheless gets the answer of the service, and the audit log keeps that
		if err = codestore.Allow(step, stateOf(v.Version, p)); err != nil {
			return err
		}
		return core.Errorf(core.Forbidden, "you do not have the right to this step: %s", "“"+stepWords[step].Button+"”")
	}
	x.effects = effectsOf(&x)
	if r.Method != http.MethodPost {
		return s.ui.Show(w, r, x.view())
	}
	var in struct {
		Revision int    `form:"revision"`
		Comment  string `form:"comment"`
	}
	if err = ui.Decode(r, &in); err != nil {
		return s.ui.Retry(w, r, err, x.view())
	}
	x.comment = in.Comment
	if ui.Again(r) {
		return s.ui.Show(w, r, x.view())
	}
	if x.why() && in.Comment == "" {
		return s.ui.Retry(w, r, ui.Faults{{Field: "comment", Text: "Say why. Everybody who can see the version reads it."}}, x.view())
	}
	if step == codestore.Delete {
		if err = s.Code.DeleteDraft(r.Context(), p, ref, in.Revision); err != nil {
			return s.ui.Retry(w, r, err, x.view())
		}
		to := ui.ItemPath(ref.Collection, ref.Item)
		if _, err := s.Code.Item(r.Context(), p, ref.Collection, ref.Item); err != nil { // it was the only version, and the item has gone with it
			to = ui.CollectionPath(ref.Collection)
		}
		return s.ui.Done(w, r, to, "The draft was deleted.")
	}
	result, err := s.Code.TakeStep(r.Context(), p, ref, admin.StepRequest{Step: step, Revision: in.Revision, Comment: in.Comment})
	if err != nil {
		return s.ui.Retry(w, r, named(err, same), x.view())
	}
	if !result.Done {
		x.problems = result.Problems
		return s.ui.Retry(w, r, core.Errorf(core.Invalid, "nothing was done, because the check has found problems"), x.view())
	}
	return s.ui.Done(w, r, versionPath(ref), versionName(ref.Number)+" "+stepWords[step].Done)
}

// effectsOf says what a step means for others.
func effectsOf(x *stepView) []string {
	v, item := x.Version, x.item
	var out []string
	add := func(s string) { out = append(out, s) }
	isTool := v.Kind == codestore.Tool
	switch x.step {
	case codestore.Delete:
		add("Its text is gone for good.")
		if item.Current == nil && v.Number == 1 {
			add("The item has no other version, so it is deleted as well, with its test cases.")
		}
	case codestore.Submit:
		add("It is checked once more. With a problem that is more than a warning, it stays a draft.")
		add("It cannot be changed while it is in review.")
		if v.WantsReview {
			add("Somebody who has not written in it has to approve it. Those who have: " + namesOf(v.Authors) + ".")
			if len(v.Unreviewed) > 0 {
				add("Nobody has approved " + loadsText(v.Unreviewed) + ". Whoever approves this version answers for that as well, and those who have written it cannot do that.")
			}
		} else {
			add("This collection needs no approval, so whoever has the right can publish it at once.")
		}
	case codestore.Withdraw:
		add("It leaves the list of those who review. The remarks stay with it.")
		if v.Approved {
			add("Its approval counts only as long as nothing is changed.")
		}
	case codestore.Publish, codestore.MakeCurrent:
		if isTool {
			add("Apps get this version from now on when they call " + codestore.ToolName(v.Collection, v.Item) + ".")
		} else if v.Kind == codestore.Module {
			add("Nothing changes for the programs that load another version of it. New ones can name this version.")
		} else {
			add("Apps get this version from now on.")
		}
		if item.Current != nil {
			add("It takes the place of version " + strconv.Itoa(item.Current.Number) + ", which stays as it is and can become the current one again.")
		}
		if x.step == codestore.Publish && !v.Approved {
			add("Nobody has approved it. The audit log says so.")
		}
	case codestore.Deprecate:
		add("It goes on working.")
		if isTool {
			add("Its description begins with a sentence that it will be removed, so models look for another tool.")
		}
	case codestore.Undeprecate:
		add("Its description is again the one that its authors have written.")
	case codestore.Revoke:
		add("It stops everywhere within a second, also for those who are using it now. This cannot be undone.")
		if v.Current {
			add("No older version takes its place by itself. To go back to one, make that the current version.")
			if isTool {
				add("Until then nobody has the tool " + codestore.ToolName(v.Collection, v.Item) + ".")
			}
		}
		if len(v.LoadedBy) > 0 {
			add("Every tool that loads it stops as well. You can see " + count(len(v.LoadedBy), "of them", "of them") + ", and there can be more.")
		}
	}
	return out
}
