package code

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// changesView is what is different in a version. For one that is in review, it is the page on which somebody decides.
type changesView struct {
	*versionView
	from    int                   // what the reader has chosen; 0: the usual one
	base    *admin.VersionSummary // what it is compared with; nil when there is nothing
	others  []admin.VersionSummary
	tests   []admin.Test
	diff    *codestore.Diff
	hunks   []codestore.Hunk // the part of the code that this page shows
	part    int
	parts   int
	comment string

	checked   bool   // the check could be asked again, and found problems
	unchecked string // or this was in the way
	problems  []codestore.Problem
	yours     bool // the reader has written in it
	approved  bool // the approval of the reader counts
}

// unreadBase says that the lines which are the same were never read by anybody who could judge them.
func (x *changesView) unreadBase() bool { return x.base != nil && x.WantsReview && !x.base.Approved }

func (x *changesView) path(part int) string {
	q := url.Values{}
	if x.from > 0 {
		q.Set("from", strconv.Itoa(x.from))
	}
	if part > 1 {
		q.Set("part", strconv.Itoa(part))
	}
	ref := x.ref()
	return ui.With(ui.ChangesPath(ref.Collection, ref.Item, 0, ref.Number), q)
}

// fields are the changes of the manifest, what lets the version do more first, then what a model reads.
func (x *changesView) fields() []codestore.FieldChange {
	rank := func(c codestore.FieldChange) int {
		switch {
		case c.Weighty:
			return 0
		case slices.Contains([]string{"title", "description", "input_schema", "output_schema", "arguments"}, c.Field):
			return 1
		}
		return 2
	}
	return slices.SortedStableFunc(slices.Values(x.diff.Fields), func(a, b codestore.FieldChange) int { return rank(a) - rank(b) })
}

func (x *changesView) view() ui.View {
	title := "Changes in " + versionTitle(x.Version)
	if x.Status == codestore.Review {
		title = "Review of " + versionTitle(x.Version)
	}
	ref := x.ref()
	v := ui.View{Title: title, Crumbs: inVersion(ref), Body: changesPage(x)}
	if x.Status == codestore.Review {
		v.In = ui.ReviewsPath
	}
	return v
}

func (s *Screens) changesView(r *http.Request, p *core.Principal) (*changesView, error) {
	ref, err := refOf(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		From int `form:"from"`
	}
	if err = ui.DecodeQuery(r, &in); err != nil {
		return nil, err
	}
	v, err := s.versionView(r.Context(), p, ref)
	if err != nil {
		return nil, err
	}
	x := changesView{versionView: v, from: max(in.From, 0)}
	me := func(a admin.Ref) bool { return a.ID == p.UserID }
	x.yours, x.approved = slices.ContainsFunc(x.Authors, me), slices.ContainsFunc(x.ApprovedBy, me)
	if x.diff, err = s.Code.CompareVersions(r.Context(), p, ref.Collection, ref.Item, x.from, ref.Number); err != nil {
		return nil, err
	}
	x.hunks, x.part, x.parts = ui.HunksOf(x.diff.Code, partOf(r))
	x.odd = ui.Oddities(x.Code)
	list, err := s.Code.Versions(r.Context(), p, ref.Collection, ref.Item, admin.Listing{})
	if err != nil {
		return nil, err
	}
	x.others = slices.DeleteFunc(list.Items, func(o admin.VersionSummary) bool { return o.Number == ref.Number })
	if n := x.diff.From; n > 0 {
		i := slices.IndexFunc(x.others, func(o admin.VersionSummary) bool { return o.Number == n })
		if i < 0 { // an old one, which the first page does not have
			old, err := s.Code.Version(r.Context(), p, admin.VersionRef{Collection: ref.Collection, Item: ref.Item, Number: n})
			if err != nil {
				return nil, err
			}
			i, x.others = len(x.others), append(x.others, old.VersionSummary)
		}
		x.base = &x.others[i]
	}
	if x.Kind == codestore.Tool && x.item.May != (admin.ItemRights{}) {
		if x.tests, err = s.Code.Tests(r.Context(), p, ref.Collection, ref.Item); err != nil {
			return nil, err
		}
	}
	if x.Status == codestore.Review {
		if err = s.checkAgain(r.Context(), p, &x); err != nil {
			return nil, err
		}
	}
	return &x, nil
}

// checkAgain finds what the checks say about a version in review. It was submitted without a problem that is no warning, and what they say can be
// another thing by now: a tool can be gone. When they cannot be repeated, the page says why, and the decision is still possible.
func (s *Screens) checkAgain(ctx context.Context, p *core.Principal, x *changesView) error {
	list, err := s.Code.CheckVersion(ctx, p, x.ref())
	switch {
	case core.Is(err, core.Forbidden), core.Is(err, core.NotFound), core.Is(err, core.Unavailable), core.Is(err, core.Limited), core.Is(err, core.Conflict):
		x.unchecked = core.Public(err).Message
		return nil
	case err != nil:
		return err
	}
	x.checked, x.problems = true, list
	return nil
}

func (s *Screens) changes(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.changesView(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, x.view())
}

// decide takes what a reviewer says. The form has the revision that they have read, so nobody approves what was changed in the meantime.
func (s *Screens) decide(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.changesView(r, p)
	if err != nil {
		return err
	}
	var in struct {
		Step     codestore.Step `form:"step"`
		Revision int            `form:"revision"`
		Comment  string         `form:"comment"`
	}
	if err = ui.Decode(r, &in); err != nil {
		return s.ui.Retry(w, r, err, x.view())
	}
	x.comment = in.Comment
	if ui.Again(r) {
		return s.ui.Show(w, r, x.view())
	}
	if !slices.Contains([]codestore.Step{codestore.Approve, codestore.Reject, codestore.Comment}, in.Step) {
		return s.ui.Retry(w, r, core.Errorf(core.Invalid, "press one of the buttons below the text"), x.view())
	}
	if codestore.RuleOf(in.Step).Why && in.Comment == "" {
		return s.ui.Retry(w, r, ui.Faults{{Field: "comment", Text: "Write something first. The authors read it."}}, x.view())
	}
	if _, err = s.Code.TakeStep(r.Context(), p, x.ref(), admin.StepRequest{Step: in.Step, Revision: in.Revision, Comment: in.Comment}); err != nil {
		return s.ui.Retry(w, r, named(err, same), x.view())
	}
	said := map[codestore.Step]string{
		codestore.Approve: versionName(x.Number) + " is approved. It is not published by that.",
		codestore.Reject:  versionName(x.Number) + " is rejected.",
		codestore.Comment: "Your remark was added.",
	}
	return s.ui.Done(w, r, x.path(0), said[in.Step])
}

// ---- What waits for a decision ----

func (s *Screens) reviews(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.Code.Reviews(r.Context(), p, ui.Listing(r))
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Reviews", Lead: "Versions of stored code that wait for a decision, the oldest first.", Body: reviewsPage(list.Items, ui.Pages(r, list.Next)),
	})
}

// waitsFor says what the reader can do about a version in review.
func waitsFor(x *admin.InReview) (ui.Tone, string) {
	switch {
	case slices.Contains(x.May, codestore.Approve) && !x.Approved:
		return ui.Wait, "Waits for you to review it"
	case slices.Contains(x.May, codestore.Publish):
		return ui.Wait, "Waits for you to publish it"
	case x.Approved:
		return ui.Good, "Approved. Somebody else publishes it"
	}
	return ui.Plain, "Waits for somebody else"
}

// ---- Signatures ----

func (s *Screens) signatures(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	list, err := s.Code.Signatures(r.Context(), p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, signaturesView(list, nil, ""))
}

func signaturesView(list []admin.SignedWith, result *admin.SignedAgain, key string) ui.View {
	return ui.View{
		Title: "Signatures of stored code", Crumbs: []ui.Link{{Text: "System", Path: ui.SystemPath}}, In: ui.SystemPath,
		Lead: "Every published version has the signature of a key, and executors run no other code.",
		Body: signaturesPage(list, result, key),
	}
}

func (s *Screens) signAgain(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in struct {
		Key string `form:"key,required"`
	}
	err := ui.Decode(r, &in)
	var result *admin.SignedAgain
	if err == nil && !ui.Again(r) {
		result, err = s.Code.SignAgain(r.Context(), p, in.Key)
	}
	list, listErr := s.Code.Signatures(r.Context(), p)
	if listErr != nil {
		return listErr
	}
	if err != nil {
		return s.ui.Retry(w, r, err, signaturesView(list, nil, ""))
	}
	return s.ui.Show(w, r, signaturesView(list, result, in.Key))
}
