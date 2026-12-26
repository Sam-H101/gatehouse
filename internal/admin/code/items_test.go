package code

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
)

func TestCollections(t *testing.T) {
	t.Parallel()
	w := setup(t)
	edit := admin.CollectionEdit{Slug: "ops", Name: " Operations ", Description: "For\r\nall.", Project: one, RequireReview: true}
	c, err := w.CreateCollection(t.Context(), w.as(mia), edit)
	if err != nil || c.Name != "Operations" || c.Description != "For\nall." || !c.May.Manage || c.May.Write || c.UpdatedBy.Name != "Mia" {
		t.Fatalf("made %+v, %v", c, err)
	}
	_, err = w.CreateCollection(t.Context(), w.as(mia), edit)
	expect(t, err, core.Conflict, "exists already")
	for field, e := range map[string]admin.CollectionEdit{
		"slug": {Slug: "Ops", Name: "x", Project: one}, "slug ": {Slug: "api", Name: "x", Project: one}, "name": {Slug: "a", Project: one},
		"name ": {Slug: "a", Name: "hidden\u200b", Project: one}, "description": {Slug: "a", Name: "x", Description: strings.Repeat("a", 2001), Project: one},
	} {
		if _, err := w.CreateCollection(t.Context(), w.as(mia), e); !core.Is(err, core.Invalid) || core.Public(err).Field != strings.TrimSpace(field) {
			t.Errorf("%s: got %v", field, err)
		}
	}
	// In a project where somebody has no right they make nothing, and a project that is not there is no better.
	for _, project := range []uuid.UUID{two, uuid.NewV7(), core.NoProject} {
		_, err = w.CreateCollection(t.Context(), w.as(mia), admin.CollectionEdit{Slug: "b", Name: "x", Project: project})
		expect(t, err, core.Forbidden)
	}
	_, err = w.CreateCollection(t.Context(), w.as(alice), admin.CollectionEdit{Slug: "b", Name: "x", Project: uuid.NewV7()})
	expect(t, err, core.Invalid, "no such project")

	// Turning the review off has an event of its own, and somebody else's change is not lost.
	off := admin.CollectionEdit{Name: "Operations", Revision: c.Revision}
	if c, err = w.UpdateCollection(t.Context(), w.as(mia), "ops", off); err != nil || c.RequireReview || c.Revision != 2 {
		t.Fatalf("changed to %+v, %v", c, err)
	}
	if n := w.log.count(func(e audit.Event) bool {
		return e.Action == admin.EventCollectionReviewOff && e.Resource == "code/ops"
	}); n != 1 {
		t.Errorf("the log has %d events of the review: %s", n, w.log.all())
	}
	_, err = w.UpdateCollection(t.Context(), w.as(mia), "ops", off)
	expect(t, err, core.Conflict)
	off.Revision = 2
	if _, err = w.UpdateCollection(t.Context(), w.as(mia), "ops", off); err != nil {
		t.Fatal(err)
	}
	if n := w.log.count(func(e audit.Event) bool { return e.Action == admin.EventCollectionReviewOff }); n != 1 {
		t.Errorf("a review that was off was turned off once more")
	}

	// Who has nothing to do with it hears that it is not there, for a change as well.
	for _, slug := range []string{"ops", "nothing", "NOT A SLUG"} {
		_, err = w.Collection(t.Context(), w.as(eve), slug)
		expect(t, err, core.NotFound, "collection not found")
		_, err = w.UpdateCollection(t.Context(), w.as(eve), slug, off)
		expect(t, err, core.NotFound, "collection not found")
		expect(t, w.DeleteCollection(t.Context(), w.as(eve), slug), core.NotFound, "collection not found")
	}
	_, err = w.UpdateCollection(t.Context(), w.as(dora), "ops", off)
	expect(t, err, core.Forbidden)

	w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	expect(t, w.DeleteCollection(t.Context(), w.as(mia), "ops"), core.Conflict, "still has items")
	if c, err = w.Collection(t.Context(), w.as(mia), "ops"); err != nil || c.Items != 0 { // she sees no code
		t.Errorf("mia sees %+v, %v", c, err)
	}
	v := w.see(ann, &admin.Version{Collection: "ops", Item: "greet", VersionSummary: admin.VersionSummary{Number: 1}})
	if err := w.DeleteDraft(t.Context(), w.as(ann), refOf(v), v.Revision); err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteCollection(t.Context(), w.as(mia), "ops"); err != nil {
		t.Errorf("an empty collection stays: %v", err)
	}
	_, err = w.Collection(t.Context(), w.as(alice), "ops")
	expect(t, err, core.NotFound)
}

// Lists have what the caller may see, and say nothing about the rest.
func TestWhoSeesWhat(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.collection("secret", true)
	w.collection("empty", true)
	w.published(w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1))
	w.next(ann, w.see(ann, &admin.Version{Collection: "ops", Item: "greet", VersionSummary: admin.VersionSummary{Number: 1}}), program1+"# new\n", tool("Hidden title"))
	w.item(ann, "ops/draft", codestore.Document, codestore.Spec{Title: "Hidden draft", Description: "x"}, "x")
	secret := w.published(w.item(ann, "secret/plan", codestore.Document, codestore.Spec{Title: "Plan", Description: "x"}, "the plan"))
	only := `{"action":"code:read","resource":"code/ops/*"}`
	w.grant(dora, only)
	w.grant(ben, reads, `{"action":"code:write","resource":"code/ops/draft"}`)

	paths := func(who uuid.UUID, f admin.ItemFilter) (out []string) {
		t.Helper()
		page, err := w.Items(t.Context(), w.as(who), f)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range page.Items {
			s := codestore.Path(x.Collection, x.Slug)
			if x.Current != nil {
				s += fmt.Sprint(" ", x.Current.Number)
			}
			if x.Open != nil {
				s += fmt.Sprint(" open ", x.Open.Number, " ", x.Open.Title)
			}
			out = append(out, s)
		}
		return out
	}
	for _, c := range []struct {
		name string
		who  uuid.UUID
		f    admin.ItemFilter
		want []string
	}{
		{"an author", ann, admin.ItemFilter{}, []string{"ops/draft open 1 Hidden draft", "ops/greet 1 open 2 Hidden title", "secret/plan 1"}},
		{"admin:read", otto, admin.ItemFilter{}, []string{"ops/draft open 1 Hidden draft", "ops/greet 1 open 2 Hidden title", "secret/plan 1"}},
		{"a reader of one collection", dora, admin.ItemFilter{}, []string{"ops/greet 1"}},
		{"an author of one item", ben, admin.ItemFilter{}, []string{"ops/draft open 1 Hidden draft", "ops/greet 1", "secret/plan 1"}},
		{"nobody", eve, admin.ItemFilter{}, nil},
		{"who only manages", mia, admin.ItemFilter{}, nil},
		{"a collection", ann, admin.ItemFilter{Collection: "secret"}, []string{"secret/plan 1"}},
		{"a hidden collection", dora, admin.ItemFilter{Collection: "secret"}, nil},
		{"a kind", ann, admin.ItemFilter{Kind: codestore.Tool}, []string{"ops/greet 1 open 2 Hidden title"}},
		{"a state", ann, admin.ItemFilter{Status: codestore.Draft}, []string{"ops/draft open 1 Hidden draft", "ops/greet 1 open 2 Hidden title"}},
		{"a state that is hidden", dora, admin.ItemFilter{Status: codestore.Draft}, nil},
		{"a title", ann, admin.ItemFilter{Listing: admin.Listing{Search: "hidden"}}, []string{"ops/draft open 1 Hidden draft", "ops/greet 1 open 2 Hidden title"}},
		{"a title that is hidden", dora, admin.ItemFilter{Listing: admin.Listing{Search: "hidden"}}, nil},
		{"the name of a tool", dora, admin.ItemFilter{Listing: admin.Listing{Search: "ops_gr"}}, []string{"ops/greet 1"}},
	} {
		if got := paths(c.who, c.f); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	// One page after the other has all of them once.
	var all []string
	f := admin.ItemFilter{Listing: admin.Listing{Limit: 1}}
	for {
		page, err := w.Items(t.Context(), w.as(ann), f)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range page.Items {
			all = append(all, x.Slug)
		}
		if f.After = page.Next; f.After == "" {
			break
		}
	}
	if !slices.Equal(all, []string{"draft", "greet", "plan"}) {
		t.Errorf("the pages have %q", all)
	}
	for _, f := range []admin.ItemFilter{{Listing: admin.Listing{After: "nothing"}}, {Kind: "macro"}, {Status: "gone"}, {Listing: admin.Listing{Search: "a\x00"}}} {
		_, err := w.Items(t.Context(), w.as(ann), f)
		expect(t, err, core.Invalid)
	}

	// Collections: who may read something in one sees it, and how much.
	seen := func(who uuid.UUID) (out []string) {
		t.Helper()
		page, err := w.Collections(t.Context(), w.as(who), admin.ResourceFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range page.Items {
			out = append(out, fmt.Sprint(c.Slug, " ", c.Items))
		}
		return out
	}
	for who, want := range map[uuid.UUID][]string{ann: {"empty 0", "ops 2", "secret 1"}, dora: {"ops 1"}, mia: {"empty 0", "ops 0", "secret 0"}, eve: nil, otto: {"empty 0", "ops 2", "secret 1"}} {
		if got := seen(who); !slices.Equal(got, want) {
			t.Errorf("%s sees the collections %q, want %q", who, got, want)
		}
	}

	// What is hidden and what is not there have the same answer, everywhere.
	hidden := []admin.VersionRef{{Collection: "secret", Item: "plan", Number: 1}, {Collection: "secret", Item: "plan"}, {Collection: "ops", Item: "greet", Number: 2}, {Collection: "ops", Item: "draft", Number: 1}, {Collection: "ops", Item: "nothing", Number: 1}, {Collection: "no", Item: "x"}, {Collection: "ops", Item: "greet", Number: 99}}
	for _, r := range hidden {
		_, version := w.Version(t.Context(), w.as(dora), r)
		_, compare := w.CompareVersions(t.Context(), w.as(dora), r.Collection, r.Item, 1, max(r.Number, 1))
		_, tests := w.Tests(t.Context(), w.as(dora), r.Collection, "nothing")
		_, step := w.TakeStep(t.Context(), w.as(dora), r, admin.StepRequest{Step: codestore.Submit, Revision: 1})
		if r.Collection == "ops" && r.Item == "greet" { // that she sees, so she hears that she has no right to change it
			if !core.Is(step, core.Forbidden) {
				t.Errorf("%v: a step without the right: %v", r, step)
			}
			step = version
		}
		for i, err := range []error{version, compare, tests, step} {
			if !core.Is(err, core.NotFound) || core.Public(err).Message != "item not found" {
				t.Errorf("%v, %d: got %v", r, i, err)
			}
		}
	}
	_, err := w.Item(t.Context(), w.as(dora), "ops", "draft")
	expect(t, err, core.NotFound)
	_, err = w.Versions(t.Context(), w.as(dora), "ops", "draft", admin.Listing{})
	expect(t, err, core.NotFound)
	versions, err := w.Versions(t.Context(), w.as(dora), "ops", "greet", admin.Listing{})
	if err != nil || len(versions.Items) != 1 {
		t.Errorf("dora sees the versions %+v, %v", versions, err)
	}
	// A token without the scope hears what is missing, and not that there is nothing.
	narrow := w.token(ann, core.ScopeMCP)
	_, err = w.Items(t.Context(), narrow, admin.ItemFilter{})
	expect(t, err, core.MissingScope)
	_, err = w.SearchCode(t.Context(), narrow, admin.CodeQuery{Text: "plan"})
	expect(t, err, core.MissingScope)
	_, err = w.Version(t.Context(), narrow, refOf(secret))
	expect(t, err, core.MissingScope)
	if found, err := w.SearchCode(t.Context(), w.as(dora), admin.CodeQuery{Text: "plan"}); err != nil || len(found.Items) != 0 {
		t.Errorf("the search shows %+v, %v", found, err)
	}
}

func TestDrafts(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool(" Greet "), "def main(input):\r\n    return {}\r\n")
	if strings.Contains(v.Code, "\r") || v.Title != "Greet" {
		t.Errorf("stored %q, %q", v.Title, v.Code)
	}
	_, err := w.CreateItem(t.Context(), w.as(ann), "ops", admin.ItemEdit{Slug: "greet", Kind: codestore.Tool, Draft: admin.Draft{Spec: tool("x")}})
	expect(t, err, core.Conflict)
	for name, e := range map[string]admin.ItemEdit{"slug": {Slug: "Greet!", Kind: codestore.Tool}, "kind": {Slug: "a", Kind: "macro"}, "based_on": {Slug: "a", Kind: codestore.Tool, Draft: admin.Draft{BasedOn: 1}}, "mime_type": {Slug: "a", Kind: codestore.Tool, Draft: admin.Draft{Spec: codestore.Spec{MIMEType: "text/plain"}}}} {
		if _, err := w.CreateItem(t.Context(), w.as(ann), "ops", e); !core.Is(err, core.Invalid) || core.Public(err).Field != name {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// Nobody overwrites what they have not seen, and there is one draft at a time.
	w.save(ben, v, program1, tool("Greet"))
	_, err = w.SaveDraft(t.Context(), w.as(ann), "ops", "greet", admin.Draft{Code: "x", Spec: tool("x"), Revision: v.Revision})
	expect(t, err, core.Conflict)
	_, err = w.SaveDraft(t.Context(), w.as(ann), "ops", "greet", admin.Draft{Code: "x", Spec: tool("x")})
	expect(t, err, core.Conflict, "at a time")
	v = w.must(ann, w.see(ann, v), codestore.Submit)
	_, err = w.SaveDraft(t.Context(), w.as(ann), "ops", "greet", admin.Draft{Code: "x", Spec: tool("x"), Revision: v.Revision})
	expect(t, err, core.Conflict, "in review")
	expect(t, w.DeleteDraft(t.Context(), w.as(ann), refOf(v), v.Revision), core.Conflict, "in review")
	v = w.published(w.must(ann, v, codestore.Withdraw))
	_, err = w.SaveDraft(t.Context(), w.as(ann), "ops", "greet", admin.Draft{Code: "x", Spec: tool("x"), BasedOn: 9})
	expect(t, err, core.Invalid)
	second := w.next(ann, v, program1+"#\n", tool("Greet"))
	expect(t, w.DeleteDraft(t.Context(), w.as(ann), refOf(second), second.Revision+1), core.Conflict)
	if err := w.DeleteDraft(t.Context(), w.as(ann), refOf(second), second.Revision); err != nil {
		t.Fatal(err)
	}
	if !w.see(ann, v).Current { // the item stays as long as it has a version
		t.Error("the published version is gone")
	}
	// The log has hashes and never the text.
	secret := "the text of the draft"
	w.next(ann, v, "# "+secret+"\n", tool("Greet"))
	if log := w.log.all(); strings.Contains(log, secret) || !strings.Contains(log, "code.version.save code/ops/greet ok") {
		t.Errorf("the log has %s", log)
	}
}

func TestCheckDraft(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	check := func(who uuid.UUID, code string, spec codestore.Spec) []codestore.Problem {
		t.Helper()
		out, err := w.CheckDraft(t.Context(), w.as(who), "ops", "greet", admin.Draft{Code: code, Spec: spec})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := check(ann, program1, tool("Greet")); len(out) != 0 || out == nil {
		t.Errorf("a good draft has %+v", out)
	}
	declares := func(names ...string) codestore.Spec {
		s := tool("Greet")
		s.Capabilities = codestore.Capabilities{Tools: names, Workspaces: []string{"docs"}}
		return s
	}
	kv := tool("Greet")
	kv.Capabilities.KV = true
	for name, c := range map[string]struct {
		code    string
		spec    codestore.Spec
		want    string
		warning bool
	}{
		"does not compile":            {"def main(input):\n    broken\n", tool("x"), "want something else", false},
		"declared and not used":       {program1, declares("files_read"), "does not use the tool files_read", true},
		"a store that is not used":    {program1, kv, "does not use the store", true},
		"marks that promise too much": {"def main(input):\n    files.write()\n", declares("files_write"), "files_write changes something", false},
		"not stored at all":           {strings.Repeat("a", codestore.MaxSource+1), tool("x"), "are the most", false},
		"a credential":                {"k = \"ghp_" + strings.Repeat("aB3dE", 8) + "\"\n" + program1, tool("x"), "looks like a credential", false},
		"a hidden tool":               {program1, declares("api_crm_get_customer"), "There is no tool api_crm_get_customer", false}, // in a project that ann has no right in
		"no tool":                     {program1, declares("api_crm_nothing"), "There is no tool api_crm_nothing", false},
	} {
		out := check(ann, c.code, c.spec)
		if !slices.ContainsFunc(out, func(p codestore.Problem) bool { return strings.Contains(p.Message, c.want) && p.Warning == c.warning }) {
			t.Errorf("%s: got %+v", name, out)
		}
	}
	if out := check(alice, "def main(input):\n    http.call()\n", declares("api_crm_get_customer")); slices.ContainsFunc(out, func(p codestore.Problem) bool { return strings.Contains(p.Message, "There is no tool") }) {
		t.Errorf("a tool that alice can call: %+v", out)
	}
	_, err := w.CheckDraft(t.Context(), w.as(dora), "ops", "greet", admin.Draft{})
	expect(t, err, core.NotFound) // nothing of it is published
	if got := w.text("SELECT count(*) || ' ' || max(revision) FROM code.versions"); got != "1 1" {
		t.Errorf("a check has stored something: %s", got)
	}
	if len(w.runner.ran) != 0 {
		t.Error("a check has run the draft")
	}
}

// A reviewer hears what the checks say about the very version that they read, and nothing about other tools.
func TestCheckVersion(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	spec := tool("Greet")
	spec.Capabilities = codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"docs"}}
	v := w.item(ann, "ops/greet", codestore.Tool, spec, program1)
	ref := admin.VersionRef{Collection: "ops", Item: "greet", Number: 1}
	const warns, gone = "does not use the tool files_read", "There is no tool api_crm_get_customer"
	hears := func(who uuid.UUID, want string, warning bool) {
		t.Helper()
		out, err := w.CheckVersion(t.Context(), w.as(who), ref)
		if err != nil || len(out) != 1 || !strings.Contains(out[0].Message, want) || out[0].Warning != warning {
			t.Errorf("%+v, %v", out, err)
		}
	}
	hears(ann, warns, true)
	v = w.must(ann, v, codestore.Submit)
	hears(rita, warns, true) // reviews, and may neither write nor call the tool
	hears(paul, warns, true)
	_, err := w.CheckVersion(t.Context(), w.as(dora), ref)
	expect(t, err, core.NotFound)
	w.must(paul, w.must(rita, v, codestore.Approve), codestore.Publish)
	_, err = w.CheckVersion(t.Context(), w.as(dora), ref)
	expect(t, err, core.Forbidden) // sees it now, and has nothing to do with it
	ref.Number = 2
	_, err = w.CheckVersion(t.Context(), w.as(rita), ref)
	expect(t, err, core.NotFound)

	// A draft is no way to ask which tools there are.
	spec.Capabilities = codestore.Capabilities{Tools: []string{"api_crm_get_customer"}}
	spec.OpenWorld = true
	w.item(ann, "ops/asks", codestore.Tool, spec, "def main(input):\n    return http.call('crm', 'get_customer', {})\n")
	ref = admin.VersionRef{Collection: "ops", Item: "asks", Number: 1}
	hears(ann, gone, false)
}

func TestReviews(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.collection("secret", true)
	for _, path := range []string{"ops/a", "secret/b", "ops/c"} {
		w.must(ann, w.item(ann, path, codestore.Tool, tool("Tool "+path), "# "+path+"\n"+program1), codestore.Submit)
	}
	w.item(ann, "ops/draft", codestore.Tool, tool("x"), "x")
	c := w.see(ann, &admin.Version{Collection: "ops", Item: "c", VersionSummary: admin.VersionSummary{Number: 1}})
	w.must(rita, c, codestore.Approve)
	w.grant(rob, reads, `{"action":"code:review","resource":"code/ops/*"}`)
	list := func(who uuid.UUID, l admin.Listing) (out []string, next string) {
		t.Helper()
		page, err := w.Reviews(t.Context(), w.as(who), l)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Items {
			out = append(out, fmt.Sprintf("%s/%s %v %v", r.Collection, r.Item, r.Approved, r.May))
			if r.SubmittedBy.Name != "Ann" || len(r.Authors) != 1 || r.SubmittedAt.IsZero() {
				t.Errorf("the list has %+v", r)
			}
		}
		return out, page.Next
	}
	if got, _ := list(rob, admin.Listing{}); !slices.Equal(got, []string{"ops/a false [comment approve reject]", "ops/c true [comment approve reject]"}) {
		t.Errorf("the reviewer sees %q", got)
	}
	if got, _ := list(paul, admin.Listing{}); !slices.Equal(got, []string{"ops/a false []", "secret/b false []", "ops/c true [publish]"}) {
		t.Errorf("the publisher sees %q", got)
	}
	for _, who := range []uuid.UUID{dora, eve, mia} {
		if got, _ := list(who, admin.Listing{}); len(got) != 0 {
			t.Errorf("somebody without the right sees %q", got)
		}
	}
	var all []string
	l := admin.Listing{Limit: 1}
	for {
		got, next := list(rita, l)
		all = append(all, got...)
		if l.After = next; next == "" {
			break
		}
	}
	if len(all) != 3 || !strings.HasPrefix(all[1], "secret/b") {
		t.Errorf("the pages have %q", all)
	}
	if got, _ := list(rita, admin.Listing{Search: "secret"}); len(got) != 1 {
		t.Errorf("the search finds %q", got)
	}
	for _, after := range []string{"x", "1_x", "-1_" + uuid.NewV7().String(), "99999999999999999999_" + uuid.NewV7().String(), "5"} {
		_, err := w.Reviews(t.Context(), w.as(rita), admin.Listing{After: after})
		expect(t, err, core.Invalid)
	}
	// Somebody who was disabled has approved nothing any more.
	w.exec("UPDATE iam.users SET status = 'disabled' WHERE id = $1", rita)
	if got, _ := list(paul, admin.Listing{Search: "ops/c"}); !slices.Equal(got, []string{"ops/c false []"}) {
		t.Errorf("after the reviewer has left: %q", got)
	}
}

func TestCompareVersions(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), program1)
	compare := func(from, to int) *codestore.Diff {
		t.Helper()
		d, err := w.CompareVersions(t.Context(), w.as(ann), "ops", "greet", from, to)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := compare(0, 1); d == nil { // there is no current one yet
		t.Fatal("nothing")
	}
	v = w.published(v)
	changed := tool("Greet")
	changed.Description = "Something else."
	w.next(ann, v, program1+"# more\n", changed)
	if a, b := compare(0, 2), compare(1, 2); fmt.Sprintf("%+v", a) != fmt.Sprintf("%+v", b) {
		t.Errorf("the current version is not 1: %+v, %+v", a, b)
	}
	if text, err := json.Marshal(compare(0, 2)); err != nil || !strings.Contains(string(text), "Something else.") || !strings.Contains(string(text), "# more") {
		t.Errorf("the comparison has %s, %v", text, err)
	}
	for _, x := range [][2]int{{1, 0}, {1, -1}} {
		_, err := w.CompareVersions(t.Context(), w.as(ann), "ops", "greet", x[0], x[1])
		expect(t, err, core.Invalid)
	}
	for _, x := range [][2]int{{7, 1}, {1, 7}, {-1, 1}} {
		_, err := w.CompareVersions(t.Context(), w.as(ann), "ops", "greet", x[0], x[1])
		expect(t, err, core.NotFound)
	}
}

func TestStoredTests(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), "# returns {\"n\": 1.0, \"list\": [{\"name\": \"a\"}]}\n"+program1)
	save := func(id uuid.UUID, e admin.TestEdit) (*admin.Test, error) {
		return w.SaveTest(t.Context(), w.as(ann), "ops", "greet", id, e)
	}
	good, err := save(uuid.UUID{}, admin.TestEdit{Name: "good", Expect: json.RawMessage(`{ "list": [{"name": "\u0061"}], "n": 1 }`), Trial: codestore.Trial{
		Input: json.RawMessage(`{}`), Store: map[string]json.RawMessage{"k": json.RawMessage(`1`)},
		Answers: []codestore.Answer{{Function: "files.read", Args: map[string]json.RawMessage{"path": json.RawMessage(`"a"`)}, Result: json.RawMessage(`{"text":"hi"}`)}},
	}})
	if err != nil || good.Revision != 1 || good.UpdatedBy.Name != "Ann" {
		t.Fatalf("saved %+v, %v", good, err)
	}
	if _, err = save(uuid.UUID{}, admin.TestEdit{Name: "bad", Expect: json.RawMessage(`{"n":1,"list":[{"name":"b"}]}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err = save(uuid.UUID{}, admin.TestEdit{Name: "any"}); err != nil {
		t.Fatal(err)
	}
	results, err := w.RunTests(t.Context(), w.as(ann), refOf(v))
	if err != nil || len(results) != 3 {
		t.Fatalf("got %+v, %v", results, err)
	}
	for i, want := range []string{"any true ", "bad false the output is another one at /list/0/name", "good true "} {
		if got := fmt.Sprintf("%s %v %s", results[i].Test.Name, results[i].Passed, results[i].Reason); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	// The run got exactly what the test case has, and nobody's identity goes with it: a Program and a Trial are all that there is.
	if !slices.ContainsFunc(w.runner.tried, func(x codestore.Trial) bool { return len(x.Answers) == 1 && string(x.Store["k"]) == "1" }) {
		t.Errorf("the runs got %+v", w.runner.tried)
	}

	good.Name = "better"
	better, err := save(good.ID, good.TestEdit)
	if err != nil || better.Revision != 2 || better.Name != "better" {
		t.Errorf("changed to %+v, %v", better, err)
	}
	_, err = save(good.ID, good.TestEdit) // an old revision
	expect(t, err, core.Conflict)
	_, err = save(uuid.UUID{}, admin.TestEdit{Name: "any"})
	expect(t, err, core.Conflict, "name")
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	for name, e := range map[string]admin.TestEdit{
		"name":      {},
		"input":     {Name: "x", Trial: codestore.Trial{Input: raw(`{`)}},
		"expect":    {Name: "x", Expect: raw(`{"a":1,"a":2}`)},
		"answers.0": {Name: "x", Trial: codestore.Trial{Answers: []codestore.Answer{{Function: "files.read"}}}},
		"store":     {Name: "x", Trial: codestore.Trial{Store: map[string]json.RawMessage{"k": raw(`nope`)}}},
		"answers":   {Name: "x", Trial: codestore.Trial{Answers: []codestore.Answer{{Function: "files.read", Result: raw(`"ghp_` + strings.Repeat("aB3dE", 8) + `"`)}}}},
		"":          {Name: "x", Trial: codestore.Trial{Input: raw(`"` + strings.Repeat("a", 1<<20) + `"`)}},
	} {
		if _, err := save(uuid.UUID{}, e); !core.Is(err, core.Invalid) || core.Public(err).Field != name {
			t.Errorf("%q: got %v, field %q", name, err, core.Public(err).Field)
		}
	}
	for i := range maxTests - 3 {
		if _, err := save(uuid.UUID{}, admin.TestEdit{Name: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	_, err = save(uuid.UUID{}, admin.TestEdit{Name: "one more"})
	expect(t, err, core.Conflict, "20")
	if err := w.DeleteTest(t.Context(), w.as(ann), "ops", "greet", good.ID); err != nil {
		t.Fatal(err)
	}
	expect(t, w.DeleteTest(t.Context(), w.as(ann), "ops", "greet", good.ID), core.NotFound)
	if list, err := w.Tests(t.Context(), w.as(ben), "ops", "greet"); err != nil || len(list) != maxTests-1 {
		t.Errorf("there are %d test cases, %v", len(list), err)
	}

	// Whoever reviews or publishes reads the test cases, and only those who write change and run them. A document has none.
	for _, who := range []uuid.UUID{rita, paul} {
		if list, err := w.Tests(t.Context(), w.as(who), "ops", "greet"); err != nil || len(list) != maxTests-1 {
			t.Errorf("a reader of reviews sees %d test cases, %v", len(list), err)
		}
		_, err = w.RunTests(t.Context(), w.as(who), refOf(v))
		expect(t, err, core.Forbidden)
		_, err = w.SaveTest(t.Context(), w.as(who), "ops", "greet", uuid.UUID{}, admin.TestEdit{Name: "mine"})
		expect(t, err, core.Forbidden)
	}
	_, err = w.Tests(t.Context(), w.as(otto), "ops", "greet") // sees every version, and has nothing to do with them
	expect(t, err, core.Forbidden)
	w.item(ann, "ops/words", codestore.Document, codestore.Spec{Description: "x"}, "x")
	_, err = w.SaveTest(t.Context(), w.as(ann), "ops", "words", uuid.UUID{}, admin.TestEdit{Name: "x"})
	expect(t, err, core.Invalid, "only a tool")
}

func TestTryVersion(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), "# returns 1\n"+program1)
	out, err := w.TryVersion(t.Context(), w.as(ann), refOf(v), codestore.Trial{})
	if err != nil || out.Outcome != codestore.Finished || string(out.Output) != "1" {
		t.Fatalf("got %+v, %v", out, err)
	}
	if e := w.log.last(t); e.Action != admin.EventTestRun || e.Status != audit.OK || !strings.Contains(string(e.Detail), v.Hash) {
		t.Errorf("the log has %+v", e)
	}
	ran := len(w.runner.ran)
	w.exec("UPDATE iam.users SET status = 'disabled' WHERE id = $1", ann)
	_, err = w.TryVersion(t.Context(), w.as(ann), refOf(v), codestore.Trial{})
	expect(t, err, core.Forbidden)
	w.exec("UPDATE iam.users SET status = 'active'")
	v = w.must(paul, w.published(v), codestore.Revoke)
	_, err = w.TryVersion(t.Context(), w.as(ann), refOf(v), codestore.Trial{})
	expect(t, err, core.Conflict, "revoked")
	if len(w.runner.ran) != ran {
		t.Error("something ran after all")
	}
}

// A trial refuses what the tools of the author would refuse, and does not say what a tool wants that they cannot see.
func TestTrialsKnowTheToolsOfTheAuthor(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), "# returns 1\n"+program1)
	if _, err := w.TryVersion(t.Context(), w.as(ann), refOf(v), codestore.Trial{}); err != nil {
		t.Fatal(err)
	}
	fits := w.runner.ran[len(w.runner.ran)-1].Fits
	if fits == nil {
		t.Fatal("the program does not know the tools")
	}
	if err := fits("files_read", json.RawMessage(`{"path":"a.md"}`)); err != nil {
		t.Errorf("refused: %v", err)
	}
	expect(t, fits("files_read", json.RawMessage(`{"pth":"a.md"}`)), core.Invalid, "path")
	for _, name := range []string{"crm_lookup", "files_write", "nothing"} { // out of sight, without a schema, not there
		if err := fits(name, json.RawMessage(`{"pth":"a.md"}`)); err != nil {
			t.Errorf("%s says something: %v", name, err)
		}
	}
}

func TestDifferent(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ want, got, where string }{
		{``, `{"a":1}`, ""},
		{`{"a":1,"b":[1,2]}`, ` { "b" : [ 1.0 , 2e0 ], "a" : 1 } `, ""},
		{`null`, `null`, ""},
		{`9007199254740993`, `9007199254740992`, "the output is another one"},
		{`{"a":1}`, `{"a":1,"b":null}`, "the output is another one at /b"},
		{`{"a":1,"b":null}`, `{"a":1}`, "the output is another one at /b"},
		{`[1,2]`, `[1]`, "the output is another one at /1"},
		{`{"a/b":{"~":1}}`, `{"a/b":{"~":2}}`, "the output is another one at /a~1b/~0"},
		{`{"a":[]}`, `{"a":{}}`, "the output is another one at /a"},
		{`"1"`, `1`, "the output is another one"},
		{`1e400`, `1e401`, "the output is another one"},
		{`1`, ``, "the tool returned nothing"},
		{`{"` + strings.Repeat("a", 1000) + `":1}`, `{}`, "the output is another one at /" + strings.Repeat("a", 270) + "…"},
	} {
		if got := different(json.RawMessage(c.want), json.RawMessage(c.got)); got != c.where {
			t.Errorf("%s and %s: got %q, want %q", c.want, c.got, got, c.where)
		}
	}
}

// Who reviews a version sees what became of each test case with this very content, and why one failed.
func TestLastRun(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	v := w.item(ann, "ops/greet", codestore.Tool, tool("Greet"), "# returns {\"n\": 1}\n"+program1)
	save := func(id uuid.UUID, e admin.TestEdit) *admin.Test {
		t.Helper()
		x, err := w.SaveTest(t.Context(), w.as(ann), "ops", "greet", id, e)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	last := func(id uuid.UUID) *admin.TestRun {
		t.Helper()
		list, err := w.Tests(t.Context(), w.as(rita), "ops", "greet")
		i := slices.IndexFunc(list, func(x admin.Test) bool { return x.ID == id })
		if err != nil || i < 0 {
			t.Fatalf("the reviewer sees %+v, %v", list, err)
		}
		return list[i].LastRun
	}
	x := save(uuid.UUID{}, admin.TestEdit{Name: "one", Expect: json.RawMessage(`{"n":2}`)})
	if x.LastRun != nil {
		t.Errorf("it has run already: %+v", x.LastRun)
	}
	if _, err := w.RunTests(t.Context(), w.as(ann), refOf(v)); err != nil {
		t.Fatal(err)
	}
	if r := last(x.ID); r == nil || r.Passed || r.Reason != "the output is another one at /n" || r.Hash != v.Hash || r.At.IsZero() {
		t.Errorf("after a run: %+v", r)
	}
	// A test case that fails keeps the version from being submitted, and the problem names it.
	r, err := w.TakeStep(t.Context(), w.as(ann), refOf(v), admin.StepRequest{Step: codestore.Submit, Revision: v.Revision})
	if err != nil || r.Done || len(r.Problems) != 1 || r.Problems[0].Field != "tests."+x.ID.String() {
		t.Errorf("submitted: %+v, %v", r, err)
	}
	x.Expect = json.RawMessage(`{"n":1}`)
	x = save(x.ID, x.TestEdit)
	if x.LastRun != nil || last(x.ID) != nil {
		t.Error("a test case that was changed counts as one that has run")
	}
	v = w.must(ann, v, codestore.Submit)
	if r := last(x.ID); r == nil || !r.Passed || r.Hash != v.Hash {
		t.Errorf("after submitting: %+v, the version has %s", r, v.Hash)
	}
}

// The reason of a failure is what the program said last and where, and not that there is a traceback.
func TestEnding(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"Traceback (most recent call last):\n  tool.star:4:12: in main\n  tool.star:2:5: in find\nError: no such page.": "the run ended early: Error: no such page (line 2)",
		"Traceback (most recent call last):\n  tool.star:4:12: in main\n  ops/text:9:1: in cut\nError: too long\n":      "the run ended early: Error: too long (line 9 of the module ops/text)",
		"the input does not fit the input schema: it is needed":                                                         "the run ended early: the input does not fit the input schema: it is needed",
		"": "the run ended early: ",
	} {
		if got := ending(&codestore.Tried{Outcome: codestore.Failed, Error: text}); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	stopped := codestore.Tried{Outcome: codestore.Stopped, Error: "The program was stopped: it ran for too long.\nTraceback (most recent call last):\n  tool.star:1:1: in main\nError: x"}
	if got := ending(&stopped); got != "the run ended early: The program was stopped: it ran for too long" {
		t.Errorf("got %q", got)
	}
}

// What cannot work, or does nothing, is said while somebody can still change it.
func TestChecksOfThePlace(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.collection("ops", true)
	w.runner.limits = codestore.Limits{TimeoutMS: 10_000, MemoryBytes: 64 << 20, MaxOutput: 256 << 10, MaxCalls: 100}
	spec := tool("Greet")
	spec.Capabilities = codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"docs", "dosc", "far"}, Repos: []string{"handbook"}}
	spec.Limits = codestore.Limits{TimeoutMS: 20_000, MemoryBytes: 32 << 20, MaxCalls: 1000}
	code := "def main(input):\n    return files.read(\"docs\", \"a\")\n"
	v := w.item(ann, "ops/greet", codestore.Tool, spec, code)
	if v.Limits != (codestore.Limits{TimeoutMS: 10_000, MemoryBytes: 32 << 20, MaxOutput: 256 << 10, MaxCalls: 100}) {
		t.Errorf("the limits that hold are %+v", v.Limits)
	}
	check := func(who uuid.UUID) []codestore.Problem {
		t.Helper()
		list, err := w.CheckVersion(t.Context(), w.as(who), refOf(v))
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	list := check(ann)
	for _, words := range []string{"no workspace dosc, or you may not see it", "no workspace far, or you may not see it", "no repository handbook, or you may not see it", "stops every run at 10000 milliseconds", "stops every run at 100 calls"} {
		if p := says(list, words); p == nil || !p.Warning {
			t.Errorf("nothing says %q: %+v", words, list)
		}
	}
	if len(list) != 5 {
		t.Errorf("there is more: %+v", list)
	}
	// Whoever reviews sees none of the workspaces, and hears what is true for the authors.
	v = w.must(ann, v, codestore.Submit)
	if list = check(rita); says(list, "workspace docs") != nil || says(list, "no workspace dosc, or its authors may not see it") == nil {
		t.Errorf("the reviewer hears %+v", list)
	}
	v = w.must(ann, v, codestore.Withdraw)
	// A role that names a workspace is enough to know it, and one that names another is not.
	w.grant(ann, reads, writes, `{"action":"tool:call","resource":"tool/files_read","where":{"workspace":"dosc"}}`)
	if list = check(ann); says(list, "no workspace docs") == nil {
		t.Errorf("somebody hears of a workspace that they cannot see: %+v", list)
	}
	w.grant(ann, reads, writes, uses)
	// In a text that cannot be read, nobody knows what it uses.
	v = w.save(ann, v, "broken\n"+code, spec)
	if list = check(ann); says(list, "got broken") == nil || says(list, "does not use") != nil {
		t.Errorf("a broken text: %+v", list)
	}
}
