package code_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// says checks what a person reads of a page.
func (a answer) says(t testing.TB, texts ...string) answer {
	t.Helper()
	body := text(a.body)
	for _, x := range texts {
		if !strings.Contains(body, x) {
			t.Errorf("%d without %q in:\n%s", a.status, x, body)
		}
	}
	return a
}

// loose has the version in review load a module that nobody has approved, through another one of the same kind.
func (a *app) loose(t testing.TB, by admin.Ref) {
	t.Helper()
	one, two := codestore.Load{Module: "lab/far", Version: 1}, codestore.Load{Module: "lab/near", Version: 1}
	for _, x := range []struct {
		by   admin.Ref
		slug string
		code string
		load []codestore.Load
	}{
		{by, "far", "def far(x):\n    return x\n", nil},
		{alice, "near", "load(\"lab/far\", \"far\")\n\ndef near(x):\n    return far(x)\n", []codestore.Load{one}},
	} {
		if _, err := a.CreateItem(t.Context(), person(x.by), "lab", admin.ItemEdit{Slug: x.slug, Kind: codestore.Module, Draft: admin.Draft{Code: x.code, Spec: codestore.Spec{Description: "Helps.", Loads: x.load}}}); err != nil {
			t.Fatal(err)
		}
		a.publish2(t, at("lab", x.slug, 1)) // this collection wants no review
	}
	v := at("ops", "handbook_summary", 2)
	spec := a.version(t, v).Spec
	spec.Loads = append(spec.Loads, two)
	a.step(t, v, alice, codestore.Withdraw)
	a.draft(t, v, alice, strings.Replace(summaryAfter, "\n", "\nload(\"lab/near\", \"near\")\n", 1), spec)
	a.step(t, v, alice, codestore.Submit)
}

// Whoever approves a version answers for the modules that nobody has read, also for those behind another module.
func TestReviewNamesUnreadModules(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	a.visitor(t, bob).get(second+"/changes").hasNot(t, "Nobody has approved it", "You answer for") // ops/text went through a review
	a.loose(t, alice)
	page := a.visitor(t, bob).get(second+"/changes").is(t, 200).
		has(t, `href="/code/lab/items/near/versions/1"`, `href="/code/lab/items/far/versions/1"`, `value="approve"`).
		says(t, "Loads the module lab/near, version 1 Nobody has approved it", "Through a module also the module lab/far, version 1 Nobody has approved it",
			"You answer for version 1 of the module lab/near and version 1 of the module lab/far as well: nobody has approved that code, so read it first.")
	if n := strings.Count(page.body, "Nobody has approved it"); n != 2 {
		t.Errorf("%d modules without an approval, want 2", n)
	}
	a.visitor(t, bob).get(second).says(t, "Through a module also the module lab/far, version 1 Nobody has approved it Its code runs with everything in this list, so read it as well.")
	a.closedModules = []codestore.Load{{Module: "lab/far", Version: 1}}
	a.visitor(t, bob).get(second+"/changes").says(t, "lab/far, version 1 (which you cannot open) Nobody has approved it Its code runs with everything in this list. Somebody who can open it has to read it.")

	a = newApp(t)
	a.fill(t)
	a.loose(t, bob)
	a.visitor(t, bob).get(second+"/changes").is(t, 200).hasNot(t, `value="approve"`).
		says(t, "You have written version 1 of the module lab/far, which it loads and which nobody else has approved. So you cannot approve it.")
}

// What is not shown because it is the same as before was read by nobody, when nobody has approved what it is compared with.
func TestReviewSaysWhatItIsComparedWith(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	reviewer := a.visitor(t, bob)
	reviewer.get(second+"/changes").says(t, "Compared with Version 1 Published The current one", "Last approved version").hasNot(t, "Not approved", "so read all of the text")

	document := func(number int, text string) {
		a.draft(t, at("lab", "rules", number), alice, text, codestore.Spec{Title: "Rules", Description: "How we work."})
	}
	a.create(t, "lab", "rules", codestore.Document, "One.\n", codestore.Spec{Title: "Rules", Description: "How we work."})
	a.publish2(t, at("lab", "rules", 1))
	c, err := a.of("lab")
	if err != nil {
		t.Fatal(err)
	}
	c.RequireReview = true // from now on
	document(2, "One.\nTwo.\n")
	a.step(t, at("lab", "rules", 2), alice, codestore.Submit)
	path := "/code/lab/items/rules/versions/"
	reviewer.get(path+"2/changes").says(t, "Compared with Nothing. No version before it was approved, not even the current one, so read all of the text.", "Version 1, Published, not approved", "2 new lines")
	reviewer.get(path+"2/changes?from=1").says(t, "Compared with Version 1 Published Not approved The current one Nobody has approved this version, so read all of the text and not only what is different.", "1 new line,")

	a.step(t, at("lab", "rules", 2), bob, codestore.Reject)
	document(3, "One.\nTwo.\nThree.\n")
	a.step(t, at("lab", "rules", 3), alice, codestore.Submit)
	reviewer.get(path+"3/changes?from=2").says(t, "Compared with Version 2 Rejected Not approved Nobody has approved this version", "Version 2, Rejected")
	reviewer.get(path+"3/changes").says(t, "Compared with Nothing.", "3 new lines")
}

// What a tool of the catalogue can do is on the page however many tools there are.
func TestToolsBehindTheFirstPage(t *testing.T) {
	a := newApp(t)
	for i := range 450 {
		a.before = append(a.before, admin.Tool{Name: fmt.Sprintf("a_%03d", i), Title: "Another tool", ReadOnly: true, Input: json.RawMessage(`{"type":"object"}`)})
	}
	a.fill(t)
	a.visitor(t, bob).get("/code/ops/items/close_ticket/versions/1").has(t, `href="`+ui.ToolPath("api_tickets_delete_ticket")+`"`).
		says(t, "Calls api_tickets_delete_ticket, which can delete or overwrite and reaches a system outside Gatehouse")
}

// A tool whose module was revoked is in no app. Its version is still published, so every page says that it does not work.
func TestPagesOfWhatDoesNotWork(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	pages := []string{summary, summary + "/versions/1", "/code/ops", "/code?q=handbook", "/code?kind=tool"}
	for _, path := range pages {
		a.visitor(t, carol).get(path).is(t, 200).has(t, "Summary of a page").hasNot(t, "Does not work")
	}
	a.step(t, at("ops", "text", 1), alice, codestore.Revoke)
	for _, path := range pages {
		a.visitor(t, carol).get(path).is(t, 200).has(t, "Does not work")
	}
	for _, path := range pages[:2] {
		a.visitor(t, carol).get(path).says(t, "Version 1 of the module ops/text was revoked. Apps do not have the tool until somebody publishes a version that loads another one.", "ops/text, version 1 Revoked")
	}
	a.visitor(t, bob).get(second+"/changes").has(t, "Does not work")
	a.visitor(t, alice).get("/code/ops/items/text/versions/1").says(t, "They do not work any more.")
}

// Test cases say what a tool is meant to do, and a version that does not pass them cannot be submitted. So whoever decides about it can read them.
func TestReviewShowsTestCases(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	a.may[bob.ID] = []core.Action{core.CodeReview} // and not write, like most reviewers
	reviewer := a.visitor(t, bob)
	reviewer.get(second+"/changes").says(t, "Test cases", "There are none. Nobody has written down what has to come out.")
	test, err := a.SaveTest(t.Context(), person(alice), "ops", "handbook_summary", uuid.UUID{}, admin.TestEdit{Name: "The first day", Trial: codestore.Trial{
		Input:   json.RawMessage(`{"path":"first.md"}`),
		Answers: []codestore.Answer{{Function: "files.read", Args: map[string]json.RawMessage{"path": json.RawMessage(`"first.md"`)}, Result: json.RawMessage(`{"content":"# A day"}`)}, {Function: "files.read", Error: &codestore.Failure{Kind: "not_found", Message: "It is gone."}}},
	}, Expect: json.RawMessage(`{"title":"A day"}`)})
	if err != nil {
		t.Fatal(err)
	}
	link := `href="` + summary + "/tests/" + test.ID.String() + `"`
	reviewer.get(second+"/changes").says(t, "The first day Not run since it was changed", `"path": "first.md"`, "for files.read with", `"content": "# A day"`, "It fails: not_found", "It is gone.", `"title": "A day"`)
	if _, err = a.RunTests(t.Context(), person(alice), at("ops", "handbook_summary", 2)); err != nil {
		t.Fatal(err)
	}
	reviewer.get(second+"/changes").says(t, "The first day Not passed with version 2 The output is another one at /title.")
	reviewer.get(summary+"/tests").is(t, 200).hasNot(t, "Run all", "New test case", "/delete", link).
		says(t, "The first day Not passed with version 2", `"path": "first.md"`, "Those who write in this item can change them and run them.")
	reviewer.get(summary).has(t, `href="`+summary+`/tests"`)
	a.visitor(t, carol).get(summary+"/versions/1/changes").is(t, 200).hasNot(t, "Test cases", "The first day")

	// The problem of a test case leads to it.
	a.problems = []codestore.Problem{{Field: "tests." + test.ID.String(), Message: "The first day: the output is another one at /title"}, {Message: "something without a place"}}
	author := a.visitor(t, alice)
	a.step(t, at("ops", "handbook_summary", 2), alice, codestore.Withdraw)
	submit := second + "/steps/submit"
	page := author.post(submit, "revision", author.get(submit).field(t, "revision")).is(t, 400).has(t, link).says(t, "The first day: the output is another one at /title", "something without a place")
	if body := text(page.body); strings.Contains(body, " : ") {
		t.Errorf("a colon with nothing before it in:\n%s", body)
	}
}

// The limits on the page are those of a run, and not those that somebody has asked for.
func TestLimitsThatHold(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	a.create(t, "ops", "slow", codestore.Tool, "def main(input):\n    return 1\n", codestore.Spec{
		Title: "Slow", Description: "Takes its time.", Limits: codestore.Limits{TimeoutMS: 30_000, MemoryBytes: 16 << 20},
	})
	v := a.visitor(t, alice)
	page := "/code/ops/items/slow/versions/1"
	v.get(page).says(t, "Time 30 s", "Memory 16 MiB", "Those that its authors have asked for. The installation can have lower ones, which then hold.")
	v.get(second).hasNot(t, ">Limits<") // nobody has asked, and nobody knows them
	a.limits = codestore.Limits{TimeoutMS: 5_000, MemoryBytes: 64 << 20, MaxOutput: 64 << 10, MaxCalls: 20}
	v.get(page).says(t, "Time 5 s Its authors have asked for 30 s, which is more than the installation allows.", "Memory 16 MiB Result 64 KiB Calls 20", "Those that hold for a run.")
	v.get(second).says(t, "Time 5 s Memory 64 MiB Result 64 KiB Calls 20")
}

// A name that the reader cannot open has no link, which would only lead to a page that says so.
func TestNamesThatTheReaderCannotOpen(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	v := a.visitor(t, alice)
	workspace, module, target := `href="`+ui.WorkspacePath("handbook")+`"`, `href="/code/ops/items/text/versions/1"`, `href="`+ui.ToolPath("api_tickets_delete_ticket")+`"`
	v.get(second).has(t, workspace, module).hasNot(t, "which you cannot")
	a.hidden, a.closedModules = []string{"handbook"}, []codestore.Load{{Module: "ops/text", Version: 1}}
	v.get(second).is(t, 200).hasNot(t, workspace, module).has(t, `href="`+ui.WorkspacePath("drafts")+`"`).
		says(t, "Reads files in the workspaces drafts and handbook (which you cannot open)", "Loads the module ops/text, version 1 (which you cannot open)")

	call := "/code/ops/items/close_ticket/versions/1"
	v.get(call).has(t, target)
	a.publish(t, at("ops", "close_ticket", 1))
	a.visitor(t, carol).get(call).is(t, 200).hasNot(t, target).says(t, "Calls api_tickets_delete_ticket, which you cannot see", "It calls api_tickets_delete_ticket, which you cannot see, with these arguments:")
}

// Nobody is asked twice for the same approval.
func TestApprovedAlready(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	v := a.visitor(t, bob)
	v.get(second+"/changes").has(t, `value="approve"`).hasNot(t, "You approved this version.")
	a.step(t, at("ops", "handbook_summary", 2), bob, codestore.Approve)
	v.get(second+"/changes").has(t, "You approved this version.", "It is approved, and you can publish it").hasNot(t, `value="approve"`).says(t, "Approved by Bob Example")
}

// After the current version was revoked, the page says so and shows the way back.
func TestItemWithoutACurrentVersion(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	a.step(t, at("ops", "handbook_summary", 2), bob, codestore.Approve, codestore.Publish)
	v := a.visitor(t, alice)
	v.get(summary).hasNot(t, "was revoked", "/steps/make-current")
	a.step(t, at("ops", "handbook_summary", 2), alice, codestore.Revoke)
	v.get(summary).says(t, "Current version None, because version 2 was revoked. You can make an older version current: version 1.").has(t, `href="`+summary+`/versions/1/steps/make-current"`)
	a.step(t, at("ops", "handbook_summary", 1), alice, codestore.Revoke)
	v.get(summary).says(t, "None, because version 2 was revoked.").hasNot(t, "make-current")
}
