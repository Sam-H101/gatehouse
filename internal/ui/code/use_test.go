package code_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/test/browser"
)

// These go through the pages as people do, in the browser. What each handler does with a form is tested without one.

// write types a text into the editor of the field with this label, in the place of what is there, and returns what the form would send.
func write(t *testing.T, tab *browser.Tab, label, text string) string {
	t.Helper()
	tab.Eval(editorOf(label) + `.querySelector(".ace_scroller").focus()`)
	tab.Press(browser.Enter)
	tab.Eval(`ace.edit(` + editorOf(label) + `.querySelector(".ace_editor")).selectAll()`)
	tab.Type(text)
	tab.Press(browser.Escape)
	return sent(tab, label)
}

func editorOf(label string) string {
	return `[...document.querySelectorAll("[data-editor]")].find((f) => f.querySelector("label").textContent.startsWith(` + quoted(label) + `))`
}

// hold presses a key together with others, where the focus is.
func hold(tab *browser.Tab, key string, code int, with string) {
	tab.Eval(fmt.Sprintf(`document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: %q, keyCode: %d, %s: true, bubbles: true, cancelable: true }))`, key, code, with))
}

// sent is what the form would send for an editor: the text of its textarea.
func sent(tab *browser.Tab, label string) string {
	return browser.Get[string](tab, editorOf(label)+`.querySelector("textarea").value`)
}

// shows waits until an expression has a value: the editor draws what has changed a little later, when the browser has time for it.
func shows(tab *browser.Tab, expression, want string) string {
	return browser.Get[string](tab, fmt.Sprintf(`(async () => {
		for (let i = 0; i < 300 && (%[1]s) !== %[2]q; i++) await new Promise((r) => setTimeout(r, 30));
		return %[1]s;
	})()`, expression, want))
}

func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func TestScreensFromNothingToATool(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.run = tried
	site := browser.Serve(t, a)
	tab := enter(site, "Alice")
	tab.Follow("Code")
	tab.In(".head").Follow("New collection")
	tab.Fill("Name", "Operations")
	tab.Fill("Short name", "ops")
	tab.Fill("Project", "supp")
	tab.In("[role=listbox]").Click("Customer support")
	tab.Follow("Create collection")
	tab.At("/code/ops")

	tab.In(".head").Follow("New item")
	tab.Follow("Tool")
	tab.Fill("Short name", "first_day")
	tab.Fill("Title", "The first day")
	tab.In("form.draft > .field:has(> #f-about)").Fill("Description", "Reads what is there to know about the first day.")
	write(t, tab, "Program", "def main(input):\nreturn files.read(workspace=\"handbook\", path=\"first-day.md\")[\"text\"]")
	tab.Click("files.read")
	tab.In("#f-workspace").Eval(`{ const i = document.querySelector("#f-workspace input"); i.value = "handbook"; i.dispatchEvent(new Event("input", { bubbles: true })) }`)
	tab.Follow("Create as a draft")
	tab.At("/code/ops/items/first_day/draft")
	tab.Follow("Check")
	tab.See("The check has found no problem")
	tab.Click("Functions that it can call")
	tab.See("files.read(workspace, path, offset=None, limit=None)")
	tab.Follow("Save and try it")
	tab.At("/code/ops/items/first_day/versions/1/try")
	tab.Follow("Run")
	tab.See("No answer fits this call.")
	tab.Follow("Add an answer for this call")
	tab.Fill("Result", `{"text": "Get your badge."}`)
	tab.Follow("Run")
	tab.See("It finished")
	tab.Click("Keep this as a test case")
	tab.Fill("Name of the test case", "A normal day")
	tab.Follow("Keep it")
	tab.At("/code/ops/items/first_day/tests")
	tab.See("The test case A normal day was kept.")
	tab.Open("/code/ops/items/first_day/versions/1")
	tab.Follow("Submit for review")
	tab.Fill("Remark", "My first one.")
	tab.Decide("Submit for review")
	tab.See("Version 1 is in review.", "My first one.")
	tab.Open("/code/ops/items/first_day/versions/1/changes")
	tab.See("You are one of them, so you cannot approve it.")
	tab.Miss("Approve")

	reviewer := enter(site, "Bob")
	reviewer.Follow("Reviews")
	reviewer.Follow("The first day, version 1")
	reviewer.See("Nothing. There is no version before it, so everything is new.", "Reads files in the workspace handbook")
	reviewer.Decide("Approve")
	reviewer.See("Version 1 is approved. It is not published by that.")
	reviewer.Follow("Publish")
	reviewer.Decide("Publish")
	reviewer.See("Version 1 is published. Apps get it from now on.")

	if made := a.made(); !slices.Equal(made, []string{
		"CreateCollection ops true", "CreateItem ops first_day tool", "SaveDraft ops first_day 1", "TryVersion ops/first_day 1",
		"TryVersion ops/first_day 1", "SaveTest ops/first_day A normal day",
		"TakeStep submit ops/first_day 1", "TakeStep approve ops/first_day 1", "TakeStep publish ops/first_day 1",
	}) {
		t.Errorf("%q", made)
	}
	if got := a.version(t, at("ops", "first_day", 1)); got.Code != "def main(input):\n    return files.read(workspace=\"handbook\", path=\"first-day.md\")[\"text\"]" || got.Status != codestore.Published {
		t.Errorf("%s %q", got.Status, got.Code)
	}
}

// WCAG 2.1.2: nobody is caught in the editor. Without a mouse: Tab leads to it as to every field, Enter into it, there Tab indents, Escape leads out, and
// Tab goes on.
func TestEditorWithTheKeyboardOnly(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	tab := open(t, a, "Alice")
	tab.Open("/new/item/lab?kind=module")
	tab.See("Press Enter to write in the editor. Inside, Tab indents, and Escape leads out of it again: then Tab goes on to the next field.")
	inside := func() bool {
		return browser.Get[bool](tab, `document.activeElement.classList.contains("ace_text-input")`)
	}
	reach := func(selector, key string) {
		t.Helper()
		for range 60 {
			if browser.Get[bool](tab, `document.activeElement.matches(`+quoted(selector)+`)`) {
				return
			}
			tab.Press(key)
			if inside() {
				t.Fatal("Tab leads into the editor by itself")
			}
		}
		t.Fatalf("%s leads never to %s", key, selector)
	}
	reach(".ace_scroller", browser.TabKey)
	before := sent(tab, "Program")
	if name := browser.Get[string](tab, `document.activeElement.getAttribute("aria-label")`); name != "Program: press Enter to write, and Escape to leave" {
		t.Errorf("a screen reader says %q", name)
	}
	tab.Press(browser.Enter)
	if !inside() {
		t.Fatal("Enter does not lead into the editor")
	}
	tab.Eval(`ace.edit(document.querySelector(".ace_editor")).navigateFileStart()`)
	tab.Press(browser.TabKey)
	if got := sent(tab, "Program"); got != "    "+before || !inside() {
		t.Errorf("Tab does not indent: %q", got)
	}
	hold(tab, "Tab", 9, "shiftKey")
	if got := sent(tab, "Program"); got != before || !inside() {
		t.Errorf("Shift and Tab do not take it back: %q", got)
	}
	tab.Press(browser.Escape)
	if inside() {
		t.Fatal("Escape does not lead out of the editor")
	}
	reach("summary", browser.TabKey) // it is behind the editor
}

// Whoever wants no editor has a plain field, on every page and after a reload. The text is the same.
func TestEditorCanBeOff(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	tab := open(t, a, "Alice")
	path := "/code/ops/items/answer_customer/draft"
	tab.Open(path)
	if got := write(t, tab, "Text", "Another text for {{customer}}."); got != "Another text for {{customer}}." {
		t.Errorf("the textarea has %q", got)
	}
	tab.Click("Use a plain text field")
	if got := tab.Value("Text"); got != "Another text for {{customer}}." {
		t.Errorf("the field has %q", got)
	}
	tab.Check("the editor is off")
	tab.Fill("Text", "A third one for {{customer}}.")
	tab.Follow("Save draft")
	tab.See("Version 1 was saved.")
	if n := browser.Get[int](tab, `document.querySelectorAll(".ace_editor").length`); n != 0 {
		t.Errorf("%d editors", n)
	}
	tab.Click("Use the editor")
	if got := sent(tab, "Text"); got != "A third one for {{customer}}." {
		t.Errorf("the editor has %q", got)
	}
	if got := shows(tab, `document.querySelector(".ace_text-layer").textContent.trim()`, "A third one for {{customer}}."); got != "A third one for {{customer}}." {
		t.Errorf("the editor shows %q", got)
	}
}

// What stands below an editor does not move while the page is being drawn: a click would reach something else. So an editor has its height as soon as it is there.
func TestEditorMovesNothing(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	tab := open(t, a, "Alice")
	tab.Open("/code/ops/items/answer_customer/draft")
	tab.Click("Use a plain text field")
	heights := browser.Get[[]int](tab, `(() => { document.querySelector("[data-plain]").click(); return [...document.querySelectorAll(".editor")].map((e) => e.offsetHeight) })()`)
	if len(heights) == 0 || slices.Min(heights) < 40 {
		t.Errorf("before the first frame the editors have the heights %v", heights)
	}
}

// The problems of a check stand at their lines, in a list with links to them, and they move with the text.
func TestProblemsStandAtTheirLines(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	a.step(t, at("ops", "handbook_summary", 2), alice, codestore.Withdraw)
	a.problems = []codestore.Problem{{Line: 7, Column: 5, Message: "undefined: <b>lines</b>"}, {Line: 9, Message: "This name is never used.", Warning: true}, {Field: "description", Message: "Say more.", Warning: true}}
	tab := open(t, a, "Alice")
	tab.Open(summary + "/draft")
	tab.Follow("Check")
	tab.See("The check has found 1 problem and 2 warnings", "undefined: <b>lines</b>")
	tab.Screens("code-draft-checked")
	marked := `[...document.querySelectorAll(".ace_gutter-cell")].filter((c) => c.className.includes("ace_error") || c.className.includes("ace_warning")).map((c) => c.textContent.match(/\d+/)[0]).join(" ")`
	if got := shows(tab, marked, "7 9"); got != "7 9" {
		t.Errorf("the editor marks the lines %q", got)
	}
	tab.In(".notice").Click("Line 7")
	if got := browser.Get[string](tab, `JSON.stringify(ace.edit(document.querySelector(".ace_editor")).getCursorPosition())`); got != `{"row":6,"column":4}` {
		t.Errorf("the link leads to %s", got)
	}
	tab.Eval(`ace.edit(document.querySelector(".ace_editor")).navigateFileStart()`)
	tab.Press(browser.Enter)
	if got := shows(tab, marked, "8 10"); got != "8 10" {
		t.Errorf("a line was put before them, and the editor marks %q", got)
	}
}

// A session that ends does not cost the text that somebody was writing.
func TestTextSurvivesTheEndOfTheSession(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	tab := open(t, a, "Alice")
	path := "/code/ops/items/answer_customer/draft"
	tab.Open(path)
	write(t, tab, "Text", "Hours of work for {{customer}}.")
	title := tab.In("form.draft > .field:has(> #f-title)")
	title.Fill("Title", "My title")
	a.signOut()
	tab.Expect(401)
	tab.Follow("Save draft")
	tab.Follow("Sign in")
	tab.Follow("Continue with Alice")
	if tab.At(path); !strings.Contains(tab.Text(), "What you entered is back") {
		tab.Follow("Go on with your draft")
	}
	tab.See("What you entered is back")
	if got, title := sent(tab, "Text"), title.Value("Title"); got != "Hours of work for {{customer}}." || title != "My title" {
		t.Errorf("%q %q", got, title)
	}
	tab.Follow("Save draft")
	tab.See("Version 1 was saved.")
	if got := a.version(t, at("ops", "answer_customer", 1)); got.Code != "Hours of work for {{customer}}." {
		t.Errorf("%q", got.Code)
	}
	// What was saved is not offered again.
	tab.Reload()
	tab.Miss("Go on with your draft")
}

func TestTwoAuthorsAtOnce(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	a.step(t, at("ops", "handbook_summary", 2), alice, codestore.Withdraw)
	tab := open(t, a, "Alice")
	tab.Open(summary + "/draft")
	title := tab.In("form.draft > .field:has(> #f-title)")
	title.Fill("Title", "My title")
	a.draft(t, at("ops", "handbook_summary", 2), bob, summaryAfter+"# from Bob\n", summarySpec())
	tab.Expect(409)
	tab.Follow("Save draft")
	tab.See("Somebody else has saved this draft in the meantime", "# from Bob", "Alice Example and Bob Example")
	tab.Screens("code-draft-conflict")
	if got := title.Value("Title"); got != "My title" {
		t.Errorf("the title is %q", got)
	}
	tab.Follow("Save mine in its place")
	tab.See("Version 2 was saved.")
	if got := a.version(t, at("ops", "handbook_summary", 2)); got.Title != "My title" || strings.Contains(got.Code, "from Bob") {
		t.Errorf("%q %q", got.Title, got.Code)
	}
}

// Everything works without a script: the editor is a text field, and every decision has a page.
func TestScreensWithoutScripts(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	tab := open(t, a, "Bob")
	tab.Scripts(false)
	tab.Open("/code/ops/items/answer_customer/draft")
	tab.Miss("Use a plain text field", "Press Enter to write")
	tab.Screens("code-draft-no-script")
	tab.Fill("Text", "Without a script for {{customer}}.")
	tab.Follow("Save draft")
	tab.See("Version 1 was saved.")
	tab.Open(second + "/changes")
	tab.Decide("Approve")
	tab.See("Version 2 is approved.")
	tab.Follow("Publish")
	tab.Decide("Publish")
	tab.See("Version 2 is published.")
	tab.Open(second + "/try")
	tab.Follow("Run")
	tab.See("It failed")
	if got := a.version(t, at("ops", "answer_customer", 1)).Code; got != "Without a script for {{customer}}." {
		t.Errorf("%q", got)
	}
}

// threat model 7.10: a page of somebody else cannot make a reviewer press Approve or Publish.
func TestDecisionsAreNotLured(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	for name, path := range map[string]string{"Approve": second + "/changes", "Withdraw": second + "/steps/withdraw", "Revoke": summary + "/versions/1/steps/revoke"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, a, "Bob")
			if name == "Withdraw" {
				name = "Take it back"
			}
			tab.Lure(path, name)
		})
	}
	t.Cleanup(func() {
		if made := a.made(); made != nil {
			t.Errorf("%q", made)
		}
	})
}

// The page has the same security policy as every other one, and the editor works under it: Tab reports every breach.
func TestEditorKeepsTheSecurityPolicy(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	a.fill(t)
	v := a.visitor(t, alice)
	policy := v.get("/code").header.Get("Content-Security-Policy")
	if got := v.get("/new/item/ops?kind=tool").header.Get("Content-Security-Policy"); got != policy || strings.Contains(got, "unsafe") || strings.Contains(got, "blob:") {
		t.Errorf("the page of the editor has %q", got)
	}
	tab := open(t, a, "Alice")
	tab.Open("/code/ops/items/handbook_summary/versions/1")
	tab.Open("/new/item/ops?kind=tool")
	write(t, tab, "Program", "def f():\nif True:\nreturn [\"x\", {'a': 1}]")
	tab.Eval(`document.querySelector(".ace_scroller").focus()`)
	tab.Press(browser.Enter)
	hold(tab, "f", 70, "ctrlKey") // the search box
	tab.Type("return")
	if browser.Get[int](tab, `document.querySelectorAll(".ace_search").length`) != 1 {
		t.Error("there is no search")
	}
	tab.Screens("code-editor-search")
	if n := browser.Get[int](tab, `document.querySelectorAll("style").length`); n != 0 {
		t.Errorf("the editor has made %d style elements", n)
	}
}
