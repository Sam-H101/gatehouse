package access_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

// An administrator makes a role without writing JSON, sees what it means while typing, and changes it later.
func TestMakeARole(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	tab.Open(ui.RolesPath)
	tab.Follow("New role")
	tab.Fill("Name", "docs-writer")
	tab.Follow("Add a grant")
	tab.Focused("f-grant-0")
	tab.See("Fill in the fields, and this says what the grant means.")
	tab.Fill("With what", "files_*")
	tab.See("Can use any tool whose name begins with files_", "Now 4 tools: files_list, files_read, files_write, files_delete")
	tab.Click("Only with certain arguments")
	tab.Fill("Argument", "content")
	tab.Fill("Has to fit", "x")
	tab.See("Some of these tools have no argument content, so this never allows them.")

	// The suggestions follow what the grant is about.
	names := func(id string) string {
		return browser.Get[string](tab, `[...document.querySelectorAll("#`+id+` option")].map((o) => o.value).join(" ")`)
	}
	if got := names("grant-arguments"); got != "content lines path workspace" {
		t.Errorf("suggested arguments: %s", got)
	}
	tab.Fill("With what", "tool/repo_search")
	tab.See("Can use the tool repo_search")
	if got := names("grant-arguments"); got != "paths query repo" {
		t.Errorf("suggested arguments: %s", got)
	}

	// What cannot be confirmed or counted has no fields for that.
	tab.See("Ask a person before each call", "Limit how often")
	tab.Click("Forbids something")
	tab.Miss("Ask a person before each call", "Limit how often")
	tab.See("Can never use the tool repo_search")
	tab.Click("Allows something")
	tab.See("Ask a person before each call")
	tab.Fill("To do what", "Read stored code")
	tab.Miss("Ask a person before each call")
	tab.See("code/drafts/**")
	tab.Fill("To do what", "Use tools")

	tab.Fill("Argument", "query")
	tab.Fill("Has to fit", "open *")
	tab.Click("Ask a person before each call")
	tab.Click("Ask the person whom the app works for")
	tab.See("The person has to confirm each call")
	const off = "The person can switch that off for up to so many days"
	tab.Fill(off, "30")
	tab.See("The person has to confirm each call, but can switch that off for up to 30 days")
	tab.Click("Ask somebody else")
	tab.See("This is only for the person whom the app works for.")
	tab.Fill(off, "")
	tab.See("Somebody else has to approve each call")
	tab.Follow("Done")
	tab.See("Can use the tool repo_search", "Only when query fits open *")
	tab.Follow("Create role")
	tab.See("The role docs-writer was created. Give it to somebody next.", "Nobody has this role")
	if got := grantsOf(t, w.named("docs-writer")); got != `[{"action":"tool:call","resource":"tool/repo_search","where":{"query":"open *"},"confirm":"approval"}]` {
		t.Error(got)
	}

	tab.Follow("Edit")
	tab.Follow("Edit grant 1")
	tab.Fill("With what", "repo_read")
	tab.Follow("Review the changes") // the open grant goes along
	tab.See("Removed Can use the tool repo_search", "Added Can use the tool repo_read")
	tab.Follow("Back to the editor")
	tab.Follow("Review the changes")
	tab.Follow("Save role")
	tab.See("The role docs-writer was changed.")
	tab.Follow("Give it to somebody")
	tab.Fill("Who gets it", "eng")
	tab.In("[role=listbox]").Click("Engineering")
	tab.Click("Only in one project")
	tab.Fill("Project", "web")
	tab.In("[role=listbox]").Click("Web shop")
	tab.Follow("Assign the role")
	tab.See("Engineering now has the role docs-writer in the project Web shop.")
}

// The same with the keyboard alone, from the menu to the last button.
func TestMakeARoleWithTheKeyboard(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	tab.Open(ui.NewPath("role"))
	to := func(on string) { // with the Tab key to something, given by a part of what it is
		t.Helper()
		for range 60 {
			tab.Press(browser.TabKey)
			if at := browser.Get[string](tab, `((e) => e.tagName.toLowerCase() + "#" + e.id + " " + (e.getAttribute("aria-label") ?? e.textContent).trim())(document.activeElement)`); strings.Contains(at, on) {
				return
			}
		}
		t.Fatalf("the Tab key does not lead to %s", on)
	}
	enter := func(next string) { // sends the form with the Enter key; next is what the page after it says
		t.Helper()
		tab.Press(browser.Enter)
		tab.See(next)
	}
	to("input#f-name")
	tab.Type("by-hand")
	to("Add a grant")
	enter("New grant")
	to("select#f-action")
	to("input#f-resource")
	tab.Type("whoami")
	tab.See("Can use the tool whoami")
	enter("Copy") // in a field of a grant it is "Done", and not "Create role"
	tab.Miss("New grant")
	if len(w.changes()) > 0 {
		t.Fatal("the Enter key has created the role")
	}
	to("Edit grant 1")
	enter("Grant 1")
	to("Cancel Grant 1")
	enter("Copy")
	to("Create role")
	enter("The role by-hand was created.")
}

// A session that ends while somebody works on a role costs a sign-in, and nothing else.
func TestDraftSurvivesASignIn(t *testing.T) {
	t.Parallel()
	w := small()
	a := newApp(t, w)
	tab := open(t, a)
	tab.Open(ui.RolePath(w.named("file-reader").ID) + "/edit")
	tab.Follow("Remove grant 3")
	tab.Follow("Edit grant 1")
	tab.Fill("With what", "files_delete")
	tab.See("Can use the tool files_delete") // the page has asked what that means, so it asks for nothing more when the session is gone
	tab.Fill("Description", "Not saved yet.")
	a.sessions.Clear()
	tab.Expect(http.StatusUnauthorized)
	tab.Follow("Review the changes")
	tab.Follow("Sign in")
	tab.Follow("Continue with Example")
	tab.See("What you entered is back. Nothing was saved yet.")
	if v := tab.Value("Description"); v != "Not saved yet." {
		t.Errorf("the description is %q", v)
	}
	if v := tab.Value("With what"); v != "files_delete" {
		t.Errorf("the open grant is about %q", v)
	}
	tab.Follow("Review the changes")
	tab.See("Removed Can never use any tool", "Removed Can use the tool files_read", "Added Can use the tool files_delete", "Not saved yet.")
}

// A role takes many steps. The button of the browser that goes back leads to a page of ours and not to an error of the browser, and nothing of the work
// is lost by leaving: the page asks, and offers the draft to whoever comes back.
func TestDraftSurvivesThatSomebodyLeaves(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	const offer = "You have not finished this"
	begin := func() {
		t.Helper()
		tab.Open(ui.RolesPath)
		tab.Follow("New role")
		tab.Miss(offer)
		tab.Fill("Name", "half-done")
		tab.Follow("Add a grant")
		tab.Fill("With what", "whoami")
		tab.Follow("Done")
		tab.See("Can use the tool whoami")
	}
	begin()

	tab.Leave(tab.Back)
	tab.See("New role", offer, "What you entered just now is still in this tab.")
	if v := tab.Value("Name"); v != "" {
		t.Errorf("the page has the name %q before anybody has asked for the draft", v)
	}
	tab.Follow("Go on with your draft")
	tab.See("What you entered is back. Nothing was saved yet.", "Can use the tool whoami")
	if v := tab.Value("Name"); v != "half-done" {
		t.Errorf("the name is %q", v)
	}
	tab.Leave(tab.Reload)
	tab.See(offer)
	tab.Follow("Go on with your draft")

	// What was typed after the last step is kept as well.
	tab.Fill("Description", "Typed at the end.")
	tab.Leave(func() { tab.In("#menu").Follow("Roles") })
	tab.Follow("New role")
	tab.Follow("Go on with your draft")
	if v := tab.Value("Description"); v != "Typed at the end." {
		t.Errorf("the description is %q", v)
	}
	// It belongs to its own page.
	tab.Leave(func() { tab.Open(ui.RolePath(w.named("file-reader").ID) + "/edit") })
	tab.Miss(offer)
	tab.Open(ui.NewPath("role"))
	tab.See(offer)
	tab.Click("Begin again")
	tab.Miss(offer)
	tab.Open(ui.NewPath("role")) // nothing was entered, so nothing asks
	tab.Miss(offer)

	begin()
	tab.Leave(func() { tab.Follow("Cancel") })
	begin() // sees no offer
	tab.Follow("Create role")
	tab.See("The role half-done was created.")
	tab.Open(ui.NewPath("role"))
	tab.Miss(offer)

	// The next person at the same browser does not get it.
	tab.Fill("Name", "secret-plan")
	tab.Leave(func() { tab.Open(ui.RolesPath) })
	tab.Eval(`sessionStorage.setItem("gatehouse.drafts", sessionStorage.getItem("gatehouse.drafts").replaceAll(document.documentElement.dataset.person, "somebody-else"))`)
	tab.Open(ui.NewPath("role"))
	tab.Miss(offer)
	if len(w.changes()) != 1 {
		t.Errorf("%q", w.changes())
	}
}

// The answer to a form that was refused is a page like any other: going back to it, or loading it again, sends nothing.
func TestBackToARefusedForm(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	tab.Open(ui.NewPath("group"))
	tab.Fill("Name", "Support") // there is one
	tab.Expect(http.StatusConflict)
	tab.Follow("Create group")
	tab.See("Check what you entered")
	if tried := w.changes(); len(tried) != 1 {
		t.Fatalf("the form was sent %d times", len(tried))
	}
	tab.In("#menu").Follow("Groups")
	tab.Back()
	tab.See("New group")
	tab.Miss("Check what you entered")
	tab.Reload()
	tab.See("New group")
	if more := w.changes(); len(more) > 0 {
		t.Errorf("the form was sent again: %q", more)
	}
}

// The field shows a name as soon as somebody has typed it. The list has to follow when they go on to the next field, chosen or not.
func TestTypedNameInAFilter(t *testing.T) {
	t.Parallel()
	tab := open(t, newApp(t, small()))
	list := tab.In("#bindings")
	tab.Open(ui.BindingsPath)
	list.See("Engineering", "Nightly report")
	tab.Fill("Person, group or agent", "nightly")
	list.See("Engineering") // half a name is no filter
	tab.Press(browser.TabKey)
	list.Miss("Engineering")
	list.See("Nightly report")
	tab.Expect(http.StatusBadRequest)
	tab.Fill("Person, group or agent", "Zoe")
	tab.Press(browser.TabKey)
	list.See("Nothing was looked up", "Nothing fits “Zoe”.")
	tab.Fill("Person, group or agent", "")
	list.See("Engineering")
}

// Everything works without scripts, with more pages.
func TestWithoutScripts(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	tab.Scripts(false)
	tab.Open(ui.NewPath("role"))
	tab.Fill("Name", "plain")
	tab.Follow("Add a grant")
	tab.Fill("With what", "whoami")
	tab.Follow("Done")
	tab.Follow("Create role")
	tab.See("The role plain was created.")
	tab.Open(ui.PersonPath(bob))
	tab.Click("Disable") // the browser opens the dialog by itself
	tab.See("Disable Bob Example?", "They are signed out everywhere")
	tab.In("dialog[open]").Follow("Disable")
	tab.See("Bob Example is disabled and signed out everywhere.")
	tab.Open(ui.SimulatorPath)
	tab.Fill("Agent", "Release notes")
	tab.Fill("Tool", "files_read")
	tab.In(".joined").Fill("Argument", "path")
	tab.In(".joined").Fill("Value", "docs/a.md")
	tab.Follow("Ask")
	tab.See("Release notes", "What the roles of the agent say")
	if c := w.changes(); !slices.Equal(c, []string{"CreateRole plain", "SetUserActive false"}) {
		t.Errorf("%q", c)
	}
}

// Another site opens a filled in form between the two clicks of a double click.
func TestNoRoleByAClickThatWasMeantForAnotherPage(t *testing.T) {
	t.Parallel()
	w := small()
	before := len(w.bindings)
	tab := open(t, newApp(t, w))
	path := ui.NewPath("binding") + "?role=" + w.named("administrator").ID.String() + "&who=user:" + bob.String()
	tab.Lure(path, "Assign the role")
	tab.See("Another website has sent you here", "Bob Example", "administrator", "Everywhere")
	tab.Miss("Assign the role")
	tab.Screens("access-binding-from-elsewhere")
	tab.Walk()
	tab.Lure(ui.PersonPath(bob)+"/end-sessions", "Sign out everywhere")
	tab.See("Another website has sent you here")
	if c := w.changes(); len(w.bindings) != before || len(c) > 0 {
		t.Fatalf("a click that was meant for another page has changed something: %q", c)
	}
	tab.Open(path)
	tab.Follow("Assign the role")
	tab.See("Bob Example now has the role administrator.")
}

func TestDisableInTheDialog(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	tab.Open(ui.PersonPath(bob))
	tab.Click("Disable")
	tab.See("Disable Bob Example?")
	tab.Press(browser.Escape)
	tab.Miss("Disable Bob Example?")
	tab.Click("Disable")
	tab.In("dialog[open]").Follow("Disable")
	tab.See("Bob Example is disabled and signed out everywhere.", "This person is disabled")
	tab.Click("Enable")
	tab.In("dialog[open]").Follow("Enable")
	tab.See("Bob Example can sign in again.")
}

// The matrix follows the filters without a new page, and on a phone the names stay when it is moved sideways.
func TestMatrix(t *testing.T) {
	t.Parallel()
	w := crowd()
	tab := open(t, newApp(t, w))
	tab.Show(browser.Phone, false)
	tab.Open(ui.MatrixPath)
	tab.Eval(`document.querySelector(".wide").scrollLeft = 400`)
	if left := browser.Get[float64](tab, `document.querySelector(".wide tbody th").getBoundingClientRect().left - document.querySelector(".wide").getBoundingClientRect().left`); left < 0 || left > 2 {
		t.Errorf("the names moved by %v px", left)
	}
	if wide := browser.Get[float64](tab, `document.querySelector(".wide tbody th").getBoundingClientRect().width`); wide > 390/2 {
		t.Errorf("the names take %v px of a phone", wide)
	}
	tab.Show(browser.Desktop, false)
	tab.Fill("Name of the tool", "repo")
	tab.At(ui.MatrixPath + "?kind=agent&tools=repo")
	tab.Miss("files_read")
	tab.Fill("Show", "People")
	tab.See("Bob Example")
	tab.Fill("Search by name", "Person 12")
	tab.See("Person 129")
	tab.Miss("Bob Example")
	tab.Follow("Person 129")
	tab.See("Given directly")
}

// What a page of a list does not show can be reached, and the address of each page can be passed on.
func TestLongLists(t *testing.T) {
	t.Parallel()
	w := crowd()
	tab := open(t, newApp(t, w))
	for _, path := range []string{ui.PeoplePath, ui.AgentsPath, ui.BindingsPath} {
		tab.Open(path)
		first := browser.Get[string](tab, `document.querySelector("tbody th").textContent`)
		tab.Click("Next page")
		tab.At(path + "?after=50")
		if second := browser.Get[string](tab, `document.querySelector("tbody th").textContent`); second == first {
			t.Errorf("%s: the second page is like the first", path)
		}
	}
	tab.Open(ui.RolePath(w.named("file-reader").ID))
	tab.Follow("All who have it")
	tab.See("Person 000")
	if v := tab.Value("Role"); v != "file-reader" {
		t.Errorf("the list is about %q", v)
	}
}

// The secret of a token is there once. Neither the button of the browser nor the list brings it back.
func TestTokenIsShownOnce(t *testing.T) {
	t.Parallel()
	w := small()
	tab := open(t, newApp(t, w))
	tab.Open(ui.AgentPath("nightly"))
	tab.Follow("New API token")
	tab.Fill("Name", "Build server 2")
	tab.Click("Read files in workspaces")
	tab.Click("Until a date")
	tab.Fill("It ends on", "2099-01-31T12:00")
	tab.Follow("Create token")
	tab.See("Copy this now.", "Read files", "Anywhere")
	secret := browser.Get[string](tab, `document.querySelector("main input[readonly]").value`)
	if !strings.HasPrefix(secret, "ght_") {
		t.Fatalf("%q", secret)
	}
	tab.Follow("I have stored it")
	tab.See("Build server 2")
	html := `document.documentElement.outerHTML + [...document.querySelectorAll("input")].map((i) => i.value).join(" ")`
	if strings.Contains(browser.Get[string](tab, html), secret) {
		t.Error("the list has the secret")
	}
	tab.Back()
	if strings.Contains(browser.Get[string](tab, html), secret) && !strings.Contains(tab.URL(), ui.NewPath("token")) {
		t.Error("the secret is on another page")
	}
	made := w.tokens[len(w.tokens)-1]
	if made.Name != "Build server 2" || made.ExpiresAt.Year() != 2099 {
		t.Errorf("%+v", made)
	}
}

// From a refusal in the audit log to the role that is the reason for it.
func TestFromARefusalToTheRole(t *testing.T) {
	t.Parallel()
	w := small()
	denied := w.event(bob, w.agents[0].ID, "files_write", "deny", 7)
	tab := open(t, newApp(t, w))
	tab.Open(ui.WhyPath(denied))
	tab.See("Why was this denied?", "What the roles of the agent say")
	tab.Follow("Try it in the simulator")
	tab.See("Bob Example uses files_write with the agent Release notes.")
	if got := tab.Value("Person") + ", " + tab.Value("Agent") + ", " + tab.Value("Tool"); got != "Bob Example, Release notes, files_write" {
		t.Errorf("the form is about %s", got)
	}
	tab.Follow("draft-writer")
	tab.At(ui.RolesPath + "?" + url.Values{"q": {"draft-writer"}}.Encode())
	tab.Follow("draft-writer")
	tab.See("Writes drafts during the day.")
}

// Two administrators work on one role. The second one sees what the first has done, and keeps the own work.
func TestTwoAdministrators(t *testing.T) {
	t.Parallel()
	w := small()
	r := w.named("file-reader")
	tab := open(t, newApp(t, w))
	tab.Open(ui.RolePath(r.ID) + "/edit")
	tab.Follow("Add a grant")
	tab.Fill("With what", "whoami")
	tab.Follow("Done")
	tab.Follow("Review the changes")
	w.change("file-reader", func(r *admin.Role) { r.Description = "By somebody else." })
	tab.Expect(http.StatusConflict)
	tab.Follow("Save role")
	tab.See("Somebody else changed this role", "The new description: By somebody else.", "Added Can use the tool whoami")
	tab.Follow("Add my changes to theirs")
	tab.Follow("Save role")
	tab.See("The role file-reader was changed.", "By somebody else.", "Can use the tool whoami")
	if len(r.Grants) != 4 {
		t.Errorf("%s", grantsOf(t, r))
	}
}
