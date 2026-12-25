package browser

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"example.com/gatehouse/internal/ui/gallery"
)

func openGallery(t *testing.T) (*gallery.App, *Site) {
	t.Helper()
	service(t, "GATEHOUSE_TEST_CHROME")
	a, err := gallery.New()
	if err != nil {
		t.Fatal(err)
	}
	return a, Serve(t, a)
}

// enter signs in to the gallery.
func enter(s *Site) *Tab {
	s.t.Helper()
	b := s.Tab()
	b.Open("/")
	b.Follow("Continue with Example")
	b.See("Signed in as Alice Example")
	return b
}

func TestScreens(t *testing.T) {
	for _, c := range []struct{ name, path string }{
		{"dashboard", "/"}, {"agents", "/agents"}, {"agent", "/agents/agent-006"}, {"new-agent", "/new/agent"}, {"matrix", "/matrix"}, {"parts", "/parts"}, {"people", "/people"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, s := openGallery(t)
			b := enter(s)
			b.Open(c.path)
			b.Screens(c.name)
			for _, size := range []Size{Desktop, Phone} {
				b.Show(size, false)
				if walk := names(b.Walk()); len(walk) < 5 || walk[0] != "Skip to the content" {
					t.Errorf("walk: %q", walk)
				}
			}
		})
	}
}

func TestSignInAndErrorPages(t *testing.T) {
	t.Parallel()
	a, s := openGallery(t)
	b := s.Tab()
	b.Open("/")
	b.Screens("sign-in")
	b.Walk()
	b.Expect(404)
	b.Open("/nowhere")
	b.See("Not Found", "There is nothing at this address.")
	b.Screens("not-found")

	b = enter(s)
	for status, kind := range map[int]string{403: "forbidden", 404: "not_found", 409: "conflict", 429: "limited", 503: "unavailable", 500: "internal"} {
		b.Expect(status)
		b.Open("/fail/" + kind)
		b.See("Go to the start page", "Signed in as Alice Example") // inside the frame
		if strings.Contains(b.Text(), "192.0.2.1") {
			t.Error("the page says what broke inside")
		}
	}
	b.Screens("error")
	a.EndSessions()
	b.Open("/agents?state=active")
	b.At("/?return=" + "%2Fagents%3Fstate%3Dactive")
	b.Follow("Continue with Example")
	b.At("/agents?state=active")
}

func rows(b *Tab) int { return Get[int](b, `document.querySelectorAll("#agents tbody tr").length`) }

func TestFilters(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Open("/people")
	b.Follow("Agents")
	b.Eval(`window.sameagain = true`)
	b.Fill("Search agents", "Report")
	b.At("/agents?q=Report")
	b.Miss("Code reader 1")
	b.Focused("input#agents-q") // somebody goes on typing
	b.Type(" builder 7")
	b.At("/agents?q=Report%20builder%207")
	b.Miss("Report builder 1 ")
	if n := rows(b); n != 1 {
		t.Errorf("%d agents", n)
	}
	b.Fill("State", "Disabled")
	b.At("/agents?q=Report%20builder%207&state=disabled")
	b.See("No agent fits")
	b.until("a screen reader hears the number of agents", func() (string, bool) { // before the pictures: it is gone after ten seconds
		got, err := eval[string](b, `document.getElementById("said").textContent`)
		return got, err == nil && got == "Agents: 0 rows"
	})
	b.Screens("agents-empty")
	if !Get[bool](b, `!!window.sameagain`) {
		t.Error("the page was loaded again")
	}
	b.Reload() // the address says it all
	b.See("No agent fits")
	if b.Value("State") != "disabled" || b.Value("Search agents") != "Report builder 7" {
		t.Error("the filters are not shown as they are")
	}
	b.Back() // a filter is no page of its own
	b.At("/people")
	b.Open("/agents")
	b.Fill("Search agents", "Report")
	b.Follow("Clear")
	b.At("/agents")

	// In the time of the reader, while the address has UTC.
	b.Zone("America/New_York")
	b.Reload()
	b.Fill("Created after", "2026-05-04T20:30")
	b.At("/agents?since=2026-05-05T00%3A30%3A00.000Z")
	b.Reload()
	if v := b.Value("Created after"); v != "2026-05-04T20:30" {
		t.Errorf("the time came back as %s", v)
	}
}

func TestPages(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Open("/agents?state=active")
	first := b.In("#agents").Text()
	b.Click("Next page")
	b.See("Release notes 9")
	if u := b.URL(); !strings.HasPrefix(u, "/agents?") || !strings.Contains(u, "after=agent-0") || !strings.Contains(u, "state=active") {
		t.Errorf("the address is %s", u)
	}
	b.Focused("section#agents") // the next Tab is in the new list, and a screen reader is there, too
	if y := Get[float64](b, `document.getElementById("agents").getBoundingClientRect().top`); y < 0 || y > 700 {
		t.Errorf("the new list begins at %v", y)
	}
	b.Back()
	b.At("/agents?state=active")
	b.See("Release notes 1 ")
	if b.In("#agents").Text() != first {
		t.Error("the way back leads to another list")
	}
	b.Click("Next page")
	b.See("Release notes 9")
	b.Click("First page")
	b.See("Release notes 1 ")
	for range 10 { // to the end
		if !strings.Contains(b.In("#agents").Text(), "Next page") {
			break
		}
		before := b.URL()
		b.Click("Next page")
		b.until("the next page", func() (string, bool) { return "", b.URL() != before })
		b.settle()
	}
	b.See("agent-129") // the last one that is active
}

func TestPickField(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Open("/new/agent")
	b.Fill("Person", "sam")
	b.See("Dan Sample dan@example.com", "Frank Sample")
	b.Screens("pick")
	b.Press(Down, Down)
	if got := Get[string](b, `document.getElementById(document.activeElement.getAttribute("aria-activedescendant")).dataset.text`); got != "Erin Sample" {
		t.Errorf("the arrow keys lead to %s", got)
	}
	b.Press(Down, Down, Up, Enter) // round and back
	if v := b.Value("Person"); v != "Frank Sample" {
		t.Errorf("chosen: %s", v)
	}
	b.Miss("dan@example.com")
	if id := Get[string](b, `document.querySelector("[name=owner]").value`); id != "01890000-0000-7000-8000-000000000006" {
		t.Errorf("the form sends %s", id)
	}
	b.Fill("Person", "bob")
	b.See("bob@example.com")
	b.Press(Escape)
	b.Miss("bob@example.com")
	b.Fill("Person", "bob@")
	b.In("[role=listbox]").Click("Bob Example")
	b.Focused("input#f-owner")
	if v := b.Value("Person"); v != "Bob Example" {
		t.Errorf("chosen: %s", v)
	}
	b.Fill("Person", "nobody")
	b.See("Nothing fits")
	b.Press(Down, Enter) // chooses nothing and sends nothing
	b.At("/new/agent")
	b.Expect(503)
	b.Fill("Person", "fail")
	b.See("The list of people cannot be read at the moment.")

	// As a filter.
	b.Open("/agents")
	b.Fill("Person", "carol")
	b.In("[role=listbox]").Click("Carol Example")
	b.At("/agents?person=01890000-0000-7000-8000-000000000003&person_for=Carol%20Example&person_text=Carol%20Example")
	b.Miss("Release notes 1 ")
	b.Reload()
	if v := b.Value("Person"); v != "Carol Example" {
		t.Errorf("after a reload: %s", v)
	}
	b.Fill("Person", "")
	b.At("/agents")
	b.See("Release notes 1 ")
}

func TestForm(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Zone("America/New_York")
	b.Open("/new/agent")
	b.See("Your time zone: America/New_York")
	b.Fill("Slug", "Not A Slug")
	b.Fill("Name", "New <helper>")
	b.Fill("Description", "First line\nSecond line")
	b.Fill("Person", "alice")
	b.In("[role=listbox]").Click("Alice Example")
	b.Click("May act without a person")
	b.Click("files:read")
	b.Click("One person")
	b.Fill("Networks", "192.0.2.0/24")
	b.Click("Add another")
	b.Type("198.51.100.7/32")
	b.Fill("Expires", "2027-01-31T19:30")
	b.Fill("Grants", "\n[1]")
	b.Expect(400)
	b.Follow("Create agent")
	b.See("Check what you entered", "The slug may have small letters, digits and hyphens only.")
	b.Focused("div")
	b.Screens("form-error")
	if title := Get[string](b, `document.title`); title != "Error: New agent - Gatehouse" {
		t.Errorf("title %s", title)
	}
	b.Click("Slug: The slug may have small letters, digits and hyphens only.")
	b.Focused("input#f-slug")
	if d := Get[string](b, `document.activeElement.getAttribute("aria-describedby").split(" ").map((i) => document.getElementById(i).textContent.trim()).join("|")`); d !=
		"Small letters, digits and hyphens. It never changes.|The slug may have small letters, digits and hyphens only." {
		t.Errorf("the field is described as %s", d)
	}
	for label, want := range map[string]string{
		"Name": "New <helper>", "Description": "First line\nSecond line", "Person": "Alice Example", "May act without a person": "true", "files:read": "true", "mcp": "true",
		"files:write": "false", "Expires": "2027-01-31T19:30", "Grants": "\n[1]", "One person": "true",
	} {
		if v := b.Value(label); v != want {
			t.Errorf("%s came back as %q", label, v)
		}
	}
	b.Fill("Slug", "new-helper")
	b.Follow("Create agent")
	b.At("/agents/new-helper")
	b.See("The agent New <helper> was created.", "192.0.2.0/24", "198.51.100.7/32")
	b.Eval(`document.querySelector("[data-toast]").dispatchEvent(new Event("pointerenter"))`) // it stays while the pointer is on it
	b.Screens("toast")
	b.Click("Close this message")
	b.Miss("was created")
	b.Reload()
	if strings.Contains(b.Text(), "was created") {
		t.Error("the message comes twice")
	}

	b.Expect(409)
	b.Open("/new/agent")
	b.Fill("Slug", "new-helper")
	b.Fill("Name", "x")
	b.Fill("Person", "bob") // typed and not chosen: the server looks
	b.Follow("Create agent")
	b.See("There is an agent with the slug new-helper.")
	if v := b.Value("Person"); v != "Bob Example" {
		t.Errorf("the person came back as %s", v)
	}
	b.Expect(400)
	b.Fill("Slug", "other")
	b.Fill("Person", "sample")
	b.Follow("Create agent")
	b.See("More than one fits. Choose one of them.", "What fits “sample”")
	b.Screens("pick-matches")
	b.Click("Erin Sample")
	b.Follow("Create agent")
	b.At("/agents/other")
}

func TestManyField(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Open("/new/agent")
	lines := func() string {
		return Get[string](b, `[...document.querySelectorAll("[name=networks]")].map((e) => e.value).join()`)
	}
	b.Click("Networks")
	b.Eval(`(() => { const d = new DataTransfer(); d.setData("text", "192.0.2.0/24, 198.51.100.0/24\n203.0.113.0/24");
		document.activeElement.dispatchEvent(new ClipboardEvent("paste", { clipboardData: d, bubbles: true, cancelable: true })); })()`)
	if l := lines(); l != "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24" {
		t.Errorf("pasted: %s", l)
	}
	b.In(".many .joined:nth-of-type(2)").Click("Remove this line")
	if l := lines(); l != "192.0.2.0/24,203.0.113.0/24" {
		t.Errorf("after removing: %s", l)
	}
	b.Focused("input “Networks”")
	b.In(".many .joined:nth-of-type(2)").Click("Remove this line")
	b.In(".many .joined").Click("Remove this line")
	if l := lines(); l != "" {
		t.Errorf("the last line stays and is empty: %s", l)
	}
}

func TestConfirmation(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Open("/agents")
	b.Click("Disable Release notes 1")
	b.See("Change the state of Release notes 1?", "Running calls end.")
	b.Screens("dialog")
	b.Press(Escape)
	b.Miss("Running calls end.")
	b.Focused("Disable Release notes 1") // where it was
	b.Press(Enter)
	b.See("Running calls end.")
	b.Click("Cancel")
	b.Miss("Running calls end.")
	b.Click("Disable Release notes 1")
	b.Follow("Disable")
	b.See("The agent is disabled.")

	b.Open("/agents/agent-006")
	b.Click("Delete agent")
	b.See("Delete the agent Support helper 2?", "Its 3 API tokens stop working at once.", "Type agent-006 to confirm")
	b.Screens("dialog-typed")
	b.Click("Delete agent") // nothing typed: the browser asks
	b.settle()
	b.At("/agents/agent-006")
	b.Fill("Type agent-006 to confirm", "agent-007")
	b.Expect(400)
	b.Follow("Delete agent")
	b.See("Type “agent-006” exactly as it is written here.")
	b.Screens("confirm-page")
	b.Follow("Cancel")
	b.At("/agents/agent-006")
	b.Open("/agents/agent-006/delete")
	b.Fill("Type agent-006 to confirm", "agent-006")
	b.Follow("Delete agent")
	b.At("/agents")
	b.See("The agent Support helper 2 was deleted.")
	b.Expect(404)
	b.Open("/agents/agent-006")
}

// fillIn enters something that must not be lost.
func fillIn(b *Tab, slug string) {
	b.t.Helper()
	b.Open("/new/agent")
	b.Fill("Slug", slug)
	b.Fill("Name", "Kept")
	b.Fill("Person", "dan")
	b.In("[role=listbox]").Click("Dan Sample")
	b.Click("files:write")
	b.Click("mcp")
	b.Fill("Networks", "192.0.2.0/24")
	b.Click("Add another")
	b.Type("198.51.100.0/24")
	b.Fill("Expires", "2027-01-31T19:30")
}

func isBack(b *Tab, slug string) {
	b.t.Helper()
	b.At("/new/agent")
	b.See("What you entered is back. Check it and send it again.")
	for label, want := range map[string]string{"Slug": slug, "Name": "Kept", "Person": "Dan Sample", "files:write": "true", "mcp": "false", "Expires": "2027-01-31T19:30"} {
		if v := b.Value(label); v != want {
			b.t.Errorf("%s came back as %q", label, v)
		}
	}
	b.Focused("Create agent")
	b.Follow("Create agent")
	b.At("/agents/" + slug)
	b.See("was created", "192.0.2.0/24", "198.51.100.0/24")
	if Get[string](b, kept) != "" {
		b.t.Error("something is still kept")
	}
}

const kept = `sessionStorage.getItem("gatehouse.form") ?? ""`

func TestSignInAgain(t *testing.T) {
	t.Parallel()
	a, s := openGallery(t)
	b := enter(s)
	b.Zone("Asia/Kolkata")
	fillIn(b, "first")
	a.Age()
	b.Expect(403)
	b.Follow("Create agent")
	b.See("Sign in again to make this change.", "Nothing has been changed yet.")
	b.Screens("sign-in-again")
	if k := Get[string](b, kept); !strings.Contains(k, "Kept") || strings.Contains(k, "_token") {
		t.Errorf("the tab keeps %s", k)
	}
	b.Follow("Sign in again")
	isBack(b, "first")

	// A session that ended while somebody was filling in the form.
	fillIn(b, "second")
	a.EndSessions()
	b.Expect(401)
	b.Follow("Create agent")
	b.See("Your session has ended.")
	b.Screens("session-ended")
	b.Follow("Sign in")
	b.Follow("Continue with Example")
	isBack(b, "second")

	// Somebody else at the same browser gets nothing.
	fillIn(b, "third")
	a.EndSessions()
	b.Expect(401)
	b.Follow("Create agent")
	b.Follow("Sign in")
	a.Next("Bob Example")
	b.Follow("Continue with Example")
	b.At("/new/agent")
	b.See("Signed in as Bob Example")
	if v := b.Value("Name"); v != "" || Get[string](b, kept) != "" {
		t.Errorf("Bob sees %q", v)
	}
	// A form that was sent and worked, and one that was left, are not filled in later.
	b.Open("/agents")
	b.Open("/new/agent")
	if v := b.Value("Name"); v != "" {
		t.Errorf("the name is %q", v)
	}
	// Signing out forgets it at once.
	fillIn(b, "fourth")
	a.Age()
	b.Expect(403)
	b.Follow("Create agent")
	b.Follow("Sign out")
	b.See("Continue with Example")
	if k := Get[string](b, kept); k != "" {
		t.Errorf("after signing out the tab keeps %s", k)
	}
}

func TestSessionEndsBehindAList(t *testing.T) {
	t.Parallel()
	a, s := openGallery(t)
	b := enter(s)
	b.Open("/agents")
	a.EndSessions()
	b.Expect(401)
	b.Fill("Search agents", "Report")
	b.See("Your session has ended.")
	if n := rows(b); n != 25 {
		t.Errorf("the list has %d rows: the sign-in page must not get into it", n)
	}
	b.Screens("toast-error")
	b.Follow("Sign in again")
	b.Follow("Continue with Example")
	b.At("/agents")
}

func TestSecret(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Clipboard(true)
	b.Open("/tokens")
	b.Fill("Name", "build")
	b.Follow("Create token")
	b.See("Copy this now. It is shown only once and cannot be read again.")
	secret := b.Value("API token")
	if !strings.HasPrefix(secret, "gh_example_") {
		t.Fatalf("the secret is %q", secret)
	}
	b.Screens("secret")
	b.Walk()
	b.Click("Copy")
	b.See("Copied.")
	b.At("/tokens")
	b.Reload() // asks for the list and does not make another one
	if strings.Contains(Get[string](b, `document.documentElement.outerHTML`), secret) {
		t.Error("the secret is still there after a reload")
	}
	b.Fill("Name", "second")
	b.Follow("Create token")
	b.Clipboard(false)
	b.Click("Copy")
	b.See("The browser does not allow copying. The text is selected")
	if got := Get[string](b, `document.activeElement.value.slice(document.activeElement.selectionStart, document.activeElement.selectionEnd)`); got != secret {
		t.Errorf("selected: %q", got)
	}
	b.Follow("I have stored it")
	b.Back()
	if strings.Contains(Get[string](b, `document.documentElement.outerHTML`)+Get[string](b, `[...document.querySelectorAll("input")].map((i) => i.value).join()`), secret) {
		t.Error("the secret is still there on the way back")
	}
}

func TestWithoutScripts(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := s.Tab()
	b.Scripts(false)
	b.Open("/")
	b.Follow("Continue with Example")
	b.See("Signed in as Alice Example")
	if strings.Contains(b.Text(), "Dark") {
		t.Error("there is a switch that does nothing")
	}
	b.Open("/agents")
	b.See(" UTC")
	b.Screens("agents-no-script")
	b.Fill("Search agents", "Report")
	b.Fill("State", "Active")
	b.Fill("Created after", "2020-01-01T00:00")
	b.Follow("Apply")
	b.Miss("Release notes 1 ")
	b.Follow("Next page")
	b.See("First page")
	if u := b.URL(); !strings.Contains(u, "state=active") || !strings.Contains(u, "q=Report") || !strings.Contains(u, "after=") {
		t.Errorf("the address is %s", u)
	}

	b.Open("/new/agent")
	b.Fill("Slug", "plain")
	b.Fill("Name", "Plain")
	b.Fill("Person", "sample")
	b.In(".many .joined:nth-of-type(2)").Fill("Networks", "192.0.2.0/24")
	b.In(".many .joined:nth-of-type(3)").Fill("Networks", "198.51.100.0/24")
	b.Fill("Expires", "2027-01-31T19:30")
	b.Expect(400)
	b.Follow("Create agent")
	b.See("More than one fits.")
	b.Click("Frank Sample")
	b.Follow("Create agent")
	b.At("/agents/plain")
	b.See("The agent Plain was created.", "192.0.2.0/24", "198.51.100.0/24")
	b.Click("Delete agent") // the browser opens the dialog by itself
	b.Fill("Type plain to confirm", "plain")
	b.Follow("Delete agent")
	b.See("The agent Plain was deleted.")
	b.Show(Phone, false)
	b.Click("Menu")
	b.Follow("Permission matrix")
	b.At("/matrix")
}

func TestColours(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	page := func() string { return Get[string](b, `getComputedStyle(document.body).backgroundColor`) }
	light := page()
	b.Show(Desktop, true)
	dark := page()
	if light == dark {
		t.Fatal("the system has no say")
	}
	b.Click("Light")
	if page() != light {
		t.Error("the choice does not count")
	}
	b.Reload()
	if page() != light || Get[string](b, `document.querySelector("[data-theme-choice=light]").ariaPressed`) != "true" {
		t.Error("the choice is not remembered")
	}
	b.Click("As the system")
	b.Reload()
	if page() != dark {
		t.Error("the system does not count any more")
	}
}

func TestMenu(t *testing.T) {
	t.Parallel()
	a, s := openGallery(t)
	b := enter(s)
	b.Show(Phone, false)
	b.Open("/agents")
	if strings.Contains(b.Text(), "Permission matrix") {
		t.Error("the menu is open")
	}
	b.Click("Menu")
	b.See("Permission matrix", "Signed in as Alice Example")
	b.settle()
	b.Screens("menu")
	b.Show(Phone, false)
	b.Press(Escape)
	b.Miss("Permission matrix")
	b.Click("Menu")
	b.Click("Close the menu")
	b.Miss("Permission matrix")
	b.Click("Menu")
	b.See("Permission matrix")
	// Whoever leaves the menu with the Tab key goes on in the page, which must not lie below it.
	b.Eval(`document.querySelector("#menu form button").focus()`)
	b.See("Permission matrix")
	b.Press(TabKey)
	b.Miss("Permission matrix")
	if at := Get[string](b, `document.activeElement.closest("main, .bar") ? "the page" : document.activeElement.outerHTML`); at != "the page" {
		t.Errorf("after the menu the focus is on %s", at)
	}
	b.Click("Menu")
	b.Eval(`document.querySelector("#menu button").focus()`)
	b.Press(TabKey) // stays in the menu
	b.See("Permission matrix")
	b.Follow("Permission matrix")
	b.At("/matrix")

	b.Show(Desktop, false)
	if n := Get[int](b, `[...document.querySelectorAll("#menu .top button")].filter((e) => e.checkVisibility()).length`); n != 0 {
		t.Error("a menu that is always there has a button to close it")
	}
	a.Allow("audit:read")
	b.Reload()
	b.Miss("Agents", "People", "Simulator")
	b.In("nav").See("Start", "Tools", "Audit log", "My account")
}

func TestWaiting(t *testing.T) {
	t.Parallel()
	a, s := openGallery(t)
	b := enter(s)
	b.Open("/agents")
	release := a.Slow()
	b.Eval(`htmx.config.timeout = 0`) // the pictures can take longer than a request may
	b.Click("Next page")
	b.until("the page shows that it waits", func() (string, bool) {
		return "", Get[bool](b, `document.documentElement.classList.contains("loading") && document.getElementById("agents").ariaBusy === "true"`)
	})
	b.Screens("loading")
	release()
	b.See("First page")
	b.until("the page no longer waits", func() (string, bool) {
		return "", Get[bool](b, `!document.documentElement.classList.contains("loading") && !document.querySelector("[aria-busy]")`)
	})

	// Two clicks on a button are one action.
	b.Open("/agents/agent-001")
	b.locate("calm", "", "")
	b.leave(func() {
		b.Eval(`document.querySelector("form.inline button").click(); document.querySelector("form.inline button").click()`)
	})
	b.See("The agent is disabled.")
}

// The second click of a double click on a page of another site lands on one of ours. What is there must not change anything, and also not when a window
// of the other site has only covered our page.
func TestClicksThatWereMeantForAnotherPage(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	const refused = "Nothing was changed, because this page had only just come to the front."
	b.Lure("/agents/agent-001", "Disable")
	b.See(refused, "Release notes 1")
	b.Reload()
	b.locate("click", "Disable", "")

	// The page is there for a while, and then it comes to the front, right before the click. It does so while the button of the mouse goes up, which is
	// part of the same click: a slow machine would otherwise click after the moment in which the page refuses, and that click counts.
	at := b.locate("click", "Disable", "")
	for _, front := range []string{`window.dispatchEvent(new Event("focus"))`, `document.dispatchEvent(new Event("visibilitychange"))`, `window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }))`} {
		b.Eval(`document.querySelector(".toasts .toast")?.remove(); addEventListener("mouseup", () => { ` + front + ` }, { capture: true, once: true })`)
		b.must("click", b.do(chromedp.MouseClickXY(at.X, at.Y)))
		b.See(refused, "Disable")
	}
	// The second click of a double click never counts, whatever the first one has hit.
	b.locate("calm", "", "")
	b.Eval(`document.querySelector(".toasts .toast")?.remove()`)
	b.must("click", b.do(chromedp.MouseClickXY(at.X, at.Y, chromedp.ClickCount(2))))
	b.See("Nothing was changed")
	b.Reload()
	b.Follow("Disable")
	b.See("The agent is disabled.")
}

func TestChartUnderThePointer(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := enter(s)
	b.Zone("Asia/Tokyo")
	b.Open("/")
	at := Get[[]float64](b, `(() => { const e = document.querySelectorAll(".column")[11]; e.scrollIntoView({ block: "center" }); const r = e.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`)
	b.Point(at[0], at[1])
	when := time.Now().UTC().Truncate(time.Hour).Add(-12 * time.Hour).Add(9 * time.Hour)
	b.See(when.Format("2 Jan 2006, 15:04") + ": 4")
	b.Point(1, 1)
	b.See("In total: ")
	b.Click("Show as a table")
	b.See(when.Format("2 Jan 2006, 15:04"))
	b.Screens("dashboard-table")
}

// The browser and the server count time in the same steps.
func TestTimes(t *testing.T) {
	t.Parallel()
	_, s := openGallery(t)
	b := s.Tab()
	b.Scripts(false)
	b.Open("/")
	b.Follow("Continue with Example")
	b.Open("/parts")
	const read = `[...document.querySelectorAll("[data-time=ago]")].map((t) => t.textContent)`
	server := Get[[]string](b, read)
	b.Scripts(true)
	b.Reload()
	if script := Get[[]string](b, read); len(server) < 6 || !slices.Equal(server, script) {
		t.Errorf("server %q\nscript %q", server, script)
	}
	if n := Get[string](b, `document.querySelector("[data-time=ago]").title`); !strings.HasSuffix(n, " (UTC)") {
		t.Errorf("the exact time is %s", n)
	}
	b.Zone("America/New_York")
	b.Reload()
	text := b.Text()
	if want := time.Now().In(newYork(t)).Format("2 Jan 2006, 15:"); !strings.Contains(text, want) {
		t.Errorf("the page has no time like %s", want)
	}
}

func newYork(t *testing.T) *time.Location {
	t.Helper()
	l, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	return l
}
