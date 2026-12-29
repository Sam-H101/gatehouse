package ops_test

import (
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/ops"
	"example.com/gatehouse/test/browser"
)

// These use the screens as people do, in the browser. What each handler does with an address or a form is tested without one.

func TestScreensFilterTheLog(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	b.Zone("Asia/Tokyo")
	b.Open("/audit")
	b.See("Tool call", "Role changed", "Your time zone: Asia/Tokyo")
	b.Fill("Outcome", "Denied")
	b.Fill("Person", "bo")
	b.In("[role=listbox]").Click("Bob Example")
	from := time.Now().Add(-20 * time.Minute).In(time.FixedZone("Tokyo", 9*60*60)).Truncate(time.Minute)
	b.Fill("From", from.Format("2006-01-02T15:04")) // every choice counts at once
	b.In("#events").See("files_delete")
	b.In("#events").Miss("Role changed", "run_report")
	var f audit.Filter
	for deadline := time.Now().Add(10 * time.Second); f.From.IsZero() && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		a.set(func() { f = a.filter })
	}
	if f.User != bob || f.Status != audit.Refused || !f.From.Equal(from) {
		t.Errorf("the log was asked for %+v", f)
	}
	// The address is the filter: it can be sent to somebody, and the way back works.
	address := "/audit?outcome=denied&person=" + bob.String() + "&person_for=Bob%20Example&person_text=Bob%20Example&from=" + url.QueryEscape(from.UTC().Format("2006-01-02T15:04:05.000Z"))
	b.At(address)
	b.Follow(browser.Get[string](b, `document.querySelector("#events tbody a").innerText`))
	b.See("Tool call: files_delete", "None of the person's roles allows it.")
	b.Back()
	b.At(address)
	b.In("#events").See("Bob Example")
	b.In("#events").Miss("run_report")
	if b.Value("Outcome") != "Denied" && b.Value("Outcome") != "denied" || b.Value("Person") != "Bob Example" {
		t.Errorf("after the way back the filter is %q and %q", b.Value("Outcome"), b.Value("Person"))
	}
	b.Follow("Export")
	b.See("Only events with", "the outcome Denied", "the person Bob Example")
	b.Follow("Back to the log")
	b.In("#events").See("files_delete")
	b.In("#events").Miss("run_report")

	b.Expect(400)
	b.Fill("Until", from.Add(-time.Hour).Format("2006-01-02T15:04"))
	b.In("#events").See("Nothing was looked up", "The end must be after the beginning.")
	b.In("#events").Miss("files_delete")
	if from := b.Value("From"); from == "" || b.Value("Until") == "" {
		t.Error("a mistake lost what was entered")
	}
	b.Fill("Until", from.Add(time.Hour).Format("2006-01-02T15:04"))
	b.In("#events").See("files_delete")
	b.Expect(400)
	b.Open("/audit?from=2026-05-04T11:00:00Z&to=2026-05-04T10:00:00Z")
	b.See("Check what you entered", "The end must be after the beginning.", "Nothing was looked up")
	b.Screens("ops-audit-faults")
}

func TestScreensFilterTheLogByATypedName(t *testing.T) {
	t.Parallel()
	_, b := visit(t, newWorld(time.Now()))
	b.Open("/audit")
	b.In("#events").See("Alice Example")
	b.Fill("Person", "Bob")
	b.Press(browser.TabKey) // without choosing
	b.In("#events").Miss("Alice Example")
	b.In("#events").See("Bob Example")
	b.Expect(400)
	b.Fill("Person", "Zoe")
	b.Press(browser.TabKey)
	b.In("#events").See("Nothing was looked up")
}

func TestScreensDownloadTheLog(t *testing.T) {
	t.Parallel()
	w := newWorld(time.Now())
	var exports atomic.Int64
	w.export = func(to io.Writer) error { exports.Add(1); _, err := io.WriteString(to, "{}\n"); return err }
	_, b := visit(t, w)
	b.Open("/audit/export")
	for i := range int64(2) { // the page stays, and its button can be used again
		b.Click("Download")
		for deadline := time.Now().Add(10 * time.Second); exports.Load() <= i && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if b.See("Export the audit log"); exports.Load() != 2 {
		t.Errorf("%d files", exports.Load())
	}
}

func TestScreensFollowTheLog(t *testing.T) {
	t.Parallel()
	now := time.Now()
	a, b := visit(t, newWorld(now))
	b.Open("/audit/live")
	b.See("Last look:")
	b.Miss("fresh_tool")
	b.In("#live tbody tr:nth-child(3)").Eval(`document.querySelector("#live tbody tr:nth-child(3) a").focus()`)
	add := func(tool string) {
		a.set(func() {
			e := someEvents(now, 1)[0]
			e.ID, e.Tool, e.OccurredAt = id(90_000+len(a.events)), tool, time.Now()
			a.events = append(a.events, e)
		})
	}
	add("fresh_tool")
	b.In("#live tbody tr:nth-child(1)").See("fresh_tool")
	if on := browser.Get[string](b, `document.activeElement.closest("tr")?.rowIndex + " " + document.activeElement.tagName`); on != "4 A" {
		t.Errorf("new rows have moved the focus to %s", on)
	}
	b.Click("Pause")
	b.See("Go on")
	add("while_paused")
	time.Sleep(4 * time.Second)
	b.Miss("while_paused")
	b.Click("Go on")
	b.In("#live tbody tr:nth-child(1)").See("while_paused")

	// The page does not grow for ever.
	a.set(func() { a.events = append(a.events, someEvents(time.Now(), ops.LiveRows+ops.LivePage)...) })
	b.Miss("while_paused")
	if n := browser.Get[int](b, `document.querySelectorAll("#live tbody tr").length`); n > ops.LiveRows || n < ops.LiveRows-ops.LivePage {
		t.Errorf("%d rows", n)
	}
}

func TestScreensCheckTheLog(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	answers, _ := slow(a.world)
	b.Open("/system/audit")
	b.Follow("Check this day")
	b.See("The check has begun.", "is running", "Started")
	b.Miss("Check this day")
	b.Eval(`document.querySelector("nav a").focus()`)
	a.set(func() { a.checking.Events, a.checking.About = 700, 1400 })
	b.See("700 of about 1")
	b.Focused("a ")
	answers <- verification{Verification: &admin.Verification{Day: time.Now().Add(-24 * time.Hour), Events: 1400, FinishedAt: time.Now()}}
	b.See("is as it was written", "events were checked", "Check this day")
	b.Miss("is running")
	b.Focused("a ")
	said := ""
	for deadline := time.Now().Add(5 * time.Second); said == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		said = browser.Get[string](b, `document.getElementById("said").textContent`)
	}
	if !strings.Contains(said, "is as it was written") {
		t.Errorf("a screen reader hears %q", said)
	}
}

func TestScreensMakeAToken(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	b.Open("/account/tokens")
	b.Follow("New token")
	b.Eval(`document.querySelector("form.form").noValidate = true`)
	b.Click("Connect, and see which tools there are")
	b.Expect(400)
	b.Follow("Create token")
	b.See("Check what you entered", "Enter a name.", "Choose an agent.", "Choose at least one thing that it may do.")
	b.Screens("ops-token-faults")
	b.Walk()

	b.Fill("Name", "Laptop 2")
	b.Fill("Acts as", "Helper (helper): 9 tools")
	b.Click("Read files in workspaces")
	b.Miss("It ends on")
	b.Click("Until a date")
	b.Eval(`document.querySelector("form.form").noValidate = true`)
	b.Expect(400)
	b.Follow("Create token")
	b.See("Enter the day on which the token ends.")
	if b.Value("Name") != "Laptop 2" || b.Value("Read files in workspaces") != "true" || b.Value("Until a date") != "true" {
		t.Error("a mistake lost what was entered")
	}
	b.Click("90 days")
	b.In("form.form").Miss("It ends on")
	b.Follow("Create token")
	b.See("Your new API token", "It is shown only once", "API token “Laptop 2”")
	if got := b.Value("API token “Laptop 2”"); got != tokenText {
		t.Errorf("the token on the page is %q", got)
	}
	b.Screens("ops-token-created")
	b.Walk()
	b.Click("Claude Code")
	b.See("claude mcp add --transport http gatehouse " + endpoint)
	b.Screens("ops-token-created-guide")
	b.Clipboard(true)
	b.In(".secret").Click("Copy")
	b.See("Copied")
	if got := browser.Get[string](b, `navigator.clipboard.readText().catch(e => String(e))`); got != tokenText && !strings.Contains(got, "NotAllowed") {
		t.Errorf("the clipboard has %q", got)
	}
	if n := a.made; n.Name != "Laptop 2" || n.Life != 90*24*time.Hour {
		t.Errorf("%+v", n)
	}
	b.Follow("I have stored it")
	b.At("/account/tokens")
	b.See("Laptop 2")
	b.Back() // to a page that the browser has not kept, and says so
	time.Sleep(200 * time.Millisecond)
	b.Problems()
	if browser.Get[bool](b, `document.documentElement.outerHTML.includes("`+tokenText+`")`) {
		t.Error("the token can be seen again")
	}

	b.Open("/account/tokens")
	b.Click("Revoke Laptop 2")
	b.See("Revoke the token Laptop 2?", "Every app that uses it is refused at once.")
	b.Screens("ops-token-revoke")
	b.Press(browser.Escape)
	b.Miss("This cannot be undone")
	b.Click("Revoke Laptop 2")
	b.In("dialog[open]").Follow("Revoke")
	b.See("The token was revoked.")
	if got := a.changed(); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

func TestScreensDecideByKeyboard(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	b.Open("/approvals")
	b.Follow("files_delete")
	b.See("This call waits for your decision.")
	b.Eval(`document.querySelector("textarea").focus()`)
	b.Type("too soon")
	b.Press("\t")
	b.Focused("Allow this call once")
	b.Press("\t")
	b.Focused("Deny")
	b.Press(browser.Enter)
	b.See("This call was denied.", "Decided by", "too soon")
	b.Miss("Allow this call once")
	if got := a.changed(); !slices.Equal(got, []string{fmt.Sprintf("decide %s false %q", id(109), "too soon")}) {
		t.Errorf("%q", got)
	}

	// It was decided in another tab: the page says so and shows how.
	b.Open(ui.ConfirmPath(id(108)))
	other := b.Beside()
	other.Open(ui.ConfirmPath(id(108)))
	other.Follow("Approve this call once")
	other.See("This call was allowed")
	b.Expect(409)
	b.Follow("Deny")
	b.See("no longer waits for a decision", "This call was allowed")
}

// Another site opens the page of a call between the two clicks of a double click.
func TestScreensTakeNoClickThatWasMeantForAnotherPage(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	path := ui.ConfirmPath(id(109))
	b.Lure(path, "Allow this call once")
	b.See("files_delete", "This call waits for your decision.", "Another website has sent you here")
	b.Miss("Allow this call once", "Deny")
	b.Screens("ops-call-from-elsewhere")
	b.Walk()
	b.Follow("Continue")
	b.At(path)
	b.See("This call waits for your decision.")
	if got := a.changed(); len(got) > 0 {
		t.Fatalf("a click that was meant for another page has decided: %q", got)
	}
	b.Follow("Allow this call once")
	b.See("This call was allowed.")
}

// Not to be asked for a while, and to be asked again, both with the keyboard alone.
func TestScreensStopAskingByKeyboard(t *testing.T) {
	t.Parallel()
	w := newWorld(time.Now())
	asOffered(w)
	a, b := visit(t, w)
	b.Open(ui.ConfirmPath(id(109)))
	b.Eval(`document.querySelector("textarea").focus()`)
	b.Type("the clean-up")
	b.Press(browser.TabKey)
	b.Focused("Allow this call once")
	b.Press(browser.TabKey)
	b.Focused("Deny")
	b.Press(browser.TabKey)
	if got := b.Value("1 hour"); got != "true" { // the shortest time, until somebody chooses more
		t.Errorf("1 hour is chosen: %s", got)
	}
	b.Press(browser.Down)
	if got := b.Value("1 day"); got != "true" {
		t.Errorf("1 day is chosen: %s", got)
	}
	b.Press(browser.TabKey)
	b.Focused("Allow, and stop asking")
	b.Press(browser.Enter)
	b.See("This call was allowed. The app can make it now.", "You are not asked about this tool any more", "the clean-up")
	b.Follow("See the list, or take it back")
	b.At(ui.StandingPath)
	b.See("files_delete", "Never")
	b.Eval(`document.querySelector("tbody tr button").focus()`)
	b.Focused("Ask me again")
	b.Press(browser.Enter)
	b.See("you are asked again from the next one on.")
	b.Miss("files_delete")
	if got, want := a.changed(), []string{fmt.Sprintf("decide %s true %q and then for 24h0m0s", id(109), "the clean-up"), "ask again " + made.String()}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// The button that allows more is guarded against clicks for another page like the others.
func TestScreensStopAskingTakesNoClickForAnotherPage(t *testing.T) {
	t.Parallel()
	w := newWorld(time.Now())
	asOffered(w)
	a, b := visit(t, w)
	b.Lure(ui.ConfirmPath(id(109)), "Allow, and stop asking")
	b.See("This call waits for your decision.", "Another website has sent you here")
	b.Miss("Allow, and stop asking", "Stop asking for this tool")
	if got := a.changed(); len(got) > 0 {
		t.Fatalf("a click that was meant for another page has decided: %q", got)
	}
}

func TestScreensReplaceAKey(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	b.Open("/system/keys")
	b.In("section:has(form[action$='/oauth_hmac/rotate'])").Click("Replace at once")
	b.See("Type replace to confirm")
	b.Eval(`scrollTo(0, 0)`)
	b.Screens("ops-key-dialog")
	b.Expect(400)
	b.In("dialog[open]").Eval(`document.querySelector("dialog[open] form").noValidate = true`)
	b.In("dialog[open]").Follow("Replace at once")
	b.See("Type replace to confirm")
	b.Screens("ops-key-faults")
	b.Fill("Type replace to confirm", "replace")
	b.Follow("Replace at once")
	b.See("The key was replaced.")
	if got := a.changed(); !slices.Equal(got, []string{"rotate oauth_hmac true"}) {
		t.Errorf("%q", got)
	}
}

func TestScreensSettingsAreFound(t *testing.T) {
	t.Parallel()
	w := newWorld(time.Now())
	all := fmt.Sprintf(" of %d settings", len(w.settings))
	_, b := visit(t, w)
	b.Open("/system/settings")
	b.See("http.listen", "database.max_conns")
	b.Fill("Search settings", "connection pool")
	b.Miss("http.listen")
	b.See("database.max_conns", all)
	b.Fill("Search settings", "")
	b.Click("Only what was changed")
	b.See("7" + all)
	b.Reload()
	b.See("7" + all)
}

// The same without scripts.
func TestScreensWithoutScripts(t *testing.T) {
	t.Parallel()
	a, b := visit(t, newWorld(time.Now()))
	b.Scripts(false)
	b.Open("/audit")
	b.Fill("Outcome", "Failed")
	b.Follow("Apply")
	b.In("#events").See("api_tickets_list", "It took too long.")
	b.In("#events").Miss("files_delete")
	b.Open("/audit/live")
	b.See("Look again")
	b.Miss("Pause")
	b.Screens("ops-live-plain")

	b.Open("/new/account-token")
	b.Fill("Name", "Plain")
	b.Fill("Acts as", "Helper (helper): 9 tools")
	b.Click("Read files in workspaces")
	b.Click("Until a date")
	b.Fill("It ends on", time.Now().UTC().AddDate(0, 0, 3).Format("2006-01-02T15:04"))
	b.Follow("Create token")
	b.See("Your new API token")
	if got := b.Value("API token “Plain”"); got != tokenText {
		t.Errorf("the token on the page is %q", got)
	}
	if left := time.Until(a.made.Expires); left < 71*time.Hour || left > 73*time.Hour {
		t.Errorf("the token ends in %s", left)
	}
	b.Screens("ops-token-created-plain")
	b.Open("/new/account-token")
	b.Fill("Name", "Idle")
	b.Fill("Acts as", "Night build (night-build): can do nothing for you at the moment")
	b.Follow("Create token")
	b.See("This token can do nothing at the moment")
	b.Screens("ops-token-created-idle")

	b.Open(ui.ConfirmPath(id(109)))
	b.Decide("Allow this call once")
	b.See("This call was allowed.")
	if got := a.changed(); len(got) != 1 {
		t.Errorf("%q", got)
	}
	a.set(func() { asOffered(a.world); a.waiting[0].Status = approvals.Pending })
	b.Open(ui.ConfirmPath(id(109)))
	b.Click("7 days")
	b.Follow("Allow, and stop asking")
	b.See("Press the button once more")
	b.Screens("ops-confirm-offer-plain")
	b.Follow("Allow, and stop asking")
	b.See("You are not asked about this tool any more")
	if got := a.changed(); len(got) != 2 || !strings.HasSuffix(got[1], " and then for 168h0m0s") {
		t.Errorf("%q", got)
	}
	b.Open(ui.StandingPath)
	b.In("tbody tr").Follow("Ask me again")
	b.See("you are asked again from the next one on.")

	answers, _ := slow(a.world)
	b.Open("/system/audit")
	b.Follow("Check this day")
	b.See("is running", "Look again")
	answers <- verification{Verification: &admin.Verification{Day: time.Now(), Events: 3, FinishedAt: time.Now()}}
	for range 20 { // the goroutine writes the result down after it was taken
		if time.Sleep(50 * time.Millisecond); !browser.Get[bool](b, `document.body.innerText.includes("is running")`) {
			break
		}
		b.Follow("Look again")
	}
	b.See("is as it was written")
}
