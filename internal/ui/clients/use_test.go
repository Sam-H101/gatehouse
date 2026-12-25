package clients_test

import (
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/clients"
	"example.com/gatehouse/test/browser"
)

// These go through the forms as an administrator does, in the browser. What each handler does with a form is tested without one.

func TestScreensAddAService(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	tab := open(t, a)
	tab.Open("/clients")
	tab.Follow("Add client")
	tab.Follow("Works without a person")

	// Everything that is missing is said at once, and the browser does not stop the form before that.
	tab.Eval(`document.querySelector("form.form").noValidate = true`)
	tab.Click("With a key pair of its own")
	tab.See("Public keys")
	tab.Expect(400)
	tab.Follow("Add client")
	tab.See("Check what you entered", "Name: this is needed.", "Acts as the agent: this is needed.", "Enter the public keys, or the address where they are.")
	tab.Focused("div")
	tab.Screens("clients-faults")
	tab.Walk()

	tab.Fill("Name", "Nightly export")
	tab.Fill("Acts as the agent", "night")
	tab.In("[role=listbox]").Click("Nightly report")
	tab.Click("With a secret")
	tab.In("form.form").Miss("Public keys")
	tab.Follow("Add client")
	secret := "ghs_" + strings.Repeat("Zm9v", 11)
	tab.See("The client was added", "Enter these values in Nightly export.", "client-0123456789abcdefghijklmnop", endpoint)
	if got := tab.Value("Client secret"); got != secret {
		t.Errorf("the secret is %q", got)
	}
	tab.Screens("clients-secret")
	tab.Walk()

	// A reload must not make a second client, and going back must not show the secret again.
	if n := len(a.clients); n != 1 {
		t.Fatalf("%d clients", n)
	}
	c := a.clients[0]
	tab.Open(ui.ClientPath(c.ID))
	tab.See("Nightly export")
	if browser.Get[bool](tab, `document.documentElement.outerHTML.includes("ghs_")`) {
		t.Error("the page has the secret")
	}
	if _, edits := a.made(); len(edits) != 1 || edits[0].Agent != nightly.ID || edits[0].AuthMethod != "client_secret_basic" || edits[0].JWKS != nil {
		t.Errorf("%+v", edits)
	}
}

func TestScreensEditWithLosses(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	c := fill(t, a)["Team portal"]
	tab := open(t, a)
	tab.Open(ui.ClientPath(c.ID))
	tab.Follow("Edit")
	tab.Click("Run stored tools")
	tab.Click("It may stay connected")
	tab.Follow("Save")
	tab.See("Saving this ends 1 sign-in", "It may no longer ask for this: Run stored tools.", "It cannot stay connected any more.", "Nothing has been changed yet.")
	tab.Screens("clients-losses")
	tab.Walk()
	if calls, _ := a.made(); len(calls) > 0 {
		t.Fatalf("%v before the person has accepted it", calls)
	}
	tab.Follow("Save and end 1 sign-in")
	tab.At(ui.ClientPath(c.ID))
	tab.See("The client Team portal was changed.")
	if slices.Contains(c.Scopes, core.ScopeCodeRun) || slices.Contains(c.GrantTypes, "refresh_token") {
		t.Errorf("%+v", c)
	}
}

func TestScreensQuestions(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	c := fill(t, a)
	fillRequests(t, a)
	tab := open(t, a)
	tab.Open(ui.ClientPath(c["Team portal"].ID))
	tab.Click("Delete client")
	tab.See("Delete Team portal?", "Its 1 sign-in ends at once.", "Its ID never comes back: a new client gets another one.")
	tab.Screens("clients-delete")
	tab.Press(browser.Escape)
	tab.Miss("Delete Team portal?")
	tab.Click("Make a new secret")
	tab.See("The old secret stops working at once.")
	tab.In("dialog[open]").Follow("Make a new secret")
	tab.See("The new secret")
	if got := tab.Value("Client secret"); got != "ghs_"+strings.Repeat("YmFy", 11) {
		t.Errorf("the secret is %q", got)
	}

	tab.Open("/clients/requests")
	tab.In("tbody tr:nth-child(4)").Click("Dismiss")
	tab.See("Take “some-id-from-elsewhere” off the list?")
	tab.In("dialog[open]").Follow("Dismiss")
	tab.See("The request was dismissed.")
	tab.Miss("some-id-from-elsewhere")
}

// The same without scripts: every question is a page of its own, and an agent is found by what is typed.
func TestScreensWithoutScripts(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	c := fill(t, a)
	fillRequests(t, a)
	tab := open(t, a)
	tab.Scripts(false)
	tab.Open("/clients/requests")
	tab.In("tbody tr:nth-child(1)").Follow("Review")
	tab.Expect(400)
	tab.Fill("Acts as the agent", "helper")
	tab.Follow("Approve client")
	tab.See("More than one fits. Choose one of them.")
	tab.Screens("clients-choose")
	tab.Fill("Acts as the agent", "Team helper")
	tab.Click("Team helper")
	tab.Follow("Approve client")
	tab.See("The client editor.example.net can connect now.")

	tab.Open("/new/client/registered")
	tab.Miss("Public keys")
	tab.Click("With a key pair of its own")
	tab.See("Public keys")
	tab.Open(ui.ClientPath(c["Desk Assistant"].ID) + "/block")
	tab.See("Block Desk Assistant?")
	tab.Decide("Block client")
	tab.See("The client Desk Assistant is blocked.")
}

func TestScreensOnAPhone(t *testing.T) {
	t.Parallel()
	a := newApp(t, func(o *clients.Options) { o.BuiltIn = false })
	c := fill(t, a)
	tab := open(t, a)
	tab.Show(browser.Phone, false)
	tab.Open("/new/client/other-server")
	tab.See("Signs in elsewhere")
	if hidden := browser.Get[float64](tab, `(() => { const s = document.querySelector(".tabs"), t = s.querySelector("[aria-current]"); return t.getBoundingClientRect().right - s.getBoundingClientRect().right; })()`); hidden > 1 {
		t.Errorf("%g pixels of the current tab are out of view", hidden)
	}
	tab.Open("/new/client")
	tab.See("oauth.enabled")
	tab.Screens("clients-switched-off")
	tab.Open(ui.ClientPath(c["Team portal"].ID))
	tab.Screens("clients-one-switched-off")
}

func TestScreensSearch(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	fill(t, a)
	for i := range 60 {
		a.add(admin.Client{Name: "Program " + string(rune('A'+i%26)), ClientID: "https://p.example/" + strings.Repeat("x", i+1), Kind: "metadata", Approved: true})
	}
	tab := open(t, a)
	tab.Open("/clients")
	tab.Fill("Search clients", "portal")
	tab.Miss("Desk Assistant")
	tab.See("Team portal")
	tab.At("/clients?q=portal")
	tab.Fill("Search clients", "no such thing")
	tab.See("No client fits")
	tab.Screens("clients-not-found")
}
