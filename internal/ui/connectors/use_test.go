package connectors_test

import (
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

// These go through the forms as an administrator does, in the browser. What each handler does with a form is tested without one.

func TestScreensFromNothingToATool(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	tab := open(t, a)
	tab.Follow("Connectors")
	tab.Follow("New connector")
	tab.Fill("Name", "Ticket system")
	tab.Fill("Short name", "tickets")
	tab.Fill("Project", "supp")
	tab.In("[role=listbox]").Click("Customer support")
	tab.Fill("Address of the API", "https://tickets.example.com/api")
	tab.Follow("Create connector")
	tab.At("/connectors/tickets/sign-in")
	tab.See("Now say how Gatehouse signs in at the API.")

	// The credential goes to the server and is kept nowhere in the browser.
	tab.Fill("Token or key", planted)
	tab.Follow("Save")
	tab.At("/connectors/tickets/test")
	if e := a.lastEdit(t); e.Credential == nil || e.Credential.Reveal() != planted || e.Auth.Prefix != "Bearer " {
		t.Errorf("%+v", e)
	}
	nothing(t, tab)
	tab.Follow("Test the connection")
	tab.See("The API answered", "38 ms")
	tab.Screens("connectors-tested")
	tab.Follow("Go on to the operations")

	tab.Follow("Import a document")
	tab.Eval(`{ const d = new DataTransfer(); d.items.add(new File(["openapi: 3.1.0\n"], "openapi.yaml")); document.querySelector("input[type=file]").files = d.files }`)
	tab.Follow("Read the document")
	tab.See("The document was read. Nothing is a tool yet", "Nothing is chosen.")
	if len(a.documents) != 1 || a.documents[0] != "openapi: 3.1.0\n" {
		t.Errorf("the service got %q", a.documents)
	}

	tab.Follow("Choose all that only read")
	tab.See("3 operations are chosen.")
	tab.Click("create_ticket POST /tickets")
	tab.Fill("Search", "customer")
	tab.In("form.draft > .buttons").Follow("Search")
	tab.See("4 operations are chosen, 1 of them changes something. 2 of them are not in this list.")
	tab.Screens("connectors-import-chosen")
	tab.Walk()
	tab.Click("get_customer GET /customers/{id}")
	tab.Follow("Take the chosen ones")
	tab.At("/connectors/tickets")
	tab.See("3 operations were taken. They are off")
	tab.Follow("Switch some on")
	tab.Follow("Choose all that only read")
	tab.Follow("Switch on")
	tab.See("2 operations are tools now.")
	made := a.made()
	if want := []string{
		"CreateConnector tickets", "UpdateConnector tickets", "TestConnector tickets", "ImportDocument tickets",
		"ChooseOperations tickets GET /tickets, GET /tickets/{id}, POST /tickets", "SwitchOperations tickets [list_tickets get_ticket] true",
	}; !slices.Equal(made, want) {
		t.Errorf("made %q\nwant %q", made, want)
	}
}

// nothing looks for the credential in what the browser keeps.
func nothing(t *testing.T, tab *browser.Tab) {
	t.Helper()
	if browser.Get[bool](tab, `JSON.stringify([{...sessionStorage}, {...localStorage}, document.documentElement.outerHTML]).includes("`+planted+`")`) {
		t.Error("the browser has the credential")
	}
}

// A sign-in in between keeps what was entered, and neither a password nor a private key.
func TestScreensCredentialIsNotKept(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"basic", "certificate"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			a := newApp(t)
			fill(a)
			a.fail["UpdateConnector"] = core.Errorf(core.NeedsSignIn, "sign in again before you do this")
			tab := open(t, a)
			tab.Open("/connectors/tickets/sign-in?kind=" + kind)
			label := "Certificate and private key"
			if kind == "basic" {
				label = "Password"
				tab.Fill("User name", "gatehouse")
			}
			tab.Fill(label, planted)
			tab.Expect(403)
			tab.Follow("Save")
			tab.See("Sign in again")
			nothing(t, tab)
			tab.Open("/connectors/tickets/sign-in?kind=" + kind)
			if got := tab.Value(label); got != "" {
				t.Errorf("the page has %q", got)
			}
			if kind == "basic" && tab.Value("User name") != "gatehouse" {
				t.Error("the user name is lost")
			}
			nothing(t, tab)
		})
	}
}

func TestScreensQuestions(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	fill(a)
	a.document("tickets", tickets())
	tab := open(t, a)
	tab.Open("/connectors/tickets")
	tab.Click("Delete connector")
	tab.See("Delete Ticket system?", "Its 2 tools are gone at once, for everybody.")
	tab.Screens("connectors-delete")
	tab.Press(browser.Escape)
	tab.Click("Switch off")
	tab.In("dialog[open]").Decide("Switch off")
	tab.See("This connector is switched off")
	tab.Open("/connectors/tickets")
	tab.Fill("Search operations", "delete")
	tab.In("#operations").See("delete_ticket")
	tab.In("#operations").Miss("get_ticket")
	if made := a.made(); !slices.Equal(made, []string{"SwitchConnector tickets false"}) {
		t.Errorf("%q", made)
	}
}

// Everything works without a script, and slower.
func TestScreensWithoutScripts(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	fill(a)
	m := a.document("tickets", again())
	tab := open(t, a)
	tab.Scripts(false)
	tab.Open(ui.ImportPath("tickets", m.ID))
	tab.Follow("Choose all that only read")
	tab.See("3 operations are chosen.")
	tab.Follow("Take the chosen ones")
	tab.See("Ticket system")
	if made := a.made(); len(made) != 1 || !strings.HasPrefix(made[0], "ChooseOperations tickets") {
		t.Errorf("%q", made)
	}
	tab.Open("/connectors/tickets/edit")
	tab.See("Certificates of the API")
}

// The form of an operation says what is wrong at the field.
func TestScreensFaults(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	fill(a)
	a.fail["CreateOperation"] = &core.Error{Kind: core.Invalid, Field: "path", Message: "has no name in the braces"}
	tab := open(t, a)
	tab.Open("/new/operation/tickets")
	tab.Fill("Short name", "read")
	tab.Fill("Description", "Reads.")
	tab.Fill("Path", "/x/{}")
	tab.Expect(400)
	tab.Follow("Add operation")
	tab.See("Check what you entered", "The path has no name in the braces.")
	tab.Screens("connectors-operation-faults")
	tab.Walk()
	if got := tab.Value("Path"); got != "/x/{}" {
		t.Errorf("the path is %q now", got)
	}
	if e := a.lastChange(t); e.Method != "GET" || e.Mutates || e.AuditArgs != "redacted" {
		t.Errorf("%+v", e)
	}
}
