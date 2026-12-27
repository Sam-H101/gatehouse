package connectors_test

import (
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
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

// The whole way for an MCP server that is only a command: the bridge, the connector, its tools, and what the server changes later.
func TestScreensFromACommandToATool(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	tab := open(t, a)
	tab.Follow("Connectors")
	tab.Follow("New connector")
	tab.Follow("An MCP server")
	tab.Follow("Make a bridge")
	tab.Fill("Short name", "inventory")
	tab.Fill("Image of the server", "registry.example.com/inventory-mcp:2.3.1")
	tab.Fill("Command", "/usr/local/bin/inventory-mcp\n--store\n/data/store 1")
	tab.Fill("Variables", "LANG=C")
	tab.Fill("Names of secret variables", "INVENTORY_TOKEN="+planted)
	tab.Expect(400)
	tab.Follow("Make the files")
	tab.See("Check what you entered", "Line 1 is not the name of a variable.")
	nothing(t, tab)
	tab.Screens("connectors-bridge-faults")
	if got := tab.Value("Names of secret variables"); got != "INVENTORY_TOKEN" {
		t.Errorf("the field has %q", got)
	}
	tab.Follow("Make the files")
	tab.See("The files for inventory are ready", "nothing was stored", "openssl rand -hex 32", "--secret-env", "INVENTORY_TOKEN=/run/secrets/INVENTORY_TOKEN")
	tab.Focused("The files for inventory are ready")
	tab.Screens("connectors-bridge-made")
	tab.Walk()

	tab.Follow("New connector for Compose")
	tab.See("A link has filled in this form")
	if name, slug, address := tab.Value("Name"), tab.Value("Short name"), tab.Value("Address of the MCP server"); name != "inventory" || slug != "inventory" || address != "http://bridge-inventory:8080/mcp" {
		t.Errorf("the form has %q, %q and %q", name, slug, address)
	}
	tab.Fill("Name", "Inventory")
	tab.Fill("Project", "supp")
	tab.In("[role=listbox]").Click("Customer support")
	tab.Follow("Create connector")
	tab.At("/connectors/inventory/sign-in")
	tab.See("Now say how Gatehouse signs in at the MCP server.")
	if e := a.lastEdit(t); e.Kind != "mcp" || e.BaseURL != "http://bridge-inventory:8080/mcp" {
		t.Errorf("%+v", e)
	}
	tab.Fill("Token or key", planted)
	tab.Follow("Save")
	a.probe.Server, a.probe.Protocol = "Inventory 2.3.1", "2025-11-25"
	tab.Follow("Test the connection")
	tab.See("The MCP server answered", "It calls itself Inventory 2.3.1.", "2025-11-25")
	tab.Screens("connectors-server-tested")
	tab.Follow("Go on to the tools")

	tab.Follow("Read its tools")
	tab.At("/new/import/inventory")
	tab.Follow("Read its tools")
	tab.See("The tools of the server were read. Nothing has changed yet", "The server offers 5 tools.", "Nothing is chosen.")
	tab.Follow("Choose all that only read")
	tab.See("2 tools are chosen.")
	tab.Click("set_count set-count")
	tab.See("3 tools are chosen.") // which nobody has asked the server for
	tab.Click("set_count set-count")
	tab.See("2 tools are chosen.")
	tab.Click("set_count set-count")
	tab.Follow("Take the chosen ones")
	tab.At("/connectors/inventory")
	tab.See("3 tools were taken. They are off")
	tab.Follow("set_count")
	tab.See("Name at the server")
	tab.Follow("Edit")
	tab.Click("It can delete or overwrite something")
	tab.Follow("Save")
	tab.See("The tool was changed.", "Can delete or overwrite")
	tab.Click("Switch on")
	tab.In("dialog[open]").See("This tool: can delete or overwrite.")
	tab.In("dialog[open]").Decide("Switch on")
	tab.See("The tool is on now, and apps know it as api_inventory_set_count.")

	// Later the server has other tools.
	a.mu.Lock()
	a.offer.Gone, a.offer.Operations = []string{"set_count"}, a.offer.Operations[:2]
	a.offer.Operations[1].Exists, a.offer.Operations[1].Changes = true, []admin.OperationChange{{What: admin.ChangedArgument, Name: "store", After: `{"type":"string"}`}}
	a.mu.Unlock()
	tab.Open("/connectors/inventory")
	tab.Follow("Read its tools again")
	tab.Follow("Read its tools")
	tab.See("1 tool is no longer offered by the server", "Different now")
	tab.Click("1 difference")
	tab.See("The argument store is new")
	if made, want := a.made(), []string{
		"CreateConnector inventory", "UpdateConnector inventory", "TestConnector inventory", "ReadTools inventory", "ChooseOperations inventory list-items, get-item, set-count",
		"UpdateOperation inventory set_count", "SwitchOperations inventory [set_count] true", "ReadTools inventory",
	}; !slices.Equal(made, want) {
		t.Errorf("made %q\nwant %q", made, want)
	}
}

// The same without a script. What a script adds is a list for the project and dialogs for the questions.
func TestScreensOfAServerWithoutScripts(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	tab := open(t, a)
	tab.Scripts(false)
	tab.Open("/new/connector")
	tab.Follow("An MCP server")
	tab.Follow("Make a bridge")
	tab.Fill("Short name", "inventory")
	tab.Fill("Image of the server", "inventory-mcp:2.3.1")
	tab.Fill("Command", "/inventory-mcp")
	tab.Follow("Make the files")
	tab.See("The files for inventory are ready")
	tab.Screens("connectors-bridge-made-no-scripts")
	tab.Follow("New connector for Kubernetes")
	tab.Fill("Project", "support")
	tab.Follow("Create connector")
	tab.At("/connectors/inventory/sign-in")
	tab.Open("/connectors/inventory")
	tab.Follow("Read its tools")
	tab.Follow("Read its tools")
	tab.Click("list_items list-items")
	tab.Follow("Take the chosen ones")
	tab.See("1 tool was taken.")
	tab.Follow("list_items")
	tab.Click("Switch on")
	tab.In("dialog[open]").Follow("Switch on")
	tab.See("The tool is on now")
	if made, want := a.made(), []string{
		"CreateConnector inventory", "ReadTools inventory", "ChooseOperations inventory list-items", "SwitchOperations inventory [list_items] true",
	}; !slices.Equal(made, want) {
		t.Errorf("made %q\nwant %q", made, want)
	}
}

// What does not want to fit is no wider than the page.
func TestScreensOfALongBridge(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	tab := open(t, a)
	tab.Open("/new/bridge")
	tab.Fill("Short name", strings.Repeat("a", 24))
	tab.Fill("Image of the server", "registry.example.com/"+strings.Repeat("very-long-name", 20)+":1")
	tab.Fill("Command", strings.Repeat("/path-without-end", 20)+"\nevil <b>name</b>")
	tab.Fill("Variables", strings.Repeat("A", 100)+"="+strings.Repeat("Donaudampfschiffahrtsgesellschaft", 20))
	tab.Fill("Names of secret variables", strings.Repeat("B", 100))
	tab.Follow("Make the files")
	tab.See("are ready", "evil <b>name</b>")
	tab.Screens("connectors-bridge-hostile")
}
