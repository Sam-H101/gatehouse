package connectors_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/connectors"
)

func TestNewWantsItsParts(t *testing.T) {
	a := newApp(t)
	whole := connectors.Options{UI: a.ui, Connectors: a.store, Projects: a.store}
	for name, drop := range map[string]func(*connectors.Options){
		"UI":         func(o *connectors.Options) { o.UI = nil },
		"Connectors": func(o *connectors.Options) { o.Connectors = nil },
		"Projects":   func(o *connectors.Options) { o.Projects = nil },
	} {
		o := whole
		drop(&o)
		if _, err := connectors.New(o); err == nil {
			t.Errorf("without %s there is no error", name)
		}
	}
}

type noProjects struct{}

func (noProjects) ConnectorProjects(context.Context, *core.Principal) ([]admin.Ref, error) {
	return nil, nil
}

// A connector belongs to a project. In a new installation there is none, and the form says where they come from.
func TestWithoutAProject(t *testing.T) {
	for name, a := range map[string]*app{"none": newApp(t, func(o *connectors.Options) { o.Projects = noProjects{} }), "some": newApp(t)} {
		page := a.visitor(t).get(ui.NewPath("connector"))
		if got := strings.Contains(page.body, "There is no project yet") && strings.Contains(page.body, `<a href="/new/project">New project</a>`); page.status != http.StatusOK || got != (name == "none") {
			t.Errorf("%s projects: %d, it says so: %v", name, page.status, got)
		}
	}
}

// addresses are all that the screens register, with something behind each name in them.
func addresses(a *app) (methods map[string][]string) {
	fill(a)
	m := a.document("tickets", tickets())
	join(a)
	methods = map[string][]string{}
	a.screens.Routes(func(pattern string, _ http.Handler) {
		method, path, _ := strings.Cut(pattern, " ")
		path = strings.NewReplacer("{slug}", slugFor(path, "tickets"), "{operation}", "create_ticket", "{id}", m.ID.String()).Replace(path)
		methods[path] = append(methods[path], method)
	})
	return methods
}

// slugFor is the connector for which an address has a page: signing out needs one where somebody is signed in.
func slugFor(path, other string) string {
	if strings.HasSuffix(path, "/sign-out") {
		return "songs"
	}
	return other
}

// Every address wants a session, and every form the token of our own forms. An address that takes a form has a page as well.
func TestAddresses(t *testing.T) {
	a := newApp(t)
	all := addresses(a)
	if len(all) < 20 {
		t.Fatalf("only %d addresses", len(all))
	}
	stranger := &visitor{t, a, ""}
	v := a.visitor(t)
	for path, methods := range all {
		if !slices.Contains(methods, "GET") {
			t.Errorf("%s has no page", path)
		} else if got := v.get(path); got.status != http.StatusOK {
			t.Errorf("GET %s answers %d\n%s", path, got.status, main(got.body))
		}
		if got := stranger.get(path); got.status != http.StatusUnauthorized {
			t.Errorf("GET %s without a session: %d", path, got.status)
		}
		if !slices.Contains(methods, "POST") {
			continue
		}
		if got := v.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader("name=x")); got.status != http.StatusForbidden {
			t.Errorf("POST %s without a token: %d", path, got.status)
		}
		if got := v.upload(path, "document", "openapi: 3.1.0"); got.status != http.StatusForbidden {
			t.Errorf("a file for %s without a token: %d", path, got.status)
		}
		if got := v.upload(path, "_token", httpx.FormToken("another session"), "document", "openapi: 3.1.0"); got.status != http.StatusForbidden {
			t.Errorf("a file for %s with the token of somebody else: %d", path, got.status)
		}
	}
	if made := a.made(); made != nil {
		t.Errorf("something was done: %v", made)
	}
}

// Whoever only uses the tools sees the connector and no settings. Whoever may only read sees everything and gets no buttons.
func TestWhatOthersSee(t *testing.T) {
	a := newApp(t)
	all := addresses(a)
	a.may = []string{string(core.AdminRead)}
	v := a.visitor(t)
	v.get("/connectors").has(t, "Ticket system").hasNot(t, "New connector")
	v.get("/connectors/tickets").has(t, "https://tickets.example.com/api", "create_ticket", "Ticket API").hasNot(t, "Delete connector", "Import a document", "Change the sign-in", "Switch some on", ">Forget<")
	v.get("/connectors/tickets/operations/get_ticket").has(t, "GET /tickets/{ticketId}").hasNot(t, "Delete operation", ">Edit<")
	for path := range all {
		got := v.get(path)
		switch {
		case strings.Contains(path, "/imports/") && !strings.HasSuffix(path, "/delete"):
			got.has(t, "create_ticket", "Adds or changes").hasNot(t, "<input type=\"checkbox\"", "Take the chosen ones")
		case path == "/connectors", path == "/connectors/tickets", path == "/connectors/tickets/operations/create_ticket", strings.HasPrefix(path, "/pick/"):
		case got.status != http.StatusForbidden:
			t.Errorf("%s answers %d to somebody who may only read", path, got.status)
		}
	}

	a.may, a.plain = nil, true
	v = a.visitor(t)
	v.get("/connectors/tickets").has(t, "get_ticket").hasNot(t, "tickets.example.com", "192.0.2.10", "create_ticket", "Authorization", "Import a document", "Imported documents", "/tickets/{ticketId}")
	v.get("/connectors/tickets/operations/get_ticket").has(t, "Reads one ticket", "The number of the ticket.").hasNot(t, "GET /tickets", "Goes to", "Path, as")
	for _, path := range []string{"/connectors/tickets/edit", "/connectors/tickets/sign-in", "/connectors/tickets/test", "/connectors/tickets/operations/get_ticket/edit"} {
		if got := v.post(path, "name", "x"); got.status != http.StatusForbidden {
			t.Errorf("a form for %s from somebody who sees no settings: %d", path, got.status)
		}
	}
	if made := a.made(); made != nil {
		t.Errorf("something was done: %v", made)
	}
}

func TestLists(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	v.get("/connectors").has(t, "No connectors yet", "New connector").hasNot(t, "Search connectors")
	v.get("/connectors?q=x").has(t, "No connector fits")
	for i := range 60 {
		a.add(admin.Connector{Slug: fmt.Sprintf("api%02d", i), Name: fmt.Sprintf("System %02d", i), BaseURL: "https://api.example.com", Active: i%2 == 0})
	}
	got := v.get("/connectors").has(t, "System 49", "after=50", "Switched off", "Switched on")
	got.hasNot(t, "System 50")
	v.get("/connectors?after=50").has(t, "System 59", "First page").hasNot(t, "System 49")
	v.get("/connectors?q=api07").has(t, "System 07").hasNot(t, "System 08")
	v.get("/connectors/api00").has(t, "No operations yet", "Import a document", "Set up the sign-in", "Public addresses only")
	if got := v.get("/connectors/none"); got.status != http.StatusNotFound {
		t.Errorf("a connector that is not there: %d", got.status)
	}
	if got := v.get("/connectors/api00/imports/x"); got.status != http.StatusNotFound {
		t.Errorf("an import without an id: %d", got.status)
	}
	if got := v.get("/connectors/api00/imports/" + uuid.New().String()); got.status != http.StatusNotFound {
		t.Errorf("an import that is not there: %d", got.status)
	}
}

func TestHealthIsSaid(t *testing.T) {
	a := newApp(t)
	c := fill(a)
	v := a.visitor(t)
	for state, want := range map[string][]string{
		admin.HealthWorking: {"Works"}, admin.HealthFailing: {"The last 5 calls failed", "After a few more"},
		admin.HealthPaused: {"Calls are paused", "5 calls failed in a row"}, admin.HealthTrying: {"One call finds out whether it is back"},
	} {
		c.Health = &admin.ConnectorHealth{State: state, Failures: 5}
		v.get("/connectors/tickets").has(t, want...)
	}
	c.Health = nil
	v.get("/connectors/tickets").has(t, "No calls yet")
	c.Active = false
	v.get("/connectors/tickets").has(t, "This connector is switched off", "Switch on")
}

func TestQuestions(t *testing.T) {
	a := newApp(t)
	fill(a)
	m := a.document("tickets", tickets())
	v := a.visitor(t)
	const at = "/connectors/tickets"
	for _, tt := range []struct {
		path, asks string
		form       []string
		to, says   string
		did        string
	}{
		{at + "/disable", "Switch off Ticket system?", nil, at, "The connector is switched off. Its tools are gone.", "SwitchConnector tickets false"},
		{at + "/enable", "Switch on Ticket system?", nil, at, "The connector is switched on.", "SwitchConnector tickets true"},
		{at + "/operations/create_ticket/enable", "This operation: adds or changes.", nil, at + "/operations/create_ticket", "The operation is the tool api_tickets_create_ticket now.", "SwitchOperations tickets [create_ticket] true"},
		{at + "/operations/create_ticket/disable", "The tool is gone at once", nil, at + "/operations/create_ticket", "The operation is switched off.", "SwitchOperations tickets [create_ticket] false"},
		{at + "/operations/search/delete", "nothing brings it back", nil, at, "The operation search was deleted.", "DeleteOperation tickets search"},
		{at + "/operations/get_ticket/delete", "It can be chosen again", nil, at, "The operation get_ticket was deleted.", "DeleteOperation tickets get_ticket"},
		{ui.ImportPath("tickets", m.ID) + "/delete", "Forget Ticket API?", nil, at, "The document was forgotten.", "DropImport tickets"},
		{at + "/delete", "Delete Ticket system?", []string{"typed", "tickets"}, "/connectors", "The connector Ticket system was deleted.", "DeleteConnector tickets"},
	} {
		v.get(tt.path).has(t, tt.asks)
		if got := v.post(tt.path, append([]string{"_again", "1"}, tt.form...)...); got.status != http.StatusOK || a.made() != nil {
			t.Errorf("%s: a click that was meant for another page did something: %d", tt.path, got.status)
		}
		if tt.form != nil {
			if got := v.post(tt.path, "typed", "ticket"); got.status != http.StatusBadRequest || a.made() != nil {
				t.Errorf("%s with the wrong name: %d", tt.path, got.status)
			}
		}
		v.post(tt.path, tt.form...).leads(t, tt.to, tt.says)
		if made := a.made(); !slices.Equal(made, []string{tt.did}) {
			t.Errorf("%s did %q, want %q", tt.path, made, tt.did)
		}
	}
}

// What strangers write is shown as text, with everything that hides.
func TestHostileTexts(t *testing.T) {
	a := newApp(t)
	c := fill(a)
	const bad = `<script>x</script>"onclick=y '` + "\u202eevil"
	c.Name, c.Description = bad, bad
	a.operate("tickets", admin.Operation{Slug: "odd", Title: bad, Description: bad, Path: "/" + bad, KeepFields: []string{"/" + bad}, Method: "GET"})
	m := tickets()
	m.Title, m.Servers = bad, []string{bad}
	m.Operations = append(m.Operations, admin.ImportOperation{
		Key: bad, Slug: "bad", Title: bad, Description: bad, Path: "/" + bad, Method: "GET", Exists: true, Changes: []admin.OperationChange{{What: admin.ChangedArgument, Name: bad, Before: bad, After: bad}},
	})
	m.Skipped = append(m.Skipped, admin.SkippedOperation{Method: bad, Path: bad, Reason: bad})
	id := a.document("tickets", m).ID
	v := a.visitor(t)
	for _, path := range []string{"/connectors", "/connectors/tickets", "/connectors/tickets/operations/odd", ui.ImportPath("tickets", id), "/connectors/tickets/test", "/connectors/tickets/switch?to=on"} {
		got := v.get(path)
		if got.status != http.StatusOK {
			t.Errorf("%s: %d", path, got.status)
		}
		got.has(t, `\u202e`).hasNot(t, "<script>x", "\u202e")
	}
	if made := a.made(); made != nil {
		t.Errorf("something was done: %v", made)
	}
}
