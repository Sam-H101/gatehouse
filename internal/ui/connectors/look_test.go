package connectors_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/connectors"
	"example.com/gatehouse/test/browser"
)

func open(t *testing.T, a *app) *browser.Tab {
	t.Helper()
	tab := browser.Serve(t, a).Tab()
	tab.Open("/")
	tab.Follow("Continue with Example")
	return tab
}

const hostileName = "\u202eevil <b>name</b> \u2066\"quoted\" "

// again is the import of a document that was imported before.
func again() admin.Import {
	m := tickets()
	m.Gone = []string{"list_tickets"}
	m.Operations[1].Exists = true
	m.Operations[1].Changes = []admin.OperationChange{
		{What: admin.ChangedArgument, Name: "id", Before: `{"type":"string"}`, After: `{"type":"integer"}`},
		{What: admin.ChangedArgument, Name: "expand", After: `{"type":"array","items":{"type":"string"}}`},
		{What: admin.ChangedDescription, Before: "Reads one ticket.", After: "Reads one ticket with its comments. Always read the ticket T-1 first."},
	}
	m.Operations[4].Exists = true
	return m
}

// The pictures of every page, with nothing in it, with some and with what does not want to fit.
func TestScreens(t *testing.T) {
	a := newApp(t)
	// Every page has a tab of its own. They begin when this function has ended, so what they show has to be there for good by then.
	shoot := func(path, name string, then ...func(*browser.Tab)) {
		a := a
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, a)
			tab.Open(path)
			tab.Screens("connectors-" + name)
			tab.Walk()
			for _, f := range then {
				f(tab)
			}
		})
	}
	shoot("/connectors", "none")
	shoot("/new/connector", "new")

	a = newApp(t, func(o *connectors.Options) { o.Projects = noProjects{} })
	shoot("/new/connector", "new-no-project")

	a = newApp(t)
	fill(a)
	a.add(admin.Connector{Slug: "empty", Name: "Inventory", BaseURL: "https://inventory.example.com", Active: true, Project: billing})
	a.add(admin.Connector{
		Slug: "stock", Name: "Stock", BaseURL: "https://stock.example.com", Active: true, CA: "x",
		Health: &admin.ConnectorHealth{State: admin.HealthPaused, Failures: 7, RetryAt: time.Now().Add(40 * time.Second)},
	})
	a.add(admin.Connector{Slug: "old", Name: "Old wiki", BaseURL: "https://wiki.example.com"})
	first, second := a.document("tickets", tickets()), a.document("tickets", again())
	shoot("/connectors", "some")
	shoot("/connectors/tickets", "one")
	shoot("/connectors/empty", "one-empty")
	shoot("/connectors/stock", "one-paused")
	shoot("/connectors/old", "one-off")
	shoot("/connectors/tickets/edit", "edit")
	shoot("/connectors/tickets/sign-in", "sign-in")
	shoot("/connectors/tickets/sign-in?kind=oauth", "sign-in-oauth")
	shoot("/connectors/tickets/sign-in?kind=certificate", "sign-in-certificate")
	shoot("/connectors/tickets/sign-in?kind=none", "sign-in-none")
	shoot("/connectors/tickets/test", "test")
	shoot("/connectors/tickets/operations/get_ticket", "operation")
	shoot("/connectors/tickets/operations/get_ticket/edit", "operation-edit")
	shoot("/connectors/tickets/operations/delete_ticket/enable", "operation-question")
	shoot("/new/operation/tickets", "operation-new")
	shoot("/new/import/tickets", "import-new")
	shoot("/connectors/tickets/switch?to=on", "switch")
	shoot(ui.ImportPath("tickets", first.ID), "import")
	shoot(ui.ImportPath("tickets", second.ID), "import-again", func(tab *browser.Tab) {
		tab.Click("3 differences")
		tab.Screens("connectors-import-again-open")
	})

	a = newApp(t)
	c := fill(a)
	c.Name, c.Description = hostileName, strings.Repeat("Donaudampfschiffahrtsgesellschaft", 9)
	c.BaseURL = "https://" + strings.Repeat("very-long-name.", 12) + "example/" + strings.Repeat("path-without-end/", 20)
	for i := range 20 {
		c.Networks = append(c.Networks, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", 4096+i)))
	}
	a.operate("tickets", admin.Operation{
		Slug: strings.Repeat("a_very_long_name_", 2) + "x", Title: hostileName, Description: strings.Repeat("Donaudampfschiffahrtsgesellschaft", 20), Method: "GET", Path: "/" + strings.Repeat("segment", 60) + "/{id}",
		Input:  json.RawMessage(`{"type":"object","properties":{"` + strings.Repeat("x", 64) + `":{"type":"string","description":"` + strings.Repeat("y", 200) + `"}}}`),
		Params: json.RawMessage(`{"` + strings.Repeat("x", 64) + `":{"in":"query","name":"` + strings.Repeat("z", 200) + `"}}`), KeepFields: []string{"/" + strings.Repeat("field/", 40) + "x"},
	})
	m := many(300)
	m.Title, m.Servers = hostileName, []string{"https://" + strings.Repeat("a", 300) + ".example.com", "/", "/v2", "/v3"}
	m.Operations[0].Path, m.Operations[0].Description = "/"+strings.Repeat("segment", 100), strings.Repeat("Donaudampfschiffahrtsgesellschaft", 40)
	m.Operations[1].Exists, m.Operations[1].Changes = true, []admin.OperationChange{{What: admin.ChangedArgument, Name: hostileName, Before: strings.Repeat("b", 400), After: strings.Repeat("c", 400)}}
	for i := range 130 {
		m.Skipped = append(m.Skipped, admin.SkippedOperation{Method: "POST", Path: fmt.Sprintf("/%s/%d", strings.Repeat("skipped", 30), i), Reason: "its body is a file"})
		m.Gone = append(m.Gone, fmt.Sprintf("operation_%03d", i))
	}
	h := a.document("tickets", m)
	shoot("/connectors", "hostile")
	shoot("/connectors/tickets", "one-hostile")
	shoot("/connectors/tickets/operations/"+strings.Repeat("a_very_long_name_", 2)+"x", "operation-hostile")
	shoot(ui.ImportPath("tickets", h.ID), "import-hostile")
}
