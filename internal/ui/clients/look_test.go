package clients_test

import (
	"fmt"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

func open(t *testing.T, a *app) *browser.Tab {
	t.Helper()
	tab := browser.Serve(t, a).Tab()
	tab.Open("/")
	tab.Follow("Continue with Example")
	return tab
}

// The pictures of every page, with nothing in it, with some and with what does not want to fit.
func TestScreens(t *testing.T) {
	a := newApp(t)
	// Every page has a tab of its own. They begin when this function has ended, so what they show has to be there for good by then.
	shoot := func(path, name string) {
		a := a
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, a)
			tab.Open(path)
			tab.Screens("clients-" + name)
			tab.Walk()
		})
	}
	shoot("/clients", "none")
	shoot("/clients/requests", "requests-none")
	shoot("/account/assistants", "consents-none")

	a = newApp(t)
	c := fill(t, a)
	fillRequests(t, a)
	fillConsents(t, a, admin.Ref{ID: alice})
	fillConsents(t, a, admin.Ref{ID: bob})
	shoot("/clients", "some")
	shoot("/clients/requests", "requests")
	shoot("/account/assistants", "consents")
	shoot(ui.PersonConsentsPath(bob), "consents-of")
	for name, x := range c {
		shoot(ui.ClientPath(x.ID), "one-"+strings.ReplaceAll(strings.ToLower(name), " ", "-"))
	}
	shoot(ui.ClientPath(c["Desk Assistant"].ID)+"/edit", "edit-published")
	shoot(ui.ClientPath(c["Nightly export"].ID)+"/edit", "edit-service")
	shoot("/new/client", "new")
	shoot("/new/client/registered", "new-registered")
	shoot("/new/client/service", "new-service")
	shoot("/new/client/other-server", "new-foreign")
	shoot(ui.ApproveClientPath("https://editor.example.net/.well-known/oauth/client.json"), "approve")
	shoot(ui.ApproveClientPath(self(t, "Notes for Linux", "http://127.0.0.1/cb")), "approve-self")
	shoot(ui.ApproveClientPath("some-id-from-elsewhere"), "approve-impossible")

	a = newApp(t)
	fill(t, a)
	fillRequests(t, a)
	h := a.add(admin.Client{
		Name: strings.NewReplacer("\u202e", "", "\u2066", "").Replace(hostileName), ClientID: "https://" + strings.Repeat("very-long-name.", 12) + "example/" + strings.Repeat("path-without-end/", 40) + "client.json", Kind: "metadata", Live: 123456,
		Approved: true, Agent: admin.Ref{ID: helper.ID, Slug: helper.Slug, Name: strings.Repeat("Donaudampfschiffahrtsgesellschaft", 3)},
		RedirectURIs: []string{"https://app.example/" + strings.Repeat("x", 400)}, AuthMethod: "none",
	})
	for i := range 60 {
		a.add(admin.Client{Name: fmt.Sprintf("Program %02d", i), ClientID: fmt.Sprintf("https://p%02d.example/c.json", i), Kind: "metadata", Approved: i%5 != 0, Live: i * i})
	}
	a.try("https://"+strings.Repeat("very-long-name.", 12)+"example/client.json", &admin.Ref{ID: bob, Name: hostileName}, 1234567, 0)
	a.try(self(t, hostileName, "https://evil.example/"+strings.Repeat("y", 300)), nil, 1, 0)
	shoot("/clients", "many")
	shoot("/clients/requests", "requests-hostile")
	shoot(ui.ClientPath(h.ID), "one-hostile")
	shoot(ui.ApproveClientPath(self(t, hostileName, "https://evil.example/"+strings.Repeat("y", 300))), "approve-hostile")
}
