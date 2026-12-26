package clients_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/test/browser"
)

// policy knows who may use which tools. last is what it was asked about, by one of several pages at a time.
type policy struct {
	authz.Authorizer
	tools []string
	last  atomic.Pointer[question]
}

type question struct {
	who *core.Principal
	at  time.Time
}

func (p *policy) VisibleTools(who *core.Principal, at time.Time) []string {
	p.last.Store(&question{who, at})
	return p.tools
}

func withTools(t testing.TB, a *app, n int) *policy {
	t.Helper()
	p := &policy{}
	p.last.Store(&question{}) // not asked yet
	var tools []*catalog.Tool
	for i := range n {
		x := &catalog.Tool{Name: fmt.Sprintf("tool_%03d", i), Title: fmt.Sprintf("Read something %d", i), Scopes: []string{core.ScopeMCP}}
		switch i % 5 {
		case 1:
			x.Title, x.Mutates, x.Scopes = fmt.Sprintf("Change something %d", i), true, []string{core.ScopeFilesWrite}
		case 2:
			x.Title, x.Scopes = fmt.Sprintf("Run something %d", i), []string{core.ScopeCodeRun} // nobody asks for this scope below
		}
		tools, p.tools = append(tools, x), append(p.tools, x.Name)
	}
	c, problems := catalog.New(1, tools)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	a.snap = &snapshot.Snapshot{
		Policy: p, Catalog: c, Agents: map[uuid.UUID]snapshot.Agent{helper.ID: {ID: helper.ID, Slug: helper.Slug, Name: helper.Name, Active: true}},
		Clients: map[snapshot.ClientKey]snapshot.Client{},
	}
	for _, id := range []string{published, self(t, "Terminal helper")} {
		k := snapshot.ClientKey{ClientID: id}
		a.snap.Clients[k] = snapshot.Client{ClientKey: k, Agent: helper.ID, Approved: true}
	}
	return p
}

func scopes(names ...string) (out []oauthas.Scope) {
	for _, n := range names {
		name, fresh := strings.CutPrefix(n, "+")
		out = append(out, oauthas.Scope{Name: name, New: fresh})
	}
	return out
}

func firstTime() oauthas.Consent {
	return oauthas.Consent{
		Client: "Desk Assistant", ClientID: published, ClientHost: "assistant.example", RedirectHost: "assistant.example",
		Agent: helper.Name, Person: "Alice Example", Scopes: scopes("+mcp", "+files:read", "+files:write"), Stays: 90 * 24 * time.Hour, StaysNew: true,
		Action: "/oauth/consent", Transaction: "once-and-in-this-session-only", Expires: time.Now().Add(10 * time.Minute),
	}
}

// show serves a page of the authorization server at an address of its own, with the headers that it sets before.
func (a *app) show(name string, draw func(p oauthas.Pages, w http.ResponseWriter, r *http.Request)) string {
	path := "/show/" + name
	a.extra.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.AllowFormTarget(w, &url.URL{Scheme: "https", Host: "assistant.example"}); err != nil {
			panic(err)
		}
		draw(a.screens.Pages(), w, r)
	})
	return path
}

func (a *app) consent(name string, change func(*oauthas.Consent)) string {
	return a.show(name, func(p oauthas.Pages, w http.ResponseWriter, r *http.Request) {
		c := firstTime()
		if change != nil {
			change(&c)
		}
		p.ShowConsent(w, r, c)
	})
}

func (a *app) blocked(name string, b oauthas.Blocked) string {
	return a.show(name, func(p oauthas.Pages, w http.ResponseWriter, r *http.Request) { p.ShowBlocked(w, r, b) })
}

func TestScreensOfTheAuthorizationServer(t *testing.T) {
	a := newApp(t)
	withTools(t, a, 23)
	shoot := func(path string, status int, then ...func(*browser.Tab)) {
		name := strings.TrimPrefix(path, "/show/")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, a)
			if status != http.StatusOK {
				tab.Expect(status)
			}
			tab.Open(path)
			tab.Screens("oauth-" + name)
			tab.Walk()
			for _, f := range then {
				f(tab)
			}
		})
	}
	shoot(a.consent("first", nil), http.StatusOK, func(tab *browser.Tab) {
		tab.Click("At the moment 18 tools, of which 5 can change something")
		tab.Screens("oauth-first-open")
	})

	shoot(a.consent("local", func(c *oauthas.Consent) {
		c.Client, c.ClientID, c.ClientHost, c.RedirectHost, c.Local, c.Stays, c.StaysNew = "Terminal helper", self(t, "Terminal helper"), "", "127.0.0.1:49152", true, 0, false
	}), http.StatusOK)
	shoot(a.consent("app", func(c *oauthas.Consent) {
		c.Client, c.ClientID, c.ClientHost, c.RedirectHost, c.RedirectScheme, c.Local = "Pocket app", "client-0123456789", "", "", "com.example.pocket", true
	}), http.StatusOK)
	shoot(a.consent("more", func(c *oauthas.Consent) {
		c.Before, c.StaysNew, c.Scopes = true, false, scopes("mcp", "files:read", "+files:write", "+code:run")
	}), http.StatusOK)
	shoot(a.consent("again", func(c *oauthas.Consent) {
		c.Before, c.StaysNew, c.Local, c.RedirectHost, c.Scopes = true, false, true, "localhost:33418", scopes("mcp", "files:read")
	}), http.StatusOK)
	shoot(a.consent("stays", func(c *oauthas.Consent) { c.Before, c.Scopes = true, scopes("mcp", "files:read") }), http.StatusOK)
	shoot(a.consent("hostile", func(c *oauthas.Consent) {
		c.Client, c.Person, c.Agent = hostileName, hostileName, strings.Repeat("Donaudampfschiffahrtsgesellschaft", 3)
		c.ClientHost, c.RedirectHost = strings.Repeat("very-long-name.", 12)+"example", "accounts.example.com."+strings.Repeat("x", 60)+".evil.example:8443"
		c.Scopes = scopes("+"+core.ScopeMCP, "+unknown:scope")
	}), http.StatusOK)

	back := func(name string, b oauthas.Return) string {
		return a.show(name, func(p oauthas.Pages, w http.ResponseWriter, r *http.Request) { p.ShowReturn(w, r, b) })
	}
	shoot(back("return", oauthas.Return{Client: "Desk Assistant", To: "https://assistant.example/callback?code=x"}), http.StatusOK)
	shoot(back("return-hostile", oauthas.Return{Client: hostileName, To: "com.example.pocket:/callback?code=x"}), http.StatusOK)

	bob := func(b oauthas.Blocked) oauthas.Blocked { b.Person = "Bob Example"; return b }
	shoot(a.blocked("blocked-noted", bob(oauthas.Blocked{Why: oauthas.NotApproved, ClientID: published, ClientHost: "assistant.example", Noted: true})), http.StatusForbidden)
	shoot(a.blocked("blocked-self", bob(oauthas.Blocked{
		Why: oauthas.NotApproved, Client: "Terminal helper", SelfNamed: true, ClientID: self(t, "Terminal helper"), Redirects: []string{"http://127.0.0.1/callback"},
	})), http.StatusForbidden)
	shoot(a.blocked("blocked-unknown", bob(oauthas.Blocked{Why: oauthas.NotApproved, ClientID: "some-id-from-elsewhere"})), http.StatusForbidden)
	shoot(a.blocked("blocked-refused", bob(oauthas.Blocked{Why: oauthas.Refused, Client: "Desk Assistant", ClientID: published, ClientHost: "assistant.example"})), http.StatusForbidden)
	shoot(a.blocked("blocked-agent", bob(oauthas.Blocked{Why: oauthas.AgentDisabled, Client: "Desk Assistant", ClientID: published, ClientHost: "assistant.example"})), http.StatusForbidden)
	shoot(a.show("error", func(p oauthas.Pages, w http.ResponseWriter, r *http.Request) {
		p.ShowError(w, r, http.StatusForbidden, "This page has expired or was already used. Start again from the app.")
	}), http.StatusForbidden)
}
