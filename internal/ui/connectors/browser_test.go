package connectors_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui/connectors"
)

const (
	songsPath  = "/connectors/songs"
	askPath    = songsPath + "/sign-in?kind=browser"
	beginPath  = songsPath + "/sign-in/browser"
	atServer   = "https://login.example.com/authorize?client_id=c1&state=a-secret-state"
	redirectTo = "https://gatehouse.example.com/auth/connector/0123456789abcdef0123456789abcdef"
)

// people is an admin.ConnectorSignIns in memory, as a part of store.
type people struct {
	way     admin.SignInOffer
	choices []admin.SignInChoice
	arrived []string // the key and the query of each callback
	slug    string   // that a callback finds
	got     admin.SignedIn
	left    admin.SignedOut
	to      string // where Begin sends the person
}

func newPeople() people {
	return people{
		way: admin.SignInOffer{
			Ticket: "ticket-1", ExpiresAt: time.Now().Add(10 * time.Minute), Project: support, Receives: "mcp.example.com", SignsIn: "login.example.com", Renews: "tokens.example.com",
			Issuer: "https://login.example.com", Rights: []admin.OfferedRight{{Name: "songs:read", Ticked: true}, {Name: "songs:write"}}, Registers: true, Lasting: true, Redirect: redirectTo,
		},
		slug: "songs", to: atServer, got: admin.SignedIn{Rights: []string{"songs:read"}, Said: true, Renewable: true},
		left: admin.SignedOut{Access: admin.AccessEnded, Host: "login.example.com"},
	}
}

func (s *store) Look(_ context.Context, _ *core.Principal, slug string) (*admin.SignInOffer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return new(s.way), s.called("Look", slug)
}

func (s *store) Offer(_ context.Context, _ *core.Principal, slug, ticket string) (*admin.SignInOffer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return new(s.way), s.called("Offer", slug, ticket)
}

func (s *store) Begin(_ context.Context, _ *core.Principal, slug string, c admin.SignInChoice) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.choices = append(s.choices, c)
	return s.to, s.called("Begin", slug)
}

func (s *store) Finish(_ context.Context, _ *core.Principal, key string, query url.Values) (string, *admin.SignedIn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.arrived = append(s.arrived, key+" "+query.Encode())
	if err := s.called("Finish"); err != nil {
		return s.slug, nil, err
	}
	return s.slug, new(s.got), nil
}

func (s *store) SignOut(_ context.Context, _ *core.Principal, slug string) (*admin.SignedOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("SignOut", slug); err != nil {
		return nil, err
	}
	c, err := s.find(slug)
	if err != nil {
		return nil, err
	}
	c.SignIn = nil
	return new(s.left), nil
}

// join makes a connector whose calls use the account of Alice.
func join(a *app) *admin.Connector {
	c := a.add(admin.Connector{
		Slug: "songs", Name: "Songs", Description: "Makes songs.", Kind: admin.ConnectorMCP, BaseURL: "https://mcp.example.com/mcp", Active: true, Auth: admin.ConnectorAuth{Kind: admin.ConnectorBrowser},
		SignIn: &admin.ConnectorSignIn{
			State: admin.SignInActive, Issuer: "https://login.example.com", Scopes: []string{"songs:read"}, Asked: []string{"songs:read", "songs:write", "offline_access"},
			SignedInBy: &admin.Ref{ID: alice, Name: "Alice Example"}, SignedInAt: time.Now().Add(-2 * time.Hour), RefreshedAt: time.Now().Add(-10 * time.Minute), Renewable: true,
		},
	})
	a.operate("songs", admin.Operation{Slug: "library_list", Title: "List songs", Description: "Lists the songs of the account.", Remote: "library-list", On: true, Imported: true})
	return c
}

func TestWaysToSignIn(t *testing.T) {
	a := newApp(t)
	fill(a)
	attach(a)
	v := a.visitor(t)
	const both = "If its documentation says OAuth and you have neither"
	v.get("/connectors/inventory/sign-in").
		has(t, ">Sign in with a browser</a>", `href="/connectors/inventory/sign-in?kind=browser"`, "All calls use this one account.", "only says that you sign in with a browser").hasNot(t, both)
	v.get("/connectors/inventory/sign-in?kind=oauth").has(t, both, `href="/connectors/inventory/sign-in?kind=browser"`).hasNot(t, "only says that you sign in with a browser")
	v.get("/connectors/inventory/sign-in?kind=browser").
		has(t, `aria-current="page">Sign in with a browser `, "At the moment: token in a header.", "One person signs in there once.", "The stored credential goes on working until somebody has signed in", "Ask the server",
			"No model and no app gets to see the access.").
		hasNot(t, `type="password"`, "Somebody is signed in")

	// An API has neither the tab nor the way.
	v.get("/connectors/tickets/sign-in?kind=browser").has(t, "Token or key").hasNot(t, "with a browser", "Ask the server")
	v.get("/connectors/tickets/sign-in?kind=oauth").has(t, "client credentials").hasNot(t, "with a browser", both)
	a.made()
	if got := v.post("/connectors/tickets/sign-in?kind=browser", "revision", "1", "kind", "browser").has(t, "The form does not say how to sign in."); got.status != http.StatusBadRequest || len(a.made()) != 0 {
		t.Errorf("an API: %d", got.status)
	}
}

// Nothing changes when the server is asked, so the calls go on with the credential that is stored until somebody has signed in.
func TestAskTheServer(t *testing.T) {
	a := newApp(t)
	attach(a)
	v := a.visitor(t)
	const at = "/connectors/inventory/sign-in?kind=browser"
	page := v.post(at, "kind", "browser")
	if calls := a.made(); page.status != http.StatusOK || !slices.Equal(calls, []string{"Look inventory"}) {
		t.Fatalf("%d %q", page.status, calls)
	}
	page.has(t, "Gets the access", "Where you sign in", "Renews the access",
		"<strong><code>mcp.example.com</code></strong>", "<strong><code>login.example.com</code></strong>", "<strong><code>tokens.example.com</code></strong>",
		"acts with your account, and uses up its credits", "<bdi>Customer support</bdi></strong> decide which tools there are", "This goes on after you have left, until somebody signs out here.",
		`value="songs:read" checked`, `value="songs:write"`, "offline_access", `name="ticket" value="ticket-1"`, `action="/connectors/inventory/sign-in/browser"`, "Go on and sign in", redirectTo,
		"Leave this empty, and Gatehouse registers itself").
		hasNot(t, `value="songs:write" checked`, `name="host"`, `name="keep_secret"`, "names no rights", "The access is for", "Also takes part", `<details class="fold" open`)

	a.fail["Look"] = core.Errorf(core.Upstream, "the server does not say where people sign in")
	if got := v.post(at, "kind", "browser").has(t, "The server does not say where people sign in.", "Ask the server"); got.status != http.StatusBadGateway {
		t.Errorf("without an answer: %d", got.status)
	}
	a.fail["Look"] = core.Errorf(core.NeedsSignIn, "sign in again before you do this")
	v.post(at, "kind", "browser").has(t, "Sign in again")
}

func TestWhatTheServerOffers(t *testing.T) {
	a := newApp(t)
	join(a)
	v := a.visitor(t)
	ask := func() answer {
		t.Helper()
		return v.post(askPath, "revision", "1", "kind", "browser")
	}
	a.way.MustType, a.way.Resource, a.way.Also = true, "https://mcp.example.com", []string{"clients.example.net", "end.example.org"}
	ask().has(t, "These hosts can belong to different owners", `name="host"`, "Host that gets the access", "The access is for", "<code>https://mcp.example.com</code>",
		"Also takes part", "<code>clients.example.net</code>", "<code>end.example.org</code>")
	a.way.Rights, a.way.Others, a.way.Lasting = nil, []string{"a", "b"}, false
	ask().has(t, "The server names no rights", `value="a b"`).hasNot(t, `name="rights"`, "offline_access")
	a.way.Registers = false
	ask().has(t, "The server does not let Gatehouse register itself.", `name="client_id"`, redirectTo).hasNot(t, "registers itself at the server")
	a.way.Registers, a.way.ClientID, a.way.HasSecret = true, "client-1", true
	ask().has(t, `<details class="fold" open`, `value="client-1"`, "Use the stored client secret")
}

func TestGoToTheServer(t *testing.T) {
	a := newApp(t)
	join(a)
	v := a.visitor(t)
	form := []string{"ticket", "ticket-1", "host", "mcp.example.com", "rights", "songs:read", "rights", "songs:write", "others", "x y", "client_id", " client-1 ", "client_secret", " planted-secret\n", "keep_secret", "on"}
	got := v.post(beginPath, form...)
	got.has(t, "On the way to the server", "<strong><code>login.example.com</code></strong>", `href="https://login.example.com/authorize?client_id=c1&amp;state=a-secret-state"`, ">Go on</a>")
	if got.status != http.StatusOK || got.header.Get("Refresh") != "0; url="+atServer || got.header.Get("Location") != "" {
		t.Errorf("%d %v", got.status, got.header)
	}
	if len(a.choices) != 1 || a.choices[0].ClientSecret == nil || a.choices[0].ClientSecret.Reveal() != "planted-secret" {
		t.Fatalf("%+v", a.choices)
	}
	c := a.choices[0]
	c.ClientSecret = nil
	// A new secret wins over the stored one.
	if want := (admin.SignInChoice{Ticket: "ticket-1", Host: "mcp.example.com", Rights: []string{"songs:read", "songs:write"}, Others: "x y", ClientID: "client-1"}); !reflect.DeepEqual(c, want) {
		t.Errorf("%+v", c)
	}
	v.post(beginPath, "ticket", "ticket-1", "client_id", "client-1", "client_secret", "", "keep_secret", "on")
	if c := a.choices[1]; c.ClientSecret != nil || !c.KeepSecret {
		t.Errorf("%+v", c)
	}

	// What does not fit yet is said at its field, and what was chosen is still there. The secret is not.
	for _, tt := range []struct {
		field, message, says string
		open                 bool
	}{
		{"host", "enter the name of the server that gets the access: mcp.example.com", "Enter the name of the server that gets the access: mcp.example.com.", false},
		{"rights", "has something that the server does not offer", "The choice of rights has something that the server does not offer.", false},
		{"others", "is too long: 50 rights can be asked for together", "The list of other rights is too long: 50 rights can be asked for together.", false},
		{"client_id", "is needed: the server refuses", "The client ID is needed: the server refuses.", true},
		{"client_secret", "enter the secret again", "Enter the secret again.", true},
	} {
		a.way.MustType = tt.field == "host"
		a.fail["Begin"] = &core.Error{Kind: core.Invalid, Field: tt.field, Message: tt.message}
		got := v.post(beginPath, "ticket", "ticket-1", "host", "wrong.example.com", "rights", "songs:write", "others", "x y", "client_secret", "planted-secret").
			has(t, tt.says, `value="songs:write" checked`, `value="x y"`).hasNot(t, "planted-secret", `value="songs:read" checked`)
		if got.status != http.StatusBadRequest || strings.Contains(got.body, `<details class="fold" open`) != tt.open || got.header.Get("Refresh") != "" {
			t.Errorf("%s: %d", tt.field, got.status)
		}
	}
	v.post(beginPath, "ticket", "ticket-1", "client_secret", "planted-secret", "client_secret", "b").has(t, "The client secret was entered twice.").hasNot(t, "planted-secret")

	// A server can offer to register Gatehouse and refuse it then. The page does not go on to say that it works without a client ID.
	const empty = "Leave this empty, and Gatehouse registers itself"
	a.way.MustType, a.fail["Begin"] = false, &core.Error{Kind: core.Invalid, Field: "client_id", Message: "the server refuses"}
	v.post(beginPath, "ticket", "ticket-1").has(t, empty, `Client ID <span class="optional">`)
	a.fail["Begin"] = (&core.Error{Kind: core.Invalid, Field: "client_id", Message: "the server refuses"}).Because(admin.ErrNotRegistered)
	v.post(beginPath, "ticket", "ticket-1").has(t, "The server refuses.", "The server did not register Gatehouse. Its owners,", `name="client_id"`, redirectTo).hasNot(t, empty, `Client ID <span class="optional">`)

	// What does not count any more leads back to the beginning.
	old := core.Errorf(core.Conflict, "ask the server again").Because(admin.ErrLookAgain)
	a.fail["Begin"] = old
	v.post(beginPath, "ticket", "x").leads(t, askPath, "Ask the server again.")
	a.fail["Begin"] = core.Errorf(core.NeedsSignIn, "sign in again before you do this")
	if got := v.post(beginPath, "ticket", "ticket-1").has(t, "/auth/login?again=1").hasNot(t, `name="ticket"`); got.status != http.StatusForbidden {
		t.Errorf("after a long time: %d", got.status)
	}
	a.fail["Begin"], a.fail["Offer"] = core.Errorf(core.Invalid, "no"), old
	v.post(beginPath, "ticket", "x").leads(t, askPath, "Ask the server again.")
	a.fail["Offer"] = core.Missing("connector")
	if got := v.post(beginPath, "ticket", "x"); got.status != http.StatusNotFound {
		t.Errorf("a connector that is gone: %d", got.status)
	}
	v.get(beginPath).has(t, "Ask the server") // for whoever loads the answer again
}

func TestComeBack(t *testing.T) {
	a := newApp(t)
	join(a)
	v := a.visitor(t)
	const back = admin.ConnectorCallback + "0123456789abcdef0123456789abcdef?code=planted-code&state=planted-state"
	come := func(v *visitor, method string) answer {
		t.Helper()
		got := v.send(method, back, "", nil)
		if got.status != http.StatusSeeOther {
			t.Errorf("%s: %d", method, got.status)
		}
		for name, values := range got.header {
			if strings.Contains(strings.Join(values, " "), "planted") {
				t.Errorf("%s has what came back", name)
			}
		}
		return got.hasNot(t, "planted")
	}

	come(v, http.MethodGet).leads(t, songsPath, "You are signed in at the server. Test the connection, and then read its tools.")
	if want := "0123456789abcdef0123456789abcdef code=planted-code&state=planted-state"; len(a.arrived) != 1 || a.arrived[0] != want {
		t.Fatalf("%q", a.arrived)
	}
	a.got.Missing = []string{"songs:write"}
	const missing, ends = " It did not give every right that was asked for: this page says which ones are missing.", " It gave nothing to renew the access with, so somebody has to sign in again when it ends."
	come(v, http.MethodGet).leads(t, songsPath, "You are signed in at the server."+missing)
	a.got.Renewable = false
	come(v, http.MethodGet).leads(t, songsPath, "You are signed in at the server."+missing+ends)
	a.got.Missing = nil
	come(v, http.MethodGet).leads(t, songsPath, "You are signed in at the server."+ends)

	a.fail["Finish"] = core.Errorf(core.Upstream, "nobody gave Gatehouse the access").Because(admin.ErrSignInDeclined)
	come(v, http.MethodGet).leads(t, songsPath, "Nobody gave Gatehouse the access.")
	a.fail["Finish"] = core.Errorf(core.Forbidden, "you do not have the right to do this")
	come(v, http.MethodGet).leads(t, songsPath, "You do not have the right to do this.")
	a.fail["Finish"] = errors.New("a planted failure of ours")
	come(v, http.MethodGet).leads(t, songsPath, "Internal error.")
	a.slug, a.fail["Finish"] = "", core.Errorf(core.Conflict, "no sign-in waits for this answer").Because(admin.ErrLookAgain)
	come(v, http.MethodGet).leads(t, "/connectors", "No sign-in waits for this answer.")

	// Neither HEAD nor a stranger uses anything up.
	n := len(a.arrived)
	come(v, http.MethodHead).leads(t, connectors.Unfinished, "")
	come(&visitor{t, a, ""}, http.MethodGet).leads(t, connectors.Unfinished, "")
	come(&visitor{t, a, "an-old-session"}, http.MethodGet).leads(t, connectors.Unfinished, "")
	if len(a.arrived) != n {
		t.Errorf("%d answers were used", len(a.arrived)-n)
	}
	if got := (&visitor{t, a, ""}).get(connectors.Unfinished).has(t, "was not finished", "Nothing has changed.", "data-signin"); got.status != http.StatusUnauthorized {
		t.Errorf("%d", got.status)
	}
}

func TestSignOutAtAServer(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	for access, says := range map[string]string{
		admin.AccessEnded:       "Gatehouse is signed out, and the server has ended the access.",
		admin.AccessStays:       "Gatehouse is signed out. The server cannot end the access from here: take it back in your account at login.example.com.",
		admin.AccessUnconfirmed: "Gatehouse is signed out. The server has not confirmed that the access has ended: look into your account at login.example.com.",
	} {
		a.connectors, a.left.Access = nil, access
		join(a)
		v.get(songsPath+"/sign-out").has(t, "Sign out at the server of Songs?", "refused from now on, for everybody", "asks the server to end it")
		v.post(songsPath+"/sign-out").leads(t, songsPath, says)
		if got := v.post(songsPath+"/sign-out").has(t, "Nobody is signed in at the server of this connector."); got.status != http.StatusNotFound {
			t.Errorf("twice: %d", got.status)
		}
	}
}

func TestSignInOnThePages(t *testing.T) {
	a := newApp(t)
	c := join(a)
	v := a.visitor(t)
	v.get(songsPath).has(t, "The account of a person, who signs in there with a browser", "The account at the server", "Signed in by", "<bdi>Alice Example</bdi>", "<code>login.example.com</code>",
		"<code>https://login.example.com</code>", "<code>songs:read</code>", "Asked for and not given", "<code>songs:write</code>", "Not known: Gatehouse renews the access", "Sign in with another account", ">Sign out<").
		hasNot(t, "offline_access", "Nobody is signed in", "has ended", "ends soon", "may not use Gatehouse any more")
	v.get("/connectors").has(t, "Switched on").hasNot(t, "ends soon", "has ended")
	v.get(askPath).has(t, "Somebody is signed in", "signed in at <code>login.example.com</code>")
	v.get(songsPath+"/sign-in?kind=header").has(t, "With another way to sign in, the one of a person ends")
	v.get(songsPath+"/test").has(t, "with the account of the person who signed in")
	v.get("/new/import/songs").has(t, "It uses the account of the person who signed in.")
	v.get(songsPath+"/disable").has(t, "The sign-in at the server stays as well. To end it, sign out.")
	v.get(songsPath+"/delete").has(t, "What was taken from the server and the sign-in at the server are deleted.").hasNot(t, "credential")

	c.SignIn.PersonDisabled = true
	v.get(songsPath).has(t, "Whoever signed in at the server may not use Gatehouse any more")
	c.SignIn.PersonDisabled, c.SignIn.SignedInBy = false, nil
	v.get(songsPath).has(t, "Somebody who has no account here any more")
	c.SignIn.Renewable = false
	v.get(songsPath).has(t, "Not known: the server did not say", "Gatehouse cannot renew the access. Somebody has to sign in again when it ends.").hasNot(t, "Gatehouse renews the access", "Renewed", "ends soon")
	for _, tt := range []struct {
		since, left time.Duration
		soon        bool
	}{
		{2 * time.Hour, 3 * 24 * time.Hour, false}, {9 * 24 * time.Hour, 25 * time.Hour, false}, {9 * 24 * time.Hour, 23 * time.Hour, true}, // a day before
		{0, 4 * time.Hour, false}, {2 * time.Hour, 3 * time.Hour, false}, {2 * time.Hour, 30 * time.Minute, true}, // or the last quarter, or it would always be soon
	} {
		c.SignIn.SignedInAt, c.SignIn.EndsAt = time.Now().Add(-tt.since), time.Now().Add(tt.left)
		if tt.soon {
			v.get(songsPath).has(t, "The sign-in at the server ends soon", "gave nothing to renew it with")
			v.get("/connectors").has(t, "The sign-in ends soon")
		} else {
			v.get(songsPath).hasNot(t, "ends soon", "Not known")
			v.get("/connectors").hasNot(t, "ends soon")
		}
	}

	for reason, says := range map[string]string{
		admin.SignInRefused: "does not renew it any more", admin.SignInClientRefused: "does not accept this Gatehouse any more", admin.SignInRestored: "restored from a backup",
		admin.SignInExpired: "for a time only", "new": "does not renew it any more",
	} {
		c.SignIn.State, c.SignIn.EndedReason, c.SignIn.EndedAt = admin.SignInEnded, reason, time.Now().Add(-time.Hour)
		v.get(songsPath).has(t, "The sign-in at the server has ended", says, ">Sign in again</a>", "Has ended").hasNot(t, "Renewed", "ends soon")
	}
	v.get("/connectors").has(t, "The sign-in has ended")
	v.get("/new/import/songs").has(t, "The sign-in at the server has ended").hasNot(t, "the account of")

	c.SignIn = nil
	v.get(songsPath).has(t, "Nobody is signed in at the server", `href="/connectors/songs/sign-in?kind=browser"`).hasNot(t, "The account at the server", ">Sign out<")
	v.get("/connectors").has(t, "Nobody is signed in")

	// Whoever only uses the tools learns nothing of it.
	a.plain, a.may = true, nil
	for _, path := range []string{songsPath, "/connectors"} {
		v.get(path).has(t, "Songs").hasNot(t, "signed in at the server", "sign-in", "Nobody is signed in")
	}
}

func TestChangeThatEndsTheSignIn(t *testing.T) {
	a := newApp(t)
	c := join(a)
	v := a.visitor(t)
	form := func(address string) []string {
		return []string{"revision", string(rune('0' + c.Revision)), "name", "Songs", "base_url", address, "timeout", "1m0s", "request", "1024", "answer", "1024"}
	}
	v.get(songsPath+"/edit").has(t, "When it goes somewhere else, the sign-in ends").hasNot(t, `name="credential"`)
	v.post(songsPath+"/edit", form(c.BaseURL)...).leads(t, songsPath, "The connector Songs was changed.")
	v.post(songsPath+"/edit", form("https://other.example.com/mcp")...).
		leads(t, songsPath, "The connector Songs was changed. That has ended the sign-in at the server, so somebody has to sign in again.")
	v.get(songsPath+"/edit").hasNot(t, "the sign-in ends")
}

// A test finds out that people sign in at the server, and leads to where they do.
func TestTestLeadsToTheSignIn(t *testing.T) {
	a := newApp(t)
	c := attach(a)
	c.Auth, c.HasCredential = admin.ConnectorAuth{Kind: admin.ConnectorPublic}, false
	v := a.visitor(t)
	const at, there = "/connectors/inventory/test", `href="/connectors/inventory/sign-in?kind=browser"`
	a.probe = admin.Probe{Reached: true, Status: 401, Problem: "The MCP server answers, and it wants a person to sign in with a browser. Choose this as the way to sign in.", SignIn: true}
	v.post(at).has(t, "Something answered, but it does not work yet", there, "Sign in with a browser</a>").hasNot(t, "People can also sign in")
	c.Auth, c.HasCredential = admin.ConnectorAuth{Kind: admin.ConnectorHeader, Header: "X-Key"}, true
	v.post(at).has(t, "People can also sign in at this server with a browser.", there)
	a.probe = admin.Probe{Problem: "Gatehouse is not signed in at the MCP server.", SignIn: true}
	c.Auth, c.HasCredential = admin.ConnectorAuth{Kind: admin.ConnectorBrowser}, false
	v.post(at).has(t, "Gatehouse has to be signed in at the server", there).hasNot(t, "was not reached")
	a.probe = admin.Probe{Problem: "Nobody answers."}
	v.post(at).has(t, "The MCP server was not reached").hasNot(t, there)
}

func TestLinkBringsATime(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	const link = "/new/connector?kind=mcp&name=Songs&slug=songs&base_url=https%3A%2F%2Fmcp.example.com%2Fmcp&timeout="
	v.get(link+"1m").has(t, "A link has filled in this form", `value="https://mcp.example.com/mcp"`, `value="1m0s"`)
	for _, odd := range []string{"3m", "1ms", "0s"} {
		v.get(link+odd).has(t, `value="https://mcp.example.com/mcp"`, `value="15s"`)
	}
}

func TestHostileSignIn(t *testing.T) {
	a := newApp(t)
	c := join(a)
	const bad = `<script>x</script>"onclick=y '` + "\u202eevil"
	a.way.Receives, a.way.SignsIn, a.way.Renews, a.way.Issuer, a.way.Resource, a.way.MustType, a.way.Also = bad, bad, bad, bad, bad, true, []string{bad}
	a.way.Rights, a.way.Project.Name = []admin.OfferedRight{{Name: "<script>x"}}, bad
	c.SignIn.Issuer, c.SignIn.Scopes, c.SignIn.Asked, c.SignIn.SignedInBy = bad, []string{bad}, []string{bad + "2"}, &admin.Ref{Name: bad}
	v := a.visitor(t)
	for name, got := range map[string]answer{"offer": v.post(askPath, "revision", "1", "kind", "browser"), "page": v.get(songsPath), "tab": v.get(askPath)} {
		if got.hasNot(t, "<script>x", `"onclick`, "\u202e"); got.status != http.StatusOK {
			t.Errorf("%s: %d", name, got.status)
		}
	}
}
