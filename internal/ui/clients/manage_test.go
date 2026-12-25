package clients_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/clients"
)

func TestList(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	v.get("/clients").has(t, "No clients yet", `href="/new/client"`)

	c := fill(t, a)
	got := v.get("/clients")
	got.has(t, "Desk Assistant", "assistant.example", "Team portal", "Added by hand", "A service, added by hand", "Registered itself", "Signs in at login.example.org",
		"Blocked", `href="/clients/`+c["Desk Assistant"].ID.String()+`"`, `href="/agents/team-helper"`)

	got = v.get("/clients?q=desk")
	got.has(t, "Desk Assistant", `value="desk"`)
	got.hasNot(t, "Team portal")
	v.get("/clients?q=nothing-like-this").has(t, "No client fits")

	for i := range 60 {
		a.add(admin.Client{Name: fmt.Sprintf("Program %02d", i), ClientID: fmt.Sprintf("https://p%02d.example/c.json", i), Kind: "metadata", Approved: true})
	}
	first := v.get("/clients")
	first.has(t, "Program 00", "after=50")
	first.hasNot(t, "Program 59")
	v.get("/clients?after=50").has(t, "Program 59")
}

func TestRequests(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	v.get("/clients/requests").has(t, "Nothing waits")
	v.get("/clients").hasNot(t, `class="count"`)
	fillRequests(t, a)
	got := v.get("/clients/requests")
	got.has(t, "editor.example.net", "“Notes for Linux”", "a program without a name", "“some-id-from-elsewhere”", "Bob Example", `aria-current="page"`)
	for range 120 {
		a.try(fmt.Sprintf("https://p%d.example/c.json", len(a.requests)), nil, 1, 0)
	}
	v.get("/clients").has(t, "100+")
	v.get("/clients/requests?q=editor").hasNot(t, "Notes for Linux")
	v.get("/clients/requests?q=nothing-like-this").has(t, "No request fits")
}

// Somebody who may only look finds nothing to press.
func TestWhoeverMayOnlyLook(t *testing.T) {
	a := newApp(t)
	a.may = []string{string(core.AdminRead)}
	c := fill(t, a)
	fillRequests(t, a)
	fillConsents(t, a, admin.Ref{ID: alice})
	fillConsents(t, a, admin.Ref{ID: bob})
	v := a.visitor(t)
	for _, path := range []string{"/clients", "/clients/requests", ui.ClientPath(c["Team portal"].ID), ui.PersonConsentsPath(bob)} {
		got := v.get(path)
		got.hasNot(t, "Add client", "Review", "Dismiss", "Edit", "Block client", "Delete client", "Make a new secret", "Withdraw")
		if got.status != http.StatusOK {
			t.Errorf("%s: %d", path, got.status)
		}
	}
	v.get("/account/assistants").has(t, "Withdraw") // one's own is not a matter of the administration
}

// ---- Approvals ----

func approval(pairs ...string) []string {
	return append([]string{"name", "Editor", "agent", helper.ID.String(), "agent_text", helper.Name, "agent_for", helper.Name, "scopes", core.ScopeMCP, "scopes", core.ScopeFilesRead, "stays", "on"}, pairs...)
}

func TestApprove(t *testing.T) {
	const editor = "https://editor.example.net/.well-known/oauth/client.json"
	notes := self(t, "Notes for Linux", "http://127.0.0.1/cb")
	for _, x := range []struct {
		name, id string
		form     []string
		want     admin.ClientEdit
	}{
		{"with a description", editor, approval(), admin.ClientEdit{
			ClientID: editor, Kind: "metadata", Name: "Editor", Agent: helper.ID, Approved: true, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeOffline},
		}},
		{"registered itself", notes, approval()[:12], admin.ClientEdit{
			ClientID: notes, Kind: "registered", Name: "Editor", Agent: helper.ID, Approved: true, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead},
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			a := newApp(t)
			fillRequests(t, a)
			v := a.visitor(t)
			page := v.get(ui.ApproveClientPath(x.id))
			page.has(t, "Approve client", "Tried by")
			got := v.post(ui.ApproveClientPath(x.id), append(x.form, "client_id", x.id)...)
			_, edits := a.made()
			if got.status != http.StatusSeeOther || len(edits) != 1 {
				t.Fatalf("%d, %+v\n%s", got.status, edits, main(got.body))
			}
			if !reflect.DeepEqual(edits[0], x.want) {
				t.Errorf("made\n%+v, want\n%+v", edits[0], x.want)
			}
			if want := ui.ClientPath(a.clients[0].ID); got.header.Get("Location") != want {
				t.Errorf("leads to %s and not to %s", got.header.Get("Location"), want)
			}
			if m := got.message(t); m != "The client Editor can connect now. Whoever tried it has to start again." {
				t.Error(m)
			}
			// The same page once more: there is a client now, and the page about it says more.
			again := v.get(ui.ApproveClientPath(x.id))
			if again.status != http.StatusSeeOther || again.message(t) != "Somebody has already decided about this client." {
				t.Errorf("%d %q", again.status, again.message(t))
			}
			twice := v.post(ui.ApproveClientPath(x.id), append(x.form, "client_id", x.id)...)
			if twice.status != http.StatusSeeOther || twice.message(t) != "Somebody else has just decided about this client." || len(a.clients) != 1 {
				t.Errorf("%d %q, %d clients", twice.status, twice.message(t), len(a.clients))
			}
		})
	}
}

// What a program calls itself is a proposal. It is marked as such, and the administrator can write another name.
func TestApprovalProposesAName(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	v.get(ui.ApproveClientPath("https://editor.example.net/client.json")).has(t, `value="editor.example.net"`, "Make sure that you know editor.example.net")
	v.get(ui.ApproveClientPath(self(t, "Notes for Linux"))).has(t, `value="Notes for Linux"`, "Nobody has checked who made this program", "on the person&#39;s own device")
}

func TestApprovalRefuses(t *testing.T) {
	const editor = "https://editor.example.net/client.json"
	a := newApp(t)
	v := a.visitor(t)
	for _, x := range []struct {
		name, at string
		form     []string
		status   int
		want     string
	}{
		{"an id that has to be made here", "some-id", approval("client_id", "some-id"), http.StatusBadRequest, "make a new client, and enter its ID in the program"},
		{"an id with http", "http://editor.example.net/client.json", approval("client_id", "http://editor.example.net/client.json"), http.StatusBadRequest, "make a new client"},
		{"another id than on the page", editor, approval("client_id", "https://evil.example/client.json"), http.StatusBadRequest, "about another client than the page"},
		{"no id in the form", editor, approval(), http.StatusBadRequest, "about another client than the page"},
		{"no name", editor, approval("client_id", editor)[2:], http.StatusBadRequest, "Name: this is needed."},
		{"no scope", editor, []string{"client_id", editor, "name", "Editor", "agent", helper.ID.String()}, http.StatusBadRequest, "Choose at least one thing that it may ask for."},
		{"an unknown field", editor, approval("client_id", editor, "approved", "on"), http.StatusBadRequest, "not known here"},
	} {
		a.reset()
		got := v.post(ui.ApproveClientPath(x.at), x.form...)
		if _, edits := a.made(); got.status != x.status || len(edits) > 0 {
			t.Errorf("%s: %d, %v", x.name, got.status, edits)
		}
		got.has(t, x.want)
	}
	got := v.get(ui.ApproveClientPath("some-id"))
	got.has(t, "This client cannot be approved", `href="/new/client/registered"`)
	got.hasNot(t, "Approve client</button>")
}

func TestDismiss(t *testing.T) {
	a := newApp(t)
	fillRequests(t, a)
	v := a.visitor(t)
	got := v.post("/clients/requests/dismiss", "client_id", "some-id-from-elsewhere")
	if got.status != http.StatusSeeOther || got.header.Get("Location") != "/clients/requests" || got.message(t) != "The request was dismissed." || len(a.requests) != 3 {
		t.Errorf("%d %s %q, %d left", got.status, got.header.Get("Location"), got.message(t), len(a.requests))
	}
	if again := v.post("/clients/requests/dismiss", "client_id", "some-id-from-elsewhere"); again.status != http.StatusNotFound {
		t.Errorf("a second time: %d", again.status)
	}
}

// ---- New clients ----

func TestCreate(t *testing.T) {
	agent := []string{"name", "New one", "agent", helper.ID.String(), "agent_text", helper.Name, "agent_for", helper.Name}
	with := func(pairs ...string) []string { return append(slices.Clone(agent), pairs...) }
	base := admin.ClientEdit{Name: "New one", Agent: helper.ID, Approved: true, Kind: "registered"}
	for _, x := range []struct {
		name, path string
		form       []string
		want       func(e *admin.ClientEdit)
		secret     bool
	}{
		{"with a description", "/new/client", with("client_id", "https://a.example/c.json", "scopes", core.ScopeMCP, "stays", "on"), func(e *admin.ClientEdit) {
			e.Kind, e.ClientID, e.Scopes = "metadata", "https://a.example/c.json", []string{core.ScopeMCP, core.ScopeOffline}
		}, false},
		{"for people, with a secret", "/new/client/registered", with("scopes", core.ScopeMCP, "stays", "on", "addresses", "https://a.example/one", "addresses", " ", "addresses", " https://a.example/two", "proof", "client_secret_basic", "keys", "", "keys_address", ""), func(e *admin.ClientEdit) {
			e.Scopes, e.GrantTypes, e.AuthMethod = []string{core.ScopeMCP, core.ScopeOffline}, []string{"authorization_code", "refresh_token"}, "client_secret_basic"
			e.RedirectURIs = []string{"https://a.example/one", "https://a.example/two"}
		}, true},
		{"for people, without a proof, not staying", "/new/client/registered", with("scopes", core.ScopeMCP, "addresses", "http://127.0.0.1/cb", "proof", "none", "keys", "left over", "keys_address", "https://left.example/over"), func(e *admin.ClientEdit) {
			e.Scopes, e.GrantTypes, e.AuthMethod, e.RedirectURIs = []string{core.ScopeMCP}, []string{"authorization_code"}, "none", []string{"http://127.0.0.1/cb"}
		}, false},
		{"a service with a key", "/new/client/service", with("agent", nightly.ID.String(), "agent_text", nightly.Name, "agent_for", nightly.Name, "scopes", core.ScopeMCP, "proof", "private_key_jwt", "keys", string(keySet), "keys_address", "")[4+4:], func(e *admin.ClientEdit) {
			e.Name = "Nightly"
			e.Agent, e.Scopes, e.GrantTypes, e.AuthMethod, e.JWKS = nightly.ID, []string{core.ScopeMCP}, []string{"client_credentials"}, "private_key_jwt", json.RawMessage(keySet)
		}, false},
		{"a service with a secret", "/new/client/service", with("scopes", core.ScopeMCP, "proof", "client_secret_post", "keys", "", "keys_address", ""), func(e *admin.ClientEdit) {
			e.Scopes, e.GrantTypes, e.AuthMethod = []string{core.ScopeMCP}, []string{"client_credentials"}, "client_secret_post"
		}, true},
		{"of another server", "/new/client/other-server", with("scopes", core.ScopeMCP, "issuer", issuer, "client_id", "work-app"), func(e *admin.ClientEdit) {
			e.Scopes, e.Issuer, e.ClientID = []string{core.ScopeMCP}, issuer, "work-app"
		}, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			a := newApp(t)
			v := a.visitor(t)
			if strings.HasSuffix(x.name, "with a key") {
				x.form = append([]string{"name", "Nightly"}, x.form...)
			}
			got := v.post(x.path, x.form...)
			want := base
			x.want(&want)
			_, edits := a.made()
			if len(edits) != 1 || !reflect.DeepEqual(edits[0], want) {
				t.Fatalf("%d, made\n%+v, want\n%+v\n%s", got.status, edits, want, main(got.body))
			}
			c := a.clients[0]
			if !x.secret {
				if got.status != http.StatusSeeOther || got.header.Get("Location") != ui.ClientPath(c.ID) {
					t.Errorf("%d to %s", got.status, got.header.Get("Location"))
				}
				return
			}
			// The secret is in this one answer and nowhere else.
			secret := "ghs_" + strings.Repeat("Zm9v", 11)
			got.has(t, secret, c.ClientID, endpoint, "The client was added", "/clients/"+c.ID.String())
			if got.status != http.StatusOK || got.header.Get("Cache-Control") != "no-store" || got.header.Get("Location") != "" || got.message(t) != "" {
				t.Errorf("%d %v", got.status, got.header)
			}
			v.get(ui.ClientPath(c.ID)).hasNot(t, secret)
		})
	}
}

// Everything that is wrong is said at once, at its field, and nothing that was entered is lost.
func TestFaultsOfAForm(t *testing.T) {
	a := newApp(t)
	a.add(admin.Client{Name: "Known", ClientID: "https://known.example/c.json", Kind: "metadata", Approved: true})
	v := a.visitor(t)
	for _, x := range []struct {
		name, path string
		form       []string
		fail       error
		status     int
		fault      map[string]string // by the id of the field
		kept       []string
	}{
		{"nothing entered", "/new/client/registered", []string{"name", "", "proof", "", "addresses", "", "agent", "", "agent_text", ""}, nil, http.StatusBadRequest, map[string]string{
			"name": "Name: this is needed.", "agent": "Acts as the agent: this is needed.", "scopes": "Choose at least one thing that it may ask for.",
			"addresses": "Enter at least one redirect address.", "proof": "Choose how it proves who it is.",
		}, nil},
		{
			"an agent that is not there", "/new/client",
			[]string{"name", "Ours", "agent_text", "nobody", "client_id", "https://a.example/c.json", "scopes", core.ScopeFilesRead},
			nil, http.StatusBadRequest,
			map[string]string{"agent": "Nothing fits “nobody”."},
			[]string{`value="Ours"`, `value="https://a.example/c.json"`, `value="nobody"`},
		},
		{
			"an agent that needs a person", "/new/client/service",
			[]string{"name", "Ours", "agent_text", "Team helper", "scopes", core.ScopeMCP, "proof", "client_secret_basic"},
			nil, http.StatusBadRequest,
			map[string]string{"agent": "Nothing fits “Team helper”."},
			[]string{`value="Ours"`},
		},
		{
			"several agents", "/new/client",
			[]string{"name", "Ours", "agent_text", "helper", "client_id", "https://a.example/c.json", "scopes", core.ScopeMCP},
			nil, http.StatusBadRequest,
			map[string]string{"agent": "More than one fits. Choose one of them."},
			[]string{"Team helper", "Old helper (disabled)"},
		},
		{
			"keys and their address", "/new/client/service",
			[]string{"name", "Ours", "agent", nightly.ID.String(), "scopes", core.ScopeMCP, "proof", "private_key_jwt", "keys", `{"keys":["entered"]}`, "keys_address", "https://k.example/jwks"},
			nil, http.StatusBadRequest,
			map[string]string{"keys": "Enter either the keys or their address, not both."},
			[]string{"entered", `value="https://k.example/jwks"`},
		},
		{
			"no keys", "/new/client/service",
			[]string{"name", "Ours", "agent", nightly.ID.String(), "scopes", core.ScopeMCP, "proof", "private_key_jwt"},
			nil, http.StatusBadRequest,
			map[string]string{"keys": "Enter the public keys, or the address where they are."},
			nil,
		},
		{
			"an address that the service refuses", "/new/client/registered",
			[]string{"name", "Ours", "agent", helper.ID.String(), "scopes", core.ScopeMCP, "proof", "none", "addresses", "https://a.example/cb", "addresses", "http://b.example/cb"},
			&core.Error{Kind: core.Invalid, Field: "redirect_uris/1", Message: "must begin with https://; http:// is for localhost, 127.0.0.1 and [::1] only"}, http.StatusBadRequest,
			map[string]string{"addresses": "Redirect address 2 must begin with https://"},
			[]string{"http://b.example/cb"},
		},
		{
			"a key that the service refuses", "/new/client/service",
			[]string{"name", "Ours", "agent", nightly.ID.String(), "scopes", core.ScopeMCP, "proof", "private_key_jwt", "keys", "{}"},
			&core.Error{Kind: core.Invalid, Field: "jwks/keys/0", Message: "is not a public key. Whoever saw it can act as the client: make a new pair and send its public half"}, http.StatusBadRequest,
			map[string]string{"keys": "Key 1 is not a public key."},
			nil,
		},
		{
			"known already", "/new/client",
			[]string{"name", "Ours", "agent", helper.ID.String(), "client_id", "https://known.example/c.json", "scopes", core.ScopeMCP},
			nil, http.StatusConflict,
			map[string]string{"": "This client exists already."},
			[]string{`value="Ours"`},
		},
		{
			"an id for one that is made here", "/new/client/registered",
			[]string{"name", "Ours", "agent", helper.ID.String(), "client_id", "mine", "scopes", core.ScopeMCP, "proof", "none", "addresses", "https://a.example/cb"},
			nil, http.StatusBadRequest,
			map[string]string{"": "Gatehouse makes the ID of this client."},
			nil,
		},
		{
			"no server", "/new/client/other-server",
			[]string{"name", "Ours", "agent", helper.ID.String(), "client_id", "", "scopes", core.ScopeMCP},
			nil, http.StatusBadRequest,
			map[string]string{"client_id": "Client ID: this is needed."},
			nil,
		},
		{
			"the store is busy", "/new/client",
			[]string{"name", "Ours", "agent", helper.ID.String(), "client_id", "https://b.example/c.json", "scopes", core.ScopeMCP},
			core.Errorf(core.Unavailable, "the database cannot be reached"), http.StatusServiceUnavailable,
			map[string]string{"": "The database cannot be reached."},
			[]string{`value="Ours"`, `value="https://b.example/c.json"`},
		},
	} {
		t.Run(x.name, func(t *testing.T) {
			a.fail = map[string]error{"CreateClient": x.fail}
			before := len(a.clients)
			got := v.post(x.path, x.form...)
			if got.status != x.status || len(a.clients) != before {
				t.Errorf("%d, %d clients more", got.status, len(a.clients)-before)
			}
			got.has(t, x.kept...)
			for field, text := range x.fault {
				if field == "" {
					got.has(t, text)
				} else if at := faultAt(got.body, field); !strings.Contains(at, text) {
					t.Errorf("at %s: %q, want %q\n%s", field, at, text, main(got.body))
				}
			}
		})
	}
}

// faultAt is what stands at a field.
func faultAt(body, field string) string {
	m := regexp.MustCompile(`(?s)<p class="fault" id="[a-z]*-?` + strings.ReplaceAll(field, "_", "-") + `-fault">.*?</p>`).FindString(body)
	return regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m, "")
}

func TestOtherServersOnlyWhenThereAreSome(t *testing.T) {
	a := newApp(t, func(o *clients.Options) { o.Issuers = nil })
	v := a.visitor(t)
	v.get("/new/client").hasNot(t, "Signs in elsewhere")
	if got := v.get("/new/client/other-server"); got.status != http.StatusNotFound {
		t.Error(got.status)
	}
	two := newApp(t, func(o *clients.Options) { o.Issuers = []string{issuer, "https://login.example.net"} })
	two.visitor(t).get("/new/client/other-server").has(t, "<select", "https://login.example.net")
}

// With only other servers in the configuration, a client that signs in here would never work.
func TestTheBuiltInServerIsSwitchedOff(t *testing.T) {
	a := newApp(t, func(o *clients.Options) { o.BuiltIn = false })
	c := fill(t, a)
	v := a.visitor(t)
	const text = "oauth.enabled"
	v.get("/new/client").has(t, text)
	v.get(ui.ClientPath(c["Team portal"].ID)).has(t, text)
	v.get(ui.ClientPath(c["Work login"].ID)).hasNot(t, text)
	v.get("/new/client/other-server").hasNot(t, text)
}

// ---- One client ----

func TestShow(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)
	gone := a.add(admin.Client{Name: "Old login", ClientID: "old", Issuer: "https://gone.example.org", Kind: "registered", Approved: true})
	v := a.visitor(t)
	for name, want := range map[string][]string{
		"Desk Assistant":  {"assistant.example", "Whoever controls this address decides what the client is", "Stays connected", "Block client", "http://localhost:8080/callback", "on the person&#39;s own device"},
		"Team portal":     {"An administrator added it.", "With a secret", "Make a new secret", endpoint, "Release notes"},
		"Nightly export":  {"without a person", "With a key pair of its own", "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"},
		"Terminal helper": {"This client is blocked", "Unblock client", "registered itself", "127.0.0.1"},
		"Work login":      {"login.example.org", issuer, "work-app"},
	} {
		got := v.get(ui.ClientPath(c[name].ID))
		got.has(t, append(want, "<h1", name)...)
		if name != "Team portal" {
			got.hasNot(t, "Make a new secret")
		}
	}
	v.get(ui.ClientPath(gone.ID)).has(t, "This client cannot connect", "auth.external")
	v.get(ui.ClientPath(c["Work login"].ID)).hasNot(t, "This client cannot connect")

	// Whoever closed the page with the secret before copying it, or made a client that proves itself in another way, finds out here.
	portal, warning := c["Team portal"], "This client has no secret yet"
	portal.HasSecret = true
	v.get(ui.ClientPath(portal.ID)).hasNot(t, warning)
	portal.HasSecret = false
	v.get(ui.ClientPath(portal.ID)).has(t, warning, "Make a new secret")
	for _, other := range []string{"Desk Assistant", "Nightly export", "Work login"} {
		v.get(ui.ClientPath(c[other].ID)).hasNot(t, warning)
	}
}

var revision = regexp.MustCompile(`name="revision" value="([0-9]+)"`)

func (a answer) revision(t *testing.T) string {
	t.Helper()
	m := revision.FindStringSubmatch(a.body)
	if m == nil {
		t.Fatalf("%d without a revision:\n%s", a.status, main(a.body))
	}
	return m[1]
}

var ends = regexp.MustCompile(`name="ends" value="([0-9a-f]+)"`)

// portal is the form of the client "Team portal" with everything as it is.
func portal(change map[string][]string, more ...string) []string {
	fields := map[string][]string{
		"name": {"Team portal"}, "agent": {writer.ID.String()}, "agent_text": {writer.Name}, "agent_for": {writer.Name}, "stays": {"on"},
		"scopes": slices.DeleteFunc(slices.Clone(core.Scopes), func(s string) bool { return s == core.ScopeOffline }), "addresses": {"https://portal.example.com/oauth/callback"}, "proof": {"client_secret_basic"}, "keys": {""}, "keys_address": {""}, "ends": {""},
	}
	for k, v := range change {
		fields[k] = v
	}
	var out []string
	for k, vs := range fields {
		for _, v := range vs {
			out = append(out, k, v)
		}
	}
	return append(out, more...)
}

func TestEdit(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)["Team portal"]
	was := *c
	path := ui.ClientPath(c.ID) + "/edit"
	v := a.visitor(t)
	page := v.get(path)
	page.has(t, `value="Team portal"`, `value="Release notes"`, "https://portal.example.com/oauth/callback", `value="client_secret_basic" checked`)

	// Saving without a change changes nothing, and nobody is asked about losses.
	got := v.post(path, portal(nil, "revision", page.revision(t))...)
	if got.status != http.StatusSeeOther || got.message(t) != "The client Team portal was changed." {
		t.Fatalf("%d %q\n%s", got.status, got.message(t), main(got.body))
	}
	slices.Sort(was.Scopes)
	slices.Sort(c.Scopes)
	was.Revision++
	if !reflect.DeepEqual(was, *c) {
		t.Errorf("now\n%+v, before\n%+v", *c, was)
	}

	// A new name takes nothing away.
	got = v.post(path, portal(map[string][]string{"name": {"Portal"}}, "revision", v.get(path).revision(t))...)
	if got.status != http.StatusSeeOther || c.Name != "Portal" {
		t.Errorf("%d %s", got.status, c.Name)
	}
}

func TestEditSaysWhatItEnds(t *testing.T) {
	for _, x := range []struct {
		name   string
		change map[string][]string
		want   []string
	}{
		{"another agent", map[string][]string{"agent": {helper.ID.String()}, "agent_text": {helper.Name}, "agent_for": {helper.Name}}, []string{"It acts as the agent Team helper instead of Release notes. Everybody has to allow it again."}},
		{"fewer scopes", map[string][]string{"scopes": {core.ScopeMCP}}, []string{"It may no longer ask for this: Read files"}},
		{"not staying", map[string][]string{"stays": nil}, []string{"It cannot stay connected any more."}},
		{"another address", map[string][]string{"addresses": {"https://portal.example.com/new"}}, []string{"Its redirect addresses change"}},
		{"another proof", map[string][]string{"proof": {"none"}}, []string{"It has to prove who it is in another way."}},
		{"two at once", map[string][]string{"stays": nil, "proof": {"none"}}, []string{"It cannot stay connected any more.", "It has to prove who it is in another way."}},
	} {
		t.Run(x.name, func(t *testing.T) {
			a := newApp(t)
			c := fill(t, a)["Team portal"]
			path := ui.ClientPath(c.ID) + "/edit"
			v := a.visitor(t)
			drawn := v.get(path).revision(t)
			got := v.post(path, portal(x.change, "revision", drawn)...)
			got.has(t, append(x.want, "Saving this ends 1 sign-in", "Nothing has been changed yet", "Save and end 1 sign-in")...)
			if calls, _ := a.made(); got.status != http.StatusOK || len(calls) > 0 {
				t.Fatalf("%d, %v before the person has read it", got.status, calls)
			}
			m := ends.FindStringSubmatch(got.body)
			if m == nil {
				t.Fatal("the form does not say what was accepted")
			}

			// Whoever accepted this and then takes away something else is asked again.
			more := map[string][]string{"ends": {m[1]}, "addresses": {"https://portal.example.com/entirely-new"}, "scopes": {core.ScopeMCP}}
			if again := v.post(path, portal(more, "revision", drawn)...); again.status != http.StatusOK || !strings.Contains(again.body, "Nothing has been changed yet") {
				t.Errorf("other losses: %d", again.status)
			}
			if calls, _ := a.made(); len(calls) > 0 {
				t.Errorf("%v", calls)
			}
			yes := map[string][]string{"ends": {m[1]}}
			for k, v := range x.change {
				yes[k] = v
			}
			if done := v.post(path, portal(yes, "revision", drawn)...); done.status != http.StatusSeeOther {
				t.Errorf("%d\n%s", done.status, main(done.body))
			}
			if calls, _ := a.made(); !slices.Equal(calls, []string{"UpdateClient"}) {
				t.Errorf("%v", calls)
			}
		})
	}
}

// Nobody is signed in, so nothing ends, and there is nothing to ask.
func TestEditWithoutSignIns(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)["Team portal"]
	c.Live = 0
	path := ui.ClientPath(c.ID) + "/edit"
	v := a.visitor(t)
	if got := v.post(path, portal(map[string][]string{"stays": nil}, "revision", v.get(path).revision(t))...); got.status != http.StatusSeeOther {
		t.Errorf("%d\n%s", got.status, main(got.body))
	}
	if slices.Contains(c.GrantTypes, "refresh_token") || slices.Contains(c.Scopes, core.ScopeOffline) {
		t.Errorf("%+v", c)
	}
}

func TestEditOfSomethingThatHasChanged(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)["Team portal"]
	path := ui.ClientPath(c.ID) + "/edit"
	v := a.visitor(t)
	drawn := v.get(path).revision(t)
	c.Name, c.Revision = "Renamed by somebody else", c.Revision+1
	got := v.post(path, portal(map[string][]string{"name": {"Mine"}}, "revision", drawn)...)
	got.has(t, "Somebody else has changed this client", `value="Mine"`)
	if calls, _ := a.made(); got.status != http.StatusBadRequest || len(calls) > 0 {
		t.Errorf("%d %v", got.status, calls)
	}
	if again := v.post(path, portal(map[string][]string{"name": {"Mine"}}, "revision", got.revision(t))...); again.status != http.StatusSeeOther || c.Name != "Mine" {
		t.Errorf("a second time: %d %s", again.status, c.Name)
	}
	if got := v.post(path, portal(nil)...); got.status != http.StatusBadRequest {
		t.Errorf("without a revision: %d", got.status)
	}
}

// A client that switches to a secret cannot connect until it has one.
func TestEditToASecret(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)["Nightly export"]
	path := ui.ClientPath(c.ID) + "/edit"
	v := a.visitor(t)
	form := []string{"name", c.Name, "agent", nightly.ID.String(), "agent_text", nightly.Name, "agent_for", nightly.Name, "scopes", core.ScopeMCP, "scopes", core.ScopeFilesWrite, "proof", "client_secret_basic", "keys", "", "keys_address", "", "ends", ""}
	got := v.post(path, append(form, "revision", v.get(path).revision(t))...)
	got.has(t, "The client has a secret now", "ghs_"+strings.Repeat("YmFy", 11))
	if calls, edits := a.made(); got.status != http.StatusOK || !slices.Equal(calls, []string{"UpdateClient", "NewClientSecret"}) || edits[0].JWKS != nil {
		t.Errorf("%d %v %+v", got.status, calls, edits)
	}

	c.AuthMethod, c.JWKS = "private_key_jwt", keySet
	a.reset()
	a.fail = map[string]error{"NewClientSecret": core.Errorf(core.Unavailable, "the database cannot be reached")}
	got = v.post(path, append(form, "revision", v.get(path).revision(t))...)
	if m := got.message(t); got.status != http.StatusSeeOther || m != "The client was changed, but it has no secret yet and cannot connect: the database cannot be reached." {
		t.Errorf("%d %q", got.status, m)
	}
}

// Of a client that somebody else describes, only what is decided here can be changed.
func TestEditOfClientsThatAreDescribedElsewhere(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)
	v := a.visitor(t)
	for _, name := range []string{"Desk Assistant", "Terminal helper", "Work login"} {
		x := c[name]
		path := ui.ClientPath(x.ID) + "/edit"
		page := v.get(path)
		page.hasNot(t, `name="addresses"`, `name="proof"`, `name="client_id"`)
		x.Live = 0
		a.reset()
		form := []string{"name", "Other name", "agent", writer.ID.String(), "scopes", core.ScopeMCP, "revision", page.revision(t), "ends", ""}
		if got := v.post(path, form...); got.status != http.StatusSeeOther {
			t.Errorf("%s: %d\n%s", name, got.status, main(got.body))
		}
		_, edits := a.made()
		e := edits[0]
		if e.Name != "Other name" || e.RedirectURIs != nil || e.GrantTypes != nil || e.AuthMethod != "" || e.JWKS != nil || e.ClientID != x.ClientID || e.Kind != x.Kind || e.Issuer != x.Issuer || e.Approved != x.Approved {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestQuestionsAboutAClient(t *testing.T) {
	for _, x := range []struct {
		name, client, path string
		asks               []string
		call               string
		then               func(c *admin.Client) string
		message            string
	}{
		{"block", "Desk Assistant", "/block", []string{"Block Desk Assistant?", "Its 12 sign-ins end at once."}, "UpdateClient", func(c *admin.Client) string { return ui.ClientPath(c.ID) }, "The client Desk Assistant is blocked."},
		{"block one of another server", "Work login", "/block", []string{"does not accept its access any more, at once"}, "UpdateClient", func(c *admin.Client) string { return ui.ClientPath(c.ID) }, "The client Work login is blocked."},
		{"unblock", "Terminal helper", "/unblock", []string{"People can use it again, as the agent Team helper."}, "UpdateClient", func(c *admin.Client) string { return ui.ClientPath(c.ID) }, "The client Terminal helper can connect again."},
		{"delete", "Desk Assistant", "/delete", []string{"Its 12 sign-ins end at once.", "To keep it out, block it instead.", "The audit log keeps its events."}, "DeleteClient", func(*admin.Client) string { return "/clients" }, "The client Desk Assistant was deleted."},
		{"delete one from here", "Team portal", "/delete", []string{"Its 1 sign-in ends at once.", "Its ID never comes back"}, "DeleteClient", func(*admin.Client) string { return "/clients" }, "The client Team portal was deleted."},
	} {
		t.Run(x.name, func(t *testing.T) {
			a := newApp(t)
			c := fill(t, a)[x.client]
			was := *c
			v := a.visitor(t)
			v.get(ui.ClientPath(c.ID)+x.path).has(t, x.asks...)
			v.post(ui.ClientPath(c.ID)+x.path, httpx.AgainField, "1").has(t, append(x.asks, "Press the button once more")...) // without our script
			if calls, _ := a.made(); len(calls) > 0 {
				t.Errorf("the first button did %q", calls)
			}
			got := v.post(ui.ClientPath(c.ID) + x.path)
			calls, edits := a.made()
			if got.status != http.StatusSeeOther || got.header.Get("Location") != x.then(c) || got.message(t) != x.message || !slices.Equal(calls, []string{x.call}) {
				t.Errorf("%d %s %q %v", got.status, got.header.Get("Location"), got.message(t), calls)
			}
			if x.call == "UpdateClient" {
				if e := edits[0]; e.Approved == was.Approved || e.Name != was.Name || e.Agent != was.Agent.ID || !slices.Equal(e.Scopes, was.Scopes) {
					t.Errorf("more than the state changes: %+v", e)
				}
			}
			if extra := v.post(ui.ClientPath(c.ID)+x.path, "approved", "on"); extra.status != http.StatusBadRequest && extra.status != http.StatusNotFound {
				t.Errorf("with an unknown field: %d", extra.status)
			}
		})
	}
}

func TestNewSecret(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)
	v := a.visitor(t)
	path := ui.ClientPath(c["Team portal"].ID) + "/secret"
	v.get(path).has(t, "The old secret stops working at once", "Its 1 sign-in ends at once.")
	got := v.post(path)
	got.has(t, "ghs_"+strings.Repeat("YmFy", 11), "The new secret")
	if got.status != http.StatusOK || got.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", got.status, got.header)
	}
	for _, name := range []string{"Desk Assistant", "Nightly export", "Work login"} {
		a.reset()
		if got := v.post(ui.ClientPath(c[name].ID) + "/secret"); got.status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, got.status)
		}
		if calls, _ := a.made(); len(calls) > 0 {
			t.Errorf("%s: %v", name, calls)
		}
	}
}

// ---- Choosing an agent ----

// roles is a policy in which one agent has one tool, and only under a condition.
type roles struct {
	authz.Authorizer
	agent uuid.UUID
	tool  string
}

func (r *roles) Reach(kind authz.SubjectKind, id uuid.UUID, tool string, _ time.Time) authz.Reach {
	if kind == authz.AgentSubject && id == r.agent && tool == r.tool {
		return authz.ReachConditional
	}
	return authz.ReachNo
}

func TestAgentsToChooseFrom(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	got := v.get("/pick/client-agents?agent_text=e")
	got.has(t, "Team helper", "Nightly report", "Old helper (disabled)")
	got = v.get("/pick/client-services?agent_text=e")
	got.has(t, "Nightly report")
	got.hasNot(t, "Team helper")

	// An agent without tools can be chosen, because its role can come later. The list says so, and so does the page of its client.
	const idle = "This client can do nothing at the moment"
	mine, theirs := a.add(admin.Client{Name: "Mine", Approved: true, Agent: helper}), a.add(admin.Client{Name: "Theirs", Approved: true, Agent: writer})
	v.get(ui.ClientPath(theirs.ID)).hasNot(t, idle) // nobody can say: there is no policy yet
	withTools(t, a, 3)
	a.snap.Policy = &roles{Authorizer: a.snap.Policy, agent: helper.ID, tool: "tool_002"}
	got = v.get("/pick/client-agents?agent_text=e")
	got.has(t, "release-notes, has no tools", "nightly, has no tools")
	got.hasNot(t, "team-helper, has no tools")
	v.get(ui.ClientPath(mine.ID)).hasNot(t, idle)
	v.get(ui.ClientPath(theirs.ID)).has(t, idle, "no role gives this agent a tool")

	// Whoever may not see agents learns why nothing can be chosen, here and at the form.
	a.hidden = true
	const why = "you may not see the agents. An administrator can give you a role with admin:read"
	v.get("/pick/client-agents?agent_text=e").has(t, why)
	v.post("/new/client", "name", "Ours", "agent_text", "helper", "client_id", "https://a.example/c.json", "scopes", core.ScopeMCP).has(t, why, `value="Ours"`)
}

// A form that needs a recent sign-in asks for it before somebody has filled it in.
func TestFormsAskForASignInFirst(t *testing.T) {
	var asked []string
	a := newApp(t, func(o *clients.Options) {
		o.Fresh = func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked = append(asked, r.Method+" "+r.URL.Path)
				h.ServeHTTP(w, r)
			})
		}
	})
	c := fill(t, a)
	v := a.visitor(t)
	edit := ui.ClientPath(c["Team portal"].ID) + "/edit"
	want := []string{"/new/client", "/new/client/registered", "/new/client/service", "/new/client/other-server", edit, "/clients/requests/approve"}
	for _, path := range want {
		v.get(path)
		v.post(path)
	}
	v.get("/clients")
	v.get("/account/assistants")
	for i, path := range want {
		want[i] = "GET " + path
	}
	if !slices.Equal(asked, want) {
		t.Errorf("asked at %v, want %v", asked, want)
	}
}

func TestTimesComeFromTheClockOfTheOptions(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	a := newApp(t, func(o *clients.Options) { o.Now = func() time.Time { return now } })
	p := withTools(t, a, 5)
	a.visitor(t).get(a.consent("clock", nil))
	if !p.at.Equal(now) {
		t.Errorf("the policy was asked for %s and not for %s", p.at, now)
	}
}
