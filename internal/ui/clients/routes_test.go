package clients_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/clients"
)

func TestNewWantsItsParts(t *testing.T) {
	a := newApp(t)
	whole := clients.Options{UI: a.ui, Clients: a.store, People: a.store, Snapshots: a, Endpoint: endpoint}
	if _, err := clients.New(whole); err != nil {
		t.Fatal(err)
	}
	for name, drop := range map[string]func(*clients.Options){
		"UI":        func(o *clients.Options) { o.UI = nil },
		"Clients":   func(o *clients.Options) { o.Clients = nil },
		"People":    func(o *clients.Options) { o.People = nil },
		"Snapshots": func(o *clients.Options) { o.Snapshots = nil },
		"Endpoint":  func(o *clients.Options) { o.Endpoint = "" },
	} {
		o := whole
		drop(&o)
		if _, err := clients.New(o); err == nil {
			t.Errorf("without %s there is no error", name)
		}
	}
}

// addresses are all that the screens register, with something behind each name in them.
func addresses(t *testing.T, a *app) (methods map[string][]string) {
	t.Helper()
	c := fill(t, a)
	fillConsents(t, a, admin.Ref{ID: alice})
	fillConsents(t, a, admin.Ref{ID: bob})
	fillRequests(t, a)
	methods = map[string][]string{}
	a.screens.Routes(func(pattern string, _ http.Handler) {
		method, path, _ := strings.Cut(pattern, " ")
		id := c["Team portal"].ID
		if strings.HasPrefix(path, ui.PeoplePath) {
			id = bob
		}
		path = strings.ReplaceAll(path, "{id}", id.String())
		switch {
		case strings.HasSuffix(path, "/withdraw"):
			path += "?" + url.Values{"client_id": {published}, "resource": {endpoint}}.Encode()
		case strings.HasSuffix(path, "/approve"), strings.HasSuffix(path, "/dismiss"):
			path += "?" + url.Values{"client_id": {"https://editor.example.net/.well-known/oauth/client.json"}}.Encode()
		}
		methods[path] = append(methods[path], method)
	})
	if len(methods) < 18 {
		t.Fatalf("only %d addresses", len(methods))
	}
	return methods
}

// The screens belong to a person at a browser. Whoever has only a token of theirs must not reach them, also not to make a client that outlives it.
func TestNobodyGetsInWithoutASession(t *testing.T) {
	a := newApp(t)
	const token = "a-token-and-no-session"
	a.sessions.Store(token, &core.Principal{UserID: alice, UserName: "Alice Example", Credential: core.APIToken, CredentialID: uuid.New()})
	for path, methods := range addresses(t, a) {
		for who, secret := range map[string]string{"nobody": "", "an API token": token} {
			a.reset()
			for _, m := range methods {
				var form url.Values
				if m == http.MethodPost {
					form = url.Values{httpx.FormTokenField: {httpx.FormToken(secret)}}
				}
				if got := (&visitor{t: t, app: a, token: secret}).send(m, path, form); got.status != http.StatusUnauthorized && got.status != http.StatusForbidden {
					t.Errorf("%s %s as %s: %d", m, path, who, got.status)
				}
			}
			if calls, _ := a.made(); len(a.calls) > 0 || len(calls) > 0 {
				t.Errorf("%s as %s asks for %v", path, who, a.calls)
			}
		}
	}
}

// Nobody fills in a form, or answers a question, only to hear that it was not meant for them.
func TestFormsAreForThoseWhoMaySendThem(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	a.may = []string{string(core.AdminRead), string(core.AccountManage)}
	forms := 0
	for path, methods := range addresses(t, a) {
		if !slices.Contains(methods, http.MethodPost) {
			continue
		}
		forms++
		want := http.StatusForbidden
		if strings.HasPrefix(path, ui.ConsentsPath) { // what somebody has allowed themselves
			want = http.StatusOK
		}
		if got := v.get(path); got.status != want {
			t.Errorf("GET %s as somebody who may only look: %d", path, got.status)
		}
	}
	if forms < 10 {
		t.Errorf("only %d forms", forms)
	}
}

// After an error or a sign-in the browser comes back to the address of a form with GET.
func TestEveryAddressOfAFormCanBeOpened(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	for path, methods := range addresses(t, a) {
		if !slices.Contains(methods, "GET") {
			t.Errorf("%s has no page", path)
			continue
		}
		if got := v.get(path); got.status != http.StatusOK {
			t.Errorf("GET %s: %d\n%s", path, got.status, main(got.body))
		}
	}
	if calls, _ := a.made(); len(calls) > 0 {
		t.Errorf("looking has changed something: %v", calls)
	}
}

func TestNothingChangesWithoutTheTokenOfAForm(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	posts := 0
	for path, methods := range addresses(t, a) {
		if !slices.Contains(methods, "POST") {
			continue
		}
		posts++
		for name, change := range map[string]func(*http.Request, url.Values){
			"no token":      func(_ *http.Request, f url.Values) { f.Del(httpx.FormTokenField) },
			"another token": func(_ *http.Request, f url.Values) { f.Set(httpx.FormTokenField, httpx.FormToken("another session")) },
			"another origin": func(r *http.Request, _ url.Values) {
				r.Header.Set("Origin", "https://evil.example")
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			},
		} {
			a.reset()
			f := url.Values{httpx.FormTokenField: {httpx.FormToken(v.token)}}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gatehouse.example.com"+path, nil)
			r.Header.Set("Origin", "https://gatehouse.example.com")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			change(r, f)
			r = withBody(r, f)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: v.token})
			w := httptest.NewRecorder()
			a.ServeHTTP(w, r)
			if calls, _ := a.made(); w.Code != http.StatusForbidden || len(calls) > 0 {
				t.Errorf("POST %s with %s: %d, %v", path, name, w.Code, calls)
			}
		}
	}
	if posts < 12 {
		t.Errorf("only %d addresses take a form", posts)
	}
}

func TestAnUnknownThingIsNotFound(t *testing.T) {
	a := newApp(t)
	fill(t, a)
	v := a.visitor(t)
	nobody := uuid.New().String()
	for _, path := range []string{
		"/clients/" + nobody, "/clients/not-an-id", "/clients/" + nobody + "/edit", "/clients/" + nobody + "/block", "/clients/" + nobody + "/unblock",
		"/clients/" + nobody + "/delete", "/clients/" + nobody + "/secret", "/people/not-an-id/assistants", "/people/" + nobody + "/assistants",
		"/people/" + nobody + "/assistants/withdraw", "/clients/requests/approve", "/clients/requests/dismiss",
		"/account/assistants/withdraw?client_id=nothing&resource=nothing", "/people/" + bob.String() + "/assistants/withdraw?client_id=nothing",
	} {
		if got := v.get(path); got.status != http.StatusNotFound {
			t.Errorf("GET %s: %d", path, got.status)
		}
	}
}

// What the service refuses becomes a page that says so, and never the text of an unknown error.
func TestFailuresOfTheService(t *testing.T) {
	a := newApp(t)
	c := fill(t, a)
	fillConsents(t, a, admin.Ref{ID: alice})
	fillConsents(t, a, admin.Ref{ID: bob})
	fillRequests(t, a)
	v := a.visitor(t)
	portal, consent := ui.ClientPath(c["Team portal"].ID), []string{"client_id", published, "resource", endpoint}
	for _, x := range []struct {
		method, call, path string
		form               []string
	}{
		{"GET", "Clients", "/clients", nil},
		{"GET", "ClientRequests", "/clients", nil},
		{"GET", "ClientRequests", "/clients/requests", nil},
		{"GET", "Clients", ui.ApproveClientPath("https://editor.example.net/client.json"), nil},
		{"GET", "ClientRequests", ui.ApproveClientPath("https://editor.example.net/client.json"), nil},
		{"GET", "Client", portal, nil},
		{"GET", "MyConsents", "/account/assistants", nil},
		{"GET", "MyConsents", "/account/assistants/withdraw", nil},
		{"GET", "User", ui.PersonConsentsPath(bob), nil},
		{"GET", "UserConsents", ui.PersonConsentsPath(bob), nil},
		{"GET", "UserConsents", ui.PersonConsentsPath(bob) + "/withdraw", nil},
		{"POST", "DismissClientRequest", "/clients/requests/dismiss", []string{"client_id", "some-id-from-elsewhere"}},
		{"POST", "UpdateClient", portal + "/block", []string{}},
		{"POST", "DeleteClient", portal + "/delete", []string{}},
		{"POST", "NewClientSecret", portal + "/secret", []string{}},
		{"POST", "WithdrawConsent", "/account/assistants/withdraw", consent},
		{"POST", "WithdrawConsent", ui.PersonConsentsPath(bob) + "/withdraw", consent},
	} {
		send := func() answer {
			if x.method == "GET" {
				return v.get(x.path)
			}
			return v.post(x.path, x.form...)
		}
		a.fail = map[string]error{x.call: errStorage}
		got := send()
		got.hasNot(t, "went away")
		if got.status != http.StatusInternalServerError {
			t.Errorf("%s %s with a broken %s: %d", x.method, x.path, x.call, got.status)
		}
		a.fail = map[string]error{x.call: core.Errorf(core.Forbidden, "you may not do this here")}
		if x.call == "User" {
			continue // then the page goes without the name, see TestConsentsOfAPersonWithoutTheirName
		}
		got = send()
		got.has(t, "You may not do this here.")
		if got.status != http.StatusForbidden {
			t.Errorf("%s %s with a forbidden %s: %d", x.method, x.path, x.call, got.status)
		}
	}
}

var (
	raw    = regexp.MustCompile(`<img|<script>|onerror=alert\(1\)>[^&]`)
	hidden = regexp.MustCompile(`[\x{202a}-\x{202e}\x{2066}-\x{2069}\x{200b}-\x{200f}]`)
)

// Whatever a program calls itself, it is text, and the person sees every character of it.
func TestTextFromOutsideStaysText(t *testing.T) {
	a := newApp(t)
	who := admin.Ref{ID: bob, Name: hostileName}
	id := self(t, hostileName, "https://evil.example/"+url.PathEscape(hostileName))
	a.try(id, &who, 3, 0)
	a.try("<script>alert(1)</script>\u202e", &who, 3, 0)
	a.consents[alice] = []admin.Consent{
		{ClientID: id, Client: id, Resource: "https://evil.example/\u202e<script>alert(1)</script>", Scopes: []string{"<script>:\u202e"}},
		{ClientID: "x\u202e<script>", Client: hostileName, Resource: endpoint, Scopes: []string{core.ScopeMCP}},
	}
	a.consents[bob] = a.consents[alice]
	v := a.visitor(t)
	for _, path := range []string{
		"/clients/requests", ui.ApproveClientPath(id), ui.ApproveClientPath("<script>alert(1)</script>\u202e"),
		"/clients/requests/dismiss?" + url.Values{"client_id": {id}}.Encode(),
		"/account/assistants", "/account/assistants/withdraw?" + url.Values{"client_id": {id}, "resource": {"https://evil.example/\u202e<script>alert(1)</script>"}}.Encode(),
		ui.PersonConsentsPath(bob),
	} {
		got := v.get(path)
		if got.status != http.StatusOK {
			t.Errorf("GET %s: %d", path, got.status)
		}
		body := main(got.body)
		if found := raw.FindString(body); found != "" {
			t.Errorf("%s has %q as it came:\n%s", path, found, body)
		}
		// The values that a form sends back have to stay as they are; nobody reads them.
		if found := hidden.FindString(regexp.MustCompile(`<input type="hidden"[^>]*>|value="[^"]*"|href="[^"]*"`).ReplaceAllString(body, "")); found != "" {
			t.Errorf("%s has the invisible %+q", path, found)
		}
	}
}
