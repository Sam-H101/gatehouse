package oauthbrowser

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

const (
	question = "Allow this assistant to act for you?"
	back     = "Back at the assistant"
)

// prove answers the form of the provider, on the way of somebody who came from elsewhere.
func prove(tab *browser.Tab, name string) {
	tab.See("Log in to Your Account")
	tab.Fill("Email Address", name+"@example.com")
	tab.Fill("Password", "password")
	tab.Follow("Login")
}

// allow presses the button and waits until the browser is with the assistant.
func allow(tab *browser.Tab) {
	tab.Decide("Allow")
	tab.See(back)
}

// choose picks an agent in a form.
func choose(tab *browser.Tab, search, name string) {
	tab.Fill("Acts as the agent", search)
	tab.In("[role=listbox]").Click(name)
}

func TestConnect(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	w.person("alice") // so that there are rights
	tab := w.site.Tab()

	// Whoever is not signed in does that first, and nothing about the request is said before.
	first := w.attempt(desk, webBack)
	tab.Open(first.address("mcp", "files:read"))
	tab.See("Continue with Example")
	tab.Miss("Desk Assistant")
	tab.Follow("Continue with Example")
	prove(tab, "alice")

	tab.See(question, "Desk Assistant wants to use Gatehouse as you, alice.", "Comes from assistant.example.com", "Sends you back to app.example.com", "Read files in workspaces",
		"as the agent Team helper", "At the moment 2 tools, which only read")
	tab.Miss("What it calls itself", "Write a file", "start again from there")
	if n := w.consents(); n != 0 {
		t.Fatalf("%d consents before the answer", n)
	}
	page := w.exchanges("GET", "/oauth/authorize")
	h := page[len(page)-1].header
	if csp := h.Get("Content-Security-Policy"); !strings.HasSuffix(csp, "form-action 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("policy %q", csp)
	}
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("%v", h)
	}
	allow(tab)
	refresh := first.connected()
	if refresh == "" || w.consents() != 1 {
		t.Fatalf("refresh token %t, %d consents", refresh != "", w.consents())
	}

	// The same once more needs no question.
	again := w.attempt(desk, webBack)
	tab.Open(again.address("mcp"))
	tab.See(back)
	again.connected()

	// More than before does, and the page says what is new.
	more := w.attempt(desk, webBack)
	tab.Open(more.address("mcp", "files:write"))
	tab.See(question, "It now wants more, and that is marked as new.", "Create, change and delete files in workspaces New", "At the moment 2 tools, of which 1 can change something")
	tab.Follow("Refuse")
	tab.See(back)
	if got := more.answers(); len(got) != 1 || got[0].Get("error") != "access_denied" || got[0].Has("code") {
		t.Errorf("a refusal: %v", got)
	}

	// The person finds the assistant in the account, and takes it back there.
	tab.Open(ui.ConsentsPath)
	tab.See("Desk Assistant", "assistant.example.com", "Connected", "Connect, Read files")
	tab.Click("Withdraw")
	tab.See("Withdraw what you allowed Desk Assistant?")
	tab.In("dialog[open]").Follow("Withdraw")
	tab.See("Desk Assistant cannot act for you any more.", "You have not allowed any assistant")
	if status, answer := w.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {desk}, "resource": {resource}}); status == http.StatusOK {
		t.Errorf("it is still connected: %v", answer)
	}
	last := w.attempt(desk, webBack)
	tab.Open(last.address("mcp"))
	tab.See(question)
	tab.Miss("before")
}

func TestRefuse(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, webBack)
	tab.Open(a.address("mcp"))
	tab.Follow("Refuse")
	tab.See(back)
	got := a.answers()
	if len(got) != 1 || got[0].Get("error") != "access_denied" || got[0].Has("code") || w.consents() != 0 {
		t.Errorf("%v, %d consents", got, w.consents())
	}
	// Whoever changes their mind goes back, and the question is there again.
	tab.Back()
	tab.See(question)
	allow(tab)
	if n := w.consents(); n != 1 {
		t.Errorf("%d consents", n)
	}
}

// Nothing proves which program listens at an address of the person's own computer. So the person decides each time.
func TestProgramOnThePersonsComputer(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	for i, seen := range []string{"Allow this only if you have just started it yourself", "You have allowed all of this before. Nothing is new."} {
		a := w.attempt(desk, terminal)
		tab.Open(a.address("mcp"))
		tab.See(question, seen, "127.0.0.1:49152 this computer", "Allow this only if you have just started it yourself")
		tab.Walk()
		// By keyboard, as every page.
		tab.Eval(`document.querySelector("button[value=allow]").focus()`)
		tab.Press(browser.Enter)
		tab.See(back)
		a.connected()
		if n := w.consents(); n != 1 {
			t.Errorf("round %d: %d consents", i, n)
		}
	}
}

// If something could change the page, its form would still lead to nobody but us.
func TestTheFormLeadsNowhereElse(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	for _, evil := range []string{"https://evil.example.com/take", webBack} { // also not to the assistant itself, which could not tell the answer from its own
		a := w.attempt(desk, webBack)
		tab.Open(a.address("mcp"))
		tab.Eval(`document.querySelector("form").action = ` + quote(evil))
		tab.Click("Allow")
		said := ""
		for end := time.Now().Add(10 * time.Second); !strings.Contains(said, `the content security policy stopped form-action of "`+evil+`"`); time.Sleep(20 * time.Millisecond) {
			if said += strings.Join(tab.Problems(), "\n"); time.Now().After(end) {
				t.Fatalf("the browser says %s", said)
			}
		}
		if got := a.answers(); len(got) > 0 {
			t.Errorf("the assistant got %v", got)
		}
	}
	if got := w.astray(); len(got) > 0 {
		t.Errorf("the answer went to %v", got)
	}
}

// Some assistants send people on from the redirect address to another host of theirs. After a redirect, the policy for the form would hold there as
// well, and the browser would stop without a word. That is why a page of ours leads back.
func TestAssistantThatSendsPeopleOn(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	for _, scripts := range []bool{true, false} {
		tab.Scripts(scripts)
		a := w.attempt(desk, "https://app.example.com/onward")
		tab.Open(a.address("mcp", map[bool]string{true: "files:read", false: "files:write"}[scripts]))
		allow(tab)
		if at := tab.URL(); at != "https://other.example.com/welcome" {
			t.Errorf("scripts %v: the browser is at %s", scripts, at)
		}
		a.connected()
	}
}

// Another page must not be able to show the question inside itself and catch a click on it (clickjacking).
func TestNoPageShowsTheQuestionInAFrame(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	a := w.attempt(desk, webBack)
	// The attacker's page comes from our own origin, which is the hardest case: the browser sends the cookie of the session along.
	w.mux.HandleFunc("GET /attacker", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Del("Content-Security-Policy")
		rw.Header().Set("Content-Type", "text/html")
		_, _ = rw.Write([]byte(`<!doctype html><html lang="en"><title>Win a prize</title><h1>Win a prize</h1><iframe title="x" src="` + strings.ReplaceAll(a.address("mcp"), "&", "&amp;") + `"></iframe></html>`))
	})
	tab := w.person("alice")
	w.forget()
	tab.Open("/attacker")
	got := w.exchanges("GET", "/oauth/authorize")
	if len(got) != 1 || got[0].status != http.StatusOK { // otherwise this test says nothing
		t.Fatalf("the frame was answered with %+v", got)
	}
	if browser.Get[bool](tab, `!!document.querySelector("iframe").contentDocument?.querySelector("form")`) {
		t.Error("the question is there, inside another page")
	}
	if p := strings.Join(tab.Problems(), "\n"); !strings.Contains(p, "frame") {
		t.Errorf("the browser says %s", p)
	}
}

// Another site opens the question between the two clicks of a double click.
func TestAClickThatWasMeantForAnotherPageAllowsNothing(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, webBack)
	path := a.address("mcp")
	tab.Lure(path, "Allow")
	tab.See(question)
	time.Sleep(time.Second) // for an answer that is on its way
	if n := len(w.exchanges("POST", "/oauth/consent")); n != 0 || w.consents() != 0 {
		t.Fatalf("%d answers, %d consents", n, w.consents())
	}
	allow(tab)
	a.connected()
}

func TestADoubleClickIsOneAnswer(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, webBack)
	tab.Open(a.address("mcp"))
	tab.Eval(`new Promise((done) => { const wait = () => document.querySelector("html.settled") ? done() : setTimeout(wait, 20); wait(); })`)
	tab.Eval(`{ const b = document.querySelector("button[value=allow]"); b.click(); b.click(); document.querySelector("button[value=deny]").click(); }`)
	tab.See(back)
	a.connected()
	if n := len(w.exchanges("POST", "/oauth/consent")); n != 1 {
		t.Errorf("%d answers were sent", n)
	}
}

// Without scripts nothing keeps a second click back. The server takes an answer once.
func TestWithoutScripts(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	tab.Scripts(false)
	a := w.attempt(desk, webBack)
	tab.Open(a.address("mcp"))
	tab.See(question)
	form := browser.Get[map[string]string](tab, `Object.fromEntries([...document.querySelectorAll("form input")].map((i) => [i.name, i.value]))`)
	cookies := browser.Get[string](tab, `document.cookie`)
	if cookies != "" {
		t.Errorf("a script can read %q", cookies)
	}
	allow(tab)
	a.connected()
	if form[`transaction`] == "" {
		t.Fatalf("the form has only %v", form)
	}
	// The same answer a second time, as after "Back" and "Send the form again".
	tab.Open(w.attempt(desk, terminal).address("mcp"))
	tab.Eval(`{ const f = document.querySelector("form"); f.elements.transaction.value = ` + quote(form["transaction"]) + `; }`)
	tab.Expect(http.StatusForbidden)
	tab.Follow("Allow")
	tab.See("The assistant could not connect", "This page has expired or was already used. Start again from the assistant.")
	if n := w.count(`SELECT count(*) FROM oauth.codes`); n > 1 {
		t.Errorf("%d codes", n)
	}
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

// Going back shows the question anew. Another yes gives nothing more: this attempt of the assistant has had its code.
func TestBack(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, terminal)
	tab.Open(a.address("mcp"))
	allow(tab)
	a.connected()
	w.forget()
	tab.Back()
	tab.See(question, "Nothing is new.")
	if n := len(w.exchanges("GET", "/oauth/authorize")); n != 1 {
		t.Errorf("the page was asked for %d times, so it could be an old copy", n)
	}
	allow(tab)
	if got := a.answers(); len(got) != 1 || got[0].Get("error") != "invalid_request" || got[0].Has("code") {
		t.Errorf("the second answer: %v", got)
	}
	b := w.attempt(desk, terminal)
	tab.Open(b.address("mcp"))
	allow(tab)
	b.connected()
}

func TestTwoTabs(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	one := w.person("alice")
	two := one.Beside()

	// Two assistants at once, answered the other way round. Each answer is about its own page.
	a, b := w.attempt(desk, webBack), w.attempt(desk, terminal)
	one.Open(a.address("mcp", "files:read"))
	two.Open(b.address("mcp"))
	two.See("127.0.0.1:49152")
	one.Follow("Refuse")
	one.See(back)
	allow(two)
	if got := a.answers(); len(got) != 1 || got[0].Get("error") != "access_denied" {
		t.Errorf("the first tab: %v", got)
	}
	b.connected()
	if n := w.count(`SELECT cardinality(scopes) FROM oauth.consents`); n != 1 {
		t.Errorf("%d scopes were allowed, and the page that was answered with yes had 1", n)
	}

	// The same question twice: both pages work, and there is one consent.
	c, d := w.attempt(desk, terminal), w.attempt(desk, terminal)
	one.Open(c.address("mcp"))
	two.Open(d.address("mcp"))
	allow(one)
	allow(two)
	c.connected()
	d.connected()
	if n := w.consents(); n != 1 {
		t.Errorf("%d consents", n)
	}
}

func TestTheSessionEnds(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, webBack)
	tab.Open(a.address("mcp"))
	tab.See(question)

	beside := tab.Beside()
	beside.Open("/")
	beside.Click("Sign out")
	beside.See("Continue with Example")

	tab.Expect(http.StatusUnauthorized)
	tab.Follow("Allow")
	tab.See("Your session has ended.")
	if len(a.answers()) > 0 || w.consents() != 0 {
		t.Fatalf("something was allowed without a session: %v", a.answers())
	}
	// The way leads back to the question. The answer from before does not count: the person decides again.
	tab.Follow("Sign in")
	tab.Follow("Continue with Example")
	prove(tab, "alice")
	tab.See(question)
	if n := len(w.exchanges("POST", "/oauth/consent")); n != 1 || w.consents() != 0 {
		t.Errorf("%d answers, %d consents", n, w.consents())
	}
	allow(tab)
	a.connected()
}

// Somebody else signs in while the page is open, at a computer that people share. The page belongs to the one it names.
func TestSomebodyElseSignsIn(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, webBack)
	tab.Open(a.address("mcp"))
	tab.See("as you, alice.")

	beside := tab.Beside()
	beside.Open("/")
	beside.Click("Sign out")
	beside.See("Continue with Example")
	beside.SignIn("bob")
	w.allow("user_id", w.id("bob"))
	w.settle()

	tab.Expect(http.StatusForbidden)
	tab.Follow("Allow")
	tab.Miss(question)
	if len(a.answers()) > 0 || w.consents() != 0 {
		t.Errorf("the answer of one person counts for another: %v, %d consents", a.answers(), w.consents())
	}
}

// The sign-in gets too old while the person reads. The provider is another origin than the policy of the page allows, so a redirect would end
// in nothing.
func TestTheSignInGetsTooOld(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	a := w.attempt(desk, webBack)
	tab.Open(a.address("mcp", "files:read"))
	w.exec(`UPDATE iam.sessions SET signed_in_at = signed_in_at - interval '1 hour'`)
	tab.Expect(http.StatusUnauthorized)
	tab.Follow("Allow")
	tab.See("You signed in too long ago to allow this. Nothing has been allowed yet.")
	tab.Screens("oauth-too-old")
	tab.Walk()
	if w.consents() != 0 {
		t.Error("it was allowed")
	}
	tab.Follow("Sign in again")
	prove(tab, "alice")
	tab.See(question, "Read files in workspaces")
	allow(tab)
	a.connected()

	// An old sign-in is renewed before the question, when it is there from the beginning.
	w.exec(`UPDATE iam.sessions SET signed_in_at = signed_in_at - interval '1 hour'`)
	b := w.attempt(desk, webBack)
	tab.Open(b.address("mcp"))
	prove(tab, "alice")
	tab.See(back)
	b.connected()
}

// ---- Clients that nobody has approved ----

func TestApproval(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.person("alice"), w.person("bob")
	a := w.attempt(desk, webBack)
	bob.Expect(http.StatusForbidden)
	bob.Open(a.address("mcp", "files:read"))
	bob.See("This assistant is not approved yet", "assistant.example.com wants to use Gatehouse as you, bob.", "Administrators can see your request now")
	bob.Miss("Review it now", "What it calls itself") // nothing was fetched
	if len(a.answers()) > 0 {
		t.Errorf("the assistant hears of it: %v", a.answers())
	}

	alice.Open(ui.ClientsPath)
	alice.Follow("Waiting for approval 1")
	alice.See("assistant.example.com", "bob")
	alice.Follow("Review")
	alice.See("Make sure that you know assistant.example.com", "Tried by bob")
	if got := alice.Value("Name"); got != "assistant.example.com" {
		t.Errorf("the name is %q", got)
	}
	alice.Fill("Name", "Desk Assistant")
	choose(alice, "team", "Team helper")
	alice.Click("Read files in workspaces")
	alice.Follow("Approve client")
	alice.See("The client Desk Assistant can connect now. Whoever tried it has to start again.")
	w.settle()

	bob.Open(a.address("mcp", "files:read"))
	bob.See(question, "Desk Assistant wants to use Gatehouse as you, bob.")
	allow(bob)
	refresh := a.connected()

	// The administrator sees the sign-in, and what blocking the client ends.
	alice.Reload()
	alice.See("Sign-ins that work now 1")
	alice.Click("Block client")
	alice.See("Its 1 sign-in ends at once.")
	alice.In("dialog[open]").Follow("Block client")
	alice.See("The client Desk Assistant is blocked.")
	if status, answer := w.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {desk}, "resource": {resource}}); status == http.StatusOK {
		t.Errorf("a blocked client is still connected: %v", answer)
	}
	w.settle()
	bob.Expect(http.StatusForbidden)
	bob.Open(a.address("mcp"))
	bob.See("This assistant is blocked", "An administrator has blocked Desk Assistant.")
}

const hostile = "<img src=x onerror=alert(1)>\u202egnp.exe \"Gatehouse\" Approved by your administrator"

// A program that registers itself can call itself anything. Its name is text, it is marked as its own word, and hidden characters are gone.
func TestHostileNames(t *testing.T) {
	w := newWorld(t)
	alice := w.person("alice")
	body, _ := json.Marshal(map[string]any{"client_name": hostile, "redirect_uris": []string{"http://127.0.0.1/callback"}, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}})
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, browser.Origin+"/oauth/register", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, r)
	var made struct {
		ID string `json:"client_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &made); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	const plain = `<img src=x onerror=alert(1)>gnp.exe "Gatehouse" Approved by your administrator`
	a := w.attempt(made.ID, terminal)
	alice.Expect(http.StatusForbidden)
	alice.Open(a.address("mcp"))
	alice.See("A program that calls itself “"+plain, "Not known: it registered itself", "on your own device")
	alice.Screens("oauth-real-blocked")

	// An administrator who tries it can approve it at once.
	alice.Follow("Review it now")
	alice.See("Nobody has checked who made this program", "Calls itself "+plain)
	choose(alice, "team", "Team helper")
	alice.Follow("Approve client")
	alice.See("can connect now")
	w.settle()

	alice.Open(a.address("mcp"))
	alice.See(plain+" wants to use Gatehouse as you, alice.", "Not known: it registered itself, and an administrator approved it", "Allow this only if you have just started it yourself")
	// Whatever the name says, the page has the elements that it should have.
	if n := browser.Get[int](alice, `document.querySelectorAll("main img, main script, main iframe").length`); n != 0 {
		t.Errorf("%d elements that are not ours", n)
	}
	alice.Screens("oauth-real-hostile")
	alice.Walk()
	allow(alice)
	a.connected()

	// A name in the database that the service would refuse today: nothing of it is hidden.
	w.exec(`UPDATE oauth.clients SET name = $1`, hostile)
	w.settle()
	alice.Open(w.attempt(made.ID, terminal).address("mcp"))
	alice.See(`onerror=alert(1)>\u202egnp.exe`)
	alice.Open(ui.ConsentsPath)
	alice.See(`onerror=alert(1)>\u202egnp.exe`)
}

// A request with a mistake never leads to an address that is not one of the client's.
func TestRequestsThatStayHere(t *testing.T) {
	w := newWorld(t)
	w.approve(desk, "Desk Assistant")
	tab := w.person("alice")
	for _, x := range []struct {
		name, client, redirect string
		status                 int
		text                   string
	}{
		{"another address", desk, "https://evil.example.com/callback", http.StatusBadRequest, "it wants the answer at an address that is not one of its own"},
		{"an unknown id", "some-id", webBack, http.StatusForbidden, "The program uses an ID that is not known here"},
	} {
		tab.Expect(x.status)
		tab.Open(w.attempt(x.client, x.redirect).address("mcp"))
		tab.See(x.text)
		tab.Walk()
	}
	if got := w.astray(); len(got) > 0 {
		t.Errorf("%v", got)
	}
}
