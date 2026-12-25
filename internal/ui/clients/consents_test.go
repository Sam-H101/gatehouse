package clients_test

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas"
	"example.com/gatehouse/internal/ui"
)

func TestMyConsents(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	const connect = `href="/account/connect"`
	none := v.get("/account/assistants")
	none.has(t, "You have not allowed any assistant", "Connect an assistant")
	if n := strings.Count(main(none.body), connect); n != 2 {
		t.Errorf("without an assistant, %d buttons lead to connecting one, and not one beside the title and one in the list", n)
	}
	fillConsents(t, a, admin.Ref{ID: alice})
	got := v.get("/account/assistants")
	if n := strings.Count(main(got.body), connect); n != 1 {
		t.Errorf("%d buttons lead to connecting another assistant", n)
	}
	got.has(t, "Desk Assistant", "assistant.example", "Connected", "Not connected", "Connect, Read files, Change files", "Team helper", "No agent", "gone.example.net", "Not registered here any more", "https://old.example.com/mcp")
	got.hasNot(t, `href="/agents/`) // people without a role cannot open it

	consent := []string{"client_id", published, "resource", endpoint}
	v.get("/account/assistants/withdraw?client_id=https%3A%2F%2Fassistant.example%2Foauth%2Fclient-metadata.json&resource=https%3A%2F%2Fgatehouse.example.com%2Fmcp").
		has(t, "Withdraw what you allowed Desk Assistant?", "It is signed out at once and cannot act for you any more.")
	done := v.post("/account/assistants/withdraw", consent...)
	if done.status != http.StatusSeeOther || done.header.Get("Location") != "/account/assistants" || done.message(t) != "Desk Assistant cannot act for you any more." {
		t.Errorf("%d %s %q", done.status, done.header.Get("Location"), done.message(t))
	}
	if left := len(a.consents[alice]); left != 2 {
		t.Errorf("%d are left", left)
	}
	if again := v.post("/account/assistants/withdraw", consent...); again.status != http.StatusNotFound {
		t.Errorf("a second time: %d", again.status)
	}
	// The same client for another address of Gatehouse is another consent.
	if other := v.post("/account/assistants/withdraw", "client_id", "https://gone.example.net/client.json", "resource", endpoint); other.status != http.StatusNotFound || len(a.consents[alice]) != 2 {
		t.Errorf("another resource: %d", other.status)
	}
}

// One's own page never touches what others have allowed, whatever the form says.
func TestWithdrawalKnowsWhoseItIs(t *testing.T) {
	a := newApp(t)
	fillConsents(t, a, admin.Ref{ID: bob})
	v := a.visitor(t)
	for _, extra := range [][]string{nil, {"id", bob.String()}, {"user", bob.String()}} {
		got := v.post("/account/assistants/withdraw", append([]string{"client_id", published, "resource", endpoint}, extra...)...)
		if got.status == http.StatusSeeOther || len(a.consents[bob]) != 3 {
			t.Errorf("%v: %d", extra, got.status)
		}
	}
}

func TestConsentsOfAPerson(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	path := ui.PersonConsentsPath(bob)
	none := v.get(path)
	none.has(t, "No assistants", "Assistants of Bob Example", `href="/people/`+bob.String()+`"`)
	none.hasNot(t, "Connect an assistant") // nobody can do that for somebody else
	fillConsents(t, a, admin.Ref{ID: bob})
	v.get(path).has(t, "Desk Assistant", `href="/agents/team-helper"`)
	got := v.post(path+"/withdraw", "client_id", published, "resource", endpoint)
	if calls, _ := a.made(); got.status != http.StatusSeeOther || got.header.Get("Location") != path || got.message(t) != "Desk Assistant cannot act for Bob Example any more." || !slices.Equal(calls, []string{"WithdrawConsent"}) {
		t.Errorf("%d %s %q %v", got.status, got.header.Get("Location"), got.message(t), calls)
	}
}

func TestConsentsOfAPersonWithoutTheirName(t *testing.T) {
	a := newApp(t)
	a.hidden = true
	fillConsents(t, a, admin.Ref{ID: bob})
	got := a.visitor(t).get(ui.PersonConsentsPath(bob))
	got.has(t, "Assistants of this person", "Desk Assistant")
	got.hasNot(t, "Bob Example")
}

// ---- The pages of the authorization server ----

func TestConsentPage(t *testing.T) {
	a := newApp(t)
	p := withTools(t, a, 23)
	v := a.visitor(t)
	got := v.get(a.consent("first", nil))
	got.has(t, "Desk Assistant", "wants to use Gatehouse as you", "assistant.example", "Create, change and delete files in workspaces", "Stay connected for up to 90 days",
		"Team helper", "At the moment 18 tools, of which 5 can change something", `action="/oauth/consent"`, `name="transaction" value="once-and-in-this-session-only"`,
		`name="decision" value="allow"`, `name="decision" value="deny"`, `name="`+httpx.FormTokenField+`"`)
	got.hasNot(t, "Allow this only if you have just started it yourself", "Run something", `<nav`, "New</")

	// The same weight for both answers: nothing but the text and the value is different.
	if n := strings.Count(got.body, "<noscript>"); n != 2 || strings.Count(got.body, "data-late disabled") != 2 {
		t.Errorf("a button decides at once: %d", n)
	}
	page := strings.NewReplacer(`value="allow"`, "", `value="deny"`, "", ">Allow<", "><", ">Refuse<", "><").Replace(got.body)
	_, page, _ = strings.Cut(page, `<div class="buttons even">`)
	buttons := strings.SplitN(page, "</noscript>", 3)
	if last, _, _ := strings.Cut(buttons[len(buttons)-1], "</div>"); len(buttons) != 3 || strings.Join(strings.Fields(buttons[0]), " ") != strings.Join(strings.Fields(strings.TrimPrefix(strings.TrimSpace(buttons[1]), strings.TrimSpace(last))), " ") {
		t.Errorf("the answers differ: %q", buttons)
	}

	// The policy is asked for the person, the agent of the client and the scopes that the client wants, and not for what the session may do.
	who := p.asked
	if who == nil || who.UserID != alice || who.AgentID != helper.ID || who.ClientID != published || who.Credential != core.AccessToken || !slices.Equal(who.Scopes, []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite}) {
		t.Errorf("asked about %+v", who)
	}

	// The headers that were set before stay: where the form may lead, and that no other page may show this one inside itself.
	csp := got.header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://assistant.example") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("policy %q", csp)
	}
	if got.header.Get("X-Frame-Options") != "DENY" || got.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%v", got.header)
	}
}

// The page after the answer leads on by itself (oauthas sets the header for that). Its link is for browsers that wait before they open an app, so
// it has to lead to a scheme of an app as well.
func TestReturnPage(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	for name, x := range map[string]struct{ to, want string }{
		"web": {`https://assistant.example/cb?code=a&state="b"`, `href="https://assistant.example/cb?code=a&amp;state=&#34;b&#34;"`},
		"app": {"com.example.pocket:/cb?code=a", `href="com.example.pocket:/cb?code=a"`},
	} {
		got := v.get(a.show("return-"+name, func(p oauthas.Pages, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Refresh", "0; url="+x.to)
			p.ShowReturn(w, r, oauthas.Return{Client: "Desk\u202e", To: x.to})
		}))
		got.has(t, x.want, `Desk\u202e`, "If nothing happens, go on by hand.")
		got.hasNot(t, "<nav", "<form")
		if got.status != http.StatusOK || got.header.Get("Refresh") != "0; url="+x.to || got.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v", name, got.status, got.header)
		}
	}
}

func TestConsentPageWarns(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	const warning = "Allow this only if you have just started it yourself"
	v.get(a.consent("loopback", func(c *oauthas.Consent) { c.Local, c.RedirectHost = true, "127.0.0.1:49152" })).has(t, warning, "this computer", "127.0.0.1:49152")
	v.get(a.consent("app", func(c *oauthas.Consent) { c.Local, c.RedirectHost, c.RedirectScheme = true, "", "com.example.app" })).has(t, warning, "com.example.app:", "an app on this device")
	short := v.get(a.consent("short", func(c *oauthas.Consent) { c.Stays, c.StaysNew = 0, false }))
	short.has(t, "Do this for a short time only")
	short.hasNot(t, "Stay connected")
}

// Where a program comes from and where the answer goes are the two things that a name cannot fake.
func TestConsentPageSaysWhoAsks(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	for name, x := range map[string]struct {
		change   func(*oauthas.Consent)
		from, to string
	}{
		"same":      {nil, "assistant.example", "assistant.example"},
		"elsewhere": {func(c *oauthas.Consent) { c.RedirectHost = "other.example" }, "assistant.example", "other.example not the address that it comes from"},
		"loopback":  {func(c *oauthas.Consent) { c.Local, c.RedirectHost = true, "127.0.0.1:49152" }, "assistant.example", "127.0.0.1:49152 this computer"},
		"app":       {func(c *oauthas.Consent) { c.Local, c.RedirectHost, c.RedirectScheme = true, "", "com.example.app" }, "assistant.example", "com.example.app: the app that opens such addresses"},
		"itself":    {func(c *oauthas.Consent) { c.ClientID, c.ClientHost = self(t, "Notes"), "" }, "Not known: it registered itself, and an administrator approved it", "assistant.example"},
		"by-hand":   {func(c *oauthas.Consent) { c.ClientID, c.ClientHost = "client-a", "" }, "An administrator here, who added it by hand", "assistant.example"},
	} {
		body := v.get(a.consent(name, x.change)).body
		if from, to := fact(body, "Comes from"), fact(body, "Sends you back to"); from != x.from || to != x.to {
			t.Errorf("%s: from %q to %q, want %q and %q", name, from, to, x.from, x.to)
		}
	}
}

// fact is the text of one line of ui.Facts.
func fact(body, name string) string {
	_, rest, _ := strings.Cut(body, "<dt>"+name+"</dt>")
	value, _, _ := strings.Cut(rest, "</dd>")
	return strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(value, " ")), " ")
}

func TestConsentPageShowsWhatIsNew(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	more := v.get(a.consent("more", func(c *oauthas.Consent) { c.Before, c.StaysNew, c.Scopes = true, false, scopes("mcp", "+code:run") }))
	more.has(t, "It now wants more, and that is marked as new.")
	if n := strings.Count(more.body, "New</"); n != 1 {
		t.Errorf("%d things are marked as new\n%s", n, main(more.body))
	}
	v.get(a.consent("same", func(c *oauthas.Consent) { c.Before, c.StaysNew, c.Scopes = true, false, scopes("mcp") })).has(t, "Nothing is new.")
	// The rights are the same. New is that the assistant stays connected.
	stays := v.get(a.consent("stays", func(c *oauthas.Consent) { c.Before, c.StaysNew, c.Scopes = true, true, scopes("mcp") }))
	stays.has(t, "It now wants more, and that is marked as new.")
	stays.hasNot(t, "Nothing is new.")
	if _, line, _ := strings.Cut(stays.body, "Stay connected for up to 90 days, without asking you again"); strings.Count(stays.body, "New</") != 1 || !strings.Contains(line, "New</") {
		t.Errorf("the lasting connection is not marked as new\n%s", main(stays.body))
	}
}

// When it is not certain what the agent can do, the page says the rule and invents nothing.
func TestConsentPageWithoutTools(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	const rule = "can do only what both you and this agent may do"
	unknown := func(name string, change func(*oauthas.Consent)) {
		t.Helper()
		got := v.get(a.consent(name, change))
		got.has(t, rule)
		got.hasNot(t, "At the moment")
	}
	unknown("no-snapshot", nil)
	withTools(t, a, 5)
	unknown("not-in-the-snapshot", func(c *oauthas.Consent) { c.ClientID = "https://new.example/c.json" })
	unknown("another-agent", func(c *oauthas.Consent) { c.Agent = "Changed a moment ago" })
	withTools(t, a, 0)
	v.get(a.consent("nothing", nil)).has(t, "At the moment that is nothing")
	withTools(t, a, 1)
	v.get(a.consent("one", nil)).has(t, "At the moment 1 tool, which only reads")
	withTools(t, a, 2)
	v.get(a.consent("two", nil)).has(t, "At the moment 2 tools, of which 1 can change something")
	withTools(t, a, 1100)
	got := v.get(a.consent("many", nil))
	got.has(t, "880 tools, of which 220 can change something", "20 more", "460 more")
	if n := strings.Count(got.body, "<li>"); n > 420 {
		t.Errorf("%d lines", n)
	}
}

func TestBlockedPages(t *testing.T) {
	a := newApp(t)
	const review = "Review it now"
	noted := oauthas.Blocked{Why: oauthas.NotApproved, ClientID: published, ClientHost: "assistant.example", Person: "Bob Example", Noted: true}
	for name, x := range map[string]struct {
		b         oauthas.Blocked
		has, lack []string
	}{
		"noted":     {noted, []string{"This assistant is not approved yet", "Administrators can see your request now", published, review}, []string{"Nobody has been told"}},
		"not-noted": {oauthas.Blocked{Why: oauthas.NotApproved, ClientID: published, ClientHost: "assistant.example"}, []string{"Nobody has been told", review}, nil},
		"itself": {
			oauthas.Blocked{Why: oauthas.NotApproved, Client: "Notes", SelfNamed: true, ClientID: self(t, "Notes"), Redirects: []string{"http://127.0.0.1/cb"}},
			[]string{"A program that calls itself “<bdi>Notes</bdi>”", "Not known: it registered itself", "on your own device", review},
			nil,
		},
		"unknown":  {oauthas.Blocked{Why: oauthas.NotApproved, ClientID: "some-id"}, []string{"The program uses an ID that is not known here"}, []string{review, "approve it first"}},
		"refused":  {oauthas.Blocked{Why: oauthas.Refused, Client: "Desk Assistant", ClientID: published}, []string{"This assistant is blocked", "An administrator has blocked"}, []string{review}},
		"disabled": {oauthas.Blocked{Why: oauthas.AgentDisabled, Client: "Desk Assistant", ClientID: published}, []string{"This assistant is switched off"}, []string{review}},
	} {
		got := a.visitor(t).get(a.blocked(name, x.b))
		if got.status != http.StatusForbidden {
			t.Errorf("%s: %d", name, got.status)
		}
		got.has(t, x.has...)
		got.hasNot(t, x.lack...)
	}
	a.may = nil
	got := a.visitor(t).get("/show/noted")
	got.has(t, "Administrators can see your request now")
	got.hasNot(t, review)
}

func TestErrorPages(t *testing.T) {
	a := newApp(t)
	draw := func(name string, status int, text string) string {
		return a.show(name, func(p oauthas.Pages, w http.ResponseWriter, r *http.Request) { p.ShowError(w, r, status, text) })
	}
	v := a.visitor(t)
	got := v.get(draw("expired", http.StatusForbidden, "This page has expired. <b>"))
	got.has(t, "The assistant could not connect", "This page has expired. &lt;b&gt;", "Request <code>", `href="/"`)
	if got.status != http.StatusForbidden {
		t.Error(got.status)
	}
	// Somebody is still signed in, and has to show again who they are. The page has a link for that: the policy of the question would stop a redirect.
	got = v.get(draw("too-old", http.StatusUnauthorized, "You signed in too long ago to allow this."))
	got.has(t, "Sign in again</h1>", "You signed in too long ago to allow this. Nothing has been allowed yet.", `href="/auth/login?again=1&amp;return=%2F`)
	if got.status != http.StatusUnauthorized || got.header.Get("Location") != "" {
		t.Error(got.status, got.header)
	}
	path := draw("ended", http.StatusUnauthorized, "Your session has ended.")
	v.token = "ended"
	got = v.get(path)
	got.has(t, "Your session has ended.", `href="/?return=%2Fshow%2Fended"`)
	if got.status != http.StatusUnauthorized {
		t.Error(got.status)
	}
	other := v.get(draw("nobody", http.StatusBadRequest, "The address is not complete."))
	other.has(t, "The address is not complete.")
	if other.status != http.StatusBadRequest {
		t.Error(other.status)
	}
}

func TestPagesShowTextFromOutsideAsText(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t)
	for _, path := range []string{
		a.consent("hostile", func(c *oauthas.Consent) {
			c.Client, c.Person, c.Agent, c.ClientHost, c.RedirectHost = hostileName, hostileName, hostileName, "a\u202e<img>", "b\u202e<img>"
			c.Scopes = scopes("+<script>\u202e")
		}),
		a.consent("hostile-scheme", func(c *oauthas.Consent) { c.RedirectHost, c.RedirectScheme = "", "x\u202e<img>" }),
		a.blocked("hostile-blocked", oauthas.Blocked{
			Why: oauthas.NotApproved, Client: hostileName, SelfNamed: true, ClientID: "<script>\u202e", ClientHost: "a\u202e<img>", Person: hostileName, Redirects: []string{"x\u202e:<img>"},
		}),
	} {
		got := v.get(path)
		body := main(got.body)
		if found := raw.FindString(body) + hidden.FindString(body); found != "" {
			t.Errorf("%s has %+q as it came:\n%s", path, found, body)
		}
	}
}
