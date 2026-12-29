package ops_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/ops"
)

var noon = time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)

// start is an app at noon and somebody who looks at it.
func start(t testing.TB, changes ...func(*world)) (*app, *visitor) {
	t.Helper()
	w := newWorld(noon)
	for _, f := range changes {
		f(w)
	}
	a := newApp(t, w)
	return a, a.visitor(t)
}

func failing(method string, err error) func(*world) {
	return func(w *world) { w.fail[method] = err }
}

func only(may ...core.Action) func(*world) { return func(w *world) { w.may = may } }

func TestNewWantsItsParts(t *testing.T) {
	a, _ := start(t)
	full := ops.Options{UI: new(ui.UI), Audit: a.world, Decisions: a.world, System: a.world, Account: a.world, Endpoint: endpoint, TokenMax: time.Hour}
	if _, err := ops.New(full); err != nil {
		t.Errorf("all that is required: %v", err)
	}
	for name, change := range map[string]func(*ops.Options){
		"pages": func(o *ops.Options) { o.UI = nil }, "log": func(o *ops.Options) { o.Audit = nil }, "decisions": func(o *ops.Options) { o.Decisions = nil },
		"system": func(o *ops.Options) { o.System = nil }, "account": func(o *ops.Options) { o.Account = nil }, "endpoint": func(o *ops.Options) { o.Endpoint = "" },
	} {
		o := full
		change(&o)
		if _, err := ops.New(o); err == nil {
			t.Errorf("nobody misses the %s", name)
		}
	}
}

// addresses are all that the screens register, with real ids in them, and their methods.
func addresses(a *app) map[string][]string {
	out := map[string][]string{}
	for _, p := range a.patterns {
		method, path, _ := strings.Cut(p, " ")
		switch {
		case strings.HasPrefix(path, "/confirm/"):
			path = "/confirm/" + id(109).String()
		case strings.HasPrefix(path, "/audit/{"):
			path = "/audit/" + id(10_119).String()
		case strings.HasPrefix(path, ui.MyTokensPath+"/{"):
			path = ui.MyTokensPath + "/" + id(51).String() + "/revoke"
		case strings.HasPrefix(path, ui.StandingPath+"/{"):
			path = ui.StandingPath + "/" + id(804).String() + "/end"
		case strings.HasPrefix(path, ui.MySessionsPath+"/{"):
			path = ui.MySessionsPath + "/" + id(32).String() + "/end"
		}
		path = strings.NewReplacer("{name}", "files_read", "{purpose}", "audit_signing").Replace(path)
		out[path] = append(out[path], method)
	}
	return out
}

func TestRoutes(t *testing.T) {
	a, v := start(t)
	all := addresses(a)
	if len(all) != 23 {
		t.Errorf("%d addresses", len(all))
	}
	stranger := &visitor{t, a, map[string]string{}}
	for path, methods := range all {
		if path == ui.MySessionsPath+"/others/end" { // the pattern with an id answers for it
			methods = append(methods, http.MethodGet)
		}
		for _, m := range methods {
			if got := stranger.send(m, path, nil); got.code != http.StatusUnauthorized && got.code != http.StatusForbidden {
				t.Errorf("%s %s without a session: %d", m, path, got.code)
			}
			if m == http.MethodPost {
				v.send(m, path, url.Values{"decision": {"approve"}, "how": {"overlap"}, "day": {"2026-05-03"}}).is(http.StatusForbidden)
			}
		}
		if !slices.Contains(methods, http.MethodGet) { // people come back to it after a sign-in
			t.Errorf("%s has no page", path)
		}
		if got := v.get(path); got.code != http.StatusOK && got.code != http.StatusSeeOther {
			t.Errorf("GET %s: %d %s", path, got.code, got.main)
		}
	}
	if c := a.changed(); len(c) > 0 {
		t.Errorf("looking and forms without a token have changed something: %q", c)
	}
}

// Everything that a service refuses, and everything that breaks, ends as a page that says so and never shows what broke inside.
func TestErrorsAreShown(t *testing.T) {
	broken := errors.New("connection to 192.0.2.1 lost")
	for _, c := range []struct{ method, path string }{
		{"Me", "/account"},
		{"Me", "/new/account-token"},
		{"Tool", "/account"},
		{"MyTokens", "/account/tokens"},
		{"AgentsForMe", "/new/account-token"},
		{"AgentsForMe", "/account/connect"},
		{"MySessions", "/account/sessions"},
		{"Queue", "/approvals"},
		{"Standing", "/approvals/standing"},
		{"Waiting", "/confirm/" + id(109).String()},
		{"Tool", "/confirm/" + id(109).String()},
		{"Tools", "/tools"},
		{"Tool", "/tools/files_read"},
		{"Values", "/audit"},
		{"Events", "/audit"},
		{"Users", "/audit?person=x&person_text=bob"},
		{"Follow", "/audit/live"},
		{"LeftOut", "/audit"},
		{"LeftOut", "/audit/live"},
		{"LeftOut", "/audit/export"},
		{"Event", "/audit/" + id(10_119).String()},
		{"Dashboard", "/system"},
		{"Settings", "/system/settings"},
		{"Keys", "/system/keys"},
		{"Keys", "/system/keys/audit_signing/rotate"},
		{"Checking", "/system/audit"},
		{"Dashboard", "/"},
	} {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			_, v := start(t, failing(c.method, core.Errorf(core.Unavailable, "the database does not answer")))
			v.get(c.path).is(http.StatusServiceUnavailable, "The database does not answer.").not("No events yet")
			_, v = start(t, failing(c.method, broken))
			v.get(c.path).is(http.StatusInternalServerError).hasNot("192.0.2.1")
		})
	}
	for _, method := range []string{"Queue", "MyTokens", "MyConsents", "Me"} { // the start page of a member has more parts
		_, v := start(t, asMember, func(w *world) { w.tokens = nil }, failing(method, broken))
		v.get("/").is(http.StatusInternalServerError).hasNot("192.0.2.1")
	}
}

func TestStartOfAnAdministrator(t *testing.T) {
	_, v := start(t)
	v.get("/").is(200, "Dashboard", "A process is silent", "Waiting for you 2 calls", "New apps 1 to approve", "Calls 8 954", "Denied 581 6.5 %", "Failed 60 0.7 %", "Most used tools", "3 900",
		"Latest denied calls", "None of the person's roles allows it.", "gateway-7c9f-qq81m", "Silent", "Runs").
		has(`href="/audit?action=tool%3Acall&amp;from=2026-05-03T12%3A00%3A00Z&amp;outcome=denied"`)

	// A call that did not run is never done. The policy denied two, and one waits for a person: that makes three, as in the log.
	_, v = start(t, func(w *world) {
		w.dashboard.Hours = []admin.Hour{{Start: noon, Calls: 10, Denied: 2, Refused: 1, Failed: 1}}
	})
	v.get("/").is(200, "Calls 10", "Denied 3 30 %", "Failed 1 10 %", "6 done, 3 denied, 1 failed")

	// What was refused outside a call has no tool, and the row says what it was.
	_, v = start(t, func(w *world) {
		w.dashboard.Denials = []admin.AuditEvent{{Entry: audit.Entry{ID: id(1), Event: audit.Event{
			OccurredAt: noon, Action: "iam.token.refuse", Resource: "tokens", Decision: audit.Deny, Status: audit.Refused, Reason: "another_network", User: alice, Agent: helper,
		}}, UserName: "Alice Example", AgentName: "Helper"}}
	})
	v.get("/").is(200, "Latest denied calls", "API token refused", "The token was used from a network that it is not meant for.")

	// Whoever may see the dashboard and nothing else gets no links into walls.
	_, v = start(t, only(core.AdminRead))
	v.get("/").is(200, "Calls 8 954").not("Waiting for you", "Latest denied calls").hasNot(`href="/audit`, ui.NewPath("agent"))

	_, v = start(t, asEmpty)
	v.get("/").is(200, "Nothing was denied").not("Most used tools", "%")
}

// Somebody who has just installed Gatehouse is led to the first call, one step after the other: each page of the way used to need something that
// only a page after it explained.
func TestFirstStepsOfAnAdministrator(t *testing.T) {
	const guide = "Next steps"
	mainButton := regexp.MustCompile(`<a href="([^"]*)" class="button"`)
	nobody := func(w *world) { w.agents, w.tokens, w.consents = nil, nil, nil }
	for name, c := range map[string]struct {
		change func(*world)
		done   int
		next   string
	}{
		"nothing is there": {nobody, 0, "/new/agent"},
		"an agent":         {func(w *world) { nobody(w); w.agents = []admin.MyAgent{{Ref: admin.Ref{ID: helper, Name: "Helper"}}} }, 1, "/new/binding"},
		"an agent with rights": {func(w *world) {
			nobody(w)
			w.agents = []admin.MyAgent{{Ref: admin.Ref{ID: helper, Name: "Helper"}, Tools: 1}}
		}, 2, "/account/connect"},
	} {
		_, v := start(t, asEmpty, c.change)
		page := v.get("/").is(200, guide, "Create an agent", "Assign a role to the agent and to yourself", "Connect an app")
		if n := strings.Count(page.main, "Done"); n != c.done {
			t.Errorf("%s: %d steps are done", name, n)
		}
		if m := mainButton.FindAllStringSubmatch(page.body, -1); len(m) != 1 || m[0][1] != c.next {
			t.Errorf("%s: the main button leads to %q", name, m)
		}
	}

	_, v := start(t, asEmpty, func(w *world) { w.consents = []admin.Consent{{Live: 1}} }) // all is done, and it is a quiet day
	v.get("/").is(200, "No calls in the last 24 hours", "Connect an app").not(guide)
	_, v = start(t, asEmpty, nobody, only(core.AdminRead)) // who may only look cannot do the steps
	v.get("/").is(200, "No calls in the last 24 hours").not(guide)
	_, v = start(t, nobody) // there are calls: the installation works, whoever looks at it
	v.get("/").is(200).not(guide)

	_, v = start(t, nobody)
	v.get("/new/account-token").is(200, "There is no agent yet", "Create an agent").has(`href="/new/agent"`).hasNot(`name="scopes"`)
}

func TestStartOfEverybodyElse(t *testing.T) {
	_, v := start(t, asNewcomer)
	v.get("/").is(200, "Welcome to Gatehouse", "None of your roles gives you a tool yet.", "alice@example.com", "It opens this site", endpoint).not("Done", "My roles", "wait")

	_, v = start(t, asNewcomer, func(w *world) { w.me.User.Email = "" })
	v.get("/").is(200, "Alice Example ("+alice.String()+")")

	_, v = start(t, asMember)
	v.get("/").is(200, "A call of an app waits for your decision", "Your roles give you 3 tools.", "Handbook editor").not("What you can do here yourself")
	if n := strings.Count(v.get("/").main, "Done"); n != 2 {
		t.Errorf("%d steps are done", n)
	}

	// A consent counts as a connection only while something lives of it.
	for live, done := range map[int]int{0: 1, 2: 2} {
		_, v = start(t, asMember, func(w *world) { w.tokens = nil; w.consents = []admin.Consent{{Live: live}} })
		if n := strings.Count(v.get("/").main, "Done"); n != done {
			t.Errorf("with %d living grants %d steps are done", live, n)
		}
	}

	_, v = start(t, asMember, func(w *world) {
		w.may = []core.Action{core.AdminApprovals}
		asBusy(w)
	})
	v.get("/").is(200, "More than 49 calls wait for your decision")

	w := newWorld(noon)
	asMember(w)
	w.tokens = nil
	v = newApp(t, w, func(o *ops.Options) { o.OAuth, o.Consents = false, nil }).visitor(t)
	v.get("/").is(200, "Make an API token")
	v.get("/account/connect").is(200, "With an API token").not("With a sign-in in the browser")
}

func TestAccount(t *testing.T) {
	_, v := start(t)
	v.get("/account").is(200, "Alice Example", "alice@example.com", "engineering, gatehouse-admins", "administrator Everything, including people, groups, agents and roles.", "Group gatehouse-admins",
		"Project Handbook", "No end", "See all 10 tools", "Read the audit log").not("whoami")
	_, v = start(t, func(w *world) { w.tools = w.tools[1:] }) // it went away in between
	v.get("/account").is(200, "api_tickets_list").not("api_tickets_create")
	_, v = start(t, asNewcomer)
	v.get("/account").is(200, "None of your roles gives you a tool.", "You have no role yet.", "Groups None")
}

// What the account says that somebody can do here has a page, and the page opens.
func TestDutiesHavePages(t *testing.T) {
	links := regexp.MustCompile(`<li><a href="([^"]*)">([^<]*)</a></li>`)
	for _, action := range core.Actions[1:] {
		_, v := start(t, asMember, only(action))
		_, list, found := strings.Cut(v.get("/account").is(200).body, "What you can do here yourself")
		for _, m := range links.FindAllStringSubmatch(list, -1) {
			if own := slices.ContainsFunc(ops.Menu, func(e ui.Entry) bool { return strings.HasPrefix(m[1], e.Path) }); own { // the others belong to other packages
				v.get(m[1]).is(200)
			}
		}
		if found && len(links.FindAllString(list, -1)) == 0 {
			t.Errorf("with %s there is a list without a link", action)
		}
	}
	_, v := start(t)
	v.get("/account").is(200, "What you can do here yourself").not("Change settings", "Set up workspaces", "Review stored code") // no page does this
}

func TestTokens(t *testing.T) {
	a, v := start(t)
	v.get("/account/tokens").is(200, "Laptop ends in a7Qx Works", "Ends soon", "only from 198.51.100.0/24, 2001:db8:12::/48", "4 minutes ago from 192.0.2.17", "Connect, Read files, Read repositories",
		"for 7 tools Helper", "No tools Night build").not("First try")
	v.get("/account/tokens?ended=true").is(200, "First try", "Revoked")
	v.get("/account/tokens/" + id(51).String() + "/revoke").is(http.StatusSeeOther)

	v.post("/account/tokens/"+id(51).String()+"/revoke").is(200, "The token was revoked.").not("Laptop")
	if got := a.changed(); !slices.Equal(got, []string{"revoke " + id(51).String()}) {
		t.Errorf("%q", got)
	}
	v.post("/account/tokens/"+id(999).String()+"/revoke").is(404, "Token not found.")
	v.post("/account/tokens/x/revoke").is(404)
	v.post("/account/tokens/"+id(52).String()+"/revoke", "surprise", "1").is(400)

	_, v = start(t, asNewcomer)
	v.get("/account/tokens").is(200, "No tokens that work", "How to connect an app")
	v.get("/account/tokens?ended=true").is(200, "You have never made an API token.")
	v.get("/new/account-token").is(200, "There is no agent to make a token for", "Ask an administrator").hasNot("<form method=\"post\" action=\"/new/account-token\"")
}

// Before and after somebody makes a token, the pages say what it is good for. A token without rights otherwise looks like any other, and the
// assistant only says that there are no tools.
func TestTokensWithoutUse(t *testing.T) {
	const (
		nothing = "No app can do anything for you at the moment"
		after   = "This token can do nothing at the moment"
	)
	form := func(agent uuid.UUID, scope string) []string {
		return []string{"name", "Laptop 2", "agent", agent.String(), "scopes", scope, "life", "month"}
	}
	_, v := start(t)
	v.get("/new/account-token").is(200, "Helper (helper): 9 tools", "Night build (night-build): can do nothing for you at the moment").not(nothing)
	v.get("/account/connect").is(200).not(nothing)
	v.post("/new/account-token", form(helper, core.ScopeMCP)...).is(200, "Your new API token", "At the moment 9 tools").not(after)
	v.post("/new/account-token", form(night, core.ScopeMCP)...).is(200, "Your new API token", after, "a role of the agent Night build")
	v.post("/new/account-token", form(night, core.ScopeAdmin)...).is(200, "Your new API token").not(after) // it is not for tools

	_, v = start(t, func(w *world) { w.agents = w.agents[1:] })
	v.get("/new/account-token").is(200, nothing, "Assign the role that is missing").has(`name="scopes"`, `href="/new/binding"`) // for whom the role comes later
	v.get("/account/connect").is(200, nothing)
	_, v = start(t, asNewcomer)
	v.get("/account/connect").is(200, nothing, "Ask an administrator which of the two is missing")
}

// Whoever follows the recommended way finds the texts for it, and not those that want a token.
func TestConnect(t *testing.T) {
	_, v := start(t)
	page := v.get("/account/connect").is(200, "claude mcp add --transport http gatehouse "+endpoint+" Visual Studio Code", "codex mcp login gatehouse", "choose “Add app”, then “Needs an ID”")
	signIn, token, ok := strings.Cut(page.main, "With an API token")
	if !ok || strings.Contains(signIn, "GATEHOUSE_TOKEN") || !strings.Contains(token, "GATEHOUSE_TOKEN") {
		t.Errorf("the texts are not where their way is explained:\n%s", page.main)
	}
	for _, client := range []string{"Claude Code", "Visual Studio Code", "Cursor", "Codex", "Other apps"} {
		if !strings.Contains(signIn, client) || !strings.Contains(token, client) {
			t.Errorf("%s is missing in one of the two", client)
		}
	}
	_, v = start(t, asMember)
	v.get("/account/connect").is(200, "If the app asks for a client ID", "ask an administrator").hasNot(`href="/clients"`)
}

// A log with a hole must not look like a whole one.
func TestLeftOutProjects(t *testing.T) {
	const title = "Not every project is in this log"
	pages := []string{"/audit", "/audit/live", "/audit/export"}
	_, v := start(t)
	for _, path := range pages {
		v.get(path).is(200).not(title)
	}
	_, v = start(t, func(w *world) { w.leftOut = []admin.Ref{{ID: docs, Slug: "handbook", Name: "Handbook"}} })
	for _, path := range pages {
		v.get(path).is(200, title, "A role forbids you to read the audit log of the project Handbook", "missing here and in an export")
		v.get(path + "?project=" + docs.String()).is(200).not(title) // nothing is missing in what the filter shows
	}
	_, v = start(t, func(w *world) {
		for i := range 12 {
			w.leftOut = append(w.leftOut, admin.Ref{ID: id(300 + i), Name: fmt.Sprintf("P%02d", i)})
		}
	})
	for _, path := range pages {
		v.get(path).is(200, title, "P09 and 2 more. Their events").has("P00</bdi>, <bdi>P01</bdi>, <bdi>P02").not("P10")
	}
}

// What is more than a page is reached, and nothing twice.
func TestPagesOfLists(t *testing.T) {
	_, v := start(t, asBusy)
	for path, c := range map[string]struct {
		row  *regexp.Regexp
		want int
	}{
		"/account/tokens": {regexp.MustCompile(`ends in <code>`), 132},
		"/tools":          {regexp.MustCompile(`href="/tools/[^"]+"><code>`), 142},
		"/approvals":      {regexp.MustCompile(`href="/confirm/[^"]+"><code>`), 124},
		"/audit":          {regexp.MustCompile(`href="/audit/0[^"]+"`), 130},
	} {
		n, pages := 0, 0
		for next := path; next != "" && pages < 10; pages++ {
			a := v.get(next).is(200)
			n += len(c.row.FindAllString(a.body, -1))
			next = a.next()
		}
		if n != c.want || pages != 3 {
			t.Errorf("%s: %d rows on %d pages", path, n, pages)
		}
	}
	v.get("/approvals?after=x").is(400, "This page does not exist")
	v.get("/approvals?after="+id(1).String()).is(200, "This is the end of the list.")
	v.get("/audit?after="+id(1).String()).is(200, "No more events")
	v.get("/tools?after=zzz").is(200, "No tool fits")
}

func TestNewToken(t *testing.T) {
	a, v := start(t)
	v.get("/new/account-token").is(200, "Choose an agent", "Helper (helper)", "Use the administration and the audit log").has(`name="_token"`)

	made := v.post("/new/account-token", "name", " Laptop 2 ", "agent", helper.String(), "scopes", core.ScopeMCP, "scopes", core.ScopeFilesRead, "life", "month", "networks", "192.0.2.7", "networks", "", "networks", "2001:db8::/32")
	made.is(200, "Your new API token", "It is shown only once", "Claude Code").has(tokenText).not(tokenText)
	if made.Get("Location") != "" || made.Get("Cache-Control") != "no-store" {
		t.Errorf("the token is not the direct answer: %v", made.Header)
	}
	if n := a.made; n.Name != "Laptop 2" || n.Agent != helper || !slices.Equal(n.Scopes, []string{core.ScopeMCP, core.ScopeFilesRead}) || n.Life != 30*24*time.Hour || !n.Expires.IsZero() ||
		fmt.Sprint(n.Networks) != "[192.0.2.7/32 2001:db8::/32]" {
		t.Errorf("%+v", n)
	}
	v.get("/account/tokens").is(200, "Laptop 2").hasNot(tokenText)

	v.post("/new/account-token", "name", "x", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "until", "expires_at", "2026-06-01T10:00").is(200, "Your new API token")
	if n := a.made; n.Life != 0 || !n.Expires.Equal(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v", n)
	}

	for name, c := range map[string]struct {
		form []string
		says string
	}{
		"no name":            {[]string{"name", "", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "week"}, "Enter a name."},
		"no agent":           {[]string{"name", "Keep me", "agent", "", "scopes", core.ScopeMCP, "life", "week"}, "Choose an agent."},
		"an unknown one":     {[]string{"name", "Keep me", "agent", id(77).String(), "scopes", core.ScopeMCP, "life", "week"}, "There is no such agent."},
		"no scope":           {[]string{"name", "Keep me", "agent", helper.String(), "life", "week"}, "Choose at least one thing that it may do."},
		"no date":            {[]string{"name", "Keep me", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "until"}, "Enter the day on which the token ends."},
		"an invented length": {[]string{"name", "Keep me", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "forever"}, "Choose how long the token works."},
		"too long":           {[]string{"name", "Keep me", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "year"}, "at most."},
		"not a network":      {[]string{"name", "Keep me", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "week", "networks", "192.0.2.0/24", "networks", "here<b>"}, "“here<b>” is not a network"},
	} {
		t.Run(name, func(t *testing.T) {
			v := &visitor{t, a, v.jar}
			got := v.post("/new/account-token", c.form...)
			got.is(400, c.says).has(`class="fault"`).hasNot(tokenText, "here<b>")
			if c.form[1] != "" {
				got.has(`value="Keep me"`)
			}
			for i := 0; i < len(c.form); i += 2 {
				if c.form[i] == "networks" {
					got.has(`value="` + strings.ReplaceAll(strings.ReplaceAll(c.form[i+1], "<", "&lt;"), ">", "&gt;") + `"`)
				}
			}
		})
	}

	a.set(func() { a.fresh = false })
	v.post("/new/account-token", "name", "x", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "week").is(403, "Sign in again", "Nothing has been changed yet.")

	// The scope for the administration interface is offered to those only who may have it.
	_, v = start(t, asMember)
	v.get("/new/account-token").is(200).not("Use the administration")
	_, v = start(t, func(w *world) { w.agents = w.agents[:1] })
	v.get("/new/account-token").is(200).not("Choose an agent")
	_, v = start(t)
	v.get("/new/account-token?agent=" + night.String()).is(200).has(`value="` + night.String() + `" selected`)
	v.get("/new/account-token?agent=x").is(200, "Choose an agent")
}

// The form offers only what the configuration allows, and begins with something that it does.
func TestNewTokenKnowsTheLongestLife(t *testing.T) {
	const day = 24 * time.Hour
	for most, c := range map[time.Duration]struct{ begins, offers, not string }{
		30 * day:  {"month", "30 days", "90 days"},
		7 * day:   {"week", "7 days", "30 days"},
		time.Hour: {"until", "Until a date", "1 day"},
	} {
		v := newApp(t, newWorld(noon), func(o *ops.Options) { o.TokenMax = most }).visitor(t)
		page := v.get("/new/account-token").is(200, c.offers).not(c.not)
		if got := regexp.MustCompile(`name="life"[^>]* value="([^"]*)"[^>]* checked`).FindStringSubmatch(page.body); len(got) != 2 || got[1] != c.begins {
			t.Errorf("at most %v: the form begins with %q", most, got)
		}
	}
}

// The page with the form is behind the wrapper that asks for a recent sign-in. The form itself is not: what was entered would be lost.
func TestFreshSignInComesFirst(t *testing.T) {
	wrapped := 0
	a := newApp(t, newWorld(noon), func(o *ops.Options) {
		o.Fresh = func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wrapped++; h.ServeHTTP(w, r) })
		}
	})
	v := a.visitor(t)
	v.get("/new/account-token").is(200)
	v.post("/new/account-token").is(400)
	if wrapped != 1 {
		t.Errorf("%d times", wrapped)
	}
}

func TestSessions(t *testing.T) {
	a, v := start(t)
	page := v.get("/account/sessions").is(200, "Firefox on Linux This browser", "Safari on iPhone", "2001:db8::7:42", "3 hours ago")
	if strings.Index(page.main, "Firefox") > strings.Index(page.main, "Safari") {
		t.Error("this browser is not the first one")
	}
	page.hasNot(id(31).String() + "/end") // to leave here there is a button in the frame
	v.post("/account/sessions/"+id(32).String()+"/end").is(200, "You are signed out there.").not("Safari", "Sign out everywhere else")
	v.post("/account/sessions/"+id(32).String()+"/end").is(404, "Session not found.")
	v.post("/account/sessions/others/end").is(200, "You were not signed in anywhere else.")
	v.post("/account/sessions/x/end").is(404)
	v.post("/account/sessions/"+id(31).String()+"/end", "surprise", "1").is(400)
	v.post("/account/sessions/others/end", "surprise", "1").is(400)
	if c := a.changed(); len(c) != 1 {
		t.Errorf("%q", c)
	}
	_, v = start(t)
	v.post("/account/sessions/others/end").is(200, "You are signed out of 1 other browser.").not("Safari")
}

func TestQueue(t *testing.T) {
	_, v := start(t)
	v.get("/approvals").is(200, "files_delete", "Desk Assistant Acts as Helper You", "Desk Assistant Acts as Helper Bob Example", "Nobody: it acts on its own", "Project Handbook", "in 13 minutes").not("Denied", "Allowed")
	v.get("/approvals?show=all").is(200, "Allowed and made 1 hour ago", "Denied", "Too late", "files_write Waits for somebody else Acts as Helper You").not("Decide until", "Your calls that wait")
	// A call that somebody else has to approve is no decision of the person who waits for it, and they have to find it all the same.
	mine := "Your calls that wait for somebody else"
	v.get("/approvals").is(200, mine, "Possible until files_write Acts as Helper 9 minutes ago in 6 minutes").has(ui.ConfirmPath(id(106)))
	_, v = start(t, asMember)
	v.get("/approvals").is(200, "files_delete", mine).not("Bob Example", "Night build")
	_, v = start(t, func(w *world) { w.waiting = w.waiting[3:4] })
	v.get("/approvals").is(200, "Nothing waits for you", mine).not("All calls has them")
	v.get("/").not("1 call", "waits for you")
	_, v = start(t, func(w *world) {
		for i := range 20 {
			x := w.waiting[3]
			x.ID = id(200 + i)
			w.waiting = append(w.waiting, x)
		}
	})
	v.get("/approvals").is(200, "There are more. All calls has them.")
	_, v = start(t, asNewcomer)
	v.get("/approvals").is(200, "Nothing waits for you")
	v.get("/approvals?show=all").is(200, "No calls yet")
}

func TestCallPage(t *testing.T) {
	_, v := start(t)
	path := func(n int) string { return "/confirm/" + id(n).String() }
	v.get(path(109)).is(200, "Confirm a call", "This call waits for your decision.", "App Desk Assistant Acts as Helper Works for You", "files_delete - Delete a file", "The file is kept in the history", "Can delete or overwrite",
		`"path": "drafts/old plan.md"`, "Allow this call once", "Deny", "4 May 2026, 11:58:00 UTC").has(`<bdi>Helper</bdi>`, `name="decision" value="approve"`, `name="_token"`)
	v.get(path(108)).is(200, "Approve a call", "Bob Example", "Approve this call once", `It prints \u202e42\u202c pages of nothing.`)
	v.get(path(107)).is(200, "Nobody: it acts on its own", "Handbook", "Acts as Night build").not("Assistant") // an API token: no program is known
	v.get(path(106)).is(200, "you cannot approve a call that is made for you", "Link for an approver https://gatehouse.example.com"+path(106)).hasNot(`name="decision"`)
	for _, n := range []int{109, 108, 107, 105, 104} {
		v.get(path(n)).is(200).not("Link for an approver")
	}
	for n, says := range map[int]string{105: "the app has made it", 104: "This call was denied.", 103: "It is too late for a decision"} {
		v.get(path(n)).is(200, says).hasNot(`name="decision"`)
	}
	v.get(path(105)).is(200, "Decided by You")
	v.get(path(104)).is(200).not("Can be asked again") // that was yesterday
	_, denied := start(t, asDenied)
	denied.get(path(106)).is(200, "The app is told so when it makes the call again.", "Decided by Bob Example", "Use the test project instead.", "Can be asked again After 4 May 2026").
		hasNot(`name="decision"`).not("Link for an approver")
	for _, x := range []string{"x", id(1).String(), strings.Repeat("0", 5000)} {
		v.get("/confirm/" + x).is(404)
	}

	for status, says := range map[approvals.Status]string{approvals.Approved: "The app can make it now, once.", approvals.Withdrawn: "no longer wanted"} {
		_, v := start(t, func(w *world) { w.waiting[0].Status = status })
		v.get(path(109)).is(200, says).hasNot(`name="decision"`)
	}
	_, v = start(t, asCovered)
	v.get(path(109)).is(200, "You have allowed this tool for a while, so nobody has to decide about this call. The app can make it for as long as that counts.", "Decided by You").
		hasNot(`name="decision"`)
	v.get("/approvals?show=all").is(200, "files_delete Allowed with the tool")
	_, v = start(t, asCovered, func(w *world) { w.waiting[0].Status = approvals.Withdrawn })
	v.get(path(109)).is(200, "This call was allowed, and withdrawn before it ran. The app can ask again.").not("no longer wanted")
	_, v = start(t)

	// What the tool sends is a fact of its own. Without a request there is none.
	v.get(path(109)).not("Sends")
	w, v := start(t, asRequests)
	v.get(path(109)).is(200, "Sends POST https://api.example.com/v2/tickets/{id}/comments", "This call waits for your decision.").has(`name="decision" value="approve"`)
	v.get(path(108)).is(200, "you have made a token or an app for this agent, so you cannot approve its calls", "Link for an approver https://gatehouse.example.com"+path(108)).hasNot(`name="decision"`)
	v.get(path(107)).is(200, "The tool has changed since this call was made, so nobody can approve the call any more. The app can ask again.").hasNot(`name="decision"`).not("Sends", "Link for an approver")
	v.get(path(106)).is(200, "The app that made this call is not registered any more").hasNot(`name="decision"`).not("Link for an approver")
	w.mu.Lock()
	w.waiting[2].Status = approvals.Approved
	w.mu.Unlock()
	v.get(path(107)).is(200, "This call was allowed, but the tool has changed since, so it does not run.")

	// A call from a page of Gatehouse has no app and no agent. Nothing on its page speaks of them.
	for status, says := range map[approvals.Status]string{
		approvals.Pending: "It is kept with the decision.", approvals.Approved: "can do it there again now, and it runs once", approvals.Denied: "so it does not run", approvals.Used: "it has run",
		approvals.Expired: "begin it on its page once more",
	} {
		_, v := start(t, byHand(status))
		v.get(path(109)).is(200, says, "Made by You, in the browser").not("that is gone", "Acts as", "Works for", "The app", "the app")
		v.get(path(108)).is(200, says, "Made by Bob Example, in the browser").not("that is gone", "The app", "the app")
	}
	_, v = start(t, byHand(approvals.Pending))
	v.get("/approvals").is(200, "You, in the browser").not("that is gone")

	// Somebody who approves sees a confirmation of somebody else at most, and cannot decide about it.
	_, v = start(t, func(w *world) { w.waiting[1].Mode, w.waiting[1].User = core.ConfirmApproval, bob; w.may = nil })
	v.get(path(108)).is(404)

	_, v = start(t, func(w *world) { w.tools = nil; w.waiting[0].AgentName, w.waiting[1].UserName = "", "" })
	v.get(path(109)).is(200, "files_delete", "Acts as an agent that is gone").not("Effect", "Delete a file")
	v.get(path(108)).is(200, "A person who is gone")
}

// byHand turns the first two calls into ones that people have begun on pages of Gatehouse.
func byHand(status approvals.Status) func(*world) {
	return func(w *world) {
		for i := range 2 {
			x := &w.waiting[i]
			x.Agent, x.AgentName, x.Client, x.ClientName, x.Status = uuid.UUID{}, "", "", "", status
		}
	}
}

// What a person allows is what they read. A character that hides or reorders text shows itself, in the arguments and in every name.
func TestNothingHides(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":"plain ä 漢字 🙂"}`: `"plain ä 漢字 🙂"`, "{\"a\":\"x\u202Ey\"}": `x\u202ey`, "{\"a\":\"x\u2066y\u2069\"}": `x\u2066y\u2069`, "{\"a\":\"x\u200By\"}": `x\u200by`, "{\"a\":\"x\u00A0y\"}": `x\u00a0y`,
		"{\"a\":\"x\u00ADy\"}": `x\u00ady`, "{\"a\":\"x\u3164y\"}": `x\u3164y`, "{\"a\":\"x\u2800y\"}": `x\u2800y`, "{\"a\":\"x\U000E0041y\"}": `x\udb40\udc41y`, "{\"a\":\"x\uFE0Fy\"}": `x\ufe0fy`,
		`{"a":"x\ny"}`: `x\ny`, "{\"a\":\"x\xffy\"}": `x\xffy`, `{"a":"</pre><button name=\"decision\">"}`: `</pre><button name=\"decision\">`,
	} {
		_, v := start(t, func(w *world) { w.waiting[0].Args = json.RawMessage(in) })
		v.get("/confirm/"+id(109).String()).is(200, want).hasNot(`</pre><button`)
	}

	// The same for every text of every page.
	for name, spoiled := range map[string]func(*world){"hostile": asHostile, "spoiled": asSpoiled} {
		a, v := start(t, spoiled)
		var paths []string
		for path := range addresses(a) {
			paths = append(paths, path)
		}
		someone := "person=" + bob.String() + "&agent=" + helper.String() + "&person_text=" + url.QueryEscape(evil) + "&person_for=" + url.QueryEscape(evil) + "&agent_text=" + url.QueryEscape(evil) + "&agent_for=" + url.QueryEscape(evil)
		paths = append(paths, "/", ui.StandingPath, "/system/settings?changed=on", "/system/keys/oauth_hmac/rotate", "/approvals?show=all", "/account/tokens?ended=true", "/audit?"+someone, "/audit/live?"+someone+"&tool="+url.QueryEscape(evil), "/audit/export?"+someone)
		for n := 103; n <= 109; n++ {
			paths = append(paths, ui.ConfirmPath(id(n)))
		}
		for _, x := range a.tools {
			paths = append(paths, ui.ToolPath(x.Name))
		}
		for _, e := range a.events[len(a.events)-13:] {
			paths = append(paths, ui.EventPath(e.ID))
		}
		for _, path := range paths {
			shows(t, name+" "+path, v.get(path))
		}
		shows(t, "a token", v.post("/new/account-token", "name", evil, "agent", helper.String(), "scopes", core.ScopeMCP, "life", "week").is(200))
		shows(t, "a network", v.post("/new/account-token", "name", "x", "agent", helper.String(), "scopes", core.ScopeMCP, "life", "week", "networks", evil).is(400))
		a.set(func() { a.may = []core.Action{core.AuditRead} }) // who cannot look for people reads their names instead
		shows(t, "without the fields", v.get("/audit?"+someone).is(200, "Only the person"))
		a.set(func() { a.may = nil })
		shows(t, "welcome", v.get("/"))
		_, v = start(t, spoiled, asRunning, func(w *world) { w.checking.StartedBy.Name += evil })
		shows(t, "a check", v.get(checkPage).is(200, "is running"))
	}
	_, v := start(t)
	shows(t, "an error", v.get("/confirm/"+url.PathEscape(evil)).is(404))
}

var (
	// entered is what a form sends back or a button copies. It stays as it is, and nobody reads it here.
	entered = regexp.MustCompile(` (?:value|data-copy)="[^"]*"`)
	hidden  = regexp.MustCompile("[\u202a-\u202e\u2066-\u2069\u200b\u00ad\u2800]")
)

// shows fails when a page has a character that nobody sees, or runs what somebody has written.
func shows(t *testing.T, name string, page answer) {
	t.Helper()
	text := entered.ReplaceAllString(page.body, "")
	if m := hidden.FindStringIndex(text); m != nil {
		t.Errorf("%s lets a character through that nobody sees: %q", name, text[max(0, m[0]-120):min(len(text), m[1]+40)])
	}
	if strings.Contains(text, "<script>alert") {
		t.Errorf("%s has markup that somebody wrote", name)
	}
}

func TestDecide(t *testing.T) {
	path := "/confirm/" + id(109).String()
	a, v := start(t)
	v.post(path, "decision", "approve", "comment", " fine\r\nby me ").is(200, "This call was allowed.", "fine", "Decided by You").hasNot(`name="decision"`)
	v.post("/confirm/"+id(108).String(), "decision", "deny").is(200, "This call was denied.")
	if got := a.changed(); !slices.Equal(got, []string{`decide ` + id(109).String() + ` true "fine\nby me"`, `decide ` + id(108).String() + ` false ""`}) {
		t.Errorf("%q", got)
	}
	// It was decided meanwhile, by a second click or by somebody else.
	v.post(path, "decision", "deny").is(409, "This call no longer waits for a decision", "This call was allowed.")

	// Without our script the first button leads to the question once more, with what was entered.
	a, v = start(t)
	v.post(path, httpx.AgainField, "1", "comment", "Keep me").is(200, "Press the button once more", "This call waits for your decision.").has("Keep me", `name="decision"`).hasNot("<noscript>")
	v.post("/system/keys/oauth_hmac/rotate", httpx.AgainField, "1", "how", "overlap").is(200, "Press the button once more")
	if got := a.changed(); len(got) > 0 {
		t.Errorf("the first button did %q", got)
	}

	for name, form := range map[string][]string{"nothing chosen": {"comment", "Keep me"}, "something else": {"decision", "Approve", "comment", "Keep me"}} {
		a, v = start(t)
		v.post(path, form...).is(400, "Choose whether the call may run.").has("Keep me")
		v.post(path+"?decision=approve", "comment", "Keep me").is(400) // a link cannot decide
		if got := a.changed(); len(got) > 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	v.post(path, "decision", "approve", "comment", strings.Repeat("long ", 500)).is(400, "2,000 characters").has("long long")
	v.post("/confirm/"+id(1).String(), "decision", "approve").is(404)
	v.post("/confirm/x", "decision", "approve").is(404)
	v.post("/confirm/"+id(106).String(), "decision", "approve")

	_, v = start(t, failing("Decide", core.Errorf(core.Unavailable, "nothing was decided, because the audit log cannot be written at the moment")))
	v.post(path, "decision", "approve", "comment", "Keep me").is(503, "Nothing was decided").has("Keep me", `name="decision"`)
	_, v = start(t, failing("Decide", errors.New("connection to 192.0.2.1 lost")))
	v.post(path, "decision", "approve").is(500).hasNot("192.0.2.1")
}

// Whoever is asked can also say that they do not want to be asked about the tool for a while, when their roles allow that.
func TestStopAsking(t *testing.T) {
	path := "/confirm/" + id(109).String()
	const stop, button = "Stop asking for this tool", "Allow, and stop asking"
	_, v := start(t)
	v.get(path).is(200, "Allow this call once").not(stop, button)
	v.post(path, "decision", "standing", "for", "1h").is(400, "The time is longer than the roles allow").has(`name="decision" value="approve"`)

	a, v := start(t, asOffered)
	page := v.get(path).is(200, stop+" Every app that acts as Helper can then use files_delete in the workspace handbook for you without asking, whatever it sends, but no more than 20 calls a day. That includes calls that wait for you already. You can take it back at any time. Your roles still decide about each call, and can ask you about some of them.",
		"This tool can delete or overwrite something", "For how long", "1 hour", "1 day", "7 days", "30 days", button).not("90 days", "1 year", "hold text from files")
	page.has(`value="1h0m0s" checked`, `name="decision" value="standing"`)
	if !regexp.MustCompile(`(?s)<div class="stack" id="what-stops">.*whatever it sends.*delete or overwrite.*</div>.*<fieldset[^>]*\sid="f-for"[^>]*\saria-describedby="what-stops"`).MatchString(page.body) {
		t.Error("the choice of a time does not point to what the person agrees to")
	}
	if strings.Index(page.body, button) < strings.Index(page.body, "Deny") {
		t.Error("the button for more comes before the ordinary ones")
	}
	// The ordinary buttons send the time along, and it means nothing for them.
	v.post(path, "decision", "approve", "for", "1h0m0s").is(200, "This call was allowed. The app can make it now, once.").not("Without asking until", stop)
	v.post("/confirm/"+id(108).String(), "decision", "deny", "for", "720h0m0s").is(200, "This call was denied.")
	if got := a.changed(); !slices.Equal(got, []string{`decide ` + id(109).String() + ` true ""`, `decide ` + id(108).String() + ` false ""`}) {
		t.Errorf("%q", got)
	}

	a, v = start(t, asOffered)
	v.post(path, "decision", "standing", "for", "168h0m0s", "comment", "for the clean-up").is(200, "This call was allowed. The app can make it now.", "You are not asked about this tool any more",
		"Until 11 May 2026, 12:00 UTC every app that acts as Helper can use files_delete in the workspace handbook for you without asking. Your roles still decide about each call, and can ask you about some of them.", "for the clean-up").has(`href="/approvals/standing"`).not("once", stop)
	if got := a.changed(); !slices.Equal(got, []string{`decide ` + id(109).String() + ` true "for the clean-up" and then for 168h0m0s`}) {
		t.Errorf("%q", got)
	}
	v.get(ui.StandingPath).is(200, "files_delete Only the workspace handbook Helper")

	// Whatever is wrong decides nothing, and nothing that was entered is lost.
	for name, form := range map[string][]string{
		"no time": {"decision", "standing"}, "zero": {"decision", "standing", "for", "0s"}, "too long": {"decision", "standing", "for", "8760h"}, "no time at all": {"decision", "standing", "for", "always"},
		"less than nothing": {"decision", "standing", "for", "-1h"},
	} {
		a, v = start(t, asOffered)
		v.post(path, append(form, "comment", "Keep me")...).is(400, "Check what you entered", stop).has("Keep me", `value="1h0m0s" checked`, `href="#f-for"`)
		v.post(path+"?decision=standing&for=1h", "comment", "Keep me").is(400) // a link cannot decide
		if got := a.changed(); len(got) > 0 {
			t.Errorf("%s: %q", name, got)
		}
	}

	// Without our script the first press of the button leads to the question once more, with the time that was chosen.
	a, v = start(t, asOffered)
	v.post(path, httpx.AgainField, "1", "for", "24h0m0s", "comment", "Keep me").is(200, "Press the button once more").has("Keep me", `value="24h0m0s" checked`, `value="standing"`).hasNot("<noscript>")
	if got := a.changed(); len(got) > 0 {
		t.Errorf("the first press did %q", got)
	}

	_, v = start(t, asOfferedForLong)
	v.get(path).is(200, "can then use api_tickets_create for you without asking, whatever it sends. That includes", "90 days", "1 year").not("a day.", "delete or overwrite")
	_, v = start(t, asQuoting)
	v.get(path).is(200, "The results can hold text from files, also from those where you are asked before files_read shows them.")
	_, v = start(t, asOffered, func(w *world) {
		w.waiting[0].Offer.Choices = []time.Duration{time.Hour, 24 * time.Hour, 45 * 24 * time.Hour}
	})
	v.get(path).is(200, "1 hour", "1 day", "45 days")
	_, v = start(t, asOffered, func(w *world) { w.waiting[0].Offer.PerDay = 1 })
	v.get(path).is(200, "but no more than 1 call a day.")

	// What came of it later.
	for state, says := range map[admin.StandingState]string{
		admin.StandingActive: "You are not asked about this tool any more", admin.StandingRoles: "The roles have changed, and they do not allow it any more.", admin.StandingTool: "The tool is not what it was",
		admin.StandingEnded:   "It was taken back, or something newer has taken its place. It also ends when your account or the agent is disabled, when an app that acts as the agent is removed or disconnected, and when a backup is restored.",
		admin.StandingExpired: "Its time is over.", admin.StandingUnasked: "It is not needed: your roles do not ask you about this tool any more.",
	} {
		_, v = start(t, madeOf(state))
		page := v.get("/confirm/"+id(105).String()).is(200, says).has(`href="/approvals/standing"`)
		if state != admin.StandingActive {
			page.is(200, "What you allowed here for later calls does not count now", "The app can make it now, once.").not("You are not asked")
		}
	}
}

func TestStanding(t *testing.T) {
	a, v := start(t)
	page := v.get("/approvals/standing").is(200, "Waiting All Without asking",
		"files_write Only the workspace handbook Helper 24 hours ago 10 May 2026, 12:00 UTC 1 204 times Last 4 minutes ago Ask me again",
		"api_tickets_create Helper 9 days ago 25 May 2026, 12:00 UTC Sooner than you chose: the roles have changed. 1 time Last 8 days ago",
		"run_report Project Handbook Helper", "Does not count The roles have changed, and they do not allow it any more. Never Ask me again",
		"repo_gone Only the repository website An agent that is gone", "The tool is not what it was when you allowed this.",
		"Your roles decide about each call as before, and can still ask you about some of them.")
	page.has(`aria-label="Ask me again about files_write"`, `<a href="/tools/files_write">`).hasNot(`<a href="/tools/repo_gone">`, `<a href="/tools/run_report">`)
	for _, path := range []string{"/approvals", "/approvals?show=all"} {
		v.get(path).is(200).has(`href="/approvals/standing"`)
	}
	end := func(n int) string { return ui.StandingPath + "/" + id(n).String() + "/end" }
	v.post(end(804)).is(200, "This does not count any more. Where your roles want you to confirm a call, you are asked again from the next one on.").not("files_write")
	v.post(end(802)).is(200).not("run_report") // one that does not count can count again, so it can be taken back too
	if got := a.changed(); !slices.Equal(got, []string{"ask again " + id(804).String(), "ask again " + id(802).String()}) {
		t.Errorf("%q", got)
	}
	v.post(end(804)).is(404)
	v.post(ui.StandingPath + "/x/end").is(404)
	v.post(end(803), "id", id(801).String()).is(400) // the address says which one, and nothing else

	_, v = start(t, failing("EndStanding", core.Errorf(core.Unavailable, "nothing was changed, because the audit log cannot be written at the moment")))
	v.post(end(804)).is(200, "Nothing was changed", "files_write")
	_, v = start(t, asNewcomer)
	v.get("/approvals/standing").is(200, "You have not switched off any question", "A role can let you switch the question off for a while.",
		"Tools for which your roles demand no confirmation run without asking and are not listed.").not("Ask me again", "You are asked each time")
	_, v = start(t, func(w *world) { w.standing[0].State, w.standing[0].Until = admin.StandingUnasked, time.Time{} })
	v.get("/approvals/standing").is(200, "Does not count It is not needed: your roles do not ask you about this tool any more. 1 204 times")
}

func TestTools(t *testing.T) {
	_, v := start(t)
	v.get("/tools").is(200, "files_delete Delete a file Deletes one file from a workspace.", "Can delete or overwrite", "Only reads", "Reaches other systems", "run_report Project Handbook")
	v.get("/tools?q=ticket").is(200, "api_tickets_list").not("files_read")
	v.get("/tools?q=nothing").is(200, "No tool fits")
	_, v = start(t, asNewcomer)
	v.get("/tools").is(200, "No tools yet", "Ask an administrator")

	_, v = start(t)
	v.get("/tools/api_tickets_create").is(200, "Create a ticket", "It exchanges data with systems outside", "A connector to an internal system", "Call internal systems (api:call)", "Its calls in the audit log",
		"title Text Yes One line that says what is wrong. 1 to 200 characters", "labels List of texts No Each: one of hardware, software, office At most 5 entries No entry twice", "contact.email Text Yes An e-mail address",
		"If missing: false", "Show the JSON schema of the arguments", "The number of the ticket.").
		has(`href="/matrix?tools=api_tickets_create"`, `href="/audit?tool=api_tickets_create"`)
	v.get("/tools/whoami").is(200, "It takes no arguments.", "Nothing beyond the connection")
	v.get("/tools/run_report").is(200, "Runs the monthly report.", "Stored code that people here have published", "Text without a fixed form.")
	v.get("/tools/nothing").is(404)
	_, v = start(t, asMember)
	v.get("/tools/files_read").is(200, "Look further Try it in the tool console").hasNot("/matrix", `href="/audit`)
}

func TestAuditFilters(t *testing.T) {
	a, v := start(t)
	v.get("/audit").is(200, "Role changed", "Unknown app refused", "No administrator has approved this app yet.", "Nobody signed in", "Night build on its own", "It took too long.", "30 s", "through Helper")
	for query, want := range map[string]audit.Filter{
		"outcome=denied":  {Status: audit.Refused},
		"outcome=failed":  {Status: audit.Failed},
		"outcome=started": {Status: audit.Started}, "outcome=open": {Status: audit.Started}, "outcome=open&starts=on": {Status: audit.Started}, "starts=on": {},
		"outcome=done&action=tool%3Acall&tool=files_read":      {Status: audit.OK, Action: "tool:call", Tool: "files_read"},
		"person=" + bob.String() + "&agent=" + helper.String(): {User: bob, Agent: helper},
		"person_text=bob":                                           {User: bob},
		"project=" + docs.String():                                  {Project: docs},
		"request=" + id(20_119).String():                            {Request: id(20_119)},
		"from=2026-05-04T11%3A00%3A00Z&to=2026-05-04T11%3A30%3A00Z": {From: noon.Add(-time.Hour), To: noon.Add(-30 * time.Minute)},
		"from=2026-05-04T11%3A00&q=ignored&something=else&x":        {From: noon.Add(-time.Hour)},
	} {
		// A start whose end is in the log says nothing new. Whoever asks for starts, or for one request, sees it.
		want.Once = !strings.Contains(query, "request=") && !strings.Contains(query, "started") && query != "starts=on"
		v.get("/audit?" + query).is(200)
		if a.filter.From.Equal(want.From) && a.filter.To.Equal(want.To) { // whatever the zone
			a.filter.From, a.filter.To = want.From, want.To
		}
		if a.filter != want {
			t.Errorf("%s: %+v", query, a.filter)
		}
	}
	for query, says := range map[string]string{
		"outcome=Denied": "Choose one of the outcomes", "from=2026-05-04T11%3A00%3A00Z&to=2026-05-04T11%3A00%3A00Z": "The end must be after the beginning.", "person_text=nobody": "nobody", "from=yesterday": "",
		"request=0189": "This is not the number of a request.",
	} {
		a.set(func() { a.filter = audit.Filter{Tool: "untouched"} })
		v.get("/audit?"+query).is(400, says)
		if a.filter.Tool != "untouched" {
			t.Errorf("%s: the log was read", query)
		}
	}
	v.get("/audit?outcome=started").is(200, "No event fits")
	// The number of a request is on every error page, so there is a field for it.
	v.get("/audit").has(`name="request"`)
	v.get("/audit?request=+"+strings.ToUpper(id(20_119).String())+"+").is(200, "files_delete").has(`value="` + strings.ToUpper(id(20_119).String()) + `"`)
	v.get("/audit?request="+id(1).String()).is(200, "Nothing here belongs to this request", "A page that was refused or that failed is in the log of the gateways").not("No event fits")
	// The way to the other pages keeps the filter.
	v.get("/audit?outcome=denied&person="+bob.String()).has(`href="/audit/live?outcome=denied&amp;person=`+bob.String(), `href="/audit/export?outcome=denied&amp;person=`+bob.String(), "Bob Example")
	// What the log no longer knows is still chosen.
	v.get("/audit?tool=gone_tool").has(`<option value="gone_tool" selected>`)

	_, v = start(t, asEmpty)
	v.get("/audit").is(200, "No events yet")
	_, v = start(t, only(core.AuditRead)) // may not look for people
	v.get("/audit?person="+bob.String()).is(200, "Only the person Bob Example").hasNot("/pick/people").has(`name="person" value="` + bob.String() + `"`)
	_, v = start(t, only(core.AdminRead))
	for _, path := range []string{"/audit", "/audit/live", "/audit/export", "/audit/" + id(10_119).String()} {
		v.get(path).is(403)
	}
}

// Something that changes data has one line in the list, that of its end, and the page of the end has what only the start says.
func TestStarts(t *testing.T) {
	a, v := start(t, asStarts)
	began, ended, lost := ui.EventPath(id(11_000)), ui.EventPath(id(11_001)), ui.EventPath(id(11_002))
	for _, path := range []string{"/audit", "/audit/live"} {
		v.get(path).is(200, "files_write Alice Example through Helper Done 80 ms", "files_write Alice Example through Helper Began, end unknown").has(ended, lost).hasNot(began)
		v.get(path+"?starts=on").is(200, "files_write Alice Example through Helper Started", "Began, end unknown").has(began, ended, lost)
		v.get(path+"?request="+id(21_000).String()).is(200, "Started").has(began, ended).hasNot(lost)
	}
	v.get("/audit?outcome=open").is(200, "Began, end unknown").has(lost).hasNot(began, ended)
	v.get("/audit").has(`name="starts"`).hasNot("checked", "starts=on")
	v.get("/audit?starts=on").has("checked", `href="/audit/live?starts=on"`, "Show starts as well")

	v.get(ended).is(200, "Done", "Began 4 May 2026", "Arguments of the call", `"path": "notes.md"`).has(`href="` + began + `"`)
	v.get(began).is(200, "Started", "This was written down before anything changed. See how it ended").has(`</a>: Done.`, `href="`+ended+`"`)
	v.get(lost).is(200, "Began, end unknown", "The log does not say how this ended.", `"path": "lost.md"`).not("See how it ended")

	v.get("/audit/export?outcome=done").is(200, "Starts are in it even when the list leaves them out.")
	a.set(func() { a.export = func(to io.Writer) error { _, err := io.WriteString(to, "{}\n"); return err } })
	if v.post("/audit/export").is(200); a.filter.Once {
		t.Error("an export leaves something out")
	}
}

func TestEvent(t *testing.T) {
	_, v := start(t)
	e := "/audit/" + id(10_119).String()
	v.get(e).is(200, "Tool call: files_delete", "Denied", "None of the person's roles allows it.", "See which roles were looked at", "45 ms", "212 bytes in, 5.2 KiB out", "Bob Example", "192.0.2.17", `"path": "plan.md"`,
		`"tool_version": 3`, "7 / 120", "412", "00000009000000000000000000000000", id(20_119).String()).has(`href="` + ui.WhyPath(id(10_119)) + `"`)
	v.get("/audit/"+id(10_111).String()).is(200, "Role changed policy.role.update", "None: in the web interface", `"needed"`, "Done").not("Arguments of the call", "See which roles", "Took")
	v.get("/audit/"+id(10_128).String()).is(200, "Unknown app refused", "Nobody").not("Details", "See which roles")
	v.get("/audit/x").is(404)
	v.get("/audit/" + id(1).String()).is(404)
	_, v = start(t, only(core.AuditRead)) // the simulator is not for them
	v.get(e).is(200, "Denied").not("See which roles were looked at", "About this person")

	_, v = start(t, func(w *world) {
		for i, detail := range []string{`{"args":{"a":1},"masked":{"gatehouse token":2,"aws key":1}}`, `"a text"`, `[1,2]`, `{}`, ``, `{"args":null}`, `{broken`} {
			w.events[i].Detail, w.events[i].Status = json.RawMessage(detail), audit.Started
		}
	})
	v.get("/audit/"+id(10_000).String()).is(200, "aws key (1), gatehouse token (2)", "Started")
	v.get("/audit/"+id(10_001).String()).is(200, `"a text"`)
	v.get("/audit/"+id(10_002).String()).is(200, "Details")
	v.get("/audit/" + id(10_003).String()).is(200).not("Details")
	v.get("/audit/" + id(10_004).String()).is(200).not("Details")
	v.get("/audit/"+id(10_005).String()).is(200, "null")
	v.get("/audit/"+id(10_006).String()).is(200, "{broken")
}

func TestExport(t *testing.T) {
	a, v := start(t, func(w *world) {
		w.export = func(to io.Writer) error {
			for range 3 {
				if _, err := io.WriteString(to, "{}\n"); err != nil {
					return err
				}
			}
			return nil
		}
	})
	v.get("/audit/export?outcome=denied&tool=files_read&person="+bob.String()).is(200, "Only events with the tool files_read the outcome Denied the person").has(`name="outcome" value="denied"`, `name="person" value="`+bob.String()+`"`, "data-download")
	file := v.post("/audit/export", "outcome", "denied", "from", "2026-05-01T00:00", "person", bob.String())
	if file.code != 200 || file.body != "{}\n{}\n{}\n" || file.Get("Content-Type") != "application/x-ndjson" || file.Get("X-Content-Type-Options") != "nosniff" ||
		file.Get("Content-Disposition") != `attachment; filename="gatehouse-audit-2026-05-01-to-2026-05-04.jsonl"` {
		t.Errorf("%d %v %q", file.code, file.Header, file.body)
	}
	if a.filter.Status != audit.Refused || a.filter.User != bob || !a.filter.From.Equal(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v", a.filter)
	}

	// An error before the first byte is a page with the form, and one after it breaks the file off.
	bad := v.post("/audit/export", "outcome", "denied", "from", "2026-05-04T00:00", "to", "2026-05-01T00:00").is(400, "The end must be after the beginning.")
	bad.has(`name="outcome" value="denied"`)
	a.set(func() {
		a.export = func(io.Writer) error {
			return core.Errorf(core.Limited, "two exports are running already; wait until one has ended")
		}
	})
	if bad = v.post("/audit/export").is(429, "Two exports are running already"); bad.Get("Content-Disposition") != "" || !strings.HasPrefix(bad.Get("Content-Type"), "text/html") {
		t.Errorf("%v", bad.Header)
	}
	a.set(func() {
		a.export = func(to io.Writer) error { _, _ = io.WriteString(to, "{}\n"); return errors.New("connection lost") }
	})
	func() {
		defer func() {
			if x := recover(); x != http.ErrAbortHandler { //nolint:errorlint // a panic with this very value
				t.Errorf("a file that broke off ends as if it were complete: %v", x)
			}
		}()
		v.post("/audit/export")
	}()
	_, v = start(t, only(core.AdminRead))
	v.post("/audit/export").is(403)
}

var pollAddress = regexp.MustCompile(`hx-get="([^"]+)"[^>]*hx-trigger="([^"]+)"`)

func TestLive(t *testing.T) {
	clock := noon
	a, v := start(t, func(w *world) { w.now = func() time.Time { return clock } })
	next := func(page answer) (address, trigger string) {
		t.Helper()
		m := pollAddress.FindStringSubmatch(page.body)
		if m == nil {
			t.Fatalf("the page does not go on:\n%s", page.body)
		}
		return strings.ReplaceAll(m[1], "&amp;", "&"), m[2]
	}
	page := v.get("/audit/live?outcome=denied&from=2026-01-01T00%3A00%3A00Z").is(200, "New events appear by themselves. Last look: 4 May 2026", "Only the outcome Denied", "run_report").not("30 s")
	if !a.filter.From.IsZero() {
		t.Error("following has a beginning")
	}
	address, trigger := next(page)
	if trigger != "every 3s" || !strings.Contains(address, "outcome=denied") || !strings.Contains(address, "since="+strconv.FormatInt(noon.Unix(), 10)) {
		t.Errorf("%s %s", address, trigger)
	}

	more := v.part(address)
	if more.code != 200 || strings.Contains(more.body, "<tbody") || strings.Contains(more.body, "<html") {
		t.Errorf("nothing new: %s", more.body)
	}
	a.set(func() { a.events = append(a.events, someEvents(noon.Add(time.Minute), 200)[191:]...) }) // the last nine: two are denied
	clock = clock.Add(3 * time.Second)
	address, _ = next(more)
	more = v.part(address)
	more.has(`<tbody hx-swap-oob="afterbegin:#live tbody">`, "files_<wbr>delete", "since="+strconv.FormatInt(noon.Unix(), 10)).hasNot("<html", "files_<wbr>read")

	// A burst comes at once, in parts of a bounded size.
	a.set(func() { a.events = append(a.events, someEvents(noon.Add(time.Hour), ops.LivePage+10)...) })
	all := v.get("/audit/live")
	address, _ = next(all)
	a.set(func() { a.events = append(a.events, someEvents(noon.Add(2*time.Hour), ops.LivePage+10)...) })
	more = v.part(address)
	if n := strings.Count(more.body, "<tr>"); n != ops.LivePage {
		t.Errorf("%d rows at once", n)
	}
	address, trigger = next(more)
	if trigger != "load delay:100ms" {
		t.Errorf("the rest comes %s", trigger)
	}
	more = v.part(address)
	if n := strings.Count(more.body, "<tr>"); n != 10 {
		t.Errorf("%d rows are left", n)
	}

	// It ends by itself, whatever the browser does.
	address, _ = next(more)
	clock = clock.Add(ops.LiveFor + time.Minute)
	stopped := v.part(address)
	stopped.has("has stopped", `href="/audit/live"`).hasNot("hx-get")
	for _, since := range []string{"", "&since=", "&since=x", "&since=" + strconv.FormatInt(clock.Add(time.Hour).Unix(), 10), "&since=-1"} {
		v.part("/audit/live?cursor=at-3" + since).has("has stopped")
	}
	// Whoever opens the address of a part gets a page that begins anew.
	v.get(address).is(200, "New events appear by themselves. Last look: 4 May 2026").has("<html")
}

func TestSystem(t *testing.T) {
	_, v := start(t)
	v.get("/system").is(200, "A process is silent", "gateway-7c9f-qq81m", "As of 4 May 2026, 12:00:00 UTC").not("Everything looks right")
	_, v = start(t, asEmpty)
	v.get("/system").is(200, "Everything looks right")
	_, v = start(t, func(w *world) {
		w.dashboard.Notices = []admin.Notice{{Level: "error", Code: "new_kind", Text: "Run `gatehouse audit retention` now."}, {Level: "warning", Code: "other", Text: "x"}}
	})
	v.get("/system").is(200, "Something needs to be repaired", "Something needs a look").has("<code>gatehouse audit retention</code>")
	_, v = start(t, asMember)
	for _, path := range []string{"/system", "/system/settings", "/system/keys", "/system/audit", "/system/keys/audit_signing/rotate"} {
		v.get(path).is(403)
	}
}

// Every link of the menu and every tab opens for whoever sees it.
func TestSystemOpensForWhoeverSeesIt(t *testing.T) {
	const entry = `href="/system"`
	tabs := regexp.MustCompile(`<a[^>]* href="(/system[^"]*)"`)
	for action, c := range map[core.Action]struct{ says, not string }{
		core.AdminRead:        {"Everything looks right", "Check of the audit log"},
		core.AdminMaintenance: {"Signing keys", "Settings"},
	} {
		_, v := start(t, asEmpty, only(action))
		v.get("/account").is(200).has(entry)
		a := v.get("/system")
		if a.code == http.StatusSeeOther {
			a = v.get(a.Get("Location"))
		}
		a.is(200, c.says).not(c.not)
		_, bar, _ := strings.Cut(a.body, `class="tabs"`)
		bar, _, _ = strings.Cut(bar, "</nav>")
		found := tabs.FindAllStringSubmatch(bar, -1)
		if len(found) < 2 {
			t.Errorf("%s: %d tabs", action, len(found))
		}
		for _, m := range found {
			if m[1] != "/system" || action == core.AdminRead {
				v.get(m[1]).is(200)
			}
		}
	}
	_, v := start(t, only(core.AuditRead))
	v.get("/account").is(200).hasNot(entry)
	_, v = start(t, only(core.AdminRead))
	v.get("/system/keys/oauth_hmac/rotate").is(403)
}

func TestSettings(t *testing.T) {
	var all string
	_, v := start(t, func(w *world) {
		w.settings = append(w.settings, config.Setting{Name: "database.password", Value: "[secret]", Changed: true})
		all = fmt.Sprintf("%d settings", len(w.settings))
	})
	v.get("/system/settings").is(200, all, "database.max_conns 40 Changed. The default is 20", "public_url https://gatehouse.example.com Set here, empty by default", "auth.issuers[0].name Example login Set here", "Set, and never shown",
		"Not set", "Sign-in and tokens")
	v.get("/system/settings?changed=on").is(200, "database.max_conns", "8 of "+all).not("database.poll", "Telemetry")
	v.get("/system/settings?q=CONNECTION+pool").is(200, "database.max_conns").not("http.listen")
	v.get("/system/settings?q=40&changed=on").is(200, "1 of "+all)
	v.get("/system/settings?q=nothing+like+this").is(200, "No setting fits", "0 of "+all)
}

func TestKeys(t *testing.T) {
	a, v := start(t, func(w *world) {
		for i := range 5 {
			w.keys = append(w.keys, admin.Key{ID: fmt.Sprintf("older-%d", i), Purpose: "oauth_signing", Status: "retired", Algorithm: "ES256", CreatedAt: noon.AddDate(-1-i, 0, 0), ChangedAt: noon})
		}
		w.keys = append(w.keys, admin.Key{ID: "n1", Purpose: "new_purpose", Status: "next", Algorithm: "X"}, admin.Key{ID: "n2", Purpose: "new_purpose", Status: "odd", Algorithm: "X"})
	})
	page := v.get("/system/keys").is(200, "Access tokens of apps", "oa-2026-12 In use", "oa-2026-09 Still valid", "oa-2026-06 Out of use", "And 3 older keys that are out of use.", "new_purpose", "n1 Takes over soon", "n2 odd").not("older-4")
	page.has(`action="/system/keys/oauth_hmac/rotate"`, `data-copy="ma-2026-06:iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="`)

	path := "/system/keys/oauth_hmac/rotate"
	v.get(path).is(200, "Replace the key for “Codes and refresh tokens of apps”?", "Apps stay connected").not("Type replace")
	v.get(path+"?how=once").is(200, "at once?", "Every app that signed in through the browser is disconnected now.", "Type replace to confirm")
	v.post(path, "how", "overlap").is(200, "A new key was made.")
	for _, typed := range []string{"", "Replace!", "oauth_hmac"} {
		v.post(path, "how", "once", "typed", typed).is(400, "Type replace to confirm").has(`aria-invalid="true"`)
	}
	v.post(path, "how", "sometimes").is(400)
	v.post(path).is(400)
	v.post("/system/keys/nothing/rotate", "how", "overlap").is(404)
	v.get("/system/keys/nothing/rotate").is(404)
	if got := a.changed(); !slices.Equal(got, []string{"rotate oauth_hmac false"}) {
		t.Errorf("%q", got)
	}
	v.post(path, "how", "once", "typed", "replace").is(200, "The key was replaced.")
	if got := a.changed(); !slices.Equal(got, []string{"rotate oauth_hmac false", "rotate oauth_hmac true"}) {
		t.Errorf("%q", got)
	}
	a.set(func() { a.fresh = false })
	v.post(path, "how", "overlap").is(403, "Sign in again")

	_, v = start(t, only(core.AdminRead))
	v.get("/system/keys").is(200, "In use").not("Replace at once")
	v.post(path, "how", "overlap").is(403)
}

func TestExportNames(t *testing.T) {
	for _, c := range []struct {
		from, to time.Time
		want     string
	}{
		{time.Time{}, time.Time{}, "gatehouse-audit-to-2026-05-04.jsonl"},
		{noon.AddDate(0, -1, 0), noon.AddDate(0, 0, -2), "gatehouse-audit-2026-04-04-to-2026-05-02.jsonl"},
		{noon, noon.AddDate(1, 0, 0), "gatehouse-audit-2026-05-04-to-2026-05-04.jsonl"},
	} {
		if got := ops.ExportName(c.from, c.to, noon); got != c.want {
			t.Errorf("%s", got)
		}
	}
}

// Nothing in an address and nothing in a form makes a handler break.
func FuzzAuditFilter(f *testing.F) {
	for _, q := range []string{
		"outcome=denied&from=2026-05-04T11%3A00%3A00Z", "person=x&person_text=y&person_for=z", "person=" + bob.String() + "&person_text=%E2%80%AE", "request=" + id(1).String(), "cursor=at-3&since=1777896000", "after=%00&to=9999-12-31T23%3A59%3A59-14%3A00",
		"action=%zz", "tool=a&tool=b", "from=0000-01-01T00:00&to=-1",
	} {
		f.Add(q)
	}
	w := newWorld(noon)
	w.export = func(io.Writer) error { return core.Errorf(core.Limited, "wait") }
	a := newApp(f, w)
	f.Fuzz(func(t *testing.T, q string) {
		if strings.ContainsFunc(q, func(r rune) bool { return r <= ' ' || r >= 0x7f }) || strings.ContainsAny(q, "#") {
			q = url.QueryEscape(q)
		}
		v := a.visitor(t)
		for _, path := range []string{"/audit?", "/audit/live?", "/audit/export?"} {
			if a := v.get(path + q); a.code >= 500 {
				t.Errorf("%s%s: %d", path, q, a.code)
			}
			if a := v.part(path + q); a.code >= 500 {
				t.Errorf("%s%s as a part: %d", path, q, a.code)
			}
		}
	})
}
