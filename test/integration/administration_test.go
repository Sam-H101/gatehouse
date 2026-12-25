package integration

import (
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
)

// asked is what a request to the administration needs besides the pattern of its address.
type asked struct {
	vars  []string // for the variables of the pattern, in their order
	query url.Values
	body  string     // for the REST API
	form  url.Values // for a page, which is opened first when it can be, for the fields that nobody sees
}

func (a asked) path(t *testing.T, pattern string) string {
	t.Helper()
	parts, n := strings.Split(pattern, "/"), 0
	for i, p := range parts {
		if strings.HasPrefix(p, "{") {
			if n == len(a.vars) {
				t.Fatalf("%s needs an example with more variables", pattern)
			}
			parts[i] = url.PathEscape(a.vars[n])
			n++
		}
	}
	out := strings.Join(parts, "/")
	if len(a.query) > 0 {
		out += "?" + a.query.Encode()
	}
	return out
}

// example makes a request that somebody with every right can make. Whatever it is about is new.
type example func(x *things) asked

func about(thing func(x *things) string) example {
	return func(x *things) asked { return asked{vars: []string{thing(x)}} }
}

func agentSlug(x *things) string   { _, slug := x.agent(false); return slug }
func projectSlug(x *things) string { _, slug := x.project(); return slug }
func roleID(x *things) string      { id, _ := x.role(); return id }
func aKey(x *things) string        { return x.key(nil) }
func myKey(x *things) string       { return x.key(x.me) }
func mySession(x *things) string   { return x.session(x.me) }
func anEvent(x *things) string {
	return one[string](x.in, `SELECT event_id::text FROM audit.events WHERE tool = 'ledger_add' AND decision = 'deny' LIMIT 1`)
}

func (e example) saying(format string, args ...func(x *things) string) example {
	return func(x *things) (a asked) {
		if e != nil {
			a = e(x)
		}
		values := make([]any, len(args))
		for i, f := range args {
			values[i] = f(x)
		}
		a.body = fmt.Sprintf(format, values...)
		return a
	}
}

func (e example) filled(form func(x *things, a asked) url.Values) example {
	return func(x *things) (a asked) {
		if e != nil {
			a = e(x)
		}
		a.form = form(x, a)
		return a
	}
}

func fields(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return v
}

func consentOf(mine bool) example {
	return func(x *things) (a asked) {
		who := x.me
		if !mine {
			who = x.user()
			a.vars = []string{who}
		}
		a.query = fields("client_id", x.consent(who), "resource", endpoint)
		a.form = a.query
		return a
	}
}

var (
	client   = about((*things).client)
	request  = example(func(x *things) asked { return asked{query: fields("client_id", x.request())} })
	member   = example(func(x *things) asked { group, person := x.member(); return asked{vars: []string{group, person}} })
	headless = func(x *things) string { id, _ := x.agent(true); return id }
	helper   = func(x *things) string { id, _ := x.agent(false); return id }
	unused   = func(*things) string { return name() }
	// typed fills in the name that some questions want to see.
	typed = func(_ *things, a asked) url.Values { return fields("typed", a.vars[0]) }
	today = time.Now().UTC().Format(time.DateOnly)
)

// examples are for the addresses that need more than their pattern. A page and its form share one.
var examples = map[string]example{
	// The REST API.
	"POST /api/v1/agents":                       example(nil).saying(`{"slug":%q,"name":"New"}`, unused),
	"DELETE /api/v1/agents/{slug}":              about(agentSlug),
	"GET /api/v1/agents/{slug}":                 about(agentSlug),
	"PATCH /api/v1/agents/{slug}":               about(agentSlug).saying(`{"name":"Changed"}`),
	"GET /api/v1/agents/{slug}/warnings":        func(*things) asked { return asked{vars: []string{"script"}} }, // the policy has to know it
	"GET /api/v1/approvals/{id}":                about((*things).approval),
	"GET /api/v1/audit/events/{id}":             about(anEvent),
	"GET /api/v1/audit/events/{id}/explanation": about(anEvent),
	"POST /api/v1/audit/verifications":          example(nil).saying(`{"day":%q}`, func(*things) string { return today }),
	"POST /api/v1/bindings":                     example(nil).saying(`{"role":%q,"kind":"user","subject":%q}`, roleID, (*things).user),
	"DELETE /api/v1/bindings/{id}":              about((*things).binding),
	"GET /api/v1/bindings/{id}":                 about((*things).binding),
	"DELETE /api/v1/client-requests":            request,
	"POST /api/v1/clients": example(nil).saying(`{"kind":"registered","name":"New","agent":%q,"scopes":["mcp"],"redirect_uris":["https://client.example.com/callback"],
		"grant_types":["authorization_code"],"auth_method":"none"}`, helper),
	"DELETE /api/v1/clients/{id}":               client,
	"GET /api/v1/clients/{id}":                  client,
	"PATCH /api/v1/clients/{id}":                client.saying(`{"name":"Changed"}`),
	"POST /api/v1/clients/{id}/secret":          client,
	"POST /api/v1/groups":                       example(nil).saying(`{"name":%q}`, unused),
	"DELETE /api/v1/groups/{id}":                about((*things).group),
	"GET /api/v1/groups/{id}":                   about((*things).group),
	"PATCH /api/v1/groups/{id}":                 about((*things).group).saying(`{"description":"Changed"}`),
	"DELETE /api/v1/groups/{id}/members/{user}": member,
	"PUT /api/v1/groups/{id}/members/{user}":    func(x *things) asked { return asked{vars: []string{x.group(), x.user()}} },
	"POST /api/v1/keys/{purpose}/rotations":     func(*things) asked { return asked{vars: []string{"state_seal"}, body: `{"immediately":true}`} },
	"GET /api/v1/matrix":                        func(*things) asked { return asked{query: fields("kind", "user")} },
	"DELETE /api/v1/me/consents":                consentOf(true),
	"DELETE /api/v1/me/sessions/{id}":           about(mySession),
	"POST /api/v1/me/tokens":                    example(nil).saying(`{"name":"new","agent":%q,"scopes":["mcp"],"life_seconds":86400}`, helper),
	"DELETE /api/v1/me/tokens/{id}":             about(myKey),
	"POST /api/v1/projects":                     example(nil).saying(`{"slug":%q,"name":"New"}`, unused),
	"DELETE /api/v1/projects/{slug}":            about(projectSlug),
	"GET /api/v1/projects/{slug}":               about(projectSlug),
	"PATCH /api/v1/projects/{slug}":             about(projectSlug).saying(`{"name":"Changed"}`),
	"POST /api/v1/roles":                        example(nil).saying(`{"name":%q,"grants":`+harmless+`}`, unused),
	"DELETE /api/v1/roles/{id}":                 about(roleID),
	"GET /api/v1/roles/{id}":                    about(roleID),
	"PATCH /api/v1/roles/{id}":                  about(roleID).saying(`{"description":"Changed"}`),
	"POST /api/v1/simulations":                  example(nil).saying(`{"user":%q,"resource":"tool/whoami"}`, (*things).user),
	"POST /api/v1/tokens":                       example(nil).saying(`{"name":"new","agent":%q,"scopes":["mcp"],"life_seconds":86400}`, headless),
	"DELETE /api/v1/tokens/{id}":                about(aKey),
	"GET /api/v1/tokens/{id}":                   about(aKey),
	"GET /api/v1/tools/{name}":                  func(*things) asked { return asked{vars: []string{"whoami"}} },
	"GET /api/v1/users/{id}":                    about((*things).user),
	"PATCH /api/v1/users/{id}":                  about((*things).user).saying(`{"active":false}`),
	"DELETE /api/v1/users/{id}/consents":        consentOf(false),
	"GET /api/v1/users/{id}/consents":           about((*things).user),
	"DELETE /api/v1/users/{id}/sessions":        func(x *things) asked { who := x.user(); x.session(who); return asked{vars: []string{who}} },

	// The pages.
	"/account/assistants/withdraw": consentOf(true),
	"/account/sessions/{id}/end":   about(mySession),
	"/account/tokens/{id}/revoke":  about(myKey),
	"/agents/{slug}":               about(agentSlug),
	"/agents/{slug}/delete":        about(agentSlug).filled(typed),
	"/agents/{slug}/disable":       about(agentSlug),
	"/agents/{slug}/enable": func(x *things) asked {
		a := agentSlug(x)
		x.in.exec(`UPDATE iam.agents SET status = 'disabled' WHERE slug = $1`, a)
		return asked{vars: []string{a}}
	},
	"/agents/{slug}/edit":   about(agentSlug).filled(func(*things, asked) url.Values { return fields("name", "Changed", "acts", "people") }),
	"/audit/{id}":           about(anEvent),
	"/bindings/{id}/remove": about((*things).binding),
	"/clients/requests/approve": request.filled(func(x *things, a asked) url.Values {
		return fields("client_id", a.query.Get("client_id"), "name", "New", "agent", helper(x), "scopes", "mcp")
	}),
	"/clients/requests/dismiss": request.filled(func(_ *things, a asked) url.Values { return a.query }),
	"/clients/{id}":             client,
	"/clients/{id}/block":       client,
	"/clients/{id}/delete":      client,
	"/clients/{id}/edit": func(x *things) asked {
		id := x.client()
		agent := one[string](x.in, `SELECT agent_id::text FROM oauth.clients WHERE id = $1`, id)
		return asked{vars: []string{id}, form: fields("name", "Changed", "agent", agent, "agent_for", "", "scopes", "mcp", "addresses", "https://client.example.com/callback", "proof", "client_secret_basic")}
	},
	"/clients/{id}/secret": client,
	"/clients/{id}/unblock": func(x *things) asked {
		c := x.client()
		x.in.exec(`UPDATE oauth.clients SET status = 'blocked' WHERE id = $1`, c)
		return asked{vars: []string{c}}
	},
	"/confirm/{id}":              about((*things).approval).filled(func(*things, asked) url.Values { return fields("decision", "approve") }),
	"/groups/{id}":               about((*things).group),
	"/groups/{id}/add":           about((*things).group).filled(func(x *things, _ asked) url.Values { return fields("person", x.user()) }),
	"/groups/{id}/delete":        about((*things).group),
	"/groups/{id}/edit":          about((*things).group).filled(func(*things, asked) url.Values { return fields("name", name()) }),
	"/groups/{id}/remove/{user}": member,
	"/new/account-token": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "new", "agent", helper(x), "scopes", "mcp", "life", "week")
	}),
	"/new/agent": example(nil).filled(func(*things, asked) url.Values { return fields("slug", name(), "name", "New", "acts", "people") }),
	"/new/binding": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("who", "user:"+x.user(), "role", roleID(x), "where", "everywhere")
	}),
	"/new/client": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("client_id", "https://client.example.com/"+name(), "name", "New", "agent", helper(x), "scopes", "mcp")
	}),
	"/new/client/registered": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "New", "agent", helper(x), "scopes", "mcp", "addresses", "https://client.example.com/callback", "proof", "none")
	}),
	"/new/client/service": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "New", "agent", headless(x), "scopes", "mcp", "proof", "client_secret_basic")
	}),
	"/new/group":   example(nil).filled(func(*things, asked) url.Values { return fields("name", name()) }),
	"/new/project": example(nil).filled(func(*things, asked) url.Values { return fields("slug", name(), "name", "New") }),
	"/new/role": example(nil).filled(func(*things, asked) url.Values {
		return fields("do", "save", "name", name(), "view", "json", "json", harmless)
	}),
	"/new/token": example(nil).filled(func(x *things, _ asked) url.Values {
		return fields("name", "new", "agent", headless(x), "scopes", "mcp", "life", "week")
	}),
	"/people/{id}":                     about((*things).user),
	"/people/{id}/assistants":          about((*things).user),
	"/people/{id}/assistants/withdraw": consentOf(false),
	"/people/{id}/disable":             about((*things).user),
	"/people/{id}/enable": func(x *things) asked {
		u := x.user()
		x.in.exec(`UPDATE iam.users SET status = 'disabled' WHERE id = $1`, u)
		return asked{vars: []string{u}}
	},
	"/people/{id}/end-sessions": func(x *things) asked { u := x.user(); x.session(u); return asked{vars: []string{u}} },
	"/projects/{slug}":          about(projectSlug),
	"/projects/{slug}/delete":   about(projectSlug).filled(typed),
	"/projects/{slug}/edit":     about(projectSlug).filled(func(*things, asked) url.Values { return fields("name", "Changed") }),
	"/roles/{id}":               about(roleID),
	"/roles/{id}/delete": func(x *things) asked {
		id, called := x.role()
		return asked{vars: []string{id}, form: fields("typed", called)}
	},
	"/roles/{id}/edit": func(x *things) asked {
		id, called := x.role()
		return asked{vars: []string{id}, form: fields("do", "save", "name", called, "description", "Changed", "view", "json", "json", harmless)}
	},
	"/simulator":            example(nil).filled(func(x *things, _ asked) url.Values { return fields("person", x.user(), "tool", "whoami") }),
	"/simulator/event/{id}": about(anEvent),
	"/system/audit":         example(nil).filled(func(*things, asked) url.Values { return fields("day", today) }),
	"/system/keys/{purpose}/rotate": func(*things) asked {
		return asked{vars: []string{"state_seal"}, form: fields("how", "once", "typed", "replace")}
	},
	"/tokens/{id}/revoke": about(aKey),
	"/tools/{name}":       func(*things) asked { return asked{vars: []string{"whoami"}} },
}

// elsewhere are addresses for people that have tests of their own, because they need a client with a request.
var elsewhere = []string{"GET /oauth/authorize", "POST /oauth/consent"}

// quiet are the requests that change nothing although they are no GET. An export is recorded like a change.
var (
	quiet  = []string{"POST /api/v1/simulations", "POST /simulator"}
	export = []string{"POST /audit/export", "GET /api/v1/audit/export"}
)

var hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)"`)

// open makes the request of an example. A form is sent as the page has it. When the caller cannot open the page, it is the page of helper: whoever
// tries something without the right to it can know what the form would be.
func (r *replica) open(s, helper staff, method, pattern string, a asked) answer {
	t := r.in.t
	t.Helper()
	to := a.path(t, pattern)
	if api, ok := strings.CutPrefix(to, "/api/v1"); ok {
		return r.rest(s, method, api, a.body)
	}
	if method == http.MethodGet {
		return r.sends(s, method, to, "", "")
	}
	form := maps.Clone(a.form)
	if form == nil {
		form = url.Values{}
	}
	page := r.sends(s, http.MethodGet, to, "", "")
	if page.status != http.StatusOK {
		page = r.sends(helper, http.MethodGet, to, "", "")
	}
	if page.status == http.StatusOK {
		_, after, _ := strings.Cut(page.body, `action="`+html.EscapeString(to)+`"`)
		mine, _, _ := strings.Cut(after, "</form>")
		for _, m := range hiddenField.FindAllStringSubmatch(mine, -1) {
			if !form.Has(m[1]) {
				form.Set(m[1], html.UnescapeString(m[2]))
			}
		}
	}
	return r.form(s, to, form)
}

var tag = regexp.MustCompile(`(?s)^.*<main|<[^>]*>|\s+`)

// words are what a page says, without its frame.
func words(page string) string { return html.UnescapeString(tag.ReplaceAllString(page, " ")) }

// became says in a word what became of a request.
func became(a answer) string {
	var problem struct{ Code string }
	_ = json.Unmarshal([]byte(a.body), &problem)
	to := a.header.Get("Location")
	switch {
	case a.status == http.StatusSeeOther && strings.HasPrefix(to, "/auth/login?again=1"), a.status == http.StatusForbidden &&
		(problem.Code == "needs_sign_in" || strings.Contains(a.body, "/auth/login?again=1")):
		return "again"
	case a.status == http.StatusUnauthorized, a.status == http.StatusSeeOther && strings.HasPrefix(to, "/?return="):
		return "sign-in"
	case a.status/100 == 2, a.status == http.StatusSeeOther:
		return "yes"
	case a.status == http.StatusForbidden && problem.Code == "missing_scope":
		return "scope"
	case a.status == http.StatusForbidden:
		return "no"
	case a.status == http.StatusNotFound:
		return "absent"
	}
	return fmt.Sprint(a.status)
}

// Every address of the REST API and of the pages, tried by everybody with a request that works, against the table that somebody has read and
// approved. The last column is what the audit log says about the administrator's request.
//
//	yes      it works
//	no       the caller is told that they have no right to it
//	scope    the token does not have the scope
//	again    it works after another sign-in
//	sign-in  a page, which knows no tokens
//	absent   as if there were nothing, or there is nothing for this caller
func TestAdministrationMatrix(t *testing.T) {
	in := install(t, "")
	for role, action := range map[string]string{
		"access": "admin:access", "clients": "admin:clients", "tokens": "admin:tokens", "approver": "admin:approvals", "maintainer": "admin:maintenance",
	} {
		in.role(role, `[{"action":"`+action+`","resource":"**"},{"action":"tool:call","resource":"tool/whoami"}]`)
	}
	in.role("other-auditor", `[{"action":"audit:read","resource":"**"}]`)
	r := in.start("a")
	nobody := in.token(app.TokenRequest{Agent: "nobody", Headless: true})
	eventually(t, "a refusal to explain", 5*time.Second, func() bool {
		r.call(nobody.Text, "ledger_add", `{"item":"x"}`)
		return one[int](in, `SELECT count(*) FROM audit.events WHERE tool = 'ledger_add' AND decision = 'deny'`) > 0
	})

	callers := []staff{
		in.staff("administrator", in.person("Administrator", "administrator"), 0), in.staff("signed-in-long-ago", in.person("Another", "administrator"), time.Hour),
	}
	helper := in.token(app.TokenRequest{Agent: "script", Headless: true, Roles: []string{"administrator"}})
	callers = append(callers, staff{name: "their-token", person: callers[0].person, token: r.adminToken(callers[0], helper.AgentID.String())})
	for _, role := range []string{"auditor", "access", "clients", "tokens", "approver", "maintainer", "member"} {
		callers = append(callers, in.staff(role, in.person(role, role), 0))
	}
	somebody := in.person("Of a project")
	in.exec(`INSERT INTO policy.projects (slug, name) VALUES ('other', 'Other')`)
	in.exec(`INSERT INTO policy.bindings (role_id, user_id, project_id) SELECT r.id, $1, p.id FROM policy.roles r, policy.projects p WHERE r.name = 'other-auditor' AND p.slug = 'other'`, somebody)
	callers = append(callers, in.staff("project-auditor", somebody, 0), in.staff("no-role", in.person("Nobody"), 0))
	last := callers[len(callers)-1]
	eventually(t, "the policy has arrived", 5*time.Second, func() bool { return r.rest(last, http.MethodGet, "/me", "").status != http.StatusServiceUnavailable })

	type try struct {
		pattern, caller, became string
		recorded                bool
		id                      string // of the request
	}
	var tries []try
	routes := r.app.Routes()
	slices.SortFunc(routes, func(a, b app.Route) int {
		am, ap, _ := strings.Cut(a.Pattern, " ")
		bm, bp, _ := strings.Cut(b.Pattern, " ")
		return cmp.Or(strings.Compare(ap, bp), strings.Compare(am, bm))
	})
	var patterns []string
	cells := map[string][]string{}
	used := map[string]bool{}
	for _, x := range routes {
		method, pattern, found := strings.Cut(x.Pattern, " ")
		if x.Access != app.Person && x.Access != app.Caller || !found || slices.Contains(elsewhere, x.Pattern) {
			continue
		}
		key := x.Pattern
		if x.Access == app.Person {
			key = pattern
		}
		make := examples[key]
		used[key] = true
		if make == nil {
			make = func(*things) asked { return asked{} }
		}
		patterns = append(patterns, x.Pattern)
		for _, c := range callers {
			a := r.open(c, callers[0], method, pattern, make(&things{in, c.person}))
			w := became(a)
			if _, err := strconv.Atoi(w); err == nil {
				t.Errorf("%s by %s: %d %.600s", x.Pattern, c.name, a.status, words(a.body))
			}
			cells[x.Pattern] = append(cells[x.Pattern], w)
			recorded := method != http.MethodGet && !slices.Contains(quiet, x.Pattern) || slices.Contains(export, x.Pattern)
			tries = append(tries, try{x.Pattern, c.name, w, recorded, a.header.Get("X-Request-Id")})
		}
	}
	for key := range examples {
		if !used[key] {
			t.Errorf("there is an example for %s, which is no address", key)
		}
	}
	if len(patterns) < 150 {
		t.Errorf("only %d addresses were tried", len(patterns))
	}

	// What the audit log has of each request: every change with its start and its end. A refusal is there when a change was asked for. A page or a
	// PATCH reads the thing first, and whoever is refused that has not asked for a change yet.
	// Who reads the log is recorded once an hour for the same filter. What a second record says again is left out, or the list would be another one
	// when an hour ends during the test.
	stored := func(id string) string {
		return one[string](in, `SELECT coalesce(string_agg(action || ' ' || status, ', ' ORDER BY logged_at, seq), '') FROM audit.events e
			WHERE request_id = $1 AND NOT (action = 'audit.read' AND EXISTS (SELECT 1 FROM audit.events f
				WHERE f.action = e.action AND f.logged_at < e.logged_at AND f.person_id IS NOT DISTINCT FROM e.person_id AND f.agent_id IS NOT DISTINCT FROM e.agent_id
				AND f.detail::jsonb #- '{asked,from}' #- '{asked,to}' = e.detail::jsonb #- '{asked,from}' #- '{asked,to}'))`, id)
	}
	trails, both := map[string]string{}, regexp.MustCompile(`^([a-z_.]+) started, [a-z_.]+ ok$`)
	eventually(t, "the log is complete", 10*time.Second, func() bool {
		return one[int](in, `SELECT count(*) FROM audit.events s WHERE s.status = 'started' AND NOT EXISTS
			(SELECT 1 FROM audit.events e WHERE e.request_id = s.request_id AND e.action = s.action AND e.status <> 'started')`) == 0
	})
	for _, x := range tries {
		log := stored(x.id)
		if x.caller == "administrator" {
			trails[x.pattern] = both.ReplaceAllString(log, "$1 with start and end")
		}
		switch {
		case x.recorded && x.became == "yes" && !both.MatchString(log):
			t.Errorf("%s by %s worked, and the audit log says %q", x.pattern, x.caller, log)
		case (!x.recorded || x.became != "yes") && strings.Contains(log, "started"):
			t.Errorf("%s by %s changed nothing (%s), and the audit log says %q", x.pattern, x.caller, x.became, log)
		}
	}

	var b strings.Builder
	row := func(head string, cells []string, tail string) {
		fmt.Fprintf(&b, "%-52s", head)
		for i, c := range cells {
			fmt.Fprintf(&b, " %-*s", max(6, len(callers[i].name)), c)
		}
		b.WriteString(strings.TrimRight(" "+tail, " ") + "\n")
	}
	var heads []string
	for _, c := range callers {
		heads = append(heads, c.name)
	}
	row("address", heads, "audit log")
	for _, p := range patterns {
		row(p, cells[p], cmp.Or(trails[p], "-"))
	}
	approved(t, "administration.txt", b.String())
}
