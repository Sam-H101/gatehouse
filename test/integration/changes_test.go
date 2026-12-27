package integration

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/testutil/codetest"
)

// full are changes of things that have something in every place. The examples of the matrix have as little as possible, and nothing goes with them
// when they are deleted.
var full = []struct {
	name, request string // method and pattern of the REST API
	of            example
}{
	{"an agent with everything", "PATCH /api/v1/agents/{slug}", example(func(x *things) asked { _, slug := x.busyAgent(); return asked{vars: []string{slug}} }).
		saying(`{"name":"Changed","description":"For the tests","active":false,"headless":true,"discovery":true}`)},
	{"an agent with everything", "DELETE /api/v1/agents/{slug}", func(x *things) asked { _, slug := x.busyAgent(); return asked{vars: []string{slug}} }},
	{"a person with everything", "PATCH /api/v1/users/{id}", about((*things).busyPerson).saying(`{"active":false}`)},
	{"a group with a member and a role", "PATCH /api/v1/groups/{id}", about((*things).busyGroup).saying(`{"name":%q,"description":"Changed"}`, unused)},
	{"a group with a member and a role", "DELETE /api/v1/groups/{id}", about((*things).busyGroup)},
	{"a project with a role in it", "PATCH /api/v1/projects/{slug}", about((*things).busyProject).saying(`{"name":"Changed","description":"For the tests"}`)},
	{"a project with a role in it", "DELETE /api/v1/projects/{slug}", about((*things).busyProject)},
	{"a role in a project, for some time", "POST /api/v1/bindings", example(nil).saying(`{"role":%q,"kind":"group","subject":%q,"project":%q,"expires_at":"2999-01-31T00:00:00Z"}`,
		roleID, (*things).group, func(x *things) string { id, _ := x.project(); return id })},
	{"a role in a project, for some time", "DELETE /api/v1/bindings/{id}", about(func(x *things) string {
		role, _ := x.role()
		project, _ := x.project()
		return x.add(`INSERT INTO policy.bindings (role_id, group_id, project_id, expires_at) VALUES ($1, $2, $3, now() + interval '1 day')`, role, x.group(), project)
	})},
	{"a role that somebody has", "PATCH /api/v1/roles/{id}", about((*things).busyRole).
		saying(`{"name":%q,"description":"Changed","grants":[{"action":"tool:call","resource":"tool/ledger_*","confirm":"approval"},{"effect":"deny","action":"audit:read","resource":"**"}]}`, unused)},
	{"a role that somebody has", "DELETE /api/v1/roles/{id}", about((*things).busyRole)},
	{"a client that people use", "PATCH /api/v1/clients/{id}", about((*things).busyClient).
		saying(`{"name":"Changed","agent":%q,"scopes":["mcp","files:read"],"redirect_uris":["https://client.example.com/other"]}`, helper)},
	{"a client that people use, to be blocked", "PATCH /api/v1/clients/{id}", about((*things).busyClient).saying(`{"approved":false}`)},
	{"a client that people use", "POST /api/v1/clients/{id}/secret", about((*things).busyClient)},
	{"a client that people use", "DELETE /api/v1/clients/{id}", about((*things).busyClient)},
	{"an MCP server", "POST /api/v1/connectors", example(nil).saying(`{"slug":%q,"name":"New","kind":"mcp","project":%q,"base_url":"https://mcp.example.com/mcp","auth":{"kind":"none"}}`,
		unused, (*things).support)},
	{"a tool of an MCP server", "PATCH /api/v1/connectors/{slug}/operations/{operation}", remoteTool.saying(`{"title":"Changed"}`)},
	{"a tool of an MCP server", "DELETE /api/v1/connectors/{slug}/operations/{operation}", remoteTool},
	{"the tools of an MCP server", "POST /new/import/{slug}", server.filled(func(*things, asked) url.Values { return url.Values{} })},
	{"a collection that wants no reviews any more", "PATCH /api/v1/collections/{slug}", collection.saying(`{"name":"Changed","description":"For the tests","require_review":false}`)},
	{"a tool that may do a lot", "POST /api/v1/collections/{slug}/items", collection.saying("%s", func(*things) string { return bold })},
	{"a step", takeStep, ofCode(codestore.Review, 3).saying(`{"step":"withdraw","revision":1}`)},
	{"a step", takeStep, ofCode(codestore.Review, 3).saying(`{"step":"comment","revision":1,"comment":"Why so short?"}`)},
	{"a step", takeStep, ofCode(codestore.Review, 3).saying(`{"step":"approve","revision":1}`)},
	{"a step", takeStep, ofCode(codestore.Review, 3).saying(`{"step":"reject","revision":1,"comment":"Too short."}`)},
	{"a step after the approval", takeStep, example(func(x *things) asked { return asked{vars: x.approvedVersion()} }).saying(`{"step":"publish","revision":1}`)},
	{"a step without an approval", takeStep, example(func(x *things) asked {
		v := x.version(codestore.Review)
		x.in.exec(`UPDATE code.collections SET require_review = false WHERE slug = $1`, v[0])
		return asked{vars: v}
	}).saying(`{"step":"publish","revision":1}`)},
	{"a step", takeStep, example(func(x *things) asked { return asked{vars: x.oldVersion()} }).saying(`{"step":"make_current","revision":1}`)},
	{"a step", takeStep, ofCode(codestore.Published, 3).saying(`{"step":"deprecate","revision":1}`)},
	{"a step", takeStep, ofCode(codestore.Deprecated, 3).saying(`{"step":"undeprecate","revision":1}`)},
	{"a step", takeStep, ofCode(codestore.Published, 3).saying(`{"step":"revoke","revision":1,"comment":"It greets the wrong people."}`)},
}

const (
	takeStep = "POST /api/v1/collections/{slug}/items/{item}/versions/{number}/steps"
	bold     = `{"slug":"tidy","kind":"tool","code":"def main(input):\\n    kv.set('last', files.read('files', 'a.md')['content'])\\n    return {}\\n","spec":{"title":"Tidy up",
		"description":"Tidies up.","input_schema":{"type":"object","additionalProperties":false,"properties":{}},"mutates":true,"destructive":true,"open_world":true,
		"limits":{"timeout_ms":5000},"capabilities":{"tools":["files_read"],"workspaces":["files"],"kv":true}}}`
)

// approvedVersion waits for being published.
func (x *things) approvedVersion() []string {
	v := x.version(codestore.Review)
	x.in.exec(`INSERT INTO code.history (version_id, step, user_id, content_hash) SELECT v.id, 'approve', $2, v.content_hash FROM code.versions v
		JOIN code.collections c ON c.id = v.collection_id WHERE c.slug = $1`, v[0], x.in.parts.code.Reviewer)
	return v
}

// oldVersion is the first of two that are published.
func (x *things) oldVersion() []string {
	v := x.version(codestore.Published)
	x.in.parts.code.Add(x.in.t, codetest.Version{Path: v[0] + "/greet", Number: 2, Spec: greets(), Code: greeting + "\n"})
	return v
}

func (x *things) busyAgent() (id, slug string) {
	id, slug = x.agent(false)
	role, _ := x.role()
	person := x.user()
	x.in.exec(`INSERT INTO policy.bindings (role_id, agent_id) VALUES ($1, $2)`, role, id)
	x.add(`INSERT INTO iam.api_tokens (name, secret_hash, hint, agent_id, user_id, scopes, expires_at) VALUES ('x', sha256($1::text::bytea), 'abcd', $2, $3, '{mcp}', now() + interval '1 day')`,
		newID(), id, person)
	client := x.client()
	x.in.exec(`UPDATE oauth.clients SET agent_id = $1 WHERE id = $2`, id, client)
	x.consentTo(client, person)
	return id, slug
}

func (x *things) busyPerson() string {
	person := x.user()
	role, _ := x.role()
	x.in.exec(`INSERT INTO policy.bindings (role_id, user_id) VALUES ($1, $2)`, role, person)
	x.in.exec(`INSERT INTO iam.memberships (group_id, user_id) VALUES ($1, $2)`, x.group(), person)
	x.session(person)
	x.key(person)
	x.consentTo(x.client(), person)
	return person
}

func (x *things) busyGroup() string {
	group, _ := x.member()
	role, _ := x.role()
	x.in.exec(`INSERT INTO policy.bindings (role_id, group_id) VALUES ($1, $2)`, role, group)
	return group
}

func (x *things) busyProject() string {
	id, slug := x.project()
	role, _ := x.role()
	x.in.exec(`INSERT INTO policy.bindings (role_id, user_id, project_id) VALUES ($1, $2, $3)`, role, x.user(), id)
	x.in.exec(`INSERT INTO policy.roles (name, grants, project_id) VALUES ($1, $2, $3)`, name(), harmless, id)
	return slug
}

func (x *things) busyRole() string {
	role, _ := x.role()
	agent, _ := x.agent(false)
	x.in.exec(`INSERT INTO policy.bindings (role_id, user_id) VALUES ($1, $2)`, role, x.user())
	x.in.exec(`INSERT INTO policy.bindings (role_id, agent_id) VALUES ($1, $2)`, role, agent)
	return role
}

func (x *things) busyClient() string {
	id := x.client()
	x.consentTo(id, x.user())
	return id
}

// consentTo is a consent and what came of it: a sign-in that still counts.
func (x *things) consentTo(client, person string) {
	x.in.exec(`INSERT INTO oauth.consents (user_id, client_id, resource, scopes, redirects_hash) SELECT $1, client_id, $3, '{mcp}', sha256('') FROM oauth.clients WHERE id = $2`,
		person, client, endpoint)
	x.in.exec(`INSERT INTO oauth.grants (id, client_id, user_id, scopes) SELECT $3, client_id, $1, '{mcp}' FROM oauth.clients WHERE id = $2`, person, client, newID())
}

var (
	changing = regexp.MustCompile(`(\d{4}-\d\d-\d\dT[0-9:.]+(?:Z|[+-][0-9:]{5}))|\b([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|client-[a-z2-7]{26})\b|\b(x[0-9a-f]{16})\b|(` + today + `)|("events":[1-9][0-9]*)|\b(127\.0\.0\.1:\d+)\b|\b(\d{8}T\d{6}Z-[A-Z2-7]{12})\b|("hash":"[0-9a-f]{64}")`)
	kinds    = []string{"", "time", "id-", "name-", "day", `"events":"some"`, "address-", "trash-", `"hash":"some"`}
)

// alike replaces what differs from run to run. The same id has the same number everywhere in s, so that what belongs together can still be seen.
func alike(s string) string {
	seen := map[string]string{}
	count := map[int]int{}
	return changing.ReplaceAllStringFunc(s, func(v string) string {
		m := changing.FindStringSubmatch(v)
		kind := slices.IndexFunc(m[1:], func(x string) bool { return x != "" }) + 1
		if !strings.HasSuffix(kinds[kind], "-") {
			return kinds[kind]
		}
		if seen[v] == "" {
			count[kind]++
			seen[v] = kinds[kind] + strconv.Itoa(count[kind])
		}
		return seen[v]
	})
}

// What the audit log keeps of each change is what helps after a mistake or a break-in: what was there before, what somebody asked for, and what went
// with it. Nothing else notices when a part of that disappears, so all of it is here, for somebody to read and approve.
func TestWhatTheLogKeepsOfChanges(t *testing.T) {
	in := installWithParts(t, "")
	r := in.start("a")
	nobody := in.token(app.TokenRequest{Agent: "nobody", Headless: true})
	eventually(t, "a refusal to explain", 5*time.Second, func() bool {
		r.call(nobody.Text, "ledger_add", `{"item":"x"}`)
		return one[int](in, `SELECT count(*) FROM audit.events WHERE tool = 'ledger_add' AND decision = 'deny'`) > 0
	})
	in.token(app.TokenRequest{Agent: "script", Headless: true, Roles: []string{"administrator"}})
	in.role("reviewer", `[{"action":"code:review","resource":"**"}]`) // an approval counts for as long as whoever gave it may review
	in.exec(`INSERT INTO policy.bindings (role_id, user_id) SELECT id, $1 FROM policy.roles WHERE name = 'reviewer'`, in.parts.code.Reviewer)
	admin := in.staff("administrator", in.person("Administrator", "administrator"), 0)
	eventually(t, "the policy has arrived", 5*time.Second, func() bool { return r.rest(admin, http.MethodGet, "/roles", "").status == http.StatusOK })
	r.prepare(admin)

	var out strings.Builder
	change := func(head, request string, of example) {
		method, pattern, _ := strings.Cut(request, " ")
		a := r.open(admin, admin, method, pattern, of(&things{in, admin.person}))
		if w := became(a); w != "yes" {
			t.Errorf("%s: %s %d %.300s", head, w, a.status, words(a.body))
			return
		}
		id, kept := a.header.Get("X-Request-Id"), ""
		eventually(t, "the end of "+head, 5*time.Second, func() bool {
			// One statement, because events go on arriving: those that are read are those that were found to be complete.
			kept = one[string](in, `SELECT coalesce(string_agg(concat_ws(' ', '   ', action, status, nullif(resource, ''), CASE WHEN project_id IS NOT NULL THEN 'in a project' END, detail::text),
				E'\n' ORDER BY occurred_at, logged_at, seq), '') FROM audit.events WHERE request_id = $1 AND NOT EXISTS (SELECT 1 FROM audit.events s WHERE s.request_id = $1 AND s.status = 'started' AND NOT EXISTS
				(SELECT 1 FROM audit.events e WHERE e.request_id = s.request_id AND e.action = s.action AND e.status <> 'started'))`, id)
			return strings.Count(kept, "\n") >= 1
		})
		fmt.Fprintf(&out, "%s\n%s\n", head, alike(kept))
	}
	var routes []string
	for _, x := range r.app.Routes() {
		method, _, _ := strings.Cut(x.Pattern, " ")
		if (x.Access == app.Person || x.Access == app.Caller) && (method != http.MethodGet || slices.Contains(export, x.Pattern)) && strings.Contains(x.Pattern, " ") &&
			!slices.Contains(elsewhere, x.Pattern) && !slices.Contains(quiet, x.Pattern) {
			routes = append(routes, x.Pattern)
		}
	}
	slices.SortFunc(routes, func(a, b string) int {
		am, ap, _ := strings.Cut(a, " ")
		bm, bp, _ := strings.Cut(b, " ")
		return cmp.Or(strings.Compare(ap, bp), strings.Compare(am, bm))
	})
	for _, p := range routes {
		_, page, _ := strings.Cut(p, " ")
		of := examples[p]
		if of == nil {
			of = examples[page]
		}
		if of == nil {
			of = func(*things) asked { return asked{} }
		}
		change(p, p, of)
	}
	for _, x := range full {
		change(x.request+", "+x.name, x.request, x.of)
	}
	approved(t, "changes.txt", out.String())
}
