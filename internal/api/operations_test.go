package api

import (
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
)

var quiet = slog.New(slog.DiscardHandler)

// call is a request that works, and what the service layer has to be asked for it.
type call struct {
	path   string // instead of the path of the operation, with ids and parameters
	body   string // instead of the example
	header []string
	want   []string
}

const (
	users1   = "/users/" + id1
	listed   = "?search=ali&cursor=c1&limit=10"
	listing  = "{Search:ali After:c1 Limit:10}"
	anAgent  = "{Slug:a Slug Name:a Name Description:a Description Active:true Headless:true Discovery:true Revision:3}"
	auditAll = "?from=2026-12-01T00:00:00Z&to=2026-12-24T12:00:00%2B01:00&project=" + id1 + "&user=" + id2 + "&agent=" + id1 + "&request=" + id2 +
		"&tool=whoami&action=tool:call&decision=deny&status=refused"
	auditWant = "{From:2026-12-01T00:00:00Z To:2026-12-24T11:00:00Z Project:#1 User:#2 Agent:#1 Request:#2 Tool:whoami Action:tool:call " +
		"Decision:deny Status:refused}"
	aGrant = "{Effect:a Effect Action:a Action Resource:a Resource Where:map[path:[a Where a Where]] Networks:[192.0.2.0/24 192.0.2.0/24] " +
		"Hours:&{From:a From To:a To Days:[a Days a Days] Zone:a Zone} Confirm:user RememberDays:3 Limits:&{PerMinute:3 PerDay:3 Concurrent:3}}"
	token2 = "{Name:Nightly report Agent:#2 Scopes:[mcp repo:read] Networks:[192.0.2.0/24] Life:720h0m0s}"
)

// calls has at least one entry for each operation.
var calls = merged(resourceCalls, connectorCalls, codeCalls, map[string][]call{
	"users":         {{want: []string{"People.Users({Limit:50})"}}, {path: "/users" + listed, want: []string{"People.Users(" + listing + ")"}}},
	"user":          {{path: users1, want: []string{"People.User(#1)"}}},
	"setUserActive": {{path: users1, want: []string{"People.SetUserActive(#1, false)"}}, {path: users1, body: `{"active":true}`, want: []string{"People.SetUserActive(#1, true)"}}},
	"endSessions":   {{path: users1 + "/sessions", want: []string{"People.EndSessions(#1)"}}},
	"groups":        {{path: "/groups" + listed, want: []string{"People.Groups(" + listing + ")"}}},
	"createGroup":   {{want: []string{"People.CreateGroup(release-managers, May publish releases)"}}, {body: `{"name":"x"}`, want: []string{"People.CreateGroup(x, )"}}},
	"group":         {{path: "/groups/" + id1, want: []string{"People.Group(#1)"}}},
	"updateGroup": {
		{path: "/groups/" + id1, want: []string{"People.Group(#1)", "People.UpdateGroup(#1, {Name:a Name Description:May publish and withdraw releases Revision:3})"}},
		{path: "/groups/" + id1, body: `{"name":"x"}`, want: []string{"People.Group(#1)", "People.UpdateGroup(#1, {Name:x Description:a Description Revision:3})"}},
		{path: "/groups/" + id1, body: `{"description":null}`, want: []string{"People.Group(#1)", "People.UpdateGroup(#1, {Name:a Name Revision:3})"}},
	},
	"deleteGroup":  {{path: "/groups/" + id1, want: []string{"People.DeleteGroup(#1)"}}},
	"addMember":    {{path: "/groups/" + id1 + "/members/" + id2, want: []string{"People.SetMember(#1, #2, true)"}}},
	"removeMember": {{path: "/groups/" + id1 + "/members/" + id2, want: []string{"People.SetMember(#1, #2, false)"}}},

	"agents": {{path: "/agents" + listed, want: []string{"People.Agents(" + listing + ")"}}},
	"createAgent": {
		{want: []string{"People.CreateAgent({Slug:nightly-report Name:Nightly report Active:true Headless:true})"}},
		{
			body: `{"slug":"s","name":"n","description":"d","active":false,"headless":false,"discovery":true}`,
			want: []string{"People.CreateAgent({Slug:s Name:n Description:d Discovery:true})"},
		},
	},
	"agent": {{path: "/agents/helper", want: []string{"People.Agent(helper)"}}, {path: "/agents/a%2Fb", want: []string{"People.Agent(a/b)"}}},
	"updateAgent": {
		{path: "/agents/helper", want: []string{"People.Agent(helper)", "People.UpdateAgent(" + strings.Replace(anAgent, " Active:true", "", 1) + ")"}},
		{
			path: "/agents/helper", body: `{"name":"n","description":null,"active":true,"headless":false,"discovery":false}`,
			want: []string{"People.Agent(helper)", "People.UpdateAgent({Slug:a Slug Name:n Active:true Revision:3})"},
		},
		{path: "/agents/helper", body: `{"description":"d"}`, want: []string{"People.Agent(helper)", "People.UpdateAgent(" + strings.Replace(anAgent, "a Description", "d", 1) + ")"}},
	},
	"deleteAgent": {{path: "/agents/helper", want: []string{"People.DeleteAgent(helper)"}}},
	"warnings":    {{path: "/agents/helper/warnings", want: []string{"People.Agent(helper)", "Explainer.Warnings(#1)"}}},

	"projects":      {{path: "/projects" + listed, want: []string{"People.Projects(" + listing + ")"}}},
	"createProject": {{want: []string{"People.CreateProject({Slug:handbook Name:Handbook})"}}, {body: `{"slug":"s","name":"n","description":"d"}`, want: []string{"People.CreateProject({Slug:s Name:n Description:d})"}}},
	"project":       {{path: "/projects/a%20Slug", want: []string{"People.Project(a Slug)"}}},
	"updateProject": {
		{path: "/projects/a%20Slug", want: []string{"People.Project(a Slug)", "People.UpdateProject({ID:#1 Slug:a Slug Name:Employee handbook Revision:3})"}},
		{path: "/projects/a%20Slug", body: `{"description":"d"}`, want: []string{"People.Project(a Slug)", "People.UpdateProject({ID:#1 Slug:a Slug Name:a Name Description:d Revision:3})"}},
	},
	"deleteProject": {{path: "/projects/handbook", want: []string{"People.DeleteProject(handbook)"}}},

	"roles": {{path: "/roles" + listed, want: []string{"Policy.Roles(" + listing + ")"}}},
	"createRole": {
		{want: []string{"Policy.CreateRole({Name:handbook-reader Description:Reads the handbook Grants:[{Action:tool:call Resource:tool/repo_* Where:map[repo:[handbook]] Limits:&{PerMinute:60}}]})"}},
		{body: `{"name":"x","project":"` + id2 + `","grants":[]}`, want: []string{"Policy.CreateRole({Name:x Project:#2 Grants:[]})"}},
	},
	"role": {{path: "/roles/" + id1, want: []string{"Policy.Role(#1)"}}},
	"updateRole": {
		{
			path: "/roles/" + id1, header: []string{"If-Match", `"7"`},
			want: []string{"Policy.Role(#1)", "Policy.UpdateRole(#1, {Name:a Name Project:#1 Description:a Description Grants:[{Action:tool:call Resource:tool/repo_*}] Revision:7})"},
		},
		{
			path: "/roles/" + id1, header: []string{"If-Match", `"7"`, "Content-Type", mergeType}, body: `{"name":"x","description":null}`,
			want: []string{"Policy.Role(#1)", "Policy.UpdateRole(#1, {Name:x Project:#1 Grants:[" + aGrant + " " + aGrant + "] Revision:7})"},
		},
	},
	"deleteRole": {{path: "/roles/" + id1, want: []string{"Policy.DeleteRole(#1)"}}},
	"bindings": {{
		path: "/bindings" + listed + "&role=" + id1 + "&subject=" + id2 + "&project=" + id1,
		want: []string{"Policy.Bindings({Search:ali After:c1 Limit:10 Role:#1 Subject:#2 Project:#1})"},
	}},
	"createBinding": {
		{want: []string{"Policy.Bind({Role:#1 Kind:agent Subject:#2 ExpiresAt:2027-01-31T00:00:00Z})"}},
		{body: `{"role":"` + id1 + `","kind":"user","subject":"` + id2 + `","project":"` + id2 + `"}`, want: []string{"Policy.Bind({Role:#1 Project:#2 Kind:user Subject:#2})"}},
	},
	"binding":       {{path: "/bindings/" + id1, want: []string{"Policy.Binding(#1)"}}},
	"deleteBinding": {{path: "/bindings/" + id1, want: []string{"Policy.Unbind(#1)"}}},

	"simulate": {
		{want: []string{"Explainer.Simulate({Agent:#2 Action:tool:call Resource:tool/files_read Args:map[path:drafts/plan.md]})"}},
		{
			body: `{"user":"` + id1 + `","scopes":[],"action":"audit:read","resource":"audit","project":"` + id2 + `","args":{"n":9007199254740993,"f":0.5,"no":null},` +
				`"from":"2001:db8::1","at":"2026-12-24T12:00:00Z"}`,
			want: []string{"Explainer.Simulate({User:#1 Scopes:[] Action:audit:read Resource:audit Project:#2 Args:map[f:0.5 n:9007199254740993 no:<nil>] From:2001:db8::1 At:2026-12-24T12:00:00Z})"},
		},
	},
	"explainEvent": {{path: "/audit/events/" + id1 + "/explanation", want: []string{"Explainer.WhyDenied(#1)"}}},
	"matrix":       {{path: "/matrix" + listed + "&kind=agent&tools=repo", want: []string{"Explainer.Matrix(agent, " + listing + ", repo)"}}},

	"tokens": {{path: "/tokens" + listed + "&agent=" + id1 + "&user=" + id2 + "&dead=true", want: []string{"Tokens.Tokens({Search:ali After:c1 Limit:10 Agent:#1 User:#2 Dead:true})"}}},
	"createToken": {
		{want: []string{"Tokens.CreateToken(" + token2 + ")"}},
		{body: `{"name":"n","agent":"` + id2 + `","scopes":["mcp"],"expires_at":"2027-01-01T00:00:00Z"}`, want: []string{"Tokens.CreateToken({Name:n Agent:#2 Scopes:[mcp] Expires:2027-01-01T00:00:00Z})"}},
	},
	"token":       {{path: "/tokens/" + id1, want: []string{"Tokens.Token(#1)"}}},
	"revokeToken": {{path: "/tokens/" + id1, want: []string{"Tokens.RevokeToken(#1)"}}},

	"me":                 {{want: []string{"Account.Me()"}}},
	"mySessions":         {{want: []string{"Account.MySessions()"}}},
	"endMyOtherSessions": {{want: []string{"Account.EndMyOtherSessions()"}}},
	"endMySession":       {{path: "/me/sessions/" + id1, want: []string{"Account.EndMySession(#1)"}}},
	"agentsForMe":        {{want: []string{"Account.AgentsForMe()"}}},
	"myTokens":           {{path: "/me/tokens" + listed + "&agent=" + id1 + "&dead=true", want: []string{"Account.MyTokens({Search:ali After:c1 Limit:10 Agent:#1 Dead:true})"}}},
	"createMyToken":      {{want: []string{"Account.CreateMyToken(" + token2 + ")"}}},
	"revokeMyToken":      {{path: "/me/tokens/" + id1, want: []string{"Account.RevokeMyToken(#1)"}}},
	"myConsents":         {{want: []string{"Clients.MyConsents()"}}},
	"withdrawMyConsent": {{
		path: "/me/consents?client_id=https://a.example.com/client.json&resource=https://gatehouse.example.com/mcp",
		want: []string{"Clients.WithdrawMyConsent(https://a.example.com/client.json, https://gatehouse.example.com/mcp)"},
	}},

	"events": {
		{path: "/audit/events?tool=whoami", want: []string{"AuditLog.LeftOut()", "AuditLog.Events({Tool:whoami}, {Limit:50})"}},
		{path: "/audit/events" + auditAll + "&cursor=c1&limit=200", want: []string{"AuditLog.Events(" + auditWant + ", {After:c1 Limit:200})"}},
	},
	"event":        {{path: "/audit/events/" + id1, want: []string{"AuditLog.Event(#1)"}}},
	"exportEvents": {{path: "/audit/export" + auditAll, want: []string{"AuditLog.Export(" + auditWant + ")"}}},
	"auditValues":  {{want: []string{"AuditLog.Values()"}}},
	"verifyAudit":  {{want: []string{"System.VerifyAudit(2026-12-24T00:00:00Z)"}}},

	"approvals": {
		{path: "/approvals", want: []string{"Decisions.Queue({Limit:50})"}},
		{path: "/approvals?mode=approval&waiting=true&own=true&cursor=" + id1 + "&limit=2", want: []string{"Decisions.Queue({Which:2 Mode:approval Waiting:true Before:#1 Limit:2})"}},
	},
	"approval":    {{path: "/approvals/" + id1, want: []string{"Decisions.Waiting(#1)"}}},
	"standing":    {{path: "/approvals/standing", want: []string{"Decisions.Standing()"}}},
	"endStanding": {{path: "/approvals/standing/" + id1, want: []string{"Decisions.EndStanding(#1)"}}},

	"dashboard": {{want: []string{"System.Dashboard()"}}},
	"settings":  {{want: []string{"System.Settings()"}}},
	"keys":      {{want: []string{"System.Keys()"}}},
	"rotateKey": {{path: "/keys/access_token/rotations", want: []string{"System.RotateKey(access_token, false)"}}, {path: "/keys/access_token/rotations", body: `{"immediately":true}`, want: []string{"System.RotateKey(access_token, true)"}}},
	"tools":     {{path: "/tools" + listed, want: []string{"System.Tools(" + listing + ")"}}},
	"tool":      {{path: "/tools/whoami", want: []string{"System.Tool(whoami)"}}},

	"clients": {{path: "/clients" + listed, want: []string{"Clients.Clients(" + listing + ")"}}},
	"createClient": {
		{want: []string{"Clients.CreateClient({ClientID:https://assistant.example.com/client.json Kind:metadata Name:Example assistant Agent:#2 Approved:true Scopes:[mcp repo:read]})"}},
		{
			body: `{"issuer":"https://idp.example.com","client_id":"c","kind":"registered","name":"n","agent":"` + id2 + `","scopes":["mcp"],"redirect_uris":["https://a.example.com/cb"],` +
				`"grant_types":["authorization_code"],"auth_method":"private_key_jwt","jwks":{"keys":[]},"jwks_uri":"https://a.example.com/jwks"}`,
			want: []string{"Clients.CreateClient({Issuer:https://idp.example.com ClientID:c Kind:registered Name:n Agent:#2 Scopes:[mcp] RedirectURIs:[https://a.example.com/cb] " +
				`GrantTypes:[authorization_code] AuthMethod:private_key_jwt JWKS:{"keys":[]} JWKSURI:https://a.example.com/jwks})`},
		},
	},
	"client": {{path: "/clients/" + id1, want: []string{"Clients.Client(#1)"}}},
	"updateClient": {
		{
			path: "/clients/" + id1,
			want: []string{"Clients.Client(#1)", "Clients.UpdateClient(#1, {Issuer:a Issuer ClientID:a ClientID Kind:a Kind Name:a Name Agent:#1 Scopes:[a Scopes a Scopes] Revision:3})"},
		},
		{
			path: "/clients/" + id1,
			body: `{"name":"n","agent":"` + id2 + `","approved":true,"scopes":["mcp"],"redirect_uris":["https://a.example.com/cb"],"grant_types":["authorization_code"],` +
				`"auth_method":"none","jwks":null,"jwks_uri":null}`,
			want: []string{"Clients.Client(#1)", "Clients.UpdateClient(#1, {Issuer:a Issuer ClientID:a ClientID Kind:a Kind Name:n Agent:#2 Approved:true Scopes:[mcp] " +
				"RedirectURIs:[https://a.example.com/cb] GrantTypes:[authorization_code] AuthMethod:none Revision:3})"},
		},
		{
			path: "/clients/" + id1, body: `{"jwks":{"keys":[]},"jwks_uri":"https://a.example.com/jwks"}`,
			want: []string{"Clients.Client(#1)", "Clients.UpdateClient(#1, {Issuer:a Issuer ClientID:a ClientID Kind:a Kind Name:a Name Agent:#1 Approved:true Scopes:[a Scopes a Scopes] " +
				`JWKS:{"keys":[]} JWKSURI:https://a.example.com/jwks Revision:3})`},
		},
	},
	"deleteClient":         {{path: "/clients/" + id1, want: []string{"Clients.DeleteClient(#1)"}}},
	"newClientSecret":      {{path: "/clients/" + id1 + "/secret", want: []string{"Clients.NewClientSecret(#1)"}}},
	"clientRequests":       {{path: "/client-requests" + listed, want: []string{"Clients.ClientRequests(" + listing + ")"}}},
	"dismissClientRequest": {{path: "/client-requests?client_id=https://a.example.com/client.json", want: []string{"Clients.DismissClientRequest(https://a.example.com/client.json)"}}},
	"userConsents":         {{path: users1 + "/consents", want: []string{"Clients.UserConsents(#1)"}}},
	"withdrawConsent":      {{path: users1 + "/consents?client_id=c&resource=r", want: []string{"Clients.WithdrawConsent(#1, c, r)"}}},
})

func (c *call) of(op *operation) (path, body string) {
	path, body = c.path, c.body
	if path == "" {
		path = op.path
	}
	if body == "" {
		body = op.example
	}
	return path, body
}

func intact(r *admin.Role) { r.Broken = "" }

func TestEveryOperation(t *testing.T) {
	w := newWorld(t)
	w.role = intact
	r := newRules(t, w.api.Document())
	for id := range calls {
		w.op(id) // there are no calls for something else
	}
	for i := range w.api.ops {
		op := &w.api.ops[i]
		t.Run(op.id, func(t *testing.T) {
			if len(calls[op.id]) == 0 {
				t.Fatal("this operation has no test")
			}
			for _, c := range calls[op.id] {
				path, body := c.of(op)
				if op.body != nil {
					if err := r.request(op, []byte(body)); err != nil {
						t.Errorf("the request does not fit the document: %v", err)
					}
				}
				w.took()
				w.callers = nil
				rec := w.send(op.method, path, body, c.header...)
				got := w.took()
				if rec.Code != op.status || !slices.Equal(got, c.want) {
					t.Errorf("%s %s\nanswered %d %s\nasked %s\nwant  %s", op.method, path, rec.Code, rec.Body, strings.Join(got, "\n      "), strings.Join(c.want, "\n      "))
					continue
				}
				if last, _, _ := strings.Cut(got[len(got)-1], "("); last != op.calls {
					t.Errorf("the table says %s, and it asks %s", op.calls, last)
				}
				if first, _, _ := strings.Cut(got[0], "("); len(got) > 1 && first != op.reads {
					t.Errorf("the table says that it reads %q, and it reads %s", op.reads, first)
				}
				for _, p := range w.callers {
					if p != script {
						t.Errorf("asked for %v", p)
					}
				}
				h := rec.Header()
				if h.Get("Cache-Control") != "no-store" {
					t.Error("the answer may be stored")
				}
				switch {
				case op.download != nil:
					if !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") {
						t.Errorf("a browser would show it: %v", h)
					}
				case op.stream != nil:
					if h.Get("Content-Type") != streamType {
						t.Errorf("a stream of %q", h.Get("Content-Type"))
					}
				case op.out == nil:
					if rec.Body.Len() > 0 {
						t.Errorf("204 with a body: %s", rec.Body)
					}
				default:
					if err := r.answer(op, op.status, rec.Body.Bytes()); err != nil {
						t.Errorf("the answer does not fit the document: %v\n%s", err, rec.Body)
					}
				}
				if (op.status == http.StatusCreated) != (h.Get("Location") != "") {
					t.Errorf("%d with the address %q", op.status, h.Get("Location"))
				}
			}
		})
	}
}

// Everything that the service layer can do is possible here, or somebody has written down why not.
func TestEveryMethodHasAnOperation(t *testing.T) {
	offered := map[string]bool{}
	for _, op := range operations() {
		offered[op.calls], offered[op.reads] = true, true
	}
	methods := map[string]bool{}
	for service, part := range new(Services).parts() {
		for m := range part.Type().Methods() {
			name := service + "." + m.Name
			methods[name] = true
			if offered[name] == (leftOut[name] != "") {
				t.Errorf("%s: either an operation calls it, or leftOut says why none does", name)
			}
		}
	}
	for name, why := range leftOut {
		if !methods[name] || len(why) < 20 {
			t.Errorf("leftOut has %q with the reason %q", name, why)
		}
	}
	if len(leftOut) != 1 || leftOut["Decisions.Decide"] == "" {
		t.Errorf("somebody has to agree that this is not offered: %v", leftOut)
	}
}

// An agent that has a token must never answer for a person, so no operation leads to a decision, and none makes or prolongs a standing permission.
func TestNobodyDecidesHere(t *testing.T) {
	w := newWorld(t)
	w.role = intact
	for i := range w.api.ops {
		op := &w.api.ops[i]
		for _, c := range calls[op.id] {
			path, body := c.of(op)
			w.send(op.method, path, body, c.header...)
		}
		if strings.HasPrefix(op.path, "/approvals") && op.changes() && op.at != "DELETE /approvals/standing/{id}" { // with one less, an agent can do less
			t.Errorf("%s changes an approval", op.at)
		}
	}
	for _, c := range w.took() {
		if strings.HasPrefix(c, "Decisions.Decide") {
			t.Error(c)
		}
	}
}

func TestTableRefuses(t *testing.T) {
	good := func() about {
		return about{at: "GET /things/{id}", tag: "People", calls: "People.User", summary: "Read", answer: "It."}
	}
	do := func(ctx, caller, *byID) (ended, error) { return ended{}, nil }
	if err := check([]operation{read(good(), do)}); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		spoil func(*about)
		want  string
	}{
		"no method":        {func(a *about) { a.calls = "" }, "which method of the service layer"},
		"unknown method":   {func(a *about) { a.calls = "People.Everything" }, "which method of the service layer"},
		"unknown service":  {func(a *about) { a.calls = "Nobody.User" }, "which method of the service layer"},
		"unknown read":     {func(a *about) { a.reads = "People.Everything" }, "there is no method"},
		"unknown tag":      {func(a *about) { a.tag = "Things" }, "unknown tag"},
		"no summary":       {func(a *about) { a.summary = "" }, "summary"},
		"no answer":        {func(a *about) { a.answer = "" }, "summary"},
		"another path":     {func(a *about) { a.at = "GET /things/{thing}" }, "the path has [thing], the type [id]"},
		"without the id":   {func(a *about) { a.at = "GET /things" }, "the path has [], the type [id]"},
		"PATCH, no body":   {func(a *about) { a.at = "PATCH /things/{id}" }, "PATCH must"},
		"example, no body": {func(a *about) { a.example = "{}" }, "a body needs an example"},
	} {
		a := good()
		tt.spoil(&a)
		if err := check([]operation{read(a, do)}); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := check([]operation{read(good(), do), read(good(), do)}); err == nil {
		t.Error("the same operation twice")
	}
	withBody := read(good(), func(ctx, caller, *struct {
		byID
		Body newGroup
	},
	) (ended, error) {
		return ended{}, nil
	})
	if err := check([]operation{withBody}); err == nil || !strings.Contains(err.Error(), "nothing else has one") {
		t.Errorf("GET with a body: %v", err)
	}
	silent := read(good(), func(ctx, caller, *struct {
		byID
		Limit int `query:"limit"`
	},
	) (ended, error) {
		return ended{}, nil
	})
	if err := check([]operation{silent}); err == nil || !strings.Contains(err.Error(), "what it means") {
		t.Errorf("a parameter without a text: %v", err)
	}
}

// The names of our own types follow the contract, except where a duration or a missing name is the reason for the type.
func TestNamesOfTheContract(t *testing.T) {
	names := func(t reflect.Type) (out []string) {
		for _, m := range members(t) {
			out = append(out, m.name)
		}
		return out
	}
	for _, tt := range []struct {
		own, contract reflect.Type
		extra         []string // only here
		missing       []string // only there
	}{
		{reflect.TypeFor[newAgent](), reflect.TypeFor[admin.AgentEdit](), nil, []string{"revision"}},
		{reflect.TypeFor[agentChange](), reflect.TypeFor[admin.AgentEdit](), nil, []string{"slug", "revision"}},
		{reflect.TypeFor[newProject](), reflect.TypeFor[admin.Project](), nil, []string{"id", "revision"}},
		{reflect.TypeFor[projectChange](), reflect.TypeFor[admin.Project](), nil, []string{"id", "slug", "revision"}},
		{reflect.TypeFor[newRole](), reflect.TypeFor[admin.RoleEdit](), nil, []string{"revision"}},
		{reflect.TypeFor[roleChange](), reflect.TypeFor[admin.RoleEdit](), nil, []string{"project", "revision"}},
		{reflect.TypeFor[newBinding](), reflect.TypeFor[admin.NewBinding](), nil, nil},
		{reflect.TypeFor[question](), reflect.TypeFor[admin.Question](), nil, nil},
		{reflect.TypeFor[newToken](), reflect.TypeFor[admin.NewToken](), []string{"life_seconds"}, nil},
		{reflect.TypeFor[newClient](), reflect.TypeFor[admin.ClientEdit](), nil, []string{"revision"}},
		{reflect.TypeFor[clientChange](), reflect.TypeFor[admin.ClientEdit](), nil, []string{"issuer", "client_id", "kind", "revision"}},
		{reflect.TypeFor[dashboard](), reflect.TypeFor[admin.Dashboard](), nil, nil},
		{reflect.TypeFor[toolUse](), reflect.TypeFor[admin.ToolUse](), []string{"p95_seconds"}, []string{"p95_ns"}},
		{reflect.TypeFor[verification](), reflect.TypeFor[admin.Verification](), nil, nil},
	} {
		own, contract := names(tt.own), names(tt.contract)
		for _, n := range own {
			if !slices.Contains(contract, n) && !slices.Contains(tt.extra, n) {
				t.Errorf("%v has %s, which %v has not", tt.own, n, tt.contract)
			}
		}
		for _, n := range contract {
			if slices.Contains(own, n) == slices.Contains(tt.missing, n) {
				t.Errorf("%v and %v differ in %s", tt.own, tt.contract, n)
			}
		}
	}
}

// Whatever a type of the service layer holds is in the answer: a field that somebody adds there must not be forgotten here.
func TestNothingIsLost(t *testing.T) {
	lost(t, func(e admin.AuditEvent) any { return eventOf(&e) }, "Concludes")
	lost(t, func(w admin.Waiting) any { return approvalOf(&w) }, "Offer") // only the page of the call can take it up
	lost(t, func(d admin.Dashboard) any { return dashboardOf(&d) }, "Concludes")
}

func lost[T any](t *testing.T, convert func(T) any, but ...string) {
	t.Helper()
	v := full[T]()
	text := func() string {
		b, err := json.Marshal(convert(v))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	whole := text()
	var walk func(reflect.Value)
	walk = func(x reflect.Value) {
		for f, field := range x.Fields() {
			if slices.Contains(but, f.Name) || !f.IsExported() {
				continue
			}
			if f.Anonymous {
				walk(field)
				continue
			}
			before := reflect.New(field.Type()).Elem()
			before.Set(field)
			field.SetZero()
			if text() == whole {
				t.Errorf("%v.%s is not in the answer", x.Type(), f.Name)
			}
			field.Set(before)
			if field.Kind() == reflect.Slice && field.Type().Elem().Kind() == reflect.Struct {
				walk(field.Index(0))
			}
		}
	}
	walk(reflect.ValueOf(&v).Elem())
}
