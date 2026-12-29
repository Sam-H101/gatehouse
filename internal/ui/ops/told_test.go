package ops_test

import (
	"encoding/json"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Whoever reads the log wants to know who got which role, and not that "bindings" have changed.
func TestTheLogSaysWho(t *testing.T) {
	ref := func(n int, slug, name string) string {
		b, _ := json.Marshal(admin.Ref{ID: id(n), Slug: slug, Name: name})
		return string(b)
	}
	var (
		role    = `"role":` + ref(601, "", "administrator")
		person  = `"kind":"user","subject":` + ref(2, "", "Bob Example")
		group   = `"group":` + ref(301, "", "Support")
		project = `"project":` + ref(401, "handbook", "Handbook")
		client  = `"client":` + ref(501, "", "Desk Assistant")
	)
	names := func(list ...string) string { return `{"names":{` + strings.Join(list, ",") + `}}` }
	agent := func(before, now string) string {
		return `{"asked":{"slug":"helper","active":` + now + `},"names":{"agent":` + ref(21, "helper", "Helper") + `},"outcome":{"before":{"active":` + before + `}}}`
	}
	approved := func(before, now string) string {
		return `{"asked":{"approved":` + now + `},"names":{` + client + `},"outcome":{"before":{` + before + `}}}`
	}
	cases := []struct{ action, resource, detail, row, title, facts, link string }{
		{"policy.binding.create", "bindings", names(role, person), "Role assigned administrator to Bob Example, everywhere", "Role assigned: administrator to Bob Example, everywhere", "Role administrator Given to Bob Example Where Everywhere", ui.RolePath(id(601))},
		{"policy.binding.delete", "bindings", names(role, `"kind":"group","subject":`+ref(301, "", "Support"), project), "Role removed administrator from the group Support, in the project Handbook", "", "Taken from Support In the project Handbook", ui.GroupPath(id(301))},
		{"policy.binding.create", "bindings", names(role, `"kind":"agent","subject":`+ref(21, "helper", "Helper"), `"until":"2026-06-01T10:00:00Z"`), "Role assigned administrator to the agent Helper, everywhere", "", "Given to Helper Where Everywhere Until 1 Jun 2026, 10:00:00", ui.AgentPath("helper")},
		{"iam.membership.create", "groups/" + id(301).String(), names(person, group), "Person put into a group Bob Example into Support", "", "About the person Bob Example Group Support", ui.PersonPath(bob)},
		{"iam.membership.delete", "groups/" + id(301).String(), names(person, group), "Person taken out of a group Bob Example out of Support", "", "Group Support", ui.GroupPath(id(301))},
		{"iam.user.disable", "users/" + bob.String(), names(person), "Person disabled Bob Example", "", "About the person Bob Example", ui.PersonPath(bob)},
		{"iam.group.delete", "groups/" + id(301).String(), names(group), "Group deleted Support", "", "Group Support", ui.GroupPath(id(301))},
		{"iam.agent.update", "agents/helper", agent("true", "false"), "Agent disabled Helper", "Agent disabled: Helper", "About the agent Helper", ui.AgentPath("helper")},
		{"iam.agent.update", "agents/helper", agent("false", "true"), "Agent enabled Helper", "", "", ""},
		{"iam.agent.update", "agents/helper", agent("true", "true"), "Agent changed Helper", "", "", ""},
		{"iam.token.revoke", "tokens", names(`"token":`+ref(51, "", "Laptop"), person), "API token revoked Laptop of Bob Example", "", "API token Laptop Acted for Bob Example", ui.PersonPath(bob)},
		{"iam.token.create", "tokens", names(`"token":`+ref(51, "", "Nightly"), `"agent":`+ref(22, "robot", "Robot")), "New API token Nightly of the agent Robot", "", "About the agent Robot", ui.AgentPath("robot")},
		{"oauth.client.create", "clients", names(client), "New app Desk Assistant", "New app: Desk Assistant", "App Desk Assistant", ui.ClientPath(id(501))},
		{"oauth.client.update", "clients", approved(`"approved":true`, "false"), "App blocked Desk Assistant", "", "", ""},
		{"oauth.client.update", "clients", approved(`"approved":false`, "true"), "App approved Desk Assistant", "", "", ""},
		{"oauth.client.update", "clients", approved(`"scopes":["mcp"]`, "true"), "App changed Desk Assistant", "", "", ""},
		{"approval.approve", "approvals", `{"asked":{"mode":"user","standing_seconds":604800},"outcome":{"standing":"` + id(804).String() + `","standing_until":"2026-05-11T12:00:00Z"}}`, "Call allowed by a person, and later ones without asking approvals", "", "Without asking The person allowed later calls of the tool without asking, until 11 May 2026, 12:00:00 UTC or until something ended that sooner Standing permission " + id(804).String(), ""},
		{"approval.approve", "approvals", `{"asked":{"mode":"user"},"outcome":{"comment":"x"}}`, "Call allowed by a person approvals", "Call allowed by a person", "", ""},
		{"approval.standing.end", "approvals/standing/" + id(804).String(), `{"asked":{},"outcome":{"uses":3}}`, "Tool no longer allowed without asking approvals/standing/" + id(804).String(), "", "", ""},
		{"oauth.consent.withdraw", "clients", names(client, person), "Consent withdrawn Desk Assistant, for Bob Example", "", "", ""},
		{"tools.workspace.create", "workspace/docs", names(`"workspace":`+ref(71, "docs", "Documents"), project), "New workspace Documents", "New workspace: Documents", "Workspace Documents In the project Handbook", ui.WorkspacePath("docs")},
		{"tools.repository.sync", "repo/shop", names(`"repository":` + ref(72, "shop", "Shop")), "Sync of a repository requested Shop", "", "Repository Shop", ui.RepositoryPath("shop")},
		{"tools.connector.disable", "connector/crm", names(`"connector":` + ref(73, "crm", "Customers")), "Connector switched off Customers", "", "Connector Customers", ui.ConnectorPath("crm")},
		// The authorization server.
		{"oauth.consent.give", "clients", `{"client_id":"https://app.example.com/client.json","client_name":"Desk Assistant"}`, "App allowed by a person Desk Assistant", "", "App Desk Assistant", ""},
		{"oauth.client.blocked", "clients", `{"client_id":"https://app.example.com/client.json"}`, "Unknown app refused https://app.example.com/client.json", "", "", ""},
		{"oauth.client_request.dismiss", "clients", `{"asked":{"client_id":"some-id"}}`, "Request of an app dismissed some-id", "", "", ""},
		// What says less, and what is not what it should be.
		{"policy.binding.create", "bindings", `{"asked":{"role":"x"}}`, "Role assigned bindings", "Role assigned", "", ""},
		{"policy.binding.create", "bindings", `{"names":["x"],"asked":"y","outcome":7,"client_id":[]}`, "Role assigned bindings", "", "", ""},
		{"policy.binding.create", "bindings", names(`"role":{"name":"<b>\u202eevil"}`, `"kind":"user","subject":{"name":"Bob"}`), `Role assigned <b>\u202eevil to Bob, everywhere`, "", "", ""},
	}
	_, v := start(t, func(w *world) {
		w.events = nil
		for i, c := range cases {
			e := admin.AuditEvent{UserName: "Alice Example", Entry: audit.Entry{ID: id(10_000 + i), Event: audit.Event{
				OccurredAt: noon, RequestID: id(20_000 + i), User: alice, Action: c.action, Resource: c.resource, Decision: audit.Allow, Status: audit.OK, Detail: json.RawMessage(c.detail),
			}}}
			w.events = append(w.events, e)
		}
		w.events = append(w.events, admin.AuditEvent{Entry: audit.Entry{ID: id(10_100), Event: audit.Event{
			OccurredAt: noon, Action: "policy.restore", Resource: "roles/administrator", Decision: audit.Allow, Status: audit.OK, Detail: json.RawMessage(`{"by":"command line",` + person + `,"names":{` + person + `}}`),
		}}})
	})
	list := v.get("/audit").is(200, "Administrator made from the command line Bob Example The command line Done")
	for i, c := range cases {
		if !strings.Contains(list.main, c.row+" Alice Example") {
			t.Errorf("no row says %q", c.row)
		}
		page := v.get("/audit/"+id(10_000+i).String()).is(200, c.title, c.facts)
		if c.link != "" {
			page.has(`<a href="` + c.link + `"`)
		}
	}
	v.get("/audit/"+id(10_100).String()).is(200, "Administrator made from the command line: Bob Example", "Whoever ran the command gatehouse admin restore")
	if t.Failed() {
		t.Log(list.main)
	}

	// A link that leads into a wall is worse than none.
	events := v.app.events
	_, v = start(t, func(w *world) { w.events, w.may = events, []core.Action{core.AuditRead} })
	v.get("/audit/"+id(10_000).String()).is(200, "Given to Bob Example").hasNot(ui.RolePath(id(601)), ui.PersonPath(bob))
}
