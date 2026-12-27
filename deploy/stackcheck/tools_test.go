package main

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const user = "ght_tools"

// tools answers the calls of the agent with all tools.
func (f *fake) tools(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}
	if err := json.UnmarshalRead(r.Body, &q); err != nil || r.Header.Get("Authorization") != "Bearer "+user {
		problem(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if r.Header.Get("MCP-Protocol-Version") == "" && q.Method != "initialize" {
		problem(w, http.StatusBadRequest, "invalid")
		return
	}
	switch q.Method { // of the official library
	case "server/discover":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32601,"message":"unknown method"}}`, q.ID)
		return
	case "initialize":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"gatehouse","version":"1"}}}`, q.ID)
		return
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if q.Method == "tools/list" {
		name := "desk_brief"
		if f.searches {
			name = "tool_search"
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"whoami"},{"name":%q}]}}`, name)
		return
	}
	text, failed := "", false
	switch q.Params.Name {
	case "desk_brief", "tool_invoke":
		text = "412 tickets, and the printer is out of toner"
	case "desk_greedy":
		text, failed = "the tool was stopped: it used too much memory", true
	case "tool_search":
		text = "desk_brief: For the check of the stack."
	case "files_write":
		text = "Created reports/may.md."
	case "files_search":
		text = "reports/may.md:3: 412 tickets."
	case "files_read":
		text, failed = "the path contains ..", true
	case "repo_search":
		text = map[any]string{"handbook": "docs/first-week.md:3: laptop", "payroll": "runs.csv:2: 2026-01,2"}[q.Params.Arguments["repo"]]
	case "api_tickets_list_tickets":
		text = "Printer on the second floor is out of toner"
	case "api_inventory_list_items":
		text = "A-101  Ladder  4"
	case "api_inventory_get_item":
		text = `{"id":"A-101","shelf":"North 1"}`
	case "api_inventory_remove_item":
		text, failed = "there is no such tool", true
	}
	w.Header().Set("Content-Type", "text/event-stream")
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": map[string]any{"content": []any{map[string]string{"type": "text", "text": text}}, "isError": failed}})
	fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
}

// resources answers the administration of what the tools work with, and reports whether it knew the address.
func (f *fake) resources(w http.ResponseWriter, r *http.Request, path string) bool {
	made := func(text string) bool {
		w.WriteHeader(http.StatusCreated)
		say(text)(w, r)
		return true
	}
	switch r.Method + " " + path {
	case "POST /projects":
		return made(`{"id":"p1"}`)
	case "POST /roles":
		return made(`{"id":"r1"}`)
	case "POST /workspaces", "POST /repositories", "POST /connectors":
		var b struct {
			Project  string   `json:"project"`
			Networks []string `json:"networks"`
		}
		if err := json.UnmarshalRead(r.Body, &b); err != nil || b.Project != "p1" {
			problem(w, http.StatusBadRequest, "invalid")
			return true
		}
		f.networks = b.Networks
		return made(`{}`)
	case "GET /repositories/handbook", "GET /repositories/payroll":
		if len(f.networks) != 1 || f.networks[0] != "192.0.2.0/24" {
			say(`{"sync":{"state":"failed","error":"no network"}}`)(w, r)
			return true
		}
		say(`{"sync":{"state":"ok"}}`)(w, r)
	case "GET /repositories/inside":
		say(`{"sync":{"state":"failed","error":"the Git host is in a private or special network"}}`)(w, r)
	case "POST /connectors/tickets/imports":
		var b map[string]any
		if err := json.UnmarshalRead(r.Body, &b); err != nil || b["openapi"] != "3.1.0" {
			problem(w, http.StatusBadRequest, "invalid")
			return true
		}
		return made(`{"id":"i1"}`)
	case "POST /connectors/tickets/imports/i1/choices":
		say(`{"items":[{"slug":"list_tickets"},{"slug":"get_ticket"}]}`)(w, r)
	case "POST /connectors/tickets/switches", "POST /connectors/inventory/switches":
		w.WriteHeader(http.StatusNoContent)
	case "POST /connectors/inventory/readings":
		return made(`{"id":"i2"}`)
	case "POST /connectors/inventory/imports/i2/choices":
		say(`{"items":[{"slug":"list_items"},{"slug":"get_item"}]}`)(w, r)
	case "GET /connectors", "GET /connectors/inventory", "GET /connectors/inventory/operations", "GET /connectors/inventory/imports/i2":
		say(`{}`)(w, r)
	case "GET /me":
		say(`{"user":{"id":"u2"}}`)(w, r)
	case "POST /collections", "POST /collections/desk/items":
		f.steps = nil
		return made(`{}`)
	case "GET /collections/desk/items/brief/versions/1", "GET /collections/desk/items/greedy/versions/1":
		fmt.Fprintf(w, `{"revision":%d}`, len(f.steps)+1)
	case "POST /collections/desk/items/brief/versions/1/steps", "POST /collections/desk/items/greedy/versions/1/steps":
		var b struct {
			Step     string `json:"step"`
			Revision int    `json:"revision"`
		}
		if err := json.UnmarshalRead(r.Body, &b); err != nil || b.Revision != len(f.steps)+1 {
			problem(w, http.StatusConflict, "conflict")
			return true
		}
		if b.Step == "approve" && !f.refusedOnce { // the author, who comes first
			f.refusedOnce = true
			problem(w, http.StatusForbidden, "forbidden")
			return true
		}
		f.refusedOnce, f.steps = false, append(f.steps, b.Step)
		say(`{"done":true,"problems":[]}`)(w, r)
	case "PATCH /agents/stack-tools":
		f.searches = true
		say(`{}`)(w, r)
	default:
		return false
	}
	return true
}

func sampled() *samples {
	return &samples{gitNetwork: "192.0.2.0/24", apiNetwork: "198.51.100.0/24", gitPassword: "p", apiToken: "t", serverToken: "the-token-of-the-bridge", document: []byte("openapi: 3.1.0\npaths: {}\n")}
}

func TestGoodTools(t *testing.T) {
	good, out := (&fake{samples: sampled()}).look(t)
	if !good || strings.Contains(out, "FAILED") || strings.Count(out, "ok      ") != 22 {
		t.Errorf("%v\n%s", good, out)
	}
}

func TestFaultsOfTools(t *testing.T) {
	conflict := func(w http.ResponseWriter, _ *http.Request) { problem(w, http.StatusConflict, "conflict") }
	answers := func(tool, text string) http.HandlerFunc { // an installation in which one tool says something else
		return func(w http.ResponseWriter, r *http.Request) {
			var q struct {
				ID     any `json:"id"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			b, _ := readAll(r)
			if json.Unmarshal(b, &q) == nil && q.Params.Name == tool {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"content":[{"type":"text","text":%q}]}}`, q.ID, text)
				return
			}
			if r.Header.Get("Authorization") == "" {
				(&fake{}).ServeHTTP(w, r)
				return
			}
			(&fake{}).tools(w, r)
		}
	}
	for _, c := range []struct {
		name, where string
		answer      http.HandlerFunc
		failed      string
	}{
		{"no project", "POST /api/v1/projects", conflict, "makes a role"},
		{"no workspace", "POST /api/v1/workspaces", conflict, "an app writes into a workspace"},
		{"nothing is found", "POST /mcp", answers("files_search", "nothing"), "an app writes into a workspace"},
		{"files from elsewhere", "POST /mcp", answers("files_read", "-----BEGIN PRIVATE KEY-----"), "an app writes into a workspace"},
		{"no sync", "GET /api/v1/repositories/payroll", say(`{"sync":{"state":"failed","error":"refused"}}`), "copies of the sample repositories"},
		{"a sync without an end", "GET /api/v1/repositories/handbook", say(`{"sync":{"state":"running"}}`), "copies of the sample repositories"},
		{"no search", "POST /mcp", answers("repo_search", "nothing"), "copies of the sample repositories"},
		{"every network", "GET /api/v1/repositories/inside", say(`{"sync":{"state":"ok"}}`), "a repository that does not name"},
		{"no document", "POST /api/v1/connectors/tickets/imports", conflict, "the document of the sample API"},
		{"other operations", "POST /api/v1/connectors/tickets/imports/i1/choices", say(`{"items":[]}`), "the document of the sample API"},
		{"no answer", "POST /mcp", answers("api_tickets_list_tickets", "{}"), "the document of the sample API"},
		{"no reading", "POST /api/v1/connectors/inventory/readings", conflict, "so do the tools of the sample MCP server"},
		{"other tools", "POST /api/v1/connectors/inventory/imports/i2/choices", say(`{"items":[]}`), "so do the tools of the sample MCP server"},
		{"the server does not answer", "POST /mcp", answers("api_inventory_list_items", "nothing"), "so do the tools of the sample MCP server"},
		{"another answer for the library", "POST /mcp", answers("api_inventory_get_item", "nothing"), "so do the tools of the sample MCP server"},
		{"every tool of the server", "POST /mcp", answers("api_inventory_remove_item", "A-101 is gone."), "so do the tools of the sample MCP server"},
		{"the token is shown", "GET /api/v1/connectors/inventory", say(`{"credential":"the-token-of-the-bridge"}`), "so do the tools of the sample MCP server"},
		{"the token is in the audit log", "GET /api/v1/audit/events", say(`{"items":[{"target":"token/t1 the-token-of-the-bridge"}]}`), "so do the tools of the sample MCP server"},
		{"no second person", "GET /api/v1/me", conflict, "a second person"},
		{"no collection", "POST /api/v1/collections", conflict, "a second person"},
		{"the author approves", "POST /api/v1/collections/desk/items/brief/versions/1/steps", say(`{"done":true}`), "a stored tool"},
		{"a problem in the code", "POST /api/v1/collections/desk/items/brief/versions/1/steps", say(`{"done":false,"problems":[{"message":"no key"}]}`), "a stored tool"},
		{"no answer of the program", "POST /mcp", answers("desk_brief", "{}"), "a stored tool"},
		{"nobody stops it", "POST /mcp", answers("desk_greedy", "1099511627776000"), "a program that wants all"},
		{"no switch", "PATCH /api/v1/agents/stack-tools", conflict, "an agent that searches"},
		{"every tool in the list", "PATCH /api/v1/agents/stack-tools", say("{}"), "an agent that searches"},
	} {
		t.Run(c.name, func(t *testing.T) {
			good, out := (&fake{samples: sampled(), change: map[string]http.HandlerFunc{c.where: c.answer}}).look(t)
			if _, first, _ := strings.Cut(out, "FAILED  "); good || !strings.HasPrefix(first, c.failed) {
				t.Errorf("want the first failure in %q:\n%s", c.failed, out)
			}
		})
	}
}
