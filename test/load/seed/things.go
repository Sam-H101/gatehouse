package main

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

const (
	gitHost  = "https://git:8443"
	apiHost  = "https://mock-api:8443"
	apiToken = "API_TOKEN" // in the environment, where the list of processes does not show it
)

// Stored code of the plans. sum only calculates, brief uses tools, wait keeps its sandbox for as long as the sample API takes to answer, and
// calculate keeps a processor busy for about n thousand steps. An executor gives one tool half of its places at most, so sum and wait are there
// four times: sum, sum_2, sum_3 and sum_4.
var programs = []struct {
	same         int
	slug, code   string
	capabilities map[string]any
	properties   map[string]any
}{
	{4, "sum", "def main(input):\n    return {\"sum\": input[\"a\"] + input[\"b\"]}\n", nil, map[string]any{"a": integer(1_000_000), "b": integer(1_000_000)}},
	{1, "brief", `def main(input):
    note = files.read(input["workspace"], "docs/welcome.md")
    tickets = http.call("tickets", "list_tickets", {"search": "printer", "limit": 3})
    return {"note": note["content"][:200], "tickets": tickets}
`, map[string]any{"tools": []string{"files_read", "api_tickets_list_tickets"}, "workspaces": []string{"files-1", "files-2", "files-3"}}, map[string]any{"workspace": map[string]any{"type": "string"}}},
	{4, "wait", `def main(input):
    return http.call("tickets", "test_slow", {"seconds": input["seconds"]})
`, map[string]any{"tools": []string{"api_tickets_test_slow"}}, map[string]any{"seconds": integer(20)}},
	{1, "calculate", `def main(input):
    x = 0
    for i in range(input["n"]):
        for j in range(1000):
            x = (x * 31 + j) % 1000003
    return x
`, nil, map[string]any{"n": integer(10_000)}},
}

func integer(most int) map[string]any {
	return map[string]any{"type": "integer", "minimum": 0, "maximum": most}
}

func (s *seeder) things(ctx context.Context, n size, m *made) error {
	project := m.projects[0]
	// The rights of the author need a moment to reach the gateway.
	if err := eventually(ctx, 30*time.Second, func() error { return s.ask(ctx, s.author, http.MethodGet, "/api/v1/projects", nil, nil) }); err != nil {
		return err
	}
	for i, p := range m.projects {
		slug := fmt.Sprintf("files-%d", i+1)
		if err := s.make(ctx, "/workspaces", map[string]any{"slug": slug, "name": number("Files", i), "project": p}, nil); err != nil {
			return err
		}
	}
	if err := s.repository(ctx, project); err != nil {
		return err
	}
	var document any
	if err := yaml.Load(s.document, &document); err != nil {
		return err
	}
	if err := s.connector(ctx, "tickets", project, document); err != nil {
		return err
	}
	for i, p := range m.projects {
		if count := n.tools / len(m.projects); count > 0 {
			if err := s.connector(ctx, fmt.Sprintf("svc%02d", i+1), p, service(i+1, count)); err != nil {
				return err
			}
		}
	}
	fmt.Fprintf(s.log, "%d workspaces, a repository and %d connectors are there\n", len(m.projects), len(m.projects)+1)
	if err := s.write(ctx, m); err != nil {
		return err
	}
	if err := s.make(ctx, "/collections", map[string]any{"slug": "desk", "name": "Desk", "project": project}, nil); err != nil {
		return err
	}
	for _, p := range programs {
		for i := range p.same {
			slug := p.slug
			if i > 0 {
				slug = fmt.Sprintf("%s_%d", p.slug, i+1)
			}
			if err := s.publish(ctx, slug, p.code, p.capabilities, p.properties); err != nil {
				return fmt.Errorf("desk_%s: %w", slug, err)
			}
		}
	}
	_, err := s.call(ctx, m.apps[0].Token, "desk_brief", map[string]any{"workspace": "files-1"}, "printer")
	return err
}

func (s *seeder) repository(ctx context.Context, project any) error {
	if err := s.make(ctx, "/repositories", map[string]any{
		"slug": "handbook", "name": "Handbook", "project": project, "url": gitHost + "/public/handbook.git", "auth": "none", "networks": []string{s.gitNetwork},
	}, nil); err != nil {
		return err
	}
	return eventually(ctx, time.Minute, func() error {
		var r struct {
			Sync struct {
				State  string `json:"state"`
				Reason string `json:"error"`
			} `json:"sync"`
		}
		err := s.ask(ctx, s.author, http.MethodGet, "/api/v1/repositories/handbook", nil, &r)
		if err == nil && r.Sync.State != "ok" {
			err = fmt.Errorf("the repository is %s: %s", r.Sync.State, r.Sync.Reason)
		}
		return err
	})
}

// service describes an API that only exists on paper: its operations fill the catalogue, and no plan calls them.
func service(no, operations int) map[string]any {
	paths := map[string]any{}
	for i := range operations {
		method, verb := "get", "Reads"
		if i%5 == 4 {
			method, verb = "post", "Changes"
		}
		name := fmt.Sprintf("op_%d_%d", i%10, i)
		paths["/v1/"+name+"/{id}"] = map[string]any{method: map[string]any{
			"operationId": name, "summary": fmt.Sprintf("%s part %d of service %d", verb, i, no),
			"description": fmt.Sprintf("%s the orders, deliveries and invoices of part %d. Use the id of the order that the search has found.", verb, i),
			"parameters": []any{
				map[string]any{"name": "id", "in": "path", "required": true, "description": "Id of the order", "schema": map[string]any{"type": "string", "maxLength": 40}},
				map[string]any{"name": "status", "in": "query", "description": "Only orders in this state", "schema": map[string]any{"type": "string", "enum": []string{"open", "sent", "paid"}}},
				map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}},
			},
			"responses": map[string]any{"200": map[string]any{"description": "The order", "content": map[string]any{"application/json": map[string]any{
				"schema": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "total": map[string]any{"type": "number"}}},
			}}}},
		}}
	}
	return map[string]any{"openapi": "3.1.0", "info": map[string]any{"title": fmt.Sprintf("Service %d", no), "version": "1"}, "paths": paths}
}

func (s *seeder) connector(ctx context.Context, slug string, project, document any) error {
	if err := s.make(ctx, "/connectors", map[string]any{
		"slug": slug, "name": slug, "project": project, "base_url": apiHost, "networks": []string{s.apiNetwork},
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": s.apiToken,
	}, nil); err != nil {
		return err
	}
	var found struct {
		ID         string `json:"id"`
		Operations []struct {
			Key string `json:"key"`
		} `json:"operations"`
	}
	if err := s.ask(ctx, s.author, http.MethodPost, "/api/v1/connectors/"+slug+"/imports", document, &found); err != nil {
		return err
	}
	var keys []string
	for _, o := range found.Operations {
		keys = append(keys, o.Key)
	}
	for some := range slices.Chunk(keys, 100) {
		var chosen struct {
			Items []struct {
				Slug string `json:"slug"`
			} `json:"items"`
		}
		if err := s.make(ctx, "/connectors/"+slug+"/imports/"+found.ID+"/choices", map[string]any{"keys": some}, &chosen); err != nil {
			return err
		}
		var slugs []string
		for _, o := range chosen.Items {
			slugs = append(slugs, o.Slug)
		}
		if err := s.make(ctx, "/connectors/"+slug+"/switches", map[string]any{"operations": slugs, "on": true}, nil); err != nil {
			return err
		}
	}
	return nil
}

// write puts the files into each workspace that the plans read.
func (s *seeder) write(ctx context.Context, m *made) error {
	line := "The delivery of the order goes to the second floor, and the invoice to the accounts department.\n"
	for i := range m.projects {
		for path, content := range map[string]string{
			"docs/welcome.md":  "# Welcome\n\nThe printer is on the first floor.\n",
			"docs/orders.md":   strings.Repeat(line, 200) + "The printer needs toner.\n",
			"data/big.txt":     strings.Repeat(line, 9000), // almost what one answer may have
			"data/numbers.csv": strings.Repeat("order,floor,total\n17,2,412.50\n", 100),
		} {
			if err := s.ask(ctx, s.author, http.MethodPut, fmt.Sprintf("/api/v1/workspaces/files-%d/content?path=%s", i+1, path), content, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// call uses a tool until its answer has this text. A new thing needs a moment to reach the gateway.
func (s *seeder) call(ctx context.Context, token, tool string, args map[string]any, want string) (text string, err error) {
	err = eventually(ctx, 30*time.Second, func() error {
		var r struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				Failed bool `json:"isError"`
			} `json:"result"`
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		err := s.ask(ctx, token, http.MethodPost, "/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args},
		}, &r)
		text = r.Error.Message
		for _, c := range r.Result.Content {
			text += c.Text
		}
		if err == nil && (r.Result.Failed || !strings.Contains(text, want)) {
			err = fmt.Errorf("%s answers %.300s", tool, text)
		}
		return err
	})
	return text, err
}

// publish brings a program from its draft through the review of the second person into the catalogue.
func (s *seeder) publish(ctx context.Context, slug, code string, capabilities, properties map[string]any) error {
	var required []string
	for name := range properties {
		required = append(required, name)
	}
	spec := map[string]any{
		"title": slug, "description": "For the load test.", "open_world": capabilities != nil,
		"input_schema": map[string]any{"type": "object", "additionalProperties": false, "properties": properties, "required": required},
	}
	if capabilities != nil {
		spec["capabilities"] = capabilities
	}
	if err := s.make(ctx, "/collections/desk/items", map[string]any{"slug": slug, "kind": "tool", "code": code, "spec": spec}, nil); err != nil {
		return err
	}
	version := "/api/v1/collections/desk/items/" + slug + "/versions/1"
	for _, x := range []struct{ token, step string }{{s.author, "submit"}, {s.reviewer, "approve"}, {s.author, "publish"}} {
		var v struct {
			Revision int `json:"revision"`
		}
		if err := s.ask(ctx, x.token, http.MethodGet, version, nil, &v); err != nil {
			return err
		}
		var r struct {
			Done     bool `json:"done"`
			Problems []struct {
				Message string `json:"message"`
			} `json:"problems"`
		}
		if err := s.ask(ctx, x.token, http.MethodPost, version+"/steps", map[string]any{"step": x.step, "revision": v.Revision}, &r); err != nil {
			return err
		}
		if !r.Done {
			return fmt.Errorf("%s: %+v", x.step, r.Problems)
		}
	}
	return nil
}
