package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

// samples are the Git host, the API and the MCP server that the profile "tools" of the local stack adds, as the networks of the stack see them.
type samples struct {
	gitNetwork, apiNetwork             string // subnets, which a repository and a connector have to name
	gitPassword, apiToken, serverToken string
	document                           []byte // OpenAPI, as YAML
}

const (
	gitHost     = "https://git:8443"
	apiHost     = "https://mock-api:8443"
	toolsFamily = "stack-tools" // the name of all that this makes
)

// makeUser makes a project, and an agent with a role for the tools of its things and a token.
func (c *checker) makeUser(ctx context.Context) error {
	var project, role, agent struct {
		ID string `json:"id"`
	}
	if err := c.session(ctx, http.MethodPost, "/projects", map[string]any{"slug": toolsFamily, "name": "Stack check"}, &project); err != nil {
		return err
	}
	c.project = project.ID
	if err := c.session(ctx, http.MethodPost, "/roles", map[string]any{"name": toolsFamily, "grants": []map[string]any{{"action": "tool:call", "resource": "tool/**"}}}, &role); err != nil {
		return err
	}
	if err := c.session(ctx, http.MethodPost, "/agents", map[string]any{"slug": toolsFamily, "name": "Tools", "headless": true}, &agent); err != nil {
		return err
	}
	if err := c.session(ctx, http.MethodPost, "/bindings", map[string]any{"role": role.ID, "kind": "agent", "subject": agent.ID}, nil); err != nil {
		return err
	}
	return c.session(ctx, http.MethodPost, "/tokens", map[string]any{
		"name": "stack check of the tools", "agent": agent.ID, "scopes": []string{"mcp", "files:read", "files:write", "repo:read", "api:call", "code:run"}, "life_seconds": 3600,
	}, &c.user)
}

// useWorkspace is about files: the datanode has to be able to write to its volume.
func (c *checker) useWorkspace(ctx context.Context) error {
	if err := c.session(ctx, http.MethodPost, "/workspaces", map[string]any{"slug": "stack-files", "name": "Files", "project": c.project}, nil); err != nil {
		return err
	}
	if err := c.eventually(ctx, "files_write", map[string]any{"workspace": "stack-files", "path": "reports/may.md", "content": "# May\n\n412 tickets.\n"}, "reports/may.md"); err != nil {
		return err
	}
	if err := c.eventually(ctx, "files_search", map[string]any{"workspace": "stack-files", "query": "tickets"}, "412 tickets"); err != nil {
		return err
	}
	// A path that leads out of the workspace, so that nobody thinks that only good calls come back.
	text, failed, err := c.call(ctx, "files_read", map[string]any{"workspace": "stack-files", "path": "../../certs/datanode/tls.key"})
	if err != nil {
		return err
	}
	if !failed || strings.Contains(text, "PRIVATE KEY") {
		return fmt.Errorf("a path that leads out of the workspace gets %.300s", text)
	}
	return nil
}

func (c *checker) addRepository(ctx context.Context, slug, path string, more map[string]any) (state, reason string, err error) {
	edit := map[string]any{"slug": slug, "name": slug, "project": c.project, "url": gitHost + path}
	for k, v := range more {
		edit[k] = v
	}
	if err := c.session(ctx, http.MethodPost, "/repositories", edit, nil); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*c.patience)
	defer cancel()
	for {
		var r struct {
			Sync struct {
				State  string `json:"state"`
				Reason string `json:"error"`
			} `json:"sync"`
		}
		if err := c.session(ctx, http.MethodGet, "/repositories/"+slug, nil, &r); err != nil {
			return "", "", err
		}
		if r.Sync.State == "ok" || r.Sync.State == "failed" {
			return r.Sync.State, r.Sync.Reason, nil
		}
		select {
		case <-ctx.Done():
			return "", "", fmt.Errorf("the repository %s is still %q", slug, r.Sync.State)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// useRepositories is about git: behind its fence in the image of the datanode, over HTTPS, with a credential and without.
func (c *checker) useRepositories(ctx context.Context) error {
	networks := []string{c.samples.gitNetwork}
	for _, x := range []struct {
		slug, path string
		more       map[string]any
		query      string
		want       string
	}{
		{"handbook", "/public/handbook.git", map[string]any{"auth": "none", "networks": networks}, "laptop", "docs/first-week.md"},
		{"payroll", "/private/payroll.git", map[string]any{"auth": "basic", "username": "gatehouse", "credential": c.samples.gitPassword, "networks": networks}, "2026-01", "runs.csv"},
	} {
		state, reason, err := c.addRepository(ctx, x.slug, x.path, x.more)
		if err != nil {
			return err
		}
		if state != "ok" {
			return fmt.Errorf("%s: %s", x.slug, reason)
		}
		if err := c.eventually(ctx, "repo_search", map[string]any{"repo": x.slug, "query": x.query}, x.want); err != nil {
			return err
		}
	}
	return nil
}

// refuseNetwork adds a repository that does not name the private network of its host.
func (c *checker) refuseNetwork(ctx context.Context) error {
	state, reason, err := c.addRepository(ctx, "inside", "/public/tickets.git", map[string]any{"auth": "none"})
	if err != nil {
		return err
	}
	if state != "failed" || !strings.Contains(reason, "private or special network") {
		return fmt.Errorf("the state is %s: %s", state, reason)
	}
	return nil
}

// useConnector reads the document in the executor, and calls the API with a credential that the app does not see.
func (c *checker) useConnector(ctx context.Context) error {
	var parsed any
	if err := yaml.Load(c.samples.document, &parsed); err != nil {
		return err
	}
	if err := c.session(ctx, http.MethodPost, "/connectors", map[string]any{
		"slug": "tickets", "name": "Ticket system", "project": c.project, "base_url": apiHost, "networks": []string{c.samples.apiNetwork},
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": c.samples.apiToken,
	}, nil); err != nil {
		return err
	}
	var found struct {
		ID string `json:"id"`
	}
	if err := c.session(ctx, http.MethodPost, "/connectors/tickets/imports", parsed, &found); err != nil {
		return err
	}
	var chosen struct {
		Items []struct {
			Slug string `json:"slug"`
		} `json:"items"`
	}
	if err := c.session(ctx, http.MethodPost, "/connectors/tickets/imports/"+found.ID+"/choices", map[string]any{"keys": []string{"GET /v1/tickets", "GET /v1/tickets/{id}"}}, &chosen); err != nil {
		return err
	}
	var slugs []string
	for _, o := range chosen.Items {
		slugs = append(slugs, o.Slug)
	}
	if slices.Sort(slugs); !slices.Equal(slugs, []string{"get_ticket", "list_tickets"}) {
		return fmt.Errorf("the operations are %q", slugs)
	}
	if err := c.session(ctx, http.MethodPost, "/connectors/tickets/switches", map[string]any{"operations": slugs, "on": true}, nil); err != nil {
		return err
	}
	return c.eventually(ctx, "api_tickets_list_tickets", map[string]any{"search": "printer"}, "out of toner")
}

// eventually calls a tool until its answer has this text. A new thing needs a moment to reach the gateway.
func (c *checker) eventually(ctx context.Context, tool string, args map[string]any, want string) error {
	ctx, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	for {
		text, failed, err := c.call(ctx, tool, args)
		if err == nil && !failed && strings.Contains(text, want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s answers %.300s (%w)", tool, text, errors.Join(err, ctx.Err()))
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// call uses a tool with the token of the agent, in one request as in docs/getting-started.md.
func (c *checker) call(ctx context.Context, tool string, args map[string]any) (text string, failed bool, err error) {
	message, err := c.mcp(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", false, err
	}
	var r struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			Failed bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(message, &r); err != nil {
		return "", false, err
	}
	if r.Error != nil {
		return r.Error.Message, true, nil
	}
	for _, x := range r.Result.Content {
		text += x.Text
	}
	return text, r.Result.Failed, nil
}

// mcp sends one message with the token of the agent and returns the answer.
func (c *checker) mcp(ctx context.Context, method string, params map[string]any) ([]byte, error) {
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	a, err := c.ask(ctx, http.MethodPost, "/mcp", c.user.Text, string(b))
	if err != nil {
		return nil, err
	}
	if a.status != http.StatusOK {
		return nil, a.unexpected()
	}
	message := a.body
	for line := range bytes.Lines(a.body) { // the list of all tools is longer than a line of bufio.Scanner
		if rest, ok := bytes.CutPrefix(line, []byte("data: ")); ok {
			message = rest
		}
	}
	return message, nil
}
