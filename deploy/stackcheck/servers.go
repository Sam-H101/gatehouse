package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// serverHost is the sample MCP server behind the bridge.
const serverHost = "http://mock-mcp:8080/mcp"

// useServer attaches the sample MCP server, takes two of its tools, and calls one of them with the official library, as an app does.
func (c *checker) useServer(ctx context.Context) error {
	if err := c.session(ctx, http.MethodPost, "/connectors", map[string]any{
		"kind": "mcp", "slug": "inventory", "name": "Inventory", "project": c.project, "base_url": serverHost, "networks": []string{c.samples.apiNetwork},
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": c.samples.serverToken,
	}, nil); err != nil {
		return err
	}
	var found struct {
		ID string `json:"id"`
	}
	if err := c.session(ctx, http.MethodPost, "/connectors/inventory/readings", nil, &found); err != nil {
		return err
	}
	var chosen struct {
		Items []struct {
			Slug string `json:"slug"`
		} `json:"items"`
	}
	if err := c.session(ctx, http.MethodPost, "/connectors/inventory/imports/"+found.ID+"/choices", map[string]any{"keys": []string{"list-items", "get-item"}}, &chosen); err != nil {
		return err
	}
	var slugs []string
	for _, o := range chosen.Items {
		slugs = append(slugs, o.Slug)
	}
	if slices.Sort(slugs); !slices.Equal(slugs, []string{"get_item", "list_items"}) {
		return fmt.Errorf("the tools are %q", slugs)
	}
	if err := c.session(ctx, http.MethodPost, "/connectors/inventory/switches", map[string]any{"operations": slugs, "on": true}, nil); err != nil {
		return err
	}
	if err := c.eventually(ctx, "api_inventory_list_items", map[string]any{"search": "ladder"}, "A-101"); err != nil {
		return err
	}
	res, err := c.official(ctx, "api_inventory_get_item", map[string]any{"id": "A-101"})
	if err != nil {
		return err
	}
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	if res.IsError || !strings.Contains(string(b), "North 1") {
		return fmt.Errorf("the official library gets %.500s", b)
	}
	// A tool that nobody has taken is not there, although the server offers it.
	if text, failed, err := c.call(ctx, "api_inventory_remove_item", map[string]any{"id": "A-101"}); err != nil {
		return err
	} else if !failed {
		return fmt.Errorf("a tool that was not taken answers %.300s", text)
	}
	return c.hidden(ctx, found.ID)
}

// hidden looks for the token of the bridge in what Gatehouse says about the connector. scripts/stack-check.sh looks at the logs.
func (c *checker) hidden(ctx context.Context, reading string) error {
	if c.samples.serverToken == "" {
		return errors.New("MCP_TOKEN is empty")
	}
	for _, path := range []string{
		"/connectors", "/connectors/inventory", "/connectors/inventory/operations", "/connectors/inventory/imports/" + reading, "/audit/events",
	} {
		status, body, err := c.admin.browser.Call(ctx, http.MethodGet, c.gateway+"/api/v1"+path, c.admin.form, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("%s: %w", path, (&answer{status: status, body: body}).unexpected())
		}
		if strings.Contains(string(body), c.samples.serverToken) {
			return fmt.Errorf("%s shows the token of the server", path)
		}
	}
	return nil
}

// official calls a tool with the library that most apps use, and the token of the agent.
func (c *checker) official(ctx context.Context, tool string, args map[string]any) (*mcp.CallToolResult, error) {
	s, err := mcp.NewClient(&mcp.Implementation{Name: "stack-check", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: c.gateway + "/mcp", HTTPClient: &http.Client{Transport: bearer{c.user.Text, c.client}}, MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	return s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
}

// bearer adds the token to every request.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}
