package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/test/clients/person"
)

// These programs show that the executor of the stack believes the key of this installation, and that its sandbox works in the image as it is.
const (
	brief = `def main(input):
    note = files.read("stack-files", "reports/may.md")
    tickets = http.call("tickets", "list_tickets", {"search": input["word"]})
    kv.set("last", input["word"])
    return {"note": note["content"], "tickets": tickets, "last": kv.get("last")}
`
	greedy = `def main(input):
    x = ["x" * 1000]
    for i in range(40):
        x = x + x
    return len(x)
`
)

// makeReviewer lets a second person into the installation, who may review code. An author cannot approve their own.
func (c *checker) makeReviewer(ctx context.Context) error {
	b, err := person.New(c.second, c.client, func(string, ...any) {})
	if err != nil {
		return err
	}
	form, err := b.SignIn(ctx, c.gateway+"/")
	if err != nil {
		return err
	}
	c.reviewer = &member{b, form}
	var me struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := c.as(ctx, c.reviewer, http.MethodGet, "/me", nil, &me); err != nil {
		return err
	}
	var role struct {
		ID string `json:"id"`
	}
	if err := c.session(ctx, http.MethodPost, "/roles", map[string]any{"name": "stack-reviewer", "grants": []map[string]any{
		{"action": "code:read", "resource": "code/desk/**"}, {"action": "code:review", "resource": "code/desk/**"},
	}}, &role); err != nil {
		return err
	}
	if err := c.session(ctx, http.MethodPost, "/bindings", map[string]any{"role": role.ID, "kind": "user", "subject": me.User.ID}, nil); err != nil {
		return err
	}
	return c.session(ctx, http.MethodPost, "/collections", map[string]any{"slug": "desk", "name": "Desk", "project": c.project}, nil)
}

// publish brings a program from its draft through the review of the second person into the catalogue.
func (c *checker) publish(ctx context.Context, slug, code string, capabilities map[string]any) error {
	text := map[string]any{"type": "string"}
	if err := c.session(ctx, http.MethodPost, "/collections/desk/items", map[string]any{"slug": slug, "kind": "tool", "code": code, "spec": map[string]any{
		"title": slug, "description": "For the check of the stack.", "capabilities": capabilities, "mutates": true, "open_world": capabilities != nil,
		"input_schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"word": text}},
	}}, nil); err != nil {
		return err
	}
	version := "/collections/desk/items/" + slug + "/versions/1"
	step := func(who *member, name string) error {
		var v struct {
			Revision int `json:"revision"`
		}
		if err := c.as(ctx, who, http.MethodGet, version, nil, &v); err != nil {
			return err
		}
		var r struct {
			Done     bool `json:"done"`
			Problems []struct {
				Message string `json:"message"`
			} `json:"problems"`
		}
		if err := c.as(ctx, who, http.MethodPost, version+"/steps", map[string]any{"step": name, "revision": v.Revision}, &r); err != nil {
			return err
		}
		if !r.Done {
			return fmt.Errorf("%s: %+v", name, r.Problems)
		}
		return nil
	}
	if err := step(c.administrator(), "submit"); err != nil {
		return err
	}
	if err := step(c.administrator(), "approve"); err == nil {
		return errors.New("the author has approved their own version")
	}
	// The role of the reviewer needs a moment to reach the gateway.
	limited, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	for {
		err := step(c.reviewer, "approve")
		if err == nil {
			break
		}
		select {
		case <-limited.Done():
			return fmt.Errorf("the reviewer: %w", err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	return step(c.administrator(), "publish")
}

// useCode is a tool that uses files, the sample API and the store, called by an app.
func (c *checker) useCode(ctx context.Context) error {
	if err := c.publish(ctx, "brief", brief, map[string]any{"tools": []string{"files_read", "api_tickets_list_tickets"}, "workspaces": []string{"stack-files"}, "kv": true}); err != nil {
		return err
	}
	for _, want := range []string{"412 tickets", "out of toner"} {
		if err := c.eventually(ctx, "desk_brief", map[string]any{"word": "printer"}, want); err != nil {
			return err
		}
	}
	return nil
}

// stopProgram is one that wants more memory than there is. The others go on. The container of the executor has limits of its own.
func (c *checker) stopProgram(ctx context.Context) error {
	if err := c.publish(ctx, "greedy", greedy, nil); err != nil {
		return err
	}
	const says = "it used too much memory"
	limited, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	for {
		text, failed, err := c.call(ctx, "desk_greedy", map[string]any{})
		if err == nil && failed && strings.Contains(text, says) {
			break
		}
		if err == nil && !failed {
			return fmt.Errorf("the program was not stopped: %.300s", text)
		}
		select {
		case <-limited.Done():
			return fmt.Errorf("desk_greedy answers %.300s (%w)", text, errors.Join(err, limited.Err()))
		case <-time.After(200 * time.Millisecond):
		}
	}
	return c.eventually(ctx, "desk_brief", map[string]any{"word": "printer"}, "out of toner")
}

// discover is an agent that does not get every tool in its list, but finds and calls it.
func (c *checker) discover(ctx context.Context) error {
	if err := c.session(ctx, http.MethodPatch, "/agents/"+toolsFamily, map[string]any{"discovery": true}, nil); err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	for {
		names, err := c.list(ctx)
		if err == nil && slices.Contains(names, "tool_search") && !slices.Contains(names, "desk_brief") {
			break
		}
		select {
		case <-limited.Done():
			return fmt.Errorf("the list has %q (%w)", names, errors.Join(err, limited.Err()))
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err := c.eventually(ctx, "tool_search", map[string]any{"query": "brief"}, "desk_brief"); err != nil {
		return err
	}
	return c.eventually(ctx, "tool_invoke", map[string]any{"tool": "desk_brief", "arguments": map[string]any{"word": "printer"}}, "out of toner")
}

// list names the tools that the agent sees.
func (c *checker) list(ctx context.Context) (names []string, err error) {
	message, err := c.mcp(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var r struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(message, &r); err != nil {
		return nil, err
	}
	for _, t := range r.Result.Tools {
		names = append(names, t.Name)
	}
	return names, nil
}
