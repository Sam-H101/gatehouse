package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
)

// memory is what one run tells the next one. Between two runs, scripts/restore-check.sh brings the database back to an earlier moment.
type memory struct {
	Agent   string           `json:"agent"`
	Project string           `json:"project"`
	Tokens  map[string]token `json:"tokens"`
}

const lateFiles = "stack-late" // a workspace that is made after the moment to which the database goes back

// remembered runs one phase of the check of a restore:
//
//	before       makes three tokens and a workspace with a file
//	after        revokes the token "revoked", and makes another token and another workspace, all of which the restored database does not know
//	revoke       revokes the tokens in dead
//	check        the tokens in alive read the file, and those in dead are refused
func (c *checker) remembered(ctx context.Context, phase, file string, alive, dead []string) error {
	m := memory{Tokens: map[string]token{}}
	if phase != "before" {
		b, err := os.ReadFile(file) //nolint:gosec // G304: the script names the file
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
	}
	if err := c.signIn(ctx); err != nil { // also in the check: people have to be able to sign in again
		return fmt.Errorf("sign in: %w", err)
	}
	var err error
	switch phase {
	case "before":
		err = c.beforeBackup(ctx, &m)
	case "after":
		err = c.afterBackup(ctx, &m)
	case "revoke":
		err = c.revokeAll(ctx, &m, dead)
	case "check":
		return c.whoWorks(ctx, &m, alive, dead)
	default:
		err = fmt.Errorf("there is no phase %q", phase)
	}
	if err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o600)
}

func (c *checker) beforeBackup(ctx context.Context, m *memory) error {
	if err := c.makeUser(ctx); err != nil {
		return err
	}
	var agents struct {
		Items []struct {
			ID   string `json:"id"`
			Slug string `json:"slug"`
		} `json:"items"`
	}
	if err := c.session(ctx, http.MethodGet, "/agents?"+url.Values{"search": {toolsFamily}}.Encode(), nil, &agents); err != nil {
		return err
	}
	for _, a := range agents.Items {
		if a.Slug == toolsFamily {
			m.Agent = a.ID
		}
	}
	m.Project, m.Tokens["kept"] = c.project, c.user
	for _, name := range []string{"revoked", "again"} {
		if err := c.anotherToken(ctx, m, name); err != nil {
			return err
		}
	}
	return c.useWorkspace(ctx)
}

func (c *checker) anotherToken(ctx context.Context, m *memory, name string) error {
	var t token
	if err := c.session(ctx, http.MethodPost, "/tokens", map[string]any{
		"name": "restore check: " + name, "agent": m.Agent, "scopes": []string{"mcp", "files:read"}, "life_seconds": 3600,
	}, &t); err != nil {
		return err
	}
	m.Tokens[name] = t
	return nil
}

func (c *checker) afterBackup(ctx context.Context, m *memory) error {
	if err := c.revokeAll(ctx, m, []string{"revoked"}); err != nil {
		return err
	}
	if err := c.anotherToken(ctx, m, "late"); err != nil {
		return err
	}
	if err := c.session(ctx, http.MethodPost, "/workspaces", map[string]any{"slug": lateFiles, "name": "Late", "project": m.Project}, nil); err != nil {
		return err
	}
	c.user = m.Tokens["kept"]
	return c.eventually(ctx, "files_write", map[string]any{"workspace": lateFiles, "path": "late.md", "content": "late\n"}, "late.md")
}

func (c *checker) revokeAll(ctx context.Context, m *memory, names []string) error {
	for _, name := range names {
		if err := c.session(ctx, http.MethodDelete, "/tokens/"+url.PathEscape(m.Tokens[name].ID), nil, nil); err != nil {
			return err
		}
	}
	return c.whoWorks(ctx, m, nil, names)
}

func (c *checker) whoWorks(ctx context.Context, m *memory, alive, dead []string) error {
	var problems []error
	for _, name := range alive {
		c.user = m.Tokens[name]
		if err := c.eventually(ctx, "files_read", map[string]any{"workspace": "stack-files", "path": "reports/may.md"}, "412 tickets"); err != nil {
			problems = append(problems, fmt.Errorf("the token %q: %w", name, err))
		}
	}
	for _, name := range dead {
		t, ok := m.Tokens[name]
		if !ok {
			return fmt.Errorf("nobody has made a token %q", name)
		}
		c.token = t
		// A token that works is refused here as well, because it has no scope for the API. But then the answer is another one.
		if err := c.until(ctx, "/api/v1/openapi.json", func(a *answer) error { return a.refused(http.StatusUnauthorized, "unauthenticated") }); err != nil {
			problems = append(problems, fmt.Errorf("the token %q is not refused: %w", name, err))
		}
	}
	return errors.Join(problems...)
}

func names(s string) []string {
	return slices.DeleteFunc(strings.Split(s, ","), func(n string) bool { return n == "" })
}
