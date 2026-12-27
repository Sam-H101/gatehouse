package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"example.com/gatehouse/test/clients/person"
)

// rest calls the REST API of Gatehouse with the token of an administrator.
type rest struct {
	gateway, token string
	client         *http.Client
}

// statusError is an answer that is no success. Everything else that goes wrong leaves open whether the request was carried out.
type statusError struct {
	status int
	text   string
}

func (e *statusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.status, e.text) }

func (c *rest) ask(ctx context.Context, method, path string, body, to any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, c.gateway+"/api/v1"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		return &statusError{res.StatusCode, fmt.Sprintf("%s %s: %.300s", method, path, got)}
	}
	if to == nil {
		return nil
	}
	return json.Unmarshal(got, to)
}

// The program of the ledger does something outside of Gatehouse, and it takes a while, so an executor that is killed always has some of them under way.
const (
	entryTool = "desk_entry"
	entryCode = `def main(input):
    return http.call("entries", "add_entry", {"id": input["id"], "pause": input["pause"]})
`
	// The one of the attacks takes memory, or a processor, until somebody stops it.
	greedyTool = "desk_greedy"
	greedyCode = `def main(input):
    kept = []
    for i in range(1000000000):
        if input["memory"]:
            kept.append("x" * 1000000 + str(i))
    return len(kept)
`
)

const (
	ledgerSpace = "ledger"
	entriesTool = "api_entries_add_entry"
)

// prepare makes what the ledger needs, in an installation that test/load/seed has filled: a connector to the API that counts, a workspace, and a program. What is
// there already stays.
func prepare(ctx context.Context, c *rest, entriesToken, network string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if entriesToken == "" {
		return errors.New("ENTRIES_TOKEN is not set")
	}
	var projects struct {
		Items []struct {
			ID   string `json:"id"`
			Slug string `json:"slug"`
		} `json:"items"`
	}
	if err := c.ask(ctx, http.MethodGet, "/projects?search=team-01", nil, &projects); err != nil {
		return err
	}
	project := ""
	for _, p := range projects.Items {
		if p.Slug == "team-01" {
			project = p.ID
		}
	}
	if project == "" {
		return errors.New("there is no project team-01: test/load/seed has to run before")
	}
	once := func(path, slug string, body any) (made bool, err error) {
		var answer *statusError
		if err := c.ask(ctx, http.MethodGet, path+"/"+slug, nil, nil); err == nil {
			return false, nil
		} else if !errors.As(err, &answer) || answer.status != http.StatusNotFound {
			return false, err
		}
		return true, c.ask(ctx, http.MethodPost, path, body, nil)
	}
	if _, err := once("/workspaces", ledgerSpace, map[string]any{"slug": ledgerSpace, "name": "Ledger", "project": project}); err != nil {
		return err
	}
	made, err := once("/connectors", "entries", map[string]any{
		"slug": "entries", "name": "Entries", "project": project, "base_url": "https://entries:8443", "networks": []string{network},
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": entriesToken,
	})
	if err != nil {
		return err
	}
	if made {
		if err := c.describe(ctx, "entries", entriesDocument); err != nil {
			return err
		}
	}
	for slug, item := range map[string]any{
		"entry": map[string]any{"slug": "entry", "kind": "tool", "code": entryCode, "spec": map[string]any{
			"title": "Entry", "description": "Counts something outside, for the failure tests.", "mutates": true, "open_world": true,
			"input_schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"id", "pause"}, "properties": map[string]any{
				"id": map[string]any{"type": "string"}, "pause": map[string]any{"type": "integer", "minimum": 0, "maximum": maxPause},
			}},
			"capabilities": map[string]any{"tools": []string{entriesTool}},
		}},
		"greedy": map[string]any{"slug": "greedy", "kind": "tool", "code": greedyCode, "spec": map[string]any{
			"title": "Greedy", "description": "Never ends, for the attacks.",
			"input_schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"memory"}, "properties": map[string]any{"memory": map[string]any{"type": "boolean"}}},
		}},
	} {
		made, err := once("/collections/desk/items", slug, item)
		if err != nil {
			return err
		}
		if made {
			if err := c.review(ctx, slug); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(out, "the workspace, the connector and the programs are there")
	return nil
}

// describe imports the description of an API and switches everything in it on.
func (c *rest) describe(ctx context.Context, slug string, document []byte) error {
	var parsed any
	if err := yaml.Load(document, &parsed); err != nil {
		return err
	}
	var found struct {
		ID         string `json:"id"`
		Operations []struct {
			Key string `json:"key"`
		} `json:"operations"`
	}
	if err := c.ask(ctx, http.MethodPost, "/connectors/"+slug+"/imports", parsed, &found); err != nil {
		return err
	}
	var keys []string
	for _, o := range found.Operations {
		keys = append(keys, o.Key)
	}
	var chosen struct {
		Items []struct {
			Slug string `json:"slug"`
		} `json:"items"`
	}
	if err := c.ask(ctx, http.MethodPost, "/connectors/"+slug+"/imports/"+found.ID+"/choices", map[string]any{"keys": keys}, &chosen); err != nil {
		return err
	}
	var slugs []string
	for _, o := range chosen.Items {
		slugs = append(slugs, o.Slug)
	}
	return c.ask(ctx, http.MethodPost, "/connectors/"+slug+"/switches", map[string]any{"operations": slugs, "on": true}, nil)
}

// signIn signs an administrator in as people do it, at the identity provider.
func (c *rest) signIn(ctx context.Context) (*member, error) {
	m := &member{person: person.Person{Name: "alice@example.com", Password: "password", Decision: "approve"}}
	var err error
	if m.Browser, err = person.New(m.person, c.client.Transport, func(string, ...any) {}); err != nil {
		return nil, err
	}
	if m.form, err = m.SignIn(ctx, c.gateway+"/"); err != nil {
		return nil, fmt.Errorf("alice cannot sign in: %w", err)
	}
	return m, nil
}

// review brings version 1 of an item of the collection desk into the catalogue. Nobody approves their own code, so a second administrator does it.
func (c *rest) review(ctx context.Context, item string) error {
	reviewer, err := c.signIn(ctx)
	if err != nil {
		return err
	}
	version := "/collections/desk/items/" + item + "/versions/1"
	approve := func(ctx context.Context, method, path string, body, to any) error {
		return reviewer.api(ctx, c.gateway, method, path, body, to)
	}
	for _, s := range []struct {
		ask  func(ctx context.Context, method, path string, body, to any) error
		step string
	}{{c.ask, "submit"}, {approve, "approve"}, {c.ask, "publish"}} {
		var at struct {
			Revision int `json:"revision"`
		}
		if err := s.ask(ctx, http.MethodGet, version, nil, &at); err != nil {
			return err
		}
		var done struct {
			Done     bool            `json:"done"`
			Problems json.RawMessage `json:"problems"`
		}
		if err := s.ask(ctx, http.MethodPost, version+"/steps", map[string]any{"step": s.step, "revision": at.Revision}, &done); err != nil {
			return err
		}
		if !done.Done {
			return fmt.Errorf("%s: %s", s.step, done.Problems)
		}
	}
	return nil
}

// fromFile reads a secret that a check has put into a file.
func fromFile(name string) (string, error) {
	b, err := os.ReadFile(name) //nolint:gosec // G304: the check names the file
	return strings.TrimSpace(string(b)), err
}
