package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"example.com/gatehouse/test/clients/person"
)

// A program that needs an executor and nothing else, so that a check can tell the parts of Gatehouse from each other. deploy/stackcheck has made the
// collection and the reviewer before.
const (
	countTool = "desk_count"
	countCode = `def main(input):
    n = 0
    for i in range(20000):
        n = (n * 31 + i) % 1000003
    return {"n": n, "word": input["word"]}
`
)

type member struct {
	person person.Person
	*person.Browser
	form string // the form token of the session
}

// publish brings the program into the catalogue: one person writes it and another one approves it.
func publish(ctx context.Context, gateway string, client http.RoundTripper, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	gateway = strings.TrimSuffix(gateway, "/mcp")
	author := &member{person: person.Person{Name: "alice@example.com", Password: "password"}}
	reviewer := &member{person: person.Person{Name: "bob@example.com", Password: "password"}}
	for _, m := range []*member{author, reviewer} {
		var err error
		if m.Browser, err = person.New(m.person, client, func(string, ...any) {}); err != nil {
			return err
		}
		if m.form, err = m.SignIn(ctx, gateway+"/"); err != nil {
			return fmt.Errorf("%s cannot sign in: %w", m.person.Name, err)
		}
	}
	const item = "/collections/desk/items"
	if err := author.api(ctx, gateway, http.MethodPost, item, map[string]any{"slug": "count", "kind": "tool", "code": countCode, "spec": map[string]any{
		"title": "Count", "description": "For the check of the cluster.",
		"input_schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"word": map[string]any{"type": "string"}}},
	}}, nil); err != nil {
		return err
	}
	for _, s := range []struct {
		who  *member
		name string
	}{{author, "submit"}, {reviewer, "approve"}, {author, "publish"}} {
		var version struct {
			Revision int `json:"revision"`
		}
		if err := s.who.api(ctx, gateway, http.MethodGet, item+"/count/versions/1", nil, &version); err != nil {
			return err
		}
		var step struct {
			Done     bool            `json:"done"`
			Problems json.RawMessage `json:"problems"`
		}
		if err := s.who.api(ctx, gateway, http.MethodPost, item+"/count/versions/1/steps", map[string]any{"step": s.name, "revision": version.Revision}, &step); err != nil {
			return err
		}
		if !step.Done {
			return fmt.Errorf("%s: %s", s.name, step.Problems)
		}
	}
	fmt.Fprintln(out, countTool, "is published")
	return nil
}

func (m *member) api(ctx context.Context, gateway, method, path string, body, to any) error {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return err
		}
	}
	status, got, err := m.Call(ctx, method, gateway+"/api/v1"+path, m.form, b)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%s %s: HTTP %d: %.300s", method, path, status, got)
	}
	if to == nil {
		return nil
	}
	return json.Unmarshal(got, to)
}
