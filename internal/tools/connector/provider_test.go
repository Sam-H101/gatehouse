package connector

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/testutil/testdb"
)

// The rows of the database become tools, and one that cannot be used takes no other with it.
func TestTools(t *testing.T) {
	t.Parallel()
	var signed string
	api := serve(t, func(w http.ResponseWriter, r *http.Request) {
		signed = r.Header.Get("X-Api-Key")
		reply(w, 200, `{"path":"`+r.URL.EscapedPath()+`"}`)
	})
	w, d := newWorld(t), testdb.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	project := uuid.MustParse("00000000-0000-7000-8000-0000000000f1")
	exec(`INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'shop', 'Shop')`, project)
	ids := map[string]uuid.UUID{}
	for _, slug := range []string{"crm", "off", "badauth", "sealed", "empty"} {
		ids[slug] = uuid.NewV7()
		exec(`INSERT INTO tools.connectors (id, project_id, slug, name, base_url, auth, ca_pem, allow_networks, status) VALUES ($1, $2, $3, upper($3), $4, '{"kind":"none"}', $5, '{127.0.0.0/8}',
			CASE $3 WHEN 'off' THEN 'disabled' ELSE 'active' END)`, ids[slug], project, slug, api+"/v1", own(t).pem)
	}
	secret := uuid.NewV7()
	seal := func(label, text string) []byte {
		b, err := w.box.Seal(t.Context(), label, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	exec(`INSERT INTO tools.secrets (id, project_id, sealed) VALUES ($1, $2, $3)`, secret, project, seal(SecretLabel(secret), "planted-secret"))
	exec(`UPDATE tools.connectors SET secret_id = $1, auth = '{"kind":"header","header":"X-Api-Key"}' WHERE slug = 'crm'`, secret)
	moved := uuid.NewV7() // the sealed text of another place
	exec(`INSERT INTO tools.secrets (id, project_id, sealed) VALUES ($1, $2, $3)`, moved, project, seal(SecretLabel(secret), "planted-secret"))
	exec(`UPDATE tools.connectors SET secret_id = $1, auth = '{"kind":"header","header":"X-Api-Key"}' WHERE slug = 'sealed'`, moved)
	exec(`UPDATE tools.connectors SET auth = '{"kind":"magic"}' WHERE slug = 'badauth'`)
	operation := func(connector, slug, path, keep string, mutates, on bool) {
		t.Helper()
		exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, input_schema, output_schema, params, keep_fields, mutates, enabled) VALUES
			($1, $2, 'Reads a customer.', 'GET', $3, '{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}', '{"type":"object"}', '{"id":{"in":"path","name":"id"}}', $4, $5, $6)`,
			ids[connector], slug, path, slices.Compact(strings.Fields(keep)), mutates, on)
	}
	operation("crm", "read", "/customers/{id}", "/path", false, true)
	operation("crm", "change", "/customers/{id}", "", true, true)
	operation("crm", "draft", "/customers/{id}", "", false, false)
	operation("crm", "broken", "/customers/{nobody}", "", false, true)
	for _, c := range []string{"off", "badauth", "sealed"} {
		operation(c, "read", "/customers/{id}", "", false, true)
	}

	var log bytes.Buffer
	load := func() map[string]*catalog.Tool {
		t.Helper()
		log.Reset()
		out := map[string]*catalog.Tool{}
		err := pgx.BeginTxFunc(t.Context(), d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			tools, err := w.Tools(t.Context(), tx, slog.New(slog.NewTextHandler(&log, nil)))
			for _, tool := range tools {
				out[tool.Name] = tool
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	tools := load()
	if len(tools) != 2 {
		t.Errorf("%d tools: %v\n%s", len(tools), tools, log.String())
	}
	read, change := tools["api_crm_read"], tools["api_crm_change"]
	if read == nil || read.Mutates || !read.Idempotent || read.Family != catalog.API || read.Project != project || read.Title != "read" || !read.OpenWorld || read.Audit != "redacted" ||
		!slices.Equal(read.Scopes, []string{"api:call"}) || change == nil || !change.Mutates || change.Idempotent {
		t.Fatalf("%+v %+v", read, change)
	}
	if text := log.String(); strings.Count(text, "level=ERROR") != 3 || strings.Contains(text, "planted") {
		t.Errorf("%s", text)
	}
	if r := must(t, read, `{"id":"7"}`); r.Text != `{"path":"/v1/customers/7"}` || signed != "planted-secret" {
		t.Errorf("%+v, signed with %q", r, signed)
	}

	// The next snapshot goes on with the same connections and the same state, unless something about them has changed.
	was, compiled := w.hosts[ids["crm"]], len(w.compiled)
	exec(`UPDATE tools.operations SET description = 'Other words.' WHERE slug = 'read'`)
	if again := load()["api_crm_read"]; again.Description != "Other words." || w.hosts[ids["crm"]] != was || again.Input != read.Input || len(w.compiled) != compiled {
		t.Error("it began anew")
	}
	exec(`UPDATE tools.secrets SET sealed = $2 WHERE id = $1`, secret, seal(SecretLabel(secret), "another-secret"))
	if must(t, load()["api_crm_read"], `{"id":"7"}`); signed != "another-secret" || w.hosts[ids["crm"]] == was {
		t.Errorf("signed with %q", signed)
	}
	exec(`UPDATE tools.operations SET keep_fields = '{/nothing}' WHERE slug = 'read'`)
	if r := must(t, load()["api_crm_read"], `{"id":"7"}`); r.Text != "{}" {
		t.Error(r.Text)
	}
	if testutil.ToFloat64(w.metrics.requests.WithLabelValues("crm", "2xx")) != 3 {
		t.Error("the figures began anew")
	}
	exec(`UPDATE tools.connectors SET status = 'disabled' WHERE slug = 'crm'`)
	if tools := load(); len(tools) != 0 || len(w.hosts) != 0 || len(w.compiled) != 0 {
		t.Errorf("%v", tools)
	}
	if n := testutil.CollectAndCount(w.metrics.requests); n != 0 {
		t.Errorf("%d figures of connectors that are gone", n)
	}
	// Whoever still has the old tool gets an answer.
	if r := must(t, read, `{"id":"7"}`); r.Text != `{"path":"/v1/customers/7"}` {
		t.Errorf("%+v", r)
	}
}

// The same for the tools of an MCP server. What is not of the kind of its connector is reported and left out.
func TestToolsOfServers(t *testing.T) {
	t.Parallel()
	s := &speaker{revision: "2025-06-18", session: func() string { return aSession }, answer: func(w http.ResponseWriter, m *asked) { m.result(w, words("called "+m.Params.Name)) }}
	address := serve(t, s.ServeHTTP) + "/mcp/"
	w, d := newWorld(t), testdb.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	project := uuid.MustParse("00000000-0000-7000-8000-0000000000f1")
	exec(`INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'shop', 'Shop')`, project)
	ids := map[string]uuid.UUID{"api": uuid.NewV7(), "mcp": uuid.NewV7()}
	for kind, id := range ids {
		exec(`INSERT INTO tools.connectors (id, project_id, kind, slug, name, base_url, auth, ca_pem, allow_networks) VALUES ($1, $2, $3, $3, upper($3), $4, '{"kind":"none"}', $5, '{127.0.0.0/8}')`,
			id, project, kind, address, own(t).pem)
		exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, input_schema, params, mutates, enabled) VALUES ($1, 'by_hand', 'Reads.', 'GET', '/x', '{"type":"object","properties":{},"additionalProperties":false}', '{}', false, true)`, id)
		exec(`INSERT INTO tools.operations (connector_id, slug, description, method, path, remote_name, input_schema, params, mutates, enabled) VALUES ($1, 'read', 'Reads.', '', '', 'Read Item', $2, '{}', false, true)`,
			id, anyArguments)
	}
	var log bytes.Buffer
	load := func() (out []*catalog.Tool) {
		t.Helper()
		log.Reset()
		if err := pgx.BeginTxFunc(t.Context(), d.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
			out, err = w.Tools(t.Context(), tx, slog.New(slog.NewTextHandler(&log, nil)))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	tools := load()
	if len(tools) != 2 || strings.Count(log.String(), "is not of the kind of its connector") != 2 {
		t.Fatalf("%d tools\n%s", len(tools), log.String())
	}
	i := slices.IndexFunc(tools, func(x *catalog.Tool) bool { return x.Name == "api_mcp_read" })
	if i < 0 || tools[1-i].Name != "api_api_by_hand" || tools[i].Request != "tools/call Read Item at "+address || tools[i].Family != catalog.API || !slices.Equal(tools[i].Scopes, []string{"api:call"}) {
		t.Fatalf("%+v", tools)
	}
	if r := must(t, tools[i], `{"id":"7"}`); !strings.Contains(r.Text, "called Read Item") {
		t.Errorf("%+v", r)
	}
	// The greeting outlives the snapshot, and ends with the settings that it was made with.
	must(t, load()[i], `{}`)
	if s.greetings.Load() != 1 {
		t.Errorf("%d greetings", s.greetings.Load())
	}
	exec(`UPDATE tools.connectors SET timeout_ms = 9000 WHERE kind = 'mcp'`)
	if must(t, load()[i], `{}`); s.greetings.Load() != 2 {
		t.Errorf("%d greetings after a change", s.greetings.Load())
	}
}

// What a person has approved is a request. Whatever makes another one of it, or shows more of the answer, ends the approval.
func TestBinding(t *testing.T) {
	base := func() (*Settings, *Operation) {
		return &Settings{ID: uuid.MustParse("00000000-0000-7000-8000-000000000001"), Slug: "crm", Name: "CRM", BaseURL: "https://crm.example.com/v1/", Auth: Auth{Kind: Header, Header: "X-Api-Key"}, Secret: uuid.MustParse("00000000-0000-7000-8000-000000000002"), Timeout: 1},
			&Operation{ID: uuid.MustParse("00000000-0000-7000-8000-000000000003"), Slug: "book", Method: "POST", Path: "/tickets/{id}", Input: json.RawMessage(`{"type":"object"}`), Params: json.RawMessage(`{}`), Mutates: true}
	}
	s, o := base()
	was := s.binding(o)
	if was != "23c8479f98aab7d1505cdcfadc824207ff4f00e6f3d93eea2cbf1787a5fbe55d" {
		t.Errorf("%s: what was approved before there were MCP servers does not count any more", was)
	}
	for name, change := range map[string]func(*Settings, *Operation){
		"method": func(_ *Settings, o *Operation) { o.Method = "DELETE" },
		"path":   func(_ *Settings, o *Operation) { o.Path = "/tickets/{id}/everything" },
		"input schema": func(_ *Settings, o *Operation) {
			o.Input = json.RawMessage(`{"type":"object","properties":{"all":{"default":true}}}`)
		},
		"places of the arguments":  func(_ *Settings, o *Operation) { o.Params = json.RawMessage(`{"id":{"in":"query"}}`) },
		"what is kept":             func(_ *Settings, o *Operation) { o.Keep = []string{"/name"} },
		"whether it changes":       func(_ *Settings, o *Operation) { o.Mutates = false },
		"whether it destroys":      func(_ *Settings, o *Operation) { o.Destructive = true },
		"made again":               func(_ *Settings, o *Operation) { o.ID = uuid.NewV7() },
		"the connector made again": func(s *Settings, _ *Operation) { s.ID = uuid.NewV7() },
		"address":                  func(s *Settings, _ *Operation) { s.BaseURL = "https://other.example.com/v1/" },
		"authorities":              func(s *Settings, _ *Operation) { s.CA = "another" },
		"networks":                 func(s *Settings, _ *Operation) { s.Networks = loopback },
		"way to sign in":           func(s *Settings, _ *Operation) { s.Auth.Header = "X-Other" },
		"credential":               func(s *Settings, _ *Operation) { s.Secret = uuid.NewV7() },
		"kind":                     func(s *Settings, _ *Operation) { s.Kind = MCP },
		"name at the server":       func(_ *Settings, o *Operation) { o.Remote = "Book-Ticket" },
		"account of a person":      func(s *Settings, _ *Operation) { s.SignIn = uuid.NewV7() },
	} {
		s, o := base()
		if change(s, o); s.binding(o) == was {
			t.Errorf("%s: an approval still counts", name)
		}
	}
	s, o = base()
	if s.Kind = API; s.binding(o) != was {
		t.Error("the kind of an API has two ways to be written, and an approval counts for one of them only")
	}
	s.Name, s.Timeout, s.MaxResponse, o.Title, o.Description = "Customers", 2, 3, "x", "y"
	if s.binding(o) != was {
		t.Error("an approval ends with a change of words, times or sizes")
	}
	// What was approved for a sign-in counts until somebody signs in again, over versions of Gatehouse as well.
	s, o = base()
	s.Kind, s.Auth, s.Secret, s.SignIn, o.Remote = MCP, Auth{Kind: Browser}, uuid.UUID{}, uuid.MustParse("00000000-0000-7000-8000-000000000004"), "Book-Ticket"
	if got := s.binding(o); got != "b6d65257fb01a9ac702110eb7e1fafc148751fe8e2f46f7004c6de931903b6a9" {
		t.Errorf("%s: what was approved for the account of a person does not count any more", got)
	}
	s, o = base()
	s.Kind = API
	if got := (&host{s: s}).tool(o, &operation{}); got.Binding != was || got.Request != "POST https://crm.example.com/v1/tickets/{id}" {
		t.Errorf("%q, %q", got.Binding, got.Request)
	}
}

func TestSigningClash(t *testing.T) {
	s := &Settings{Auth: Auth{Kind: Header, Header: "X-Api-Key"}}
	for in, want := range map[string]string{`{"k":{"in":"header","name":"x-api-key"}}`: "k", `{"k":{"in":"query","name":"x-api-key"}}`: "", `{`: ""} {
		if got := s.SigningClash(json.RawMessage(in)); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}
