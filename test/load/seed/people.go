package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/store"
)

type size struct{ people, robots, roles, projects, tools int }

// app is a line of the file for loadgen.
type app struct {
	Name         string `json:"name"`
	Token        string `json:"token,omitzero"`
	ClientID     string `json:"client_id,omitzero"`
	ClientSecret string `json:"client_secret,omitzero"`
}

type made struct {
	apps             []app
	author, reviewer string // tokens of two people with every right, because nobody approves their own code
	projects         []uuid.UUID
}

const (
	agents = 20 // each is used by many people, as a real app is
	life   = 30 * 24 * time.Hour
	groups = 40
)

// common is what everybody may do: all the calls of the plans except for one tool, so that there is something to refuse, and one that a person has
// to confirm. The tools for files are named one by one: a rule for files_* would be the milder one, and count for the deletion too.
var common = []map[string]any{
	{"action": core.ToolCall, "resource": "tool/whoami"},
	{"action": core.ToolCall, "resource": "tool/files_delete", "confirm": core.ConfirmUser},
	{"action": core.ToolCall, "resource": "tool/files_workspaces"},
	{"action": core.ToolCall, "resource": "tool/files_list"},
	{"action": core.ToolCall, "resource": "tool/files_stat"},
	{"action": core.ToolCall, "resource": "tool/files_read"},
	{"action": core.ToolCall, "resource": "tool/files_search"},
	{"action": core.ToolCall, "resource": "tool/files_write"},
	{"action": core.ToolCall, "resource": "tool/repo_*"},
	{"action": core.ToolCall, "resource": "tool/api_tickets_*"},
	{"action": core.ToolCall, "resource": "tool/desk_*"},
	{"action": core.ToolCall, "resource": "tool/tool_*"},
}

func number(prefix string, i int) string { return fmt.Sprintf("%s-%02d", prefix, i+1) }

// people writes everything that has to do with rights into the database, and an app with a token for every person.
func people(ctx context.Context, pool *pgxpool.Pool, n size) (*made, error) {
	m := &made{}
	var (
		projects, users, identities, agentRows, roles, groupRows, members, bindings, tokens, clients [][]any

		roleIDs, groupIDs, agentIDs []uuid.UUID
	)
	end := time.Now().Add(life)
	role := func(name string, project any, grants any) (uuid.UUID, error) {
		id := uuid.NewV7()
		b, err := json.Marshal(grants)
		roles = append(roles, []any{id, project, name, "For the load test.", b})
		return id, err
	}
	bind := func(role uuid.UUID, project, user, group, agent any) {
		bindings = append(bindings, []any{uuid.NewV7(), role, project, user, group, agent})
	}
	token := func(name string, user any, agent uuid.UUID, scopes []string) string {
		t := authn.NewAPIToken()
		tokens = append(tokens, []any{uuid.NewV7(), name, t.Hash[:], t.Hint, agent, user, scopes, end})
		return t.Text
	}
	person := func(name string) uuid.UUID {
		id := uuid.NewV7()
		users = append(users, []any{id, name, name + "@example.com"})
		identities = append(identities, []any{"https://idp.example.com", name, id})
		return id
	}
	agent := func(slug string, headless bool, mode string) uuid.UUID {
		id := uuid.NewV7()
		agentRows = append(agentRows, []any{id, slug, slug, headless, mode})
		return id
	}

	all, err := role("load-common", nil, common)
	if err != nil {
		return nil, err
	}
	every, err := role("load-any-tool", nil, []map[string]any{{"action": core.ToolCall, "resource": "tool/**"}})
	if err != nil {
		return nil, err
	}
	for i := range n.projects {
		id := uuid.NewV7()
		m.projects = append(m.projects, id)
		projects = append(projects, []any{id, number("team", i), number("Team", i)})
	}
	// The roles of a project share its connector: each role has a few of its operations, and one of them all.
	for i := range n.roles {
		p := i % n.projects
		tool := fmt.Sprintf("tool/api_svc%02d_op_%d*", p+1, i/n.projects%10)
		rules := []map[string]any{
			{"action": core.ToolCall, "resource": tool},
			{"action": core.ToolCall, "resource": tool, "where": map[string]any{"id": []string{"T-*"}}, "limits": map[string]any{"per_minute": 600}},
			{"action": "workspace:read", "resource": "**"},
			{"effect": "deny", "action": core.ToolCall, "resource": "tool/api_*_delete_*"},
		}
		id, err := role(number("load", i), m.projects[p], rules)
		if err != nil {
			return nil, err
		}
		roleIDs = append(roleIDs, id)
	}
	for i := range groups {
		id := uuid.NewV7()
		groupIDs = append(groupIDs, id)
		groupRows = append(groupRows, []any{id, number("Group", i)})
	}
	for i := range n.roles { // every role goes to one group, and every fifth one to a second
		bind(roleIDs[i], m.projects[i%n.projects], nil, groupIDs[i%groups], nil)
		if i%5 == 0 {
			bind(roleIDs[i], m.projects[i%n.projects], nil, groupIDs[(i+7)%groups], nil)
		}
	}
	everybody := uuid.NewV7()
	groupRows = append(groupRows, []any{everybody, "Everybody"})
	bind(all, nil, nil, everybody, nil)
	for i := range agents {
		mode := "direct"
		if i%4 == 3 {
			mode = "discovery"
		}
		id := agent(number("app", i), false, mode)
		agentIDs = append(agentIDs, id)
		bind(every, nil, nil, nil, id)
	}
	scopes := []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeFilesWrite, core.ScopeRepoRead, core.ScopeAPICall, core.ScopeCodeRun}
	for i := range n.people {
		name := fmt.Sprintf("person-%04d", i+1)
		id := person(name)
		for _, g := range []uuid.UUID{everybody, groupIDs[i%groups]} {
			members = append(members, []any{g, id})
		}
		if i%3 == 0 { // some have one more role of their own
			bind(roleIDs[(i*7)%n.roles], m.projects[(i*7)%n.roles%n.projects], id, nil, nil)
		}
		m.apps = append(m.apps, app{Name: name, Token: token(name, id, agentIDs[i%agents], scopes)})
	}
	for i := range n.robots {
		name := number("robot", i)
		id := agent(name, true, "direct")
		bind(all, nil, nil, nil, id)
		text, stored := grants.NewSecret()
		clients = append(clients, []any{uuid.NewV7(), name, "registered", name, id, scopes, []string{"client_credentials"}, "client_secret_post", stored})
		m.apps = append(m.apps, app{Name: name, ClientID: name, ClientSecret: text})
	}

	var administrator uuid.UUID
	if err := pool.QueryRow(ctx, "SELECT id FROM policy.roles WHERE name = 'administrator' AND project_id IS NULL").Scan(&administrator); err != nil {
		return nil, err
	}
	keeper := agent("load-administration", false, "direct")
	bind(administrator, nil, nil, nil, keeper)
	for name, to := range map[string]*string{"author": &m.author, "reviewer": &m.reviewer} {
		id := person(name)
		bind(administrator, nil, id, nil, nil)
		*to = token(name, id, keeper, append([]string{core.ScopeAdmin}, scopes...))
	}

	return m, store.Tx(ctx, pool, func(tx pgx.Tx) error {
		for _, t := range []struct {
			schema, table string
			columns       []string
			rows          [][]any
		}{
			{"policy", "projects", []string{"id", "slug", "name"}, projects},
			{"iam", "users", []string{"id", "display_name", "email"}, users},
			{"iam", "identities", []string{"issuer", "subject", "user_id"}, identities},
			{"iam", "agents", []string{"id", "slug", "name", "headless", "tool_mode"}, agentRows},
			{"iam", "groups", []string{"id", "name"}, groupRows},
			{"iam", "memberships", []string{"group_id", "user_id"}, members},
			{"policy", "roles", []string{"id", "project_id", "name", "description", "grants"}, roles},
			{"policy", "bindings", []string{"id", "role_id", "project_id", "user_id", "group_id", "agent_id"}, bindings},
			{"iam", "api_tokens", []string{"id", "name", "secret_hash", "hint", "agent_id", "user_id", "scopes", "expires_at"}, tokens},
			{"oauth", "clients", []string{"id", "client_id", "kind", "name", "agent_id", "scopes", "grant_types", "auth_method", "secret_hash"}, clients},
		} {
			if _, err := tx.CopyFrom(ctx, pgx.Identifier{t.schema, t.table}, t.columns, pgx.CopyFromRows(t.rows)); err != nil {
				return fmt.Errorf("%s.%s: %w", t.schema, t.table, err)
			}
		}
		return nil
	})
}
