// Package calls runs tools in tests the way the product does: through the real engine and a real policy. What stands around those is in memory. A
// test sees what a caller gets, and not what a handler returns.
package calls

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
)

// ID makes the ids of a test.
func ID(n int) uuid.UUID { return uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-%012x", n)) }

// Role is a role that somebody has in a project.
type Role struct {
	Who     string // "alice", a person; "@helper", an agent
	Project uuid.UUID
	Grants  string // JSON, as in policy.roles
}

// Engine is an invoke.Invoker with everything that it needs.
type Engine struct {
	*invoke.Engine
	Now time.Time
	// Projects are those of the snapshot, from the next Set on.
	Projects []snapshot.Project

	mu      sync.Mutex
	snap    *snapshot.Snapshot
	names   []string // of people and agents
	events  []audit.Event
	limited error
	yes     bool
}

// MaxOutput is mcp.max_output in these tests.
const MaxOutput = 1 << 20

// New makes an engine without tools and roles. Tools that need the policy take it from Get.
func New(t testing.TB) *Engine {
	t.Helper()
	e := &Engine{Now: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)}
	var err error
	if e.Engine, err = invoke.New(invoke.Options{
		Snapshots: e, Limiter: e, Decisions: e, Idempotency: keys{}, Audit: e,
		Limits:    config.Limits{CallsPerMinute: 1000, Concurrent: 100, ConcurrentTotal: 1000},
		MCP:       config.MCP{CallTimeout: 30 * time.Second, MaxOutput: MaxOutput, MaxBody: 1 << 20},
		PublicURL: "https://gatehouse.example.com", Now: func() time.Time { return e.Now },
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// Box is a box with a key of its own.
func Box(t testing.TB) secrets.Box {
	t.Helper()
	b, err := secrets.NewKeyring(secrets.Key{ID: "k1", Key: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Set changes who may do what with which tools.
func (e *Engine) Set(t testing.TB, tools []*catalog.Tool, roles ...Role) {
	t.Helper()
	if err := e.Load(tools, roles...); err != nil {
		t.Fatal(err)
	}
}

// Load is Set for a goroutine that is not that of the test.
func (e *Engine) Load(tools []*catalog.Tool, roles ...Role) error {
	cat, bad := catalog.New(1, tools)
	if len(bad) > 0 {
		return fmt.Errorf("the catalogue: %v", bad)
	}
	src := &authz.Source{Version: 1}
	names := []string{}
	for i, r := range roles {
		if !slices.Contains(names, r.Who) {
			names = append(names, r.Who)
		}
		id, kind := e.id(names, r.Who), authz.UserSubject
		if strings.HasPrefix(r.Who, "@") {
			kind = authz.AgentSubject
		}
		src.Roles = append(src.Roles, authz.Role{ID: ID(0x1000 + i), Name: fmt.Sprintf("role-%d", i), Grants: []byte(r.Grants)})
		src.Bindings = append(src.Bindings, authz.Binding{ID: ID(0x2000 + i), Role: ID(0x1000 + i), Kind: kind, Subject: id, Project: r.Project})
	}
	for _, n := range names {
		if s := (authz.Subject{ID: e.id(names, n), Name: n, Headless: true}); strings.HasPrefix(n, "@") {
			src.Agents = append(src.Agents, s)
		} else {
			s.Headless = false
			src.Users = append(src.Users, s)
		}
	}
	for _, x := range cat.All() {
		src.Tools = append(src.Tools, authz.Tool{Name: x.Name, Project: x.Project, Scopes: x.Scopes, Global: x.Project == core.NoProject && x.Target == nil && !x.Anywhere})
	}
	policy, err := authz.Compile(src)
	if err != nil {
		return err
	}
	for _, r := range policy.Broken() {
		return fmt.Errorf("role %s: %w", r.Name, r.Err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.names = names
	e.snap = &snapshot.Snapshot{Version: 1, Policy: policy, Catalog: cat, Projects: map[uuid.UUID]snapshot.Project{}}
	for _, p := range e.Projects {
		e.snap.Projects[p.ID] = p
	}
	return nil
}

func (e *Engine) id(names []string, who string) uuid.UUID { return ID(slices.Index(names, who) + 1) }

// As makes a caller: "alice" at a browser, "alice@helper" an agent that acts for her, "@helper" an agent alone. The last two have a token with all
// scopes unless some are given.
func (e *Engine) As(t testing.TB, who string, scopes ...string) *core.Principal {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	person, agent, _ := strings.Cut(who, "@")
	p := &core.Principal{Credential: core.Session, SignedInAt: e.Now}
	if person != "" {
		p.UserID, p.UserName = e.id(e.names, person), person
	}
	if agent != "" {
		p.AgentID, p.AgentName, p.AgentOnly = e.id(e.names, "@"+agent), agent, person == ""
	}
	if len(scopes) > 0 || agent != "" {
		p.Credential, p.Scopes = core.APIToken, core.TokenScopes
		if len(scopes) > 0 {
			p.Scopes = scopes
		}
	}
	return p
}

// Do calls a tool. args is JSON, or a value that becomes JSON.
func (e *Engine) Do(t testing.TB, p *core.Principal, tool string, args any) (*catalog.Result, error) {
	t.Helper()
	raw, ok := args.(string)
	if !ok {
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(b)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	return e.Call(ctx, invoke.Request{Principal: p, Tool: tool, Args: json.RawMessage(raw), Via: "mcp"})
}

// Limit makes the limiter refuse, or stop refusing with nil.
func (e *Engine) Limit(err error) { e.mu.Lock(); defer e.mu.Unlock(); e.limited = err }

// Approve makes every question to a person already answered with yes.
func (e *Engine) Approve(yes bool) { e.mu.Lock(); defer e.mu.Unlock(); e.yes = yes }

// Events returns what the audit log got since the last question.
func (e *Engine) Events() []audit.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.events
	e.events = nil
	return out
}

// Get is invoke.Snapshots, admin.Snapshots and toolkit.Kit.Snapshots.
func (e *Engine) Get() (*snapshot.Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.snap == nil {
		return nil, core.Errorf(core.Unavailable, "there is no policy yet")
	}
	return e.snap, nil
}

// Valid is the rest of invoke.Snapshots. No credential ends here: snapshot.TestValid is about that.
func (*Engine) Valid(*core.Principal) bool { return true }

// Clock is the time of the engine, for the parts that take a function.
func (e *Engine) Clock() time.Time { return e.Now }

// Untyped lists the arguments of an input schema, at any depth, that have no type. Apps make a form or a grammar of the schema, and some cannot
// without one.
func Untyped(t *testing.T, schema json.RawMessage) (names []string) {
	t.Helper()
	type node struct {
		Type       string                     `json:"type"`
		Properties map[string]json.RawMessage `json:"properties"`
		Items      json.RawMessage            `json:"items"`
	}
	var walk func(name string, raw json.RawMessage)
	walk = func(name string, raw json.RawMessage) {
		var n node
		if err := json.Unmarshal(raw, &n); err != nil {
			t.Fatal(name, err)
		}
		if n.Type == "" {
			names = append(names, name)
		}
		for at, p := range n.Properties {
			walk(name+"/"+at, p)
		}
		if n.Items != nil {
			walk(name+"/*", n.Items)
		}
	}
	walk("", schema)
	slices.Sort(names)
	return names
}

func (e *Engine) Admit(context.Context, []ratelimit.Rate, []ratelimit.Slot, []ratelimit.Quota) (func(), error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return func() {}, e.limited
}

func (e *Engine) Take(context.Context, *core.Principal, approvals.Request) (uuid.UUID, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return ID(0xaa), e.yes, nil
}

func (e *Engine) UseStanding(context.Context, *core.Principal, approvals.Request, int) (uuid.UUID, bool, error) {
	return uuid.UUID{}, false, nil
}

func (e *Engine) Open(context.Context, *core.Principal, approvals.Request) (uuid.UUID, error) {
	return ID(0xaa), nil
}

func (e *Engine) Log(_ context.Context, v audit.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, v)
	return nil
}

func (e *Engine) LogSync(ctx context.Context, v audit.Event) error { return e.Log(ctx, v) }

type keys struct{}

func (keys) Begin(context.Context, *invoke.Claim) ([]byte, error) { return nil, nil }
func (keys) Keep(context.Context, *invoke.Claim, []byte) error    { return nil }
func (keys) Release(context.Context, *invoke.Claim) error         { return nil }
