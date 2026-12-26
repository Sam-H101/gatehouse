package console

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/testutil/testdb"
)

var shop, lab = calls.ID(0x51), calls.ID(0x52)

// world is the console on top of the real engine and a real policy.
type world struct {
	*Service
	t     testing.TB
	e     *calls.Engine
	db    *testdb.DB
	log   *audit.Writer
	ran   atomic.Int64
	asked []admin.Question
	keys  []string
	hides error // of the explainer
}

// Call stores in the log of the database what the engine has recorded.
func (w *world) Call(ctx context.Context, r invoke.Request) (*catalog.Result, error) {
	w.keys = append(w.keys, r.IdempotencyKey)
	res, err := w.e.Call(ctx, r)
	for _, x := range w.e.Events() {
		if err := w.log.Log(ctx, x); err != nil {
			return nil, err
		}
	}
	return res, err
}

func (w *world) AgentsForMe(context.Context, *core.Principal) ([]admin.MyAgent, error) {
	return []admin.MyAgent{{Ref: admin.Ref{ID: w.agent("helper"), Slug: "helper", Name: "Helper"}, Tools: 2}}, nil
}

func (w *world) Simulate(_ context.Context, p *core.Principal, q admin.Question) (*admin.Answer, error) {
	if p.HasAgent() {
		return nil, fmt.Errorf("the explainer was asked by the agent")
	}
	w.asked = append(w.asked, q)
	return &admin.Answer{Text: "It is so."}, w.hides
}

func (w *world) agent(name string) uuid.UUID {
	p := w.e.As(w.t, "@"+name)
	return p.AgentID
}

const (
	everything = `[{"action":"*","resource":"**"}]`
	member     = `{"action":"account:manage","resource":"account"}`
)

// inTheLab stands for the target of a tool whose arguments name a thing of a project.
func inTheLab(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
	return lab, args, nil
}

func setup(t *testing.T, roles ...calls.Role) *world {
	t.Helper()
	w := &world{t: t, e: calls.New(t), db: testdb.New(t)}
	w.e.Projects = []snapshot.Project{{ID: shop, Slug: "shop", Name: "Shop"}, {ID: lab, Slug: "lab", Name: "Lab"}}
	compiled, err := schema.Compile([]byte(`{"type":"object","properties":{"path":{"type":"string","minLength":1}},"additionalProperties":false}`))
	if err != nil {
		t.Fatal(err)
	}
	var tools []*catalog.Tool
	for _, x := range []struct {
		name    string
		project uuid.UUID
		target  func(context.Context, map[string]any) (uuid.UUID, map[string]any, error)
	}{{"files_read", core.NoProject, nil}, {"files_write", core.NoProject, nil}, {"shop_order", shop, nil}, {"whoami", core.NoProject, nil}, {"repo_log", core.NoProject, inTheLab}} {
		tools = append(tools, &catalog.Tool{
			Name: x.name, Title: "The tool " + x.name, Description: "It is there for a test.", Family: catalog.Files, Project: x.project, Mutates: x.name == "files_write", Input: compiled, Target: x.target,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`), Audit: catalog.AuditFull,
			Run: func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
				w.ran.Add(1)
				switch c.Args["path"] {
				case "fails":
					return nil, core.Errorf(core.NotFound, "there is no such file")
				case "says":
					return &catalog.Result{Text: "It did not work out.", IsError: true}, nil
				case "picture":
					return &catalog.Result{Text: "Here.", Blobs: []catalog.Blob{{MIMEType: "image/png", Data: make([]byte, 12)}}}, nil
				}
				return &catalog.Result{Text: c.Principal.UserName + " with " + c.Principal.AgentName, Structured: json.RawMessage(`{"n":1}`)}, nil
			},
		})
	}
	w.e.Set(t, tools, roles...)
	if w.log, err = audit.Open(t.Context(), w.db.Pool, audit.Options{Replica: "test"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.log.Close(context.WithoutCancel(t.Context())) })
	if w.Service, err = New(Options{Guard: &admin.Guard{Pool: w.db.Pool, Snapshots: w.e, Audit: w.e}, Invoker: w, Agents: w, Explainer: w}); err != nil {
		t.Fatal(err)
	}
	return w
}

func usual() []calls.Role {
	return []calls.Role{
		{Who: "alice", Grants: `[` + member + `,{"action":"tool:call","resource":"tool/files_*"}]`},
		{Who: "@helper", Grants: `[{"action":"tool:call","resource":"tool/files_read"},{"action":"tool:call","resource":"tool/whoami"}]`},
		{Who: "@other", Grants: everything},
	}
}

func names(p admin.Page[admin.ConsoleTool]) string {
	var out []string
	for _, x := range p.Items {
		out = append(out, x.Name)
	}
	return strings.Join(out, " ")
}

// The console gives nobody a right: the person and the agent must both be allowed a call.
func TestBothSidesCount(t *testing.T) {
	w := setup(t, usual()...)
	p := w.e.As(t, "alice")
	page, err := w.ConsoleTools(t.Context(), p, "helper", admin.Listing{})
	if err != nil || names(page) != "files_read" {
		t.Fatal(names(page), err)
	}
	for tool, runs := range map[string]bool{"files_read": true, "files_write": false, "whoami": false, "shop_order": false, "nothing": false, "no name": false} {
		w.ran.Store(0)
		out, err := w.RunTool(t.Context(), p, admin.ToolRun{Agent: "helper", Tool: tool})
		if err != nil {
			t.Fatal(tool, err)
		}
		if ran := w.ran.Load() == 1; ran != runs || (out.Problem == nil) != runs || !runs && out.Problem.Kind != core.NotFound {
			t.Errorf("%s: ran %v, %+v", tool, ran, out.Problem)
		}
		if runs && (out.Text != "alice with Helper" || string(out.Structured) != `{"n":1}`) {
			t.Errorf("%s: %+v", tool, out)
		}
	}
	if p.HasAgent() {
		t.Error("the caller has become the agent")
	}
	q := w.asked[0]
	if q.User != p.UserID || q.Agent != w.agent("helper") || q.Action != core.ToolCall || !strings.HasPrefix(q.Resource, "tool/") {
		t.Errorf("the question about the decision: %+v", q)
	}
}

// Only somebody at a browser has a console, and only for agents of their own list.
func TestConsoleIsForPeople(t *testing.T) {
	w := setup(t, append(usual(), calls.Role{Who: "bob", Grants: `[{"action":"tool:call","resource":"tool/**"}]`})...)
	session := w.e.As(t, "alice")
	withAgent := *session
	withAgent.AgentID = w.agent("helper")
	for name, x := range map[string]struct {
		p     *core.Principal
		agent string
		kind  core.Kind
	}{
		"nobody":                  {nil, "helper", core.Unauthenticated},
		"a token":                 {w.e.As(t, "alice", core.TokenScopes...), "helper", core.Forbidden},
		"an agent":                {w.e.As(t, "alice@helper"), "helper", core.Forbidden},
		"an agent alone":          {w.e.As(t, "@other"), "helper", core.Forbidden},
		"a session with an agent": {&withAgent, "helper", core.Forbidden},
		"without an account":      {w.e.As(t, "bob"), "helper", core.Forbidden},
		"another agent":           {session, "other", core.NotFound},
		"no agent":                {session, "", core.NotFound},
	} {
		if out, err := w.RunTool(t.Context(), x.p, admin.ToolRun{Agent: x.agent, Tool: "files_read"}); !core.Is(err, x.kind) || out != nil {
			t.Errorf("%s runs a tool: %+v %v", name, out, err)
		}
		if page, err := w.ConsoleTools(t.Context(), x.p, x.agent, admin.Listing{}); !core.Is(err, x.kind) || len(page.Items) != 0 {
			t.Errorf("%s sees tools: %+v %v", name, page, err)
		}
	}
	if w.ran.Load() != 0 || len(w.e.Events()) != 0 {
		t.Error("something ran")
	}
}

func TestOutcomes(t *testing.T) {
	w := setup(t, usual()...)
	p := w.e.As(t, "alice")
	for _, bad := range []string{"nope", "[]", "null", `"a"`, `{"path":"a","path":"b"}`, `{} {}`, " "} {
		out, err := w.RunTool(t.Context(), p, admin.ToolRun{Agent: "helper", Tool: "files_read", Args: json.RawMessage(bad)})
		if !core.Is(err, core.Invalid) || core.Public(err).Field != "args" || out != nil {
			t.Errorf("%q: %+v %v", bad, out, err)
		}
	}
	if w.ran.Load() != 0 {
		t.Error("something ran")
	}
	for args, want := range map[string]struct {
		problem, field, text string
		kind                 core.Kind
	}{
		`{"path":"a"}`:       {text: "alice with Helper"},
		`{"path":"picture"}`: {text: "Here.\n[a file of the type image/png with 12 bytes, which is not shown here]"},
		`{"path":"says"}`:    {kind: core.Upstream, problem: "says that it failed", text: "It did not work out."},
		`{"path":"fails"}`:   {kind: core.NotFound, problem: "there is no such file"},
		`{"path":""}`:        {kind: core.Invalid, field: "path"},
		`{"extra":1}`:        {kind: core.Invalid},
	} {
		out, err := w.RunTool(t.Context(), p, admin.ToolRun{Agent: "helper", Tool: "files_read", Args: json.RawMessage(args)})
		if err != nil {
			t.Fatal(args, err)
		}
		got := admin.ToolProblem{}
		if out.Problem != nil {
			got = *out.Problem
		}
		if got.Kind != want.kind || !strings.Contains(got.Message, want.problem) || want.field != "" && got.Field != want.field || out.Text != want.text || out.Answer == nil {
			t.Errorf("%s: %+v %+v", args, out, got)
		}
	}
	// What the person may not know about the decision is not a reason to hide what the tool said.
	w.hides = core.Errorf(core.Forbidden, "no")
	if out, err := w.RunTool(t.Context(), p, admin.ToolRun{Agent: "helper", Tool: "files_read"}); err != nil || out.Text == "" || out.Answer != nil {
		t.Errorf("%+v %v", out, err)
	}
}

// A call that needs a person waits for one here as well.
func TestConsoleAsksPeople(t *testing.T) {
	asks := func(who, mode, tool string) calls.Role {
		return calls.Role{Who: who, Grants: fmt.Sprintf(`[%s,{"action":"tool:call","resource":"tool/%s","confirm":%q}]`, member, tool, mode)}
	}
	free := calls.Role{Who: "@helper", Grants: `[{"action":"tool:call","resource":"tool/**"}]`}
	for name, x := range map[string]struct {
		roles     []calls.Role
		want      core.ConfirmMode
		sometimes bool // the arguments of this call need the answer, and those of others do not
	}{
		"nobody":               {usual(), core.ConfirmNone, false},
		"the person":           {[]calls.Role{asks("alice", "user", "files_read"), free}, core.ConfirmUser, false},
		"the agent":            {[]calls.Role{{Who: "alice", Grants: everything}, asks("@helper", "approval", "files_read")}, core.ConfirmApproval, false},
		"the stricter":         {[]calls.Role{asks("alice", "approval", "files_read"), asks("@helper", "user", "files_read")}, core.ConfirmApproval, false},
		"another tool":         {[]calls.Role{{Who: "alice", Grants: everything}, asks("@helper", "user", "files_write"), {Who: "@helper", Grants: `[{"action":"tool:call","resource":"tool/files_read"}]`}}, core.ConfirmNone, false},
		"a freer role":         {[]calls.Role{asks("alice", "user", "files_read"), {Who: "alice", Grants: `[{"action":"tool:call","resource":"tool/**"}]`}, free}, core.ConfirmNone, false},
		"with some paths":      {[]calls.Role{asks("alice", "user", "files_read"), {Who: "alice", Grants: `[{"action":"tool:call","resource":"tool/**","where":{"path":"docs/**"}}]`}, free}, core.ConfirmUser, true},
		"asked for some paths": {[]calls.Role{{Who: "alice", Grants: everything}, {Who: "@helper", Grants: `[{"action":"tool:call","resource":"tool/files_read","confirm":"approval"},{"action":"tool:call","resource":"tool/files_read","confirm":"user","where":{"path":"docs/**"}}]`}}, core.ConfirmApproval, true},
		// The role in another project does not count for a tool of no project, and it can count for one whose arguments name a thing of a project.
		"another project":    {[]calls.Role{asks("alice", "user", "files_read"), {Who: "alice", Project: shop, Grants: `[{"action":"tool:call","resource":"tool/**"}]`}, free}, core.ConfirmUser, false},
		"thing of a project": {[]calls.Role{asks("alice", "user", "repo_log"), {Who: "alice", Project: shop, Grants: `[{"action":"tool:call","resource":"tool/**"}]`}, free}, core.ConfirmUser, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := setup(t, x.roles...)
			p := w.e.As(t, "alice")
			tool := "files_read"
			if name == "thing of a project" {
				tool = "repo_log"
			}
			page, err := w.ConsoleTools(t.Context(), p, "helper", admin.Listing{Search: tool})
			if err != nil || len(page.Items) != 1 || page.Items[0].Confirm != x.want || page.Items[0].Sometimes != x.sometimes {
				t.Fatalf("%+v %v", page, err)
			}
			run := admin.ToolRun{Agent: "helper", Tool: tool}
			out, err := w.RunTool(t.Context(), p, run)
			if err != nil {
				t.Fatal(err)
			}
			if x.want == core.ConfirmNone {
				if out.Problem != nil {
					t.Error(out.Problem)
				}
				return
			}
			if w.ran.Load() != 0 || out.Problem == nil || out.Problem.Kind != core.NeedsDecision || !strings.HasPrefix(out.Problem.Decision, "https://gatehouse.example.com/confirm/") {
				t.Fatalf("it ran %d times: %+v", w.ran.Load(), out.Problem)
			}
			w.e.Approve(true)
			if out, err = w.RunTool(t.Context(), p, run); err != nil || out.Problem != nil || w.ran.Load() != 1 {
				t.Errorf("after a yes: %+v %v", out, err)
			}
		})
	}
}

// The engine gets the key of the page, with which it runs a changing call once, however often somebody clicks.
func TestKeyOfThePage(t *testing.T) {
	w := setup(t, calls.Role{Who: "alice", Grants: everything}, calls.Role{Who: "@helper", Grants: everything})
	for _, key := range []string{"page-1", "page-1", "page-2"} {
		if out, err := w.RunTool(t.Context(), w.e.As(t, "alice"), admin.ToolRun{Agent: "helper", Tool: "files_write", Key: key}); err != nil || out.Problem != nil {
			t.Fatalf("%+v %v", out, err)
		}
	}
	if got := strings.Join(w.keys, " "); got != "page-1 page-1 page-2" {
		t.Errorf("the engine got %q", got)
	}
}

// Whoever may read the audit log gets a link to the call, and nobody else hears of it.
func TestEventOfACall(t *testing.T) {
	read := `{"action":"audit:read","resource":"audit"}`
	w := setup(
		t,
		calls.Role{Who: "alice", Grants: everything},
		calls.Role{Who: "bob", Grants: `[` + member + `,{"action":"tool:call","resource":"tool/**"}]`},
		calls.Role{Who: "carol", Grants: `[` + member + `,{"action":"tool:call","resource":"tool/**"}]`},
		calls.Role{Who: "carol", Project: shop, Grants: `[` + read + `]`},
		calls.Role{Who: "@helper", Grants: everything},
	)
	for _, x := range []struct {
		who, tool string
		sees      bool
	}{
		{"alice", "files_read", true},
		{"alice", "files_write", true}, // which has an event for its start, too
		{"alice", "nothing", true},     // a refusal has one as well
		{"bob", "files_read", false},
		{"carol", "files_read", false},
		{"carol", "shop_order", true}, // the only project whose log she may read
	} {
		out, err := w.RunTool(t.Context(), w.e.As(t, x.who), admin.ToolRun{Agent: "helper", Tool: x.tool})
		if err != nil {
			t.Fatal(err)
		}
		if (out.Event != nil) != x.sees {
			t.Errorf("%s and %s: event %v", x.who, x.tool, out.Event)
			continue
		}
		if !x.sees {
			continue
		}
		e, err := (&audit.Reader{DB: w.db.Pool}).Get(t.Context(), *out.Event)
		if err != nil {
			t.Fatal(err)
		}
		if e.RequestID != out.Request || e.Tool != x.tool || e.Status == audit.Started || e.User != w.e.As(t, x.who).UserID || e.Agent != w.agent("helper") ||
			!strings.Contains(string(e.Detail), `"console"`) {
			t.Errorf("%s: %+v %s", x.tool, e, e.Detail)
		}
	}
}

func TestPages(t *testing.T) {
	w := setup(t, calls.Role{Who: "alice", Grants: everything}, calls.Role{Who: "@helper", Grants: everything})
	p := w.e.As(t, "alice")
	var got []string
	for l := (admin.Listing{Limit: 3}); ; {
		page, err := w.ConsoleTools(t.Context(), p, "helper", l)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, names(page))
		if l.After = page.Next; l.After == "" {
			break
		}
	}
	if strings.Join(got, ", ") != "files_read files_write repo_log, shop_order whoami" {
		t.Error(got)
	}
	page, err := w.ConsoleTools(t.Context(), p, "helper", admin.Listing{Search: " TOOL Shop"})
	if err != nil || names(page) != "shop_order" || page.Items[0].Project == nil || page.Items[0].Project.Name != "Shop" || page.Items[0].ReadOnly != true {
		t.Errorf("%+v %v", page, err)
	}
}
