package invoke

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// nest is a bench with a stored tool "script" whose code is the function in run.
type nest struct {
	*bench
	run    func(ctx context.Context, c *catalog.Call) // what the script does
	script *catalog.Tool
}

func newNest(t *testing.T, grants string, declares *catalog.Capabilities) *nest {
	n := &nest{}
	inner := func(name string, family catalog.Family) *catalog.Tool {
		return &catalog.Tool{Name: name, Family: family, Project: project}
	}
	n.script = &catalog.Tool{
		Name: "script", Family: catalog.Stored, Project: project, Declares: declares,
		Run: func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
			n.run(ctx, c)
			return &catalog.Result{}, nil
		},
	}
	// relay is a built-in tool that calls another one.
	relay := &catalog.Tool{Name: "relay", Family: catalog.System, Project: project}
	relay.Run = func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
		args, _ := json.Marshal(c.Args["arguments"])
		return n.engine.Call(ctx, Request{Principal: c.Principal, Tool: c.Args["name"].(string), Args: args, Via: "mcp", Within: c})
	}
	n.bench = newBench(t, grants, n.script, relay, inner("files_read", catalog.Files), inner("repo_search", catalog.Repo), inner("api_crm_get", catalog.API),
		inner("undeclared", catalog.API), &catalog.Tool{Name: "other_script", Family: catalog.Stored, Project: project, Declares: &catalog.Capabilities{Tools: []string{"api_crm_get", "undeclared"}}})
	n.script = n.snapshots.snap.Catalog.Get("script") // the catalogue has a copy
	return n
}

// inside runs one call from the script.
func (n *nest) inside(tool, args string) (err error) {
	n.t.Helper()
	n.run = func(ctx context.Context, c *catalog.Call) {
		_, err = n.engine.Call(ctx, Request{Principal: c.Principal, Tool: tool, Args: json.RawMessage(args), Via: "script", Within: c})
	}
	if _, outer := n.call("script", `{}`); outer != nil {
		n.t.Fatal(outer)
	}
	return err
}

func TestManifestLimitsStoredCode(t *testing.T) {
	n := newNest(t, allTools, &catalog.Capabilities{
		Tools: []string{"files_read", "repo_search", "api_crm_get", "other_script", "relay", "missing"}, Workspaces: []string{"drafts", "notes"}, Repos: []string{"web"},
	})
	for _, c := range []struct {
		tool, args string
		kind       core.Kind
	}{
		{"api_crm_get", `{"workspace":"any"}`, ""},
		{"files_read", `{"workspace":"drafts"}`, ""},
		{"files_read", `{"workspace":"drafts","to_workspace":"notes"}`, ""},
		{"files_read", `{"workspace":["drafts","notes"]}`, ""},
		{"repo_search", `{"repo":"web"}`, ""},
		{"files_read", `{"workspace":"secret"}`, core.Forbidden},
		{"files_read", `{"workspace":"drafts","to_workspace":"secret"}`, core.Forbidden},
		{"files_read", `{"workspace":["drafts","secret"]}`, core.Forbidden},
		{"files_read", `{"workspace":[]}`, core.Forbidden},
		{"files_read", `{"workspace":{"a":"drafts"}}`, core.Forbidden},
		{"files_read", `{}`, core.Forbidden}, // nobody can say what it is about
		{"files_read", `{"repo":"web"}`, core.Forbidden},
		{"repo_search", `{"repo":"other"}`, core.Forbidden},
		{"repo_search", `{}`, core.Forbidden},
		{"undeclared", `{}`, core.Forbidden},
		{"nothing", `{}`, core.Forbidden},
		{"missing", `{}`, core.NotFound},       // declared, but gone
		{"other_script", `{}`, core.Forbidden}, // a manifest cannot name stored code
		// A detour through another tool changes nothing.
		{"relay", `{"name":"api_crm_get","arguments":{}}`, ""},
		{"relay", `{"name":"undeclared","arguments":{}}`, core.Forbidden},
		{"relay", `{"name":"files_read","arguments":{"workspace":"secret"}}`, core.Forbidden},
	} {
		if err := n.inside(c.tool, c.args); (err == nil) != (c.kind == "") || err != nil && !core.Is(err, c.kind) {
			t.Errorf("%s %s: %v, want %q", c.tool, c.args, err, c.kind)
		}
	}
	// The same words whether or not a tool exists.
	same(t, map[string]*core.Error{"exists": core.Public(n.inside("undeclared", `{}`)), "does not": core.Public(n.inside("nothing", `{}`))})
	// Calls from outside have no manifest.
	if _, err := n.call("undeclared", `{}`); err != nil {
		t.Error(err)
	}
}

func TestStoredCodeWithoutManifest(t *testing.T) {
	n := newNest(t, allTools, nil)
	if err := n.inside("api_crm_get", `{}`); !core.Is(err, core.Forbidden) {
		t.Errorf("got %v", err)
	}
}

// The policy still decides: what a manifest names is no permission.
func TestManifestIsNoGrant(t *testing.T) {
	n := newNest(t, `[{"action":"tool:call","resource":"tool/script"}]`, &catalog.Capabilities{Tools: []string{"api_crm_get"}})
	if err := n.inside("api_crm_get", `{}`); !core.Is(err, core.NotFound) {
		t.Errorf("got %v", err)
	}
}

// A program that waits for a person would run again from its beginning after the decision, and do everything twice.
func TestProgramsCannotAskAPerson(t *testing.T) {
	for _, mode := range []string{"user", "approval"} {
		n := newNest(t, `[{"action":"tool:call","resource":"tool/script"},{"action":"tool:call","resource":"tool/relay"},
			{"action":"tool:call","resource":"tool/api_crm_get","confirm":"`+mode+`"}]`, &catalog.Capabilities{Tools: []string{"api_crm_get", "relay"}})
		n.decisions.approved = true // even a decision that is there already is for a call that the app makes itself
		for tool, args := range map[string]string{"api_crm_get": `{}`, "relay": `{"name":"api_crm_get","arguments":{}}`} {
			if err := n.inside(tool, args); !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), "call api_crm_get itself") {
				t.Errorf("%s, %s: %v", mode, tool, err)
			}
		}
		if len(n.decisions.asked) > 0 || n.has("open") || n.has("run") {
			t.Errorf("%s: a decision was asked for or used: %v", mode, n.all())
		}
		// The same call from outside goes the usual way.
		if _, err := n.call("api_crm_get", `{}`); err != nil || len(n.decisions.asked) != 1 {
			t.Errorf("%s, from outside: %v", mode, err)
		}
	}
}

// A handler that does not say on whose behalf it calls is found through its context.
func TestForgottenWithin(t *testing.T) {
	n := newNest(t, allTools, &catalog.Capabilities{Tools: []string{"api_crm_get"}})
	var declared, not, late, detached error
	var kept context.Context
	var ended *catalog.Call
	n.run = func(ctx context.Context, c *catalog.Call) {
		kept, ended = context.WithoutCancel(ctx), c
		_, declared = n.engine.Call(ctx, Request{Principal: c.Principal, Tool: "api_crm_get"})
		_, not = n.engine.Call(ctx, Request{Principal: c.Principal, Tool: "undeclared"})
	}
	if _, err := n.call("script", `{}`); err != nil {
		t.Fatal(err)
	}
	if declared != nil || !core.Is(not, core.Forbidden) {
		t.Errorf("declared: %v, not declared: %v", declared, not)
	}
	// After the script has ended, neither its context nor its call opens anything.
	_, late = n.engine.Call(kept, Request{Principal: n.caller, Tool: "api_crm_get"})
	_, detached = n.engine.Call(t.Context(), Request{Principal: n.caller, Tool: "api_crm_get", Within: ended})
	_, forged := n.engine.Call(t.Context(), Request{Principal: n.caller, Tool: "undeclared", Within: &catalog.Call{Tool: n.script, Principal: n.caller}})
	for name, err := range map[string]error{"context": late, "call": detached, "forged": forged} {
		if !core.Is(err, core.Forbidden) {
			t.Errorf("%s: %v", name, err)
		}
		if e, _ := n.last(); e.Status != audit.Refused || e.Reason != string(callerEnded) {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestNestedCallKeepsItsCaller(t *testing.T) {
	n := newNest(t, allTools, &catalog.Capabilities{Tools: []string{"api_crm_get", "relay"}})
	stronger := *n.caller
	var err error
	n.run = func(ctx context.Context, c *catalog.Call) {
		_, err = n.engine.Call(ctx, Request{Principal: &stronger, Tool: "api_crm_get", Within: c})
	}
	if _, outer := n.call("script", `{}`); outer != nil {
		t.Fatal(outer)
	}
	if !core.Is(err, core.Internal) {
		t.Errorf("another principal: %v", err)
	}
	// Naming a call further up would shake off the limits in between.
	n.run = func(ctx context.Context, _ *catalog.Call) {
		up := ctx.Value(frameKey{}).(*frame).parent.call
		_, err = n.engine.Call(ctx, Request{Principal: up.Principal, Tool: "undeclared", Within: up})
	}
	if _, outer := n.call("relay", `{"name":"script","arguments":{}}`); outer != nil {
		t.Fatal(outer)
	}
	if !core.Is(err, core.Internal) {
		t.Errorf("a call further up: %v", err)
	}
}

func TestDepth(t *testing.T) {
	b := newBench(t, allTools, &catalog.Tool{Name: "again", Family: catalog.System, Project: project})
	deepest := 0
	again := b.engine.o.Snapshots.(*fakeSnapshots).snap.Catalog.Get("again")
	again.Run = func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
		deepest = max(deepest, c.Depth)
		return b.engine.Call(ctx, Request{Principal: c.Principal, Tool: "again", Within: c})
	}
	if _, err := b.call("again", `{}`); err == nil || err.Kind != core.Forbidden || deepest != maxDepth {
		t.Errorf("%v at depth %d", err, deepest)
	}
	if events := b.audit.all(); len(events) != maxDepth+2 || events[0].Reason != string(tooDeep) {
		t.Errorf("%d events", len(events))
	}
}

func TestLimitsOfNestedCalls(t *testing.T) {
	n := newNest(t, `[{"action":"tool:call","resource":"tool/*","limits":{"per_minute":50,"concurrent":1}}]`, &catalog.Capabilities{Tools: []string{"api_crm_get"}})
	if err := n.inside("api_crm_get", `{}`); err != nil {
		t.Fatal(err)
	}
	var rates, slots []string
	for _, r := range n.limiter.rates {
		rates = append(rates, r.Key)
	}
	for _, s := range n.limiter.slots {
		slots = append(slots, s.Key)
	}
	general := "calls/" + n.caller.Key()
	// The general limits count the outer call only. The grant's rate counts both, and its single slot is held already.
	if len(rates) != 3 || rates[0] != general || slices.Contains(rates[1:], general) || rates[1] != rates[2] {
		t.Errorf("rates %v", rates)
	}
	if len(slots) != 2 || slots[0] != general {
		t.Errorf("slots %v", slots)
	}
	n.limiter.slots = nil
	if _, err := n.call("api_crm_get", `{}`); err != nil || len(n.limiter.slots) != 2 {
		t.Errorf("after that: %v, %v", err, n.limiter.slots)
	}
}

// A call that changes nothing itself can have called a tool that did. What it answers must not make a client repeat it.
func TestChangesOfNestedCalls(t *testing.T) {
	for _, c := range []struct {
		name    string
		changes bool
		set     func(*nest)
		fails   core.Kind // of the script, after the inner call
		want    core.Kind
	}{
		{"unavailable after a read", false, nil, core.Unavailable, core.Unavailable},
		{"unavailable after a change", true, nil, core.Unavailable, core.Upstream},
		{"limited after a read", false, nil, core.Limited, core.Limited},
		{"limited after a change", true, nil, core.Limited, core.Upstream},
		{"no audit after a read", false, func(n *nest) { n.audit.logErr = errDown }, "", core.Unavailable},
		{"no audit after a change", true, func(n *nest) { n.audit.logErr = errDown }, "", core.Timeout},
		{"the change was refused", true, func(n *nest) { n.caller.Scopes = nil }, core.Unavailable, core.Unavailable},
	} {
		n := newNest(t, allTools, &catalog.Capabilities{Tools: []string{"relay", "api_crm_get"}})
		inner := n.snapshots.snap.Catalog.Get("api_crm_get")
		inner.Mutates = c.changes
		inner.Scopes = []string{core.ScopeMCP}
		n.script.Run = func(ctx context.Context, call *catalog.Call) (*catalog.Result, error) {
			_, _ = n.engine.Call(ctx, Request{Principal: call.Principal, Tool: "relay", Args: json.RawMessage(`{"name":"api_crm_get","arguments":{}}`), Within: call})
			if c.fails == "" {
				return &catalog.Result{}, nil
			}
			return nil, &core.Error{Kind: c.fails, Message: "try again", RetryAfter: time.Second}
		}
		if c.set != nil {
			c.set(n)
		}
		_, err := n.call("script", `{}`)
		if err == nil || err.Kind != c.want {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if again := c.want == core.Unavailable || c.want == core.Limited; !again && (err.RetryAfter != 0 || !strings.Contains(err.Message, "look before you repeat it")) {
			t.Errorf("%s: %s, after %v", c.name, err.Message, err.RetryAfter)
		}
	}
}

func TestNestedAudit(t *testing.T) {
	n := newNest(t, allTools, &catalog.Capabilities{Tools: []string{"api_crm_get"}})
	if err := n.inside("api_crm_get", `{"id":4}`); err != nil {
		t.Fatal(err)
	}
	events := n.audit.all() // started script, ok inner, ok script
	if !slices.Equal(statuses(events), []audit.Status{audit.Started, audit.OK, audit.OK}) {
		t.Fatal(statuses(events))
	}
	d := detailOf(t, events[1])
	if d.Within == nil || d.Within.Request != events[0].RequestID.String() || d.Within.Tool != "script" || d.Within.Depth != 1 || d.Via != "script" {
		t.Errorf("%+v", d.Within)
	}
	if events[1].RequestID == events[0].RequestID {
		t.Error("two calls share a request id")
	}
}
