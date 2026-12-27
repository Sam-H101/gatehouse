package invoke

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

const invokeInput = `{"type":"object","additionalProperties":false,"required":["tool"],"properties":{"tool":{"type":"string"},"arguments":{"type":"object"}}}`

// discovering is a bench with the tools of discovery mode and some to find.
func discovering(t *testing.T, grants string, more ...*catalog.Tool) *bench {
	never := func(context.Context, *catalog.Call) (*catalog.Result, error) {
		t.Error("the handler of a discovery tool ran")
		return &catalog.Result{}, nil
	}
	return newBench(t, grants, append(more,
		&catalog.Tool{Name: "tool_invoke", Family: catalog.System, Project: project, Mutates: true, Destructive: true, Scopes: []string{core.ScopeMCP}, InputSchema: json.RawMessage(invokeInput), Run: never},
		&catalog.Tool{Name: "tool_search", Family: catalog.System, Project: project, Run: never}, &catalog.Tool{Name: "tool_describe", Family: catalog.System, Project: project, Run: never},
		&catalog.Tool{
			Name: "crm_order", Family: catalog.API, Project: project, Mutates: true, Scopes: []string{core.ScopeMCP}, Timeout: time.Hour, Lost: "crm_list shows them",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"integer"},"note":{"type":"string","default":"none"}}}`),
		},
		&catalog.Tool{Name: "crm_read", Family: catalog.API, Project: project}, &catalog.Tool{Name: "crm_page", Family: catalog.API, Project: project, Hidden: true},
	)...)
}

// The policy, people, limits, keys and the audit log get to see the tool that is really called, and never tool_invoke.
func TestInvokeToolIsTakenApart(t *testing.T) {
	const both = `[{"action":"tool:call","resource":"tool/crm_*","confirm":"user","limits":{"per_minute":5}},{"action":"tool:call","resource":"tool/tool_*"}]`
	const args = `{"id":9007199254740993}`
	type trace struct {
		steps, statuses []string
		rates           []int
		asked, claimed  string
		event           audit.Event
	}
	watch := func(tool, args string, approved bool) trace {
		b := discovering(t, both)
		b.decisions.approved = approved
		b.snapshots.snap.Catalog.Get("crm_order").Run = func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
			if d, _ := ctx.Deadline(); time.Until(d) < 50*time.Minute {
				t.Errorf("the tool has until %v", d)
			}
			b.add("run %s", c.Raw)
			return &catalog.Result{Text: "ordered"}, nil
		}
		r := b.request(tool, args)
		r.IdempotencyKey = "key-1"
		res, err := b.do(t.Context(), r)
		if approved && (err != nil || res.Text != "ordered") || !approved && (err == nil || err.Kind != core.NeedsDecision) {
			t.Fatalf("%s: %v %v", tool, res, err)
		}
		var out trace
		e, d := b.last()
		if through := map[string]string{"tool_invoke": "tool_invoke"}[tool]; d.Through != through {
			t.Errorf("%s: the audit log has %q as the way", tool, d.Through)
		}
		e.Detail, e.BytesIn = nil, 0
		e.RequestID = record
		out.event = e
		for _, s := range b.all() {
			if s != "validate" && s != "visible" && s != "authorize" {
				out.steps = append(out.steps, s)
			}
		}
		for _, r := range b.limiter.rates {
			out.rates = append(out.rates, r.PerMinute)
		}
		for _, e := range b.audit.all() {
			out.statuses = append(out.statuses, string(e.Status)+" "+e.Tool+" "+string(detailOf(t, e).Args))
		}
		for _, r := range b.decisions.asked {
			out.asked += r.Tool + string(r.Args)
		}
		for _, k := range b.keys.claims {
			out.claimed += k.Tool + k.Key + string(k.Digest[:])
		}
		if n := b.count("gatehouse_tool_calls_total", "family=api", "result="+string(e.Status), "tool=crm_order"); n != 1 {
			t.Errorf("%s: %v calls are counted for the tool", tool, n)
		}
		return out
	}
	for _, approved := range []bool{true, false} {
		direct := watch("crm_order", args, approved)
		through := watch("tool_invoke", `{"tool":"crm_order","arguments":`+args+`}`, approved)
		if !slices.Equal(direct.steps, through.steps) || !slices.Equal(direct.statuses, through.statuses) || direct.asked != through.asked || direct.claimed != through.claimed {
			t.Errorf("approved %v:\n%+v\n%+v", approved, direct, through)
		}
		if a, b := direct.event, through.event; a.Tool != b.Tool || a.Resource != b.Resource || a.Status != b.Status || a.Reason != b.Reason || a.Decision != b.Decision || a.Project != b.Project {
			t.Errorf("approved %v: the audit log has\n%+v\n%+v", approved, a, b)
		}
		if !slices.Equal(direct.rates, []int{600, 5}) || !slices.Equal(direct.rates, through.rates) {
			t.Errorf("limits: %v, %v", direct.rates, through.rates)
		}
	}
}

// Nobody gets further with tool_invoke than without it.
func TestInvokeToolOpensNothing(t *testing.T) {
	b := discovering(t, `[{"action":"tool:call","resource":"tool/crm_read"},{"action":"tool:call","resource":"tool/crm_page"},{"action":"tool:call","resource":"tool/tool_*"}]`,
		&catalog.Tool{Name: "strong", Family: catalog.API, Project: project})
	words := map[string]*core.Error{}
	for _, c := range []struct {
		args   string
		kind   core.Kind
		advice string
		tool   string // in the audit log
	}{
		{`{"tool":"crm_read"}`, "", "", "crm_read"},
		{`{"tool":"crm_read","arguments":{"any":1}}`, "", "", "crm_read"},
		{`{"tool":"strong"}`, core.NotFound, "tool_search", "strong"},
		{`{"tool":"nothing"}`, core.NotFound, "tool_search", "nothing"},
		{`{"tool":"crm_page"}`, core.NotFound, "tool_search", "crm_page"},
		{`{"tool":""}`, core.NotFound, "tool_search", ""},
		{`{"tool":"tool_invoke","arguments":{"tool":"crm_read"}}`, core.Invalid, "", "tool_invoke"},
		{`{"tool":"tool_search"}`, core.Invalid, "", "tool_search"},
		{`{"tool":"tool_describe"}`, core.Invalid, "", "tool_describe"},
		{`{}`, core.Invalid, "", "tool_invoke"},
		{`{"tool":5}`, core.Invalid, "", "tool_invoke"},
		{`{"tool":"crm_read","arguments":"{}"}`, core.Invalid, "", "tool_invoke"},
		{`{"tool":"crm_read","tool":"strong"}`, core.Invalid, "", "tool_invoke"},
		{`{"tool":"crm_read","Tool":"strong"}`, core.Invalid, "", "tool_invoke"},
	} {
		ran := len(b.all())
		_, err := b.call("tool_invoke", c.args)
		if (err == nil) != (c.kind == "") || err != nil && (err.Kind != c.kind || !strings.Contains(err.Advice, c.advice)) {
			t.Errorf("%s: %v", c.args, err)
			continue
		}
		if e, _ := b.last(); e.Tool != c.tool || (e.Status == audit.OK) != (c.kind == "") {
			t.Errorf("%s: the audit log has %s of %q", c.args, e.Status, e.Tool)
		}
		if c.kind != "" && slices.Contains(b.all()[ran:], "run") {
			t.Errorf("%s: it ran", c.args)
		}
		if c.kind == core.NotFound {
			words[c.args] = err
		}
	}
	same(t, words) // whether a tool does not exist, is not allowed, or is for pages only

	// Whoever may use the tools but not tool_invoke does not get around that.
	b = discovering(t, `[{"action":"tool:call","resource":"tool/crm_*"}]`)
	if _, err := b.call("tool_invoke", `{"tool":"crm_read"}`); err == nil || err.Kind != core.NotFound || b.has("run") {
		t.Errorf("without the right to use tool_invoke: %v", err)
	}
	r := discovering(t, allTools).request("tool_invoke", `{"tool":"crm_read"}`)
	r.Upload = []byte("x")
	if _, err := b.do(t.Context(), r); err == nil {
		t.Error("an upload beside tool_invoke is nowhere accounted for")
	}
}

func TestInvokeToolSaysWhatIsMissing(t *testing.T) {
	b := discovering(t, allTools)
	b.snapshots.snap.Catalog.Get("crm_order").Scopes = []string{core.ScopeMCP, "api:call"}
	_, err := b.call("tool_invoke", `{"tool":"crm_order","arguments":{"id":1}}`)
	if err == nil || err.Kind != core.MissingScope || !slices.Equal(err.Scopes, []string{core.ScopeMCP, "api:call"}) {
		t.Errorf("a scope: %v", err)
	}
	b = discovering(t, allTools)
	for _, args := range []string{`{}`, `{"id":"x"}`, `{"id":1,"more":2}`} {
		if _, err := b.call("tool_invoke", `{"tool":"crm_order","arguments":`+args+`}`); err == nil || err.Kind != core.Invalid || !strings.Contains(err.Advice, "tool_describe shows which arguments crm_order takes") {
			t.Errorf("%s: %v", args, err)
		}
	}
	if _, err := b.call("crm_order", `{}`); err == nil || err.Advice != "" {
		t.Errorf("an app that calls it directly has the schema already: %v", err)
	}
	b.snapshots.snap.Catalog.Get("crm_order").Run = func(context.Context, *catalog.Call) (*catalog.Result, error) {
		return nil, core.Errorf(core.NotFound, "there is no such order")
	}
	if _, err := b.call("tool_invoke", `{"tool":"crm_order","arguments":{"id":1}}`); err == nil || err.Advice != "crm_list shows them" {
		t.Errorf("the tool's own advice: %v", err)
	}
}

// What the grant for tool_invoke demands counts for every tool that is called with it.
func TestInvokeToolKeepsItsOwnGrant(t *testing.T) {
	for _, c := range []struct{ invoke, tool, want string }{
		{"", "", ""}, {"user", "", "user"}, {"", "user", "user"}, {"approval", "user", "approval"}, {"user", "approval", "approval"},
	} {
		b := discovering(t, `[{"action":"tool:call","resource":"tool/crm_order","confirm":"`+c.tool+`","limits":{"per_minute":5}},
			{"action":"tool:call","resource":"tool/tool_invoke","confirm":"`+c.invoke+`","limits":{"per_minute":7,"concurrent":1}}]`)
		_, err := b.call("tool_invoke", `{"tool":"crm_order","arguments":{"id":1}}`)
		if c.want == "" {
			if err != nil {
				t.Errorf("%+v: %v", c, err)
			}
		} else if len(b.decisions.asked) != 1 || string(b.decisions.asked[0].Mode) != c.want || b.decisions.asked[0].Tool != "crm_order" {
			t.Errorf("%+v: %+v, %v", c, b.decisions.asked, err)
		}
		rates := map[int]int{}
		for _, r := range b.limiter.rates {
			rates[r.PerMinute]++
		}
		if !maps.Equal(rates, map[int]int{600: 1, 5: 1, 7: 1}) {
			t.Errorf("%+v: rates %v", c, rates)
		}
	}
	// One grant for both counts one call.
	b := discovering(t, `[{"action":"tool:call","resource":"tool/*","limits":{"per_minute":5}}]`)
	if _, err := b.call("tool_invoke", `{"tool":"crm_read"}`); err != nil || len(b.limiter.rates) != 2 {
		t.Errorf("%v, %v", b.limiter.rates, err)
	}
	// A condition of the grant for tool_invoke can name the tool.
	b = discovering(t, `[{"action":"tool:call","resource":"tool/crm_*"},{"action":"tool:call","resource":"tool/tool_invoke","where":{"tool":"crm_read"}}]`)
	for tool, ok := range map[string]bool{"crm_read": true, "crm_order": false} {
		if _, err := b.call("tool_invoke", `{"tool":"`+tool+`","arguments":{"id":1}}`); (err == nil) != ok {
			t.Errorf("%s: %v", tool, err)
		}
	}
}

// Stored code names the tools that it uses in its manifest. tool_invoke would hide which ones they are.
func TestProgramsCannotUseInvokeTool(t *testing.T) {
	var b *bench
	var errs []error
	script := &catalog.Tool{Name: "script", Family: catalog.Stored, Project: project, Declares: &catalog.Capabilities{Tools: []string{"tool_invoke", "crm_read"}}}
	plain := &catalog.Tool{Name: "plain", Family: catalog.System, Project: project}
	script.Run = func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
		_, err := b.engine.Call(ctx, Request{Principal: c.Principal, Tool: "tool_invoke", Args: json.RawMessage(`{"tool":"crm_read"}`), Within: c})
		errs = append(errs, err)
		return &catalog.Result{}, nil
	}
	plain.Run = script.Run
	b = discovering(t, allTools, script, plain)
	for _, name := range []string{"script", "plain"} {
		if _, err := b.call(name, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range errs {
		if !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), "by their own names") {
			t.Error(err)
		}
	}
	if len(errs) != 2 || b.has("run") {
		t.Errorf("%d calls: %v", len(errs), b.all())
	}
}

func TestStricterGrantWins(t *testing.T) {
	d := authz.Decision{Allowed: true, Confirm: core.ConfirmApproval, Limits: []authz.AppliedLimit{{Key: "a"}}}
	shared := d.Limits
	(&through{authz.Decision{Confirm: core.ConfirmUser, Limits: []authz.AppliedLimit{{Key: "a"}, {Key: "b"}}}}).tighten(&d)
	if d.Confirm != core.ConfirmApproval || len(d.Limits) != 2 || len(shared) != 1 {
		t.Errorf("%+v", d)
	}
	(*through)(nil).tighten(&d) // a direct call
	if len(d.Limits) != 2 {
		t.Errorf("%+v", d)
	}
}

// The audit log says what a program took, and a caller that found no free place can come back with the same idempotency key.
func TestRunsAreRecorded(t *testing.T) {
	script := &catalog.Tool{Name: "script", Family: catalog.Stored, Project: project, Mutates: true, Declares: &catalog.Capabilities{}}
	b := newBench(t, allTools, script)
	ran := catalog.Ran{Outcome: catalog.NotRun}
	fails := core.Errorf(core.Limited, "all places are taken")
	b.snapshots.snap.Catalog.Get("script").Run = func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
		c.Ran = &ran
		return nil, fails
	}
	r := b.request("script", `{}`)
	r.IdempotencyKey = "key-1"
	for _, kind := range []core.Kind{core.Limited, core.Unavailable} {
		fails.Kind = kind
		if _, err := b.do(t.Context(), r); err == nil || err.Kind != kind || strings.Contains(err.Message, "look before") || !b.has("release key") || b.has("keep") {
			t.Errorf("no place: %v, %v", err, b.all())
		}
	}
	fails, ran = core.Errorf(core.Unavailable, "gone"), catalog.Ran{Outcome: "limit_steps", TookMS: 12, Steps: 99, Calls: 3, OutputBytes: 7}
	if _, err := b.do(t.Context(), r); err == nil || err.Kind != core.Upstream || !b.has("keep") {
		t.Errorf("after a run the key is used up: %v, %v", err, b.all())
	}
	fails = core.Errorf(core.Timeout, "it took too long")
	if _, err := b.call("script", `{}`); err == nil || strings.Contains(err.Message, "look before") {
		t.Errorf("a program that has called nothing: %v", err)
	}
	ran.KVWrites = 1
	if _, err := b.call("script", `{}`); err == nil || !strings.Contains(err.Message, "look before you repeat it") {
		t.Errorf("a program that has stored something: %v", err)
	}
	e, d := b.last()
	if e.Status != audit.Failed || d.Run == nil || *d.Run != ran {
		t.Errorf("%s %s", e.Status, e.Detail)
	}
}
