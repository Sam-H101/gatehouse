package invoke

import (
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

const remembered = `[{"action":"tool:call","resource":"tool/*","confirm":"user","remember_days":30}]`

// order keeps the steps of the parts that decide about a call.
func order(b *bench) (out []string) {
	for _, s := range b.all() {
		if slices.Contains([]string{"take", "standing", "open", "run"}, s) || strings.HasPrefix(s, "audit") {
			out = append(out, s)
		}
	}
	return out
}

// A person who has let the agent go on is not asked, and the audit log says so in a field of its own. Whatever is in doubt does not run.
func TestStandingPermission(t *testing.T) {
	for _, c := range []struct {
		name     string
		grants   string
		set      func(*fakeDecisions)
		kind     core.Kind
		reason   reason
		steps    []string
		approval bool // the audit log names a decision about this call
		standing bool // the audit log names a standing permission
	}{
		{"allowed for a while", remembered, func(d *fakeDecisions) { d.standing = true }, "", "allowed", []string{"take", "standing", "audit started", "run", "audit ok"}, false, true},
		{"a decision about this call comes first", remembered, func(d *fakeDecisions) { d.approved, d.standing = true, true }, "", "allowed", []string{"take", "audit started", "run", "audit ok"}, true, false},
		{"none", remembered, func(*fakeDecisions) {}, core.NeedsDecision, needsConfirm, []string{"take", "standing", "open", "audit refused"}, true, false},
		{"nobody can say", remembered, func(d *fakeDecisions) { d.standingErr = down() }, core.Unavailable, noDecision, []string{"take", "standing", "audit refused"}, false, false},
		{"nobody can say, and yes", remembered, func(d *fakeDecisions) { d.standing, d.standingErr = true, down() }, core.Unavailable, noDecision, []string{"take", "standing", "audit refused"}, false, false},
		{"the role asks each time", `[{"action":"tool:call","resource":"tool/*","confirm":"user"}]`, func(d *fakeDecisions) { d.standing = true }, core.NeedsDecision, needsConfirm, []string{"take", "open", "audit refused"}, true, false},
		{"the role wants an approval", `[{"action":"tool:call","resource":"tool/*","confirm":"approval"}]`, func(d *fakeDecisions) { d.standing = true }, core.NeedsDecision, needsApproval, []string{"take", "open", "audit refused"}, true, false},
	} {
		b := newBench(t, c.grants, &catalog.Tool{Name: "probe", Project: project, Binding: "v1", Mutates: true})
		c.set(b.decisions)
		_, err := b.call("probe", `{"n":1}`)
		if (err == nil) != (c.kind == "") || err != nil && err.Kind != c.kind {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := order(b); !slices.Equal(got, c.steps) {
			t.Errorf("%s: %v", c.name, got)
		}
		for i, e := range b.audit.all() {
			d := detailOf(t, e)
			if last := i == len(b.audit.all())-1; last && e.Reason != string(c.reason) {
				t.Errorf("%s: the reason is %s", c.name, e.Reason)
			}
			if (d.Approval == record.String()) != c.approval || (d.Standing == permission.String()) != c.standing || d.Approval != "" && d.Standing != "" {
				t.Errorf("%s: %s has %s", c.name, e.Status, e.Detail)
			}
		}
		for _, r := range b.decisions.asked {
			if r.Mode != b.decisions.asked[0].Mode || r.Tool != "probe" || r.Project != project || r.Version != "v1" || string(r.Args) != `{"n":1}` {
				t.Errorf("%s: asked for %+v", c.name, r)
			}
		}
	}
}

// The store hears how long the roles let a person go without being asked: the smaller number of the person and the agent.
func TestStandingPermissionOfBothSides(t *testing.T) {
	const probe = `{"action":"tool:call","resource":"tool/probe"`
	for _, c := range []struct {
		person, agent string
		days          []int // nil: the store is not asked
		mode          core.ConfirmMode
	}{
		{`[` + probe + `,"confirm":"user","remember_days":30}]`, `[` + probe + `}]`, []int{30}, core.ConfirmUser},
		{`[` + probe + `}]`, `[` + probe + `,"confirm":"user","remember_days":7}]`, []int{7}, core.ConfirmUser},
		{`[` + probe + `,"confirm":"user","remember_days":30}]`, `[` + probe + `,"confirm":"user","remember_days":7}]`, []int{7}, core.ConfirmUser},
		{`[` + probe + `,"confirm":"user","remember_days":30}]`, `[` + probe + `,"confirm":"user"}]`, nil, core.ConfirmUser},
		{`[` + probe + `,"confirm":"user"}]`, `[` + probe + `,"confirm":"user","remember_days":7}]`, nil, core.ConfirmUser},
		{`[` + probe + `,"confirm":"user","remember_days":30}]`, `[` + probe + `,"confirm":"approval"}]`, nil, core.ConfirmApproval},
		{`[` + probe + `}]`, `[` + probe + `}]`, nil, core.ConfirmNone},
		// Of several grants of one side the mildest counts, as always.
		{`[` + probe + `,"confirm":"user"},` + probe + `,"confirm":"user","remember_days":14}]`, `[` + probe + `}]`, []int{14}, core.ConfirmUser},
	} {
		b := newBenchOf(t, c.person, c.agent, &catalog.Tool{Name: "probe", Project: project})
		b.decisions.standing = true
		_, err := b.call("probe", `{}`)
		if runs := c.days != nil || c.mode == core.ConfirmNone; (err == nil) != runs || b.has("run") != runs {
			t.Errorf("%s with %s: %v", c.person, c.agent, err)
		}
		if !slices.Equal(b.decisions.days, c.days) || c.mode != core.ConfirmNone && b.decisions.asked[0].Mode != c.mode {
			t.Errorf("%s with %s: asked for %v days, %+v", c.person, c.agent, b.decisions.days, b.decisions.asked)
		}
	}
}

// tool_invoke cannot be used to be asked less often: the stricter of the two grants counts.
func TestStandingPermissionThroughInvokeTool(t *testing.T) {
	for _, c := range []struct {
		invoke, tool string
		days         []int
	}{
		{``, `,"confirm":"user","remember_days":30`, []int{30}},
		{`,"confirm":"user","remember_days":30`, ``, []int{30}},
		{`,"confirm":"user","remember_days":3`, `,"confirm":"user","remember_days":30`, []int{3}},
		{`,"confirm":"user","remember_days":30`, `,"confirm":"user","remember_days":3`, []int{3}},
		{`,"confirm":"user"`, `,"confirm":"user","remember_days":30`, nil},
		{`,"confirm":"user","remember_days":30`, `,"confirm":"user"`, nil},
		{`,"confirm":"approval"`, `,"confirm":"user","remember_days":30`, nil},
	} {
		b := discovering(t, `[{"action":"tool:call","resource":"tool/crm_order"`+c.tool+`},{"action":"tool:call","resource":"tool/tool_invoke"`+c.invoke+`}]`)
		b.decisions.standing = true
		_, err := b.call("tool_invoke", `{"tool":"crm_order","arguments":{"id":1}}`)
		if (err == nil) != (c.days != nil) || !slices.Equal(b.decisions.days, c.days) {
			t.Errorf("%+v: %v days, %v", c, b.decisions.days, err)
		}
		// Whichever way a tool is called, it is this tool that was allowed.
		if r := b.decisions.asked[len(b.decisions.asked)-1]; r.Tool != "crm_order" || string(r.Args) != `{"id":1,"note":"none"}` {
			t.Errorf("%+v: asked for %+v", c, r)
		}
		if e, d := b.last(); e.Tool != "crm_order" || d.Through != "tool_invoke" || (d.Standing != "") != (c.days != nil) {
			t.Errorf("%+v: %s", c, e.Detail)
		}
	}
}

// A person has allowed the agent something, and not the programs that it stores.
func TestProgramsHaveNoStandingPermission(t *testing.T) {
	n := newNest(t, `[{"action":"tool:call","resource":"tool/script"},{"action":"tool:call","resource":"tool/relay"},
		{"action":"tool:call","resource":"tool/api_crm_get","confirm":"user","remember_days":30}]`, &catalog.Capabilities{Tools: []string{"api_crm_get", "relay"}})
	n.decisions.standing = true
	for tool, args := range map[string]string{"api_crm_get": `{}`, "relay": `{"name":"api_crm_get","arguments":{}}`} {
		if err := n.inside(tool, args); !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), "call api_crm_get itself") {
			t.Errorf("%s: %v", tool, err)
		}
	}
	if n.has("standing") || n.has("take") || n.has("open") || n.has("run") {
		t.Errorf("the permission was asked for or used: %v", n.all())
	}
	for _, e := range n.audit.all() {
		if e.Tool == "api_crm_get" && e.Status != audit.Refused {
			t.Errorf("%s: %s", e.Status, e.Detail)
		}
	}
	if _, err := n.call("api_crm_get", `{}`); err != nil || !n.has("standing") {
		t.Errorf("from outside: %v", err)
	}
}

// A program whose own call needs a permission has one, and that opens nothing for what it calls.
func TestStandingPermissionForAProgram(t *testing.T) {
	n := newNest(t, `[{"action":"tool:call","resource":"tool/*","confirm":"user","remember_days":30}]`, &catalog.Capabilities{Tools: []string{"api_crm_get"}})
	n.decisions.standing = true
	if err := n.inside("api_crm_get", `{}`); !core.Is(err, core.Forbidden) {
		t.Errorf("inside: %v", err)
	}
	if len(n.decisions.days) != 1 || n.decisions.asked[len(n.decisions.asked)-1].Tool != "script" {
		t.Errorf("asked for %+v", n.decisions.asked)
	}
}
