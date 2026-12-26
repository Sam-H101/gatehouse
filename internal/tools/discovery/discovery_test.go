package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/testutil/calls"
)

const allowed = `{"action":"tool:call","resource":"tool/tool_*"}`

func tool(t testing.TB, name, title, text string, change ...func(*catalog.Tool)) *catalog.Tool {
	t.Helper()
	x := &catalog.Tool{
		Name: name, Title: title, Description: text, Family: catalog.API, Project: core.NoProject, Scopes: []string{"api:call"},
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"id":{"type":"integer"}}}`),
		Run: func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
			return &catalog.Result{Text: c.Tool.Name + " ran with " + string(c.Raw)}, nil
		},
	}
	for _, c := range change {
		c(x)
	}
	s, err := schema.CompileInput(x.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	x.Input = s
	return x
}

func hidden(x *catalog.Tool)  { x.Hidden = true }
func changes(x *catalog.Tool) { x.Mutates = true }

// world has the three tools and some others. The first role is that of alice.
func world(t testing.TB, grants string, others ...*catalog.Tool) *calls.Engine {
	t.Helper()
	e := calls.New(t)
	e.Set(t, with(t, e, others), calls.Role{Who: "alice", Grants: "[" + allowed + grants + "]"}, calls.Role{Who: "@helper", Grants: `[{"action":"tool:call","resource":"tool/*"}]`})
	return e
}

// with adds the three to others.
func with(t testing.TB, e *calls.Engine, others []*catalog.Tool) []*catalog.Tool {
	t.Helper()
	ours, err := Tools(Options{Snapshots: e.Get, MaxOutput: calls.MaxOutput, Now: e.Clock})
	if err != nil {
		t.Fatal(err)
	}
	return append(ours, others...)
}

func may(names ...string) (grants string) {
	for _, n := range names {
		grants += `,{"action":"tool:call","resource":"tool/` + n + `"}`
	}
	return grants
}

func search(t testing.TB, e *calls.Engine, p *core.Principal, query string) (Hits, string) {
	t.Helper()
	r, err := e.Do(t, p, catalog.SearchTool, map[string]any{"query": query, "limit": 50})
	if err != nil {
		t.Fatal(query, err)
	}
	var h Hits
	if err := json.Unmarshal(r.Structured, &h); err != nil {
		t.Fatal(err)
	}
	return h, r.Text
}

func names(h Hits) (out []string) {
	for _, t := range h.Tools {
		out = append(out, t.Name)
	}
	return out
}

func shop(t testing.TB) []*catalog.Tool {
	return []*catalog.Tool{
		tool(t, "api_shop_create_order", "Create an order", "Creates an order for a customer.", changes),
		tool(t, "api_shop_get_order", "Get an order", "Returns one order with its lines."),
		tool(t, "api_shop_list_customers", "List customers", "Returns customers. Each one has the number of its orders."),
		tool(t, "api_payroll_get_salary", "Get a salary", "Returns the salary of an employee, for orders of the payroll."),
		tool(t, "ops_purge_orders", "Purge orders", "Deletes old orders for good.", hidden, changes),
	}
}

// What somebody may not use is not found, not counted and not hinted at.
func TestSearchShowsOnlyListed(t *testing.T) {
	e := world(t, may("api_shop_*", "ops_*"), shop(t)...)
	p := e.As(t, "alice@helper")
	for _, query := range []string{"order", "salary", "payroll", "api_payroll_get_salary", "purge", "employee", "tool search", "invoke"} {
		h, text := search(t, e, p, query)
		for _, secret := range []string{"payroll", "salary", "ops_purge", "Purge", "tool_"} {
			if slices.ContainsFunc(names(h), func(n string) bool { return strings.Contains(n, secret) }) ||
				strings.Contains(strings.ReplaceAll(text, "tool_describe shows the arguments of a tool, and tool_invoke calls it.", ""), secret) {
				t.Errorf("%q finds %q: %s", query, secret, text)
			}
		}
		if h.Usable != 3 {
			t.Errorf("%q: %d tools can be used", query, h.Usable)
		}
	}
	for _, name := range []string{"api_payroll_get_salary", "ops_purge_orders", "nothing", "tool_invoke"} {
		_, err := e.Do(t, p, catalog.DescribeTool, map[string]any{"tools": []string{name}})
		if !core.Is(err, core.NotFound) || err.Error() != "not_found: tool not found: tool_search finds the names of the tools that you can use" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The order of the hits must not tell about other tools either.
	alone := world(t, may("*"), shop(t)[:3]...)
	for _, query := range []string{"orders", "customers", "create order", "get customer orders"} {
		a, _ := search(t, e, p, query)
		b, _ := search(t, alone, alone.As(t, "alice@helper"), query)
		if !slices.Equal(names(a), names(b)) {
			t.Errorf("%q: %v with other tools in the catalogue, %v without", query, names(a), names(b))
		}
	}
	// The same agent finds nothing on its own that only the person may use, and a person alone finds what they may.
	e.Set(t, with(t, e, shop(t)), calls.Role{Who: "alice", Grants: "[" + allowed + may("api_shop_*") + "]"}, calls.Role{Who: "@helper", Grants: "[" + allowed + may("api_shop_get_order") + "]"})
	if h, _ := search(t, e, e.As(t, "alice@helper"), "order"); !slices.Equal(names(h), []string{"api_shop_get_order"}) {
		t.Errorf("through a weak agent: %v", names(h))
	}
}

func TestSearchOrder(t *testing.T) {
	e := world(t, may("*"), append(shop(t), tool(t, "ops_report", "Weekly report", strings.Repeat("Counts what was sold. ", 30)+"Mentions a customer once."),
		tool(t, "ops_uebersicht", "Übersicht", "Zeigt die Lager."))...)
	p := e.As(t, "alice@helper")
	for query, want := range map[string][]string{
		"create order":                      {"api_shop_create_order"},
		"please create an ORDER for me":     {"api_shop_create_order"},
		"get orders":                        {"api_shop_get_order"},
		"customer":                          {"api_shop_list_customers"},
		"list_customers":                    {"api_shop_list_customers"},
		"api_shop_get_order":                {"api_shop_get_order"},
		"weekly":                            {"ops_report"},
		"repo":                              {"ops_report"}, // the beginning of a word
		"übersicht":                         {"ops_uebersicht"},
		"salaries of the employees, please": {"api_payroll_get_salary"},
		"yroll":                             {"api_payroll_get_salary"}, // the middle of one
	} {
		h, text := search(t, e, p, query)
		if len(h.Tools) == 0 || h.Tools[0].Name != want[0] || !strings.Contains(text, "- "+want[0]+": ") {
			t.Errorf("%q: %v", query, names(h))
		}
	}
	for _, query := range []string{"zebra", "%_", "...", "\x00", strings.Repeat("order", 100)} {
		h, text := search(t, e, p, query)
		if h.Found != 0 || !strings.Contains(text, "None of the 6 tools") || !strings.Contains(text, "api_shop (3)") {
			t.Errorf("%.20q: %v %s", query, names(h), text)
		}
	}
	if h, text := search(t, e, p, "create"); !strings.Contains(text, "(changes something)") || !h.Tools[0].Changes {
		t.Errorf("the model does not learn what a tool does: %s", text)
	}
	r, err := e.Do(t, p, catalog.SearchTool, `{"query":"order","limit":2}`)
	if err != nil || !strings.HasPrefix(r.Text, "The best 2 of 4 tools that fit:") {
		t.Errorf("%v %v", r, err)
	}
	e = world(t, "", shop(t)...)
	if _, text := search(t, e, e.As(t, "alice@helper"), "order"); !strings.Contains(text, "There are no tools for you") {
		t.Error(text)
	}
}

func TestDescribe(t *testing.T) {
	large := json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"x":{"type":"string","description":"` + strings.Repeat("long ", 12<<10) + `"}}}`)
	big := func(x *catalog.Tool) { x.InputSchema = large }
	list, many := shop(t), []string{}
	for i := range 6 {
		many = append(many, fmt.Sprintf("big_%d", i))
		list = append(list, tool(t, many[i], "Big", "Takes much.", big))
	}
	list[0].OutputSchema, list[0].Destructive, list[0].OpenWorld = json.RawMessage(`{ "type": "object" }`), true, true
	e := world(t, may("*"), list...)
	p := e.As(t, "alice@helper")
	describe := func(names ...string) (Descriptions, string) {
		t.Helper()
		r, err := e.Do(t, p, catalog.DescribeTool, map[string]any{"tools": names})
		if err != nil {
			t.Fatal(names, err)
		}
		var d Descriptions
		if err := json.Unmarshal(r.Structured, &d); err != nil {
			t.Fatal(err)
		}
		return d, r.Text
	}
	d, text := describe("api_shop_create_order", " API_shop_get_order", "api_shop_get_order", "nothing", "tool_search")
	if len(d.Tools) != 2 || !slices.Equal(d.NotFound, []string{"nothing", "tool_search"}) || d.LeftOut != nil {
		t.Fatalf("%+v", d)
	}
	if d.Tools[0].Annotations != (Annotations{Destructive: true, OpenWorld: true}) || d.Tools[1].Annotations != (Annotations{ReadOnly: true, Idempotent: true}) {
		t.Errorf("%+v", d.Tools)
	}
	for _, want := range []string{"## api_shop_create_order\nCreates an order", "It can delete or overwrite something. Do not repeat", `Arguments: {"type":"object"`, `Result: {"type":"object"}`, "It changes nothing.", "Not found: nothing, tool_search."} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %s", want, text)
		}
	}
	// What has no room is named.
	if d, text = describe(many...); len(d.Tools) != 4 || !slices.Equal(d.LeftOut, many[4:]) || !strings.Contains(text, "No room for: big_4, big_5.") {
		t.Errorf("%d described, left out %v", len(d.Tools), d.LeftOut)
	}
}

// All three together, as an app uses them: the call runs as the tool that it names.
func TestFindAndCall(t *testing.T) {
	e := world(t, may("api_shop_*"), shop(t)...)
	p := e.As(t, "alice@helper")
	h, _ := search(t, e, p, "get order")
	e.Events()
	r, err := e.Do(t, p, catalog.InvokeTool, map[string]any{"tool": h.Tools[0].Name, "arguments": map[string]any{"id": 4}})
	if err != nil || r.Text != `api_shop_get_order ran with {"id":4}` {
		t.Fatal(r, err)
	}
	if ev := e.Events(); len(ev) != 1 || ev[0].Tool != "api_shop_get_order" || ev[0].Status != audit.OK || !strings.Contains(string(ev[0].Detail), `"through":"tool_invoke"`) {
		t.Errorf("%+v", ev)
	}
	if _, err := e.Do(t, p, catalog.InvokeTool, `{"tool":"api_payroll_get_salary"}`); !core.Is(err, core.NotFound) {
		t.Error(err)
	}
	weak := e.As(t, "alice@helper", core.ScopeMCP)
	if h, _ := search(t, e, weak, "order"); len(h.Tools) > 0 {
		t.Error("a token that cannot get more finds what it can never call")
	}
}

func TestToolsFitEveryApp(t *testing.T) {
	list, err := Tools(Options{Snapshots: calls.New(t).Get, MaxOutput: 1})
	if err != nil || len(list) != 3 {
		t.Fatal(list, err)
	}
	for _, x := range list {
		if _, err := schema.CompileInput(x.InputSchema); err != nil {
			t.Errorf("%s: %v", x.Name, err)
		}
		if names := calls.Untyped(t, x.InputSchema); len(names) > 0 {
			t.Errorf("%s: arguments without a type: %v", x.Name, names)
		}
		if n := len(x.Description); n > 500 {
			t.Errorf("%s: the description has %d characters", x.Name, n)
		}
		if x.Hidden || x.Project != core.NoProject || !slices.Equal(x.Scopes, []string{core.ScopeMCP}) {
			t.Errorf("%s: %+v", x.Name, x)
		}
	}
	if x := list[2]; !x.Mutates || !x.Destructive || !x.OpenWorld || x.Idempotent {
		t.Error("tool_invoke has to look like the worst tool behind it")
	}
	if _, err := list[2].Run(t.Context(), &catalog.Call{Raw: json.RawMessage(`{"tool":"x"}`)}); err == nil {
		t.Error("tool_invoke runs by itself")
	}
	if _, err := Tools(Options{}); err == nil {
		t.Error("without a catalogue")
	}
}

func FuzzSearch(f *testing.F) {
	x := newIndex(must(catalog.New(1, shop(f))))
	all := []string{"api_shop_create_order", "api_shop_get_order", "ops_purge_orders"}
	for _, s := range []string{"order", "", "s", "ss ss", "\xff\xfe", "ÜBER", "a_b_c", strings.Repeat("x ", 1000)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, n := range x.search(s, all) {
			if !slices.Contains(all, n) {
				t.Errorf("%q is not among them", n)
			}
		}
		if b := beginning(s); utf8.RuneCountInString(b) > longest+4 {
			t.Errorf("%d characters", utf8.RuneCountInString(b))
		}
	})
}

func must(c *catalog.Catalog, _ []error) *catalog.Catalog { return c }

// A thousand people search in a catalogue of 2,000 tools.
func BenchmarkSearch(b *testing.B) {
	var list []*catalog.Tool
	for i := range 2000 {
		list = append(list, tool(b, fmt.Sprintf("api_%s_op%d", uuid.New().String()[:4], i), fmt.Sprintf("Operation %d", i), strings.Repeat("Returns the orders of a customer with their lines. ", 5)))
	}
	e := world(b, may("*"), slices.DeleteFunc(list, func(t *catalog.Tool) bool { return !catalog.ValidName(t.Name) })...)
	p := e.As(b, "alice@helper")
	for b.Loop() {
		if _, err := e.Do(b, p, catalog.SearchTool, `{"query":"orders of a customer op17"}`); err != nil {
			b.Fatal(err)
		}
		e.Events()
	}
}
