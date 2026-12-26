package console_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

func open(t *testing.T, a *app) *browser.Tab {
	t.Helper()
	tab := browser.Serve(t, a).Tab()
	tab.Open("/")
	tab.Follow("Continue with Example")
	return tab
}

func TestScreens(t *testing.T) {
	for _, x := range []struct{ name, path string }{
		{"tools", ui.ConsolePath},
		{"no-tools", ui.TryPath("nightly", "")},
		{"form", ui.TryPath("helper", "files_read")},
		{"form-long", ui.TryPath("helper", "shop_order")},
		{"form-empty", ui.TryPath("helper", "whoami")},
		{"json", ui.TryPath("helper", "files_delete") + "&view=json"},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, company(t))
			tab.Open(x.path)
			tab.Screens("console-" + x.name)
			tab.Walk()
		})
	}
	for name, path := range map[string]string{"missing": ui.TryPath("orders", "whoami"), "nobody": ui.TryPath("", "desk_new_tool")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, company(t))
			tab.Expect(404)
			tab.Open(path)
			tab.Screens("console-" + name)
		})
	}
}

// The pages that only exist after somebody has run something.
func TestStates(t *testing.T) {
	fill := func(tab *browser.Tab) {
		tab.Fill("workspace", "team")
		tab.Fill("path", "docs/plan.md")
	}
	waiting := func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(503), Event: new(id(603)), TookMS: 12, Answer: allowed("files_read"), Problem: &admin.ToolProblem{
			Kind: core.NeedsDecision, Message: "a person has to confirm this call first, then make the same call again", Decision: browser.Origin + "/confirm/" + id(9).String(),
		}}, nil
	}
	for _, x := range []struct {
		name, tool string
		answer     func(admin.ToolRun) (*admin.ToolOutcome, error)
		do         func(tab *browser.Tab)
	}{
		{"answered", "files_read", nil, func(tab *browser.Tab) {
			fill(tab)
			tab.Follow("Run the tool")
			tab.See("The tool has answered", "Write it down.")
			tab.Click("Why it is allowed")
			tab.Click("The same as data")
		}},
		{"refused", "files_read", refused(core.NotFound, "not found, or not allowed with these arguments", "The agent may not do this."), func(tab *browser.Tab) {
			fill(tab)
			tab.Follow("Run the tool")
			tab.See("The tool was not run", "Not found, or not allowed with these arguments.")
		}},
		{"waiting", "files_delete", waiting, func(tab *browser.Tab) {
			fill(tab)
			tab.Follow("Run the tool")
			tab.See("The tool was not run yet", "Look at the call and decide")
		}},
		{"fault", "shop_order", nil, func(tab *browser.Tab) {
			tab.Fill("customer", "seventeen")
			tab.Fill("positions", "two of them")
			tab.Fill("speed", "express")
			tab.Expect(400)
			tab.Follow("Run the tool")
			tab.See("This is not a number")
		}},
		{"awkward", "files_read", func(admin.ToolRun) (*admin.ToolOutcome, error) {
			return &admin.ToolOutcome{
				Request: id(504), Text: strings.Repeat("Donaudampfschifffahrtsgesellschaft", 12) + "\n" + strings.Repeat("x\t", 300) + "\n\u202e\u200b", Structured: json.RawMessage(`{}`), TookMS: 123456,
			}, nil
		}, func(tab *browser.Tab) {
			fill(tab)
			tab.Follow("Run the tool")
			tab.See("123.5 seconds")
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			a := company(t)
			if x.answer != nil {
				a.answer = x.answer
			}
			tab := open(t, a)
			tab.Open(ui.TryPath("helper", x.tool))
			x.do(tab)
			tab.Screens("console-state-" + x.name)
			tab.Eval(`document.body.tabIndex = -1; document.body.focus()`) // the page has put the focus on what is new
			tab.Walk()
		})
	}
}

// Many tools, and names and texts that nobody has thought of.
func TestExtremes(t *testing.T) {
	t.Run("crowd", func(t *testing.T) {
		t.Parallel()
		a := company(t)
		for i := range 60 {
			a.add("orders", fmt.Sprintf("connector_with_a_long_name_%02d_get_everything_about_it", i), "", strings.Repeat("It does something that takes long to explain. ", 20), readSchema, changes)
		}
		tab := open(t, a)
		tab.Open(ui.TryPath("orders", ""))
		tab.Screens("console-crowd")
	})
	t.Run("many", func(t *testing.T) { // arguments
		t.Parallel()
		a := company(t)
		a.add("helper", "z", "", "", manyArguments(300))
		tab := open(t, a)
		tab.Open(ui.TryPath("helper", "z"))
		tab.Screens("console-many")
	})
	t.Run("awkward", func(t *testing.T) {
		t.Parallel()
		a := company(t)
		long := strings.Repeat("Donaudampfschifffahrtsgesellschaft", 4)
		a.agents[0].Name = long
		a.add("helper", "z", long+"\u202e", long+" \u202e "+strings.Repeat("words ", 200), fmt.Sprintf(`{"type":"object","additionalProperties":true,"required":[%[1]q],"properties":{%[1]q:{"type":"string","maxLength":20,"description":%[1]q},
			"a b\"<c>":{"enum":[%[1]q]},"":{"type":"array","items":{"type":"number"}}}}`, long), destroys, asks(core.ConfirmApproval))
		tab := open(t, a)
		tab.Open(ui.TryPath("helper", "z"))
		tab.Screens("console-awkward")
	})
}

// A person at a keyboard: from the list to the answer, back to a corrected call, and over to JSON.
func TestUse(t *testing.T) {
	t.Parallel()
	a := company(t)
	tab := open(t, a)
	tab.Follow("Tool console")
	tab.Fill("Agent", "Order desk") // the list follows by itself
	tab.Miss("files_read")
	tab.Fill("Agent", "Team helper")
	tab.See("files_read")
	tab.Follow("files_read")
	tab.Fill("workspace", "team")
	tab.Fill("path", "docs/plan.md")
	tab.Press(browser.Enter) // in a field
	tab.See("The tool has answered")
	if got := string(a.last(t).Args); got != `{"workspace":"team","path":"docs/plan.md"}` {
		t.Errorf("sent %s", got)
	}
	tab.Focused("The tool has answered") // so that a screen reader begins there
	if tab.Value("path") != "docs/plan.md" {
		t.Error("the form is empty after a run")
	}
	tab.Follow("Edit as JSON")
	tab.Fill("Arguments as JSON", `{"workspace": "team", "path": "docs/other.md", "offset": 5}`)
	tab.Follow("Use the form")
	if tab.Value("offset") != "5" {
		t.Error("the form does not have what the JSON had")
	}
	tab.Follow("Run the tool")
	if got := string(a.last(t).Args); got != `{"workspace":"team","path":"docs/other.md","offset":5}` {
		t.Errorf("sent %s", got)
	}
	n := a.count()
	tab.Reload() // which must not run it again
	tab.See("Run the tool")
	if a.count() != n {
		t.Error("loading the page again has run the tool again")
	}
}

// The page works without our script as well.
func TestWithoutScripts(t *testing.T) {
	t.Parallel()
	a := company(t)
	tab := open(t, a)
	tab.Scripts(false)
	tab.Open(ui.TryPath("helper", "files_read"))
	tab.Fill("workspace", "team")
	tab.Fill("path", "docs/plan.md")
	tab.Follow("Edit as JSON")
	if got := tab.Value("Arguments as JSON"); !strings.Contains(got, `"docs/plan.md"`) {
		t.Errorf("as JSON: %s", got)
	}
	tab.Follow("Run the tool")
	tab.See("The tool has answered")
	var got map[string]string
	if err := json.Unmarshal(a.last(t).Args, &got); err != nil || got["path"] != "docs/plan.md" {
		t.Error(got, err)
	}
}

func manyArguments(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `,"argument_%03d":{"$ref":"#/$defs/a"}`, i)
	}
	return `{"type":"object","properties":{` + b.String()[1:] + `},"$defs":{"a":{"type":"string"}}}`
}
