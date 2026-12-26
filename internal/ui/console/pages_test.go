package console_test

import (
	"encoding/json"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func TestList(t *testing.T) {
	a := company(t)
	v := a.visitor(t)
	v.get(ui.ConsolePath).has(200, "Tool console", "files_read", "Can delete or overwrite", "You are asked before it runs", "Somebody else has to approve it first", "Project Web shop",
		"Nightly report (no tools for you)")
	v.get(ui.TryPath("orders", "")).has(200, "shop_order").hasNot("files_read")
	v.get(ui.TryPath("nightly", "")).has(200, "This agent has no tool for you")
	v.get(ui.TryPath("helper", "")+"&q=files").has(200, "files_read").hasNot("whoami")
	v.get(ui.TryPath("", "shop_order")).has(200, "shop_order").hasNot("whoami") // a link that knows only the tool
	a.add("orders", "shop_refund", "Pay back", "Pays an order back.", `{"type":"object"}`, changes)
	if got := v.get(ui.TryPath("", "shop_refund")).has(200, "shop_refund").hasNot("shop_order", "cannot use"); !strings.Contains(got.body, `<option value="orders" selected>`) {
		t.Error("the first agent does not have the tool, and the page does not go to the one that has it")
	}
	v.get(ui.TryPath("", "desk_new")).has(404, "No agent can use the tool for you", "desk_new", "My roles", "All roles", "files_read")
	v.get(ui.TryPath("", "shop")).has(404, "No agent can use the tool for you") // a part of a name is no name
	v.get(ui.TryPath("orders", "whoami")).has(404, "This agent cannot use the tool for you", "shop_order")
	v.get(ui.TryPath("stranger", "")).has(404).hasNot("files_read")
	v.get(ui.TryPath("stranger", "whoami")).has(404).hasNot("files_read")
	a.agents = append([]admin.MyAgent{a.agents[2]}, a.agents[:2]...)
	v.get(ui.ConsolePath).has(200, "files_read") // it begins with an agent that has tools
	a.may = []string{string(core.AccountManage)}
	v.get(ui.TryPath("", "desk_new")).has(404, "My roles").hasNot("All roles")
	a.agents = nil
	v.get(ui.ConsolePath).has(200, "There is no agent yet")
	v.get(ui.TryPath("", "desk_new")).has(200, "There is no agent yet")
}

// A role can depend on the arguments. Then the page does not promise what it cannot know.
func TestWhoIsAsked(t *testing.T) {
	a := company(t)
	const told = "Reads a file.\nUse it for texts."
	for _, x := range []struct {
		name      string
		mode      core.ConfirmMode
		sometimes bool
	}{{"a_user", core.ConfirmUser, false}, {"b_user", core.ConfirmUser, true}, {"c_other", core.ConfirmApproval, false}, {"d_other", core.ConfirmApproval, true}} {
		a.add("asking", x.name, "Title", told, `{"type":"object"}`, func(t *admin.ConsoleTool) { t.Confirm, t.Sometimes = x.mode, x.sometimes })
	}
	a.agents = append(a.agents, admin.MyAgent{Ref: admin.Ref{ID: id(99), Slug: "asking", Name: "Asking"}, Tools: 4})
	v := a.visitor(t)
	for name, want := range map[string]string{
		"a_user": "You are asked before it runs", "b_user": "You may be asked before it runs; it depends on the arguments", "c_other": "Somebody else has to approve it first",
		"d_other": "Somebody else may have to approve it first; it depends on the arguments",
	} {
		v.get(ui.TryPath("asking", name)).has(200, want, "Reads a file. Use it for texts.").hasNot(`\u000a`)
		v.get(ui.TryPath("asking", "")+"&q="+name).has(200, want, "Reads a file. Use it for texts.").hasNot(`\u000a`)
	}
}

func TestRunFromTheForm(t *testing.T) {
	a := company(t)
	v := a.visitor(t)
	path := ui.TryPath("helper", "shop_order")
	page := v.get(path).has(200, "Place an order", "customer", "Optional arguments: 5", "This tool adds or changes something")
	key := page.value("key")
	if key == "" || key == v.get(path).value("key") {
		t.Error("two pages have the same key, or none")
	}
	sent := []string{
		"do", "run", "key", key, "arg.customer", "17", "arg.positions", `[{"article":"A-1","count":2}]`, "arg.speed", `"express"`, "arg.note", "Two\r\nlines", "arg.tags", "a", "arg.tags", "",
		"arg.extras", `"insurance"`, "arg.gross", "false", "arg.until", "",
	}
	after := v.post(path, sent...).has(200, "The tool has answered", "Write it down.", "It took 41 ms.", "Its event in the audit log", "Why it is allowed", "Role file-reader, through group engineering", "Can forbid tool/**",
		"Run it again")
	run := a.last(t)
	if run.Agent != "helper" || run.Tool != "shop_order" || run.Key != key ||
		string(run.Args) != `{"customer":17,"positions":[{"article":"A-1","count":2}],"speed":"express","note":"Two\nlines","tags":["a"],"extras":["insurance"],"gross":false}` {
		t.Errorf("%s %+v", run.Args, run)
	}
	if after.value("arg.customer") != "17" || after.value("arg.note") != "Two\nlines" || after.value("key") == key {
		t.Error("the form after the run has lost something, or it would be the same call again")
	}
	v.post(path, sent...) // a second click on the page before
	if a.last(t).Key != key {
		t.Error("a second click is another call")
	}

	// What cannot be sent does not run, and stays in the form.
	n := a.count()
	wrong := v.post(path, "do", "run", "arg.customer", "many", "arg.positions", "none").has(400, "This is not a number", "This is not JSON")
	if a.count() != n || wrong.value("arg.customer") != "many" || wrong.value("arg.positions") != "none" {
		t.Error("it ran, or the form is empty")
	}
	v.post(path, "arg.customer", "1").has(400, "does not say what to do")
	v.send("POST", path, map[string][]string{"do": {"run"}}).has(403) // without the token of our forms
	if a.count() != n {
		t.Error("it ran")
	}
	v.post(ui.TryPath("orders", "whoami"), "do", "run").has(404)
	if a.count() != n {
		t.Error("it ran")
	}
}

func TestJSONAndBack(t *testing.T) {
	a := company(t)
	v := a.visitor(t)
	form, whole := ui.TryPath("helper", "files_read"), ui.TryPath("helper", "files_read")+"&view=json"
	got := v.post(whole, "do", "json", "arg.workspace", "team", "arg.path", "a\u202eb", "arg.offset", "7").has(200, "Arguments as JSON").value("args")
	if got != "{\n  \"workspace\": \"team\",\n  \"path\": \"a\\u202eb\",\n  \"offset\": 7\n}" {
		t.Errorf("as JSON: %s", got)
	}
	back := v.post(form, "do", "form", "args", got).has(200, "Run the tool")
	if back.value("arg.path") != "a\u202eb" || back.value("arg.offset") != "7" {
		t.Error("back in the form something is different")
	}
	v.post(whole, "do", "run", "args", ` {"workspace": "team", "path": "x"} `).has(200, "The tool has answered", "Arguments as JSON")
	if string(a.last(t).Args) != `{"workspace": "team", "path": "x"}` {
		t.Errorf("%s", a.last(t).Args)
	}
	n := a.count()
	for _, bad := range []string{"[]", "{", `{"a":1,"a":2}`, "workspace: team"} {
		if x := v.post(whole, "do", "run", "args", bad).has(400, "This is not a JSON object"); x.value("args") != bad {
			t.Errorf("%s is gone", bad)
		}
	}
	if a.count() != n {
		t.Error("it ran")
	}
	// Nothing is lost on the way to the form.
	if x := v.post(form, "do", "form", "args", `{"workspace":"team","extra":1}`).has(400, `The form has no field for "extra"`); x.value("args") == "" {
		t.Error("the JSON is gone")
	}
	if v.get(whole).has(200, "Arguments as JSON").value("args") != "{}" {
		t.Error("an empty page has no object to begin with")
	}
}

// A tool with more arguments than a form has fields is run with the JSON alone.
func TestManyArguments(t *testing.T) {
	a := company(t)
	a.add("helper", "wide", "", "", manyArguments(300))
	v := a.visitor(t)
	path := ui.TryPath("helper", "wide")
	v.get(path).has(200, "Arguments as JSON", "too many arguments for a form").hasNot("Use the form")
	v.post(path, "do", "run", "args", `{"argument_299":"x"}`).has(200, "The tool has answered", "Arguments as JSON")
	if string(a.last(t).Args) != `{"argument_299":"x"}` {
		t.Errorf("%s", a.last(t).Args)
	}
	v.post(path, "do", "form", "args", "{}").has(200, "Arguments as JSON")
}

func TestVerdicts(t *testing.T) {
	a := company(t)
	v := a.visitor(t)
	path := ui.TryPath("helper", "files_read")
	run := func() answer { return v.post(path, "do", "run", "arg.workspace", "team", "arg.path", "docs/plan.md") }

	a.answer = refused(core.NotFound, "not found, or not allowed with these arguments", "The agent may not do this.")
	run().has(200, "The tool was not run", "Not found, or not allowed with these arguments.", "Why it is not allowed", "The agent may not do this.", "Only administrators see those of an agent",
		"Number in the audit log: "+id(502).String()).hasNot("Its event")

	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(503), Problem: &admin.ToolProblem{
			Kind: core.NeedsDecision, Message: "a person has to confirm this call first, then make the same call again", Decision: "https://gatehouse.example.com/confirm/" + id(9).String(),
		}, Answer: allowed("files_read")}, nil
	}
	if x := run().has(200, "The tool was not run yet", "Look at the call and decide", "then come back and run it again"); !strings.Contains(x.body, `href="https://gatehouse.example.com/confirm/`+id(9).String()+`" target="_blank"`) {
		t.Error("no link to the decision")
	}

	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(503), Problem: &admin.ToolProblem{Kind: core.NeedsDecision, Decision: "javascript:alert(1)"}}, nil
	}
	if x := run().has(200); strings.Contains(x.body, "javascript:") {
		t.Error("the link to the decision can be a script")
	}

	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(504), Text: "The disk is full.", Problem: &admin.ToolProblem{Kind: core.Upstream, Message: "the tool ran and says that it failed"}, TookMS: 2345}, nil
	}
	run().has(200, "It did not work", "The disk is full.", "It took 2.3 seconds.").hasNot("Why it is")

	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(505), Problem: &admin.ToolProblem{
			Kind: core.Invalid, Field: "path", Message: `the arguments do not match the input schema of this tool: "path" is too long`,
		}}, nil
	}
	if x := run().has(400, `path: The tool was not run: "path" is too long.`); x.value("arg.path") != "docs/plan.md" || !strings.Contains(x.body, `aria-invalid="true"`) {
		t.Error("the mistake is not at its field")
	}

	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return nil, core.Errorf(core.Forbidden, "an account is there for a person who has signed in")
	}
	run().has(403, "An account is there for a person")

	// What a tool says can come from strangers. It is shown as text, and what hides in it shows itself.
	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(506), Text: "a\tb\r\n<script>alert(1)</script>\u202e\u200b", Structured: json.RawMessage(`{"x":"\u202e</pre>"}`)}, nil
	}
	x := run().has(200, "a b <script>alert(1)</script>\\u202e\\u200b", `"x": "\u202e</pre>"`)
	if strings.Contains(x.body, "<script>alert") || strings.Contains(x.body, "\u202e") {
		t.Error("the text is part of the page")
	}
	a.answer = func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{Request: id(507), Text: strings.Repeat("ä", 200<<10), Structured: json.RawMessage(`"` + strings.Repeat("b", 300<<10) + `"`)}, nil
	}
	if x := run().has(200, "This is only the beginning of", "too many for a page"); len(x.body) > 500<<10 {
		t.Errorf("a page of %d bytes", len(x.body))
	}
}
