package codestore

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
)

func fields(l []Problem) string {
	var out []string
	for _, p := range l {
		s := p.Field
		if p.Warning {
			s += "?"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

const object = `{"type":"object","properties":{"id":{"type":"string"}},"additionalProperties":false}`

func TestProblems(t *testing.T) {
	declarative := func(args map[string]Value) Spec {
		return Spec{Description: "d", Runtime: Declarative, Input: json.RawMessage(object), Call: &Fixed{Tool: "files_read", Args: args}}
	}
	for name, c := range map[string]struct {
		kind Kind
		spec Spec
		code string
		want string
	}{
		"a good tool":              {Tool, Spec{Description: "d", Input: json.RawMessage(object)}, "x", ""},
		"nothing yet":              {Tool, Spec{}, "", "description code input_schema"},
		"an open schema":           {Tool, Spec{Description: "d", Input: json.RawMessage(`{"type":"object"}`)}, "x", "input_schema"},
		"alternatives at the top":  {Tool, Spec{Description: "d", Input: json.RawMessage(`{"type":"object","additionalProperties":false,"anyOf":[{}]}`)}, "x", "input_schema"},
		"an output that is a list": {Tool, Spec{Description: "d", Input: json.RawMessage(object), Output: json.RawMessage(`{"type":"array"}`)}, "x", "output_schema"},
		"harmless destruction":     {Tool, Spec{Description: "d", Input: json.RawMessage(object), Destructive: true}, "x", "mutates"},
		"limits":                   {Tool, Spec{Description: "d", Input: json.RawMessage(object), Limits: Limits{TimeoutMS: -1, MemoryBytes: 1, MaxOutput: 3 << 20, MaxCalls: 7}}, "x", "limits.timeout_ms limits.memory_bytes limits.max_output"},
		"another runtime":          {Tool, Spec{Description: "d", Input: json.RawMessage(object), Runtime: "python"}, "x", "runtime"},
		"modules":                  {Module, Spec{Description: "d", Loads: []Load{{"ops/x", 1}, {"ops/gone", 1}, {"Ops", 1}, {"ops/y", 0}}}, "x", "loads loads loads loads"},

		"a good call":             {Tool, declarative(map[string]Value{"path": {From: "id"}}), "", ""},
		"a call with code":        {Tool, declarative(map[string]Value{"path": {From: "id"}}), "x", "code"},
		"an argument from nobody": {Tool, declarative(map[string]Value{"path": {From: "name"}, "id": {From: "id"}}), "", "call.args.path"},
		"both and neither":        {Tool, declarative(map[string]Value{"a": {From: "id", Value: json.RawMessage("1")}, "b": {}, "c": {From: "id"}}), "", "call.args.a call.args.b"},
		"an unused argument":      {Tool, declarative(map[string]Value{"path": {Value: json.RawMessage(`"a.txt"`)}}), "", "input_schema?"},
		"a workspace that is not declared": {
			Tool, declarative(map[string]Value{"workspace": {Value: json.RawMessage(`"notes"`)}, "path": {From: "id"}}), "", "capabilities.workspaces",
		},

		"a good prompt":   {Prompt, Spec{Description: "d", Arguments: []Argument{{Name: "a"}}}, "Say {{a}} and {{ a }} and {{A}} and {{a b}}.", ""},
		"other arguments": {Prompt, Spec{Description: "d", Arguments: []Argument{{Name: "a"}, {Name: "a"}, {Name: "B"}}}, "{{c}} {{a}}", "arguments arguments arguments arguments?"},
		"a good document": {Document, Spec{Description: "d"}, "# Title", ""},
		"a picture":       {Document, Spec{Description: "d", MIMEType: "image/png"}, "x", "mime_type"},
	} {
		b, err := Build(Identity{"ops", "x", c.kind, 1}, c.spec, c.code, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := b.Problems(c.code)
		if fields(got) != c.want {
			t.Errorf("%s: %q, want %q\n%+v", name, fields(got), c.want, got)
		}
		blocks := slices.ContainsFunc(strings.Fields(c.want), func(f string) bool { return !strings.HasSuffix(f, "?") })
		if Blocking(got) != blocks {
			t.Errorf("%s: blocking is not %t", name, blocks)
		}
	}
}

func TestAgainst(t *testing.T) {
	tools := map[string]*catalog.Tool{
		"files_read":       {Family: catalog.Files},
		"files_write":      {Family: catalog.Files, Mutates: true},
		"files_delete":     {Family: catalog.Files, Mutates: true, Destructive: true},
		"files_workspaces": {Family: catalog.Files, Anywhere: true},
		"files_purge":      {Family: catalog.Files, Hidden: true},
		"files_search":     {Family: catalog.Files},
		"repo_log":         {Family: catalog.Repo},
		"repo_read":        {Family: catalog.Repo},
		"repo_search":      {Family: catalog.Repo},
		"api_shop_order":   {Family: catalog.API, OpenWorld: true},
		"whoami":           {Family: catalog.System},
		"ops_other":        {Family: catalog.Stored},
	}
	for i, c := range []struct {
		spec Spec
		kind Kind
		want string
	}{
		{Spec{Capabilities: Capabilities{Tools: []string{"files_read", "repo_log"}, Workspaces: []string{"w"}, Repos: []string{"r"}}}, Tool, ""},
		{Spec{Capabilities: Capabilities{Tools: []string{"files_read", "repo_log"}}}, Tool, "capabilities.workspaces capabilities.repos"},
		{Spec{Capabilities: Capabilities{Tools: []string{"files_delete", "files_write"}, Workspaces: []string{"w"}}}, Tool, "mutates destructive"},
		{Spec{Mutates: true, Destructive: true, Capabilities: Capabilities{Tools: []string{"files_delete", "files_write"}, Workspaces: []string{"w"}}}, Tool, ""},
		{Spec{Capabilities: Capabilities{Tools: []string{"files_delete"}, Workspaces: []string{"w"}}}, Module, ""},
		{Spec{Capabilities: Capabilities{Tools: []string{"api_shop_order"}}}, Tool, "open_world"},
		// A search finds only what the caller may read, and the caller finds out by an empty result.
		{Spec{Capabilities: Capabilities{Tools: []string{"files_search", "repo_read", "repo_search"}, Workspaces: []string{"w"}, Repos: []string{"r"}}}, Tool, "capabilities.tools?"},
		{Spec{Capabilities: Capabilities{Tools: []string{"files_read", "files_search", "repo_search"}, Workspaces: []string{"w"}, Repos: []string{"r"}}}, Module, "capabilities.tools?"},
		{Spec{Capabilities: Capabilities{Tools: []string{"files_read", "files_search"}, Workspaces: []string{"w"}}}, Tool, ""},
		{
			Spec{Capabilities: Capabilities{Tools: []string{"files_purge", "files_workspaces", "ops_other", "tool_invoke", "whoami"}}},
			Tool,
			strings.TrimSpace(strings.Repeat("capabilities.tools ", 5)),
		},
	} {
		b, err := Build(Identity{"ops", "x", c.kind, 1}, c.spec, "x", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := b.Against(func(name string) *catalog.Tool { return tools[name] }); fields(got) != c.want {
			t.Errorf("%d: %q, want %q", i, fields(got), c.want)
		}
	}
}

// What is wrong with the call of a declarative tool is said before anybody calls it, as far as that can be known.
func TestCallOfADeclarativeTool(t *testing.T) {
	inner := &catalog.Tool{Name: "api_shop_order", Family: catalog.API, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["id","shop"],
		"properties":{"id":{"type":"integer","maximum":100},"shop":{"$ref":"#/$defs/shop"},"note":{"type":"string"}},"$defs":{"shop":{"enum":["north","south"]}}}`)}
	open := &catalog.Tool{Name: "api_shop_order", Family: catalog.API, InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer"}}}`)}
	const optional, needed = `{"type":"object","additionalProperties":false,"properties":{"order":{"type":"integer"},"filled":{"type":"integer","default":1}}}`,
		`{"type":"object","additionalProperties":false,"required":["order"],"properties":{"order":{"type":"integer"}}}`
	is := func(raw string) Value { return Value{Value: json.RawMessage(raw)} }
	for name, c := range map[string]struct {
		tool  *catalog.Tool
		input string
		args  map[string]Value
		want  string
		text  string
	}{
		"right":                          {inner, needed, map[string]Value{"id": {From: "order"}, "shop": is(`"north"`), "note": is(`"x"`)}, "", ""},
		"a default":                      {inner, optional, map[string]Value{"id": {From: "filled"}, "shop": is(`"north"`)}, "", ""},
		"unknown argument":               {inner, needed, map[string]Value{"id": {From: "order"}, "shop": is(`"north"`), "nmae": is(`1`)}, "call.args.nmae", "has no argument nmae"},
		"unknown, and that is all right": {open, needed, map[string]Value{"id": {From: "order"}, "nmae": is(`1`)}, "", ""},
		"missing":                        {inner, needed, map[string]Value{"id": {From: "order"}}, "call", "needs the argument shop"},
		"value of another type":          {inner, needed, map[string]Value{"id": is(`"9"`), "shop": is(`"north"`)}, "call.args.id", "does not accept this value"},
		"value out of the range":         {inner, needed, map[string]Value{"id": is(`101`), "shop": is(`"north"`)}, "call.args.id", "100"},
		"value behind a reference":       {inner, needed, map[string]Value{"id": {From: "order"}, "shop": is(`"west"`)}, "call.args.shop", "north"},
		"can be left out":                {inner, optional, map[string]Value{"id": {From: "order"}, "shop": is(`"north"`)}, "call.args.id?", "order of this tool can be left out"},
	} {
		b, err := Build(Identity{"ops", "x", Tool, 1}, Spec{
			Runtime: Declarative, Input: json.RawMessage(c.input), OpenWorld: true,
			Capabilities: Capabilities{Tools: []string{"api_shop_order"}}, Call: &Fixed{Tool: "api_shop_order", Args: c.args},
		}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		got := b.Against(func(string) *catalog.Tool { return c.tool })
		if fields(got) != c.want || c.text != "" && !strings.Contains(got[0].Message, c.text) {
			t.Errorf("%s: %+v, want %q", name, got, c.want)
		}
	}
}

func TestRender(t *testing.T) {
	m := &Manifest{Spec: Spec{Arguments: []Argument{{Name: "who", Required: true}, {Name: "what"}}}}
	for _, c := range []struct {
		text   string
		values map[string]string
		want   string
	}{
		{"Hello {{who}}, {{ who }}: {{what}}.", map[string]string{"who": "Anna"}, "Hello Anna, Anna: ."},
		{"{{who}} {{what}}", map[string]string{"who": "{{what}}", "what": "$1 \\1 {{who}}"}, "{{what}} $1 \\1 {{who}}"}, // a value is only a value
		{"{{WHO}} {who} {{ }}", map[string]string{"who": "x"}, "{{WHO}} {who} {{ }}"},
	} {
		if got, err := m.Render(c.text, c.values); err != nil || got != c.want {
			t.Errorf("%s: %q, %v", c.text, got, err)
		}
	}
	if got, err := m.Render("{{who}}", map[string]string{"what": "x"}); err == nil {
		t.Errorf("a required one is missing: %q", got)
	}
	if got, err := m.Render("{{who}}", map[string]string{"who": "x", "why": "y"}); err == nil {
		t.Errorf("an unknown one: %q", got)
	}
	if _, err := m.Render(strings.Repeat("{{who}}", 1000), map[string]string{"who": strings.Repeat("x", 2000)}); err == nil {
		t.Error("two megabytes from a small prompt")
	}
}

func handler(context.Context, *catalog.Call) (*catalog.Result, error) { return &catalog.Result{}, nil }

func TestTool(t *testing.T) {
	b := built(t)
	if _, err := b.Tool(ToolOptions{Hash: b.Hash[:]}); err == nil {
		t.Error("a tool that does nothing")
	}
	made, err := b.Tool(ToolOptions{Hash: b.Hash[:], Deprecated: true, Run: handler})
	if err != nil {
		t.Fatal(err)
	}
	if made.Name != "ops_read_it" || made.Family != catalog.Stored || made.Version != fmt.Sprintf("%x", b.Hash) || made.Declares == nil || !made.Declares.KV ||
		len(made.Scopes) != 1 || made.Audit != catalog.AuditRedacted || made.Timeout.Seconds() != 5 || made.Mutates || !made.Idempotent ||
		!strings.HasPrefix(made.Description, "Deprecated: ") || !strings.HasSuffix(made.Description, "Reads the file.") {
		t.Errorf("%+v", made)
	}
	if _, err := made.Input.Decode(json.RawMessage(`{"path":"x"}`)); err == nil {
		t.Error("an argument that the schema does not have")
	}
	prompt, err := Build(Identity{"ops", "ask", Prompt, 1}, Spec{}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prompt.Tool(ToolOptions{Hash: prompt.Hash[:], Run: handler}); err == nil {
		t.Error("a prompt became a tool")
	}
}
