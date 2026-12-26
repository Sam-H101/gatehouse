package stored

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/testutil/codetest"
)

// drafted is a program as the service hands it over: built, and not signed.
func drafted(t testing.TB, path string, kind codestore.Kind, s codestore.Spec, code string, modules ...codestore.ModuleCode) (codestore.Program, *codestore.Built) {
	t.Helper()
	collection, item, _ := codestore.SplitPath(path)
	b, err := codestore.Build(codestore.Identity{Collection: collection, Item: item, Kind: kind, Number: 1}, s, code, modules)
	if err != nil {
		t.Fatal(err)
	}
	p := codestore.Program{Manifest: b.Manifest, Code: code, Mods: map[string]string{}}
	for _, m := range modules {
		p.Mods[m.Module] = m.Code
	}
	return p, b
}

// A draft uses the names of a workspace, an operation and a store that are there. It gets what its author has written down, and reaches none of them.
func TestDraftsUseMocks(t *testing.T) {
	w := newWorld(t)
	w.invented("files_read", catalog.Files, nil)
	w.invented("files_write", catalog.Files, nil, func(x *catalog.Tool) { x.Mutates = true })
	w.invented("api_crm_pay", catalog.API, nil, func(x *catalog.Tool) { x.Mutates = true })
	real := spec(codestore.Capabilities{KV: true, Tools: []string{"files_read", "files_write", "api_crm_pay"}, Workspaces: []string{"notes"}})
	real.Mutates = true
	const code = `
def main(input):
    kv.set("last", input["x"])
    text = files.read("notes", "a.md")["text"]
    files.write("notes", "b.md", text)
    return {"paid": http.call("crm", "pay", {"amount": 5}), "text": text, "before": kv.get("before"), "last": kv.get("last")}
`
	w.program("live", real, code)
	w.reload()
	if _, err := w.call("ops_live", `{"x":"published"}`); err == nil || len(w.calledTools()) == 0 { // text is no string there; what counts is that it was called
		t.Log(err)
	}
	stored := func() (n int) {
		if err := w.db.Pool.QueryRow(t.Context(), "SELECT count(*) FROM code.kv WHERE value::text NOT LIKE '%published%'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	w.Events()
	w.calledTools()
	p, _ := drafted(t, "ops/live", codestore.Tool, real, code)
	answers := []codestore.Answer{
		{Function: "files.read", Args: map[string]json.RawMessage{"path": json.RawMessage(`"a.md"`)}, Result: json.RawMessage(`{"text":"invented"}`)},
		{Function: "files.write"},
		{Function: "http.call", Args: map[string]json.RawMessage{"operation": json.RawMessage(`"pay"`), "args": json.RawMessage(`{ "amount": 5 }`)}, Result: json.RawMessage(`"thanks"`)},
	}
	got, err := w.rt.Runner().Try(t.Context(), p, codestore.Trial{Input: json.RawMessage(`{"x":1}`), Answers: answers, Store: map[string]json.RawMessage{"before": json.RawMessage(`[1]`)}})
	if err != nil || got.Outcome != codestore.Finished || string(got.Output) != `{"paid":"thanks","text":"invented","before":[1],"last":1}` {
		t.Fatalf("%+v, %v", got, err)
	}
	if len(got.Calls) != 6 || got.Calls[1].Function != "files.read" || string(got.Calls[1].Args["workspace"]) != `"notes"` || !got.Calls[1].Answered || string(got.Calls[1].Result) != `{"text":"invented"}` {
		t.Errorf("%+v", got.Calls)
	}
	// A call without an answer ends the run. It does not go to the real tool instead.
	got, err = w.rt.Runner().Try(t.Context(), p, codestore.Trial{Input: json.RawMessage(`{"x":1}`), Answers: answers[:2]})
	if err != nil || got.Outcome != codestore.Failed || !strings.Contains(got.Error, "no answer is given for this call. Add one for http.call") || got.Calls[len(got.Calls)-1].Answered {
		t.Errorf("%+v, %v", got, err)
	}
	if saw, events := w.calledTools(), w.Events(); len(saw) > 0 || len(events) > 0 || stored() > 0 {
		t.Errorf("a draft reached %q, with %d events and %d values", saw, len(events), stored())
	}
	// It is never signed: the same bytes, sent as a published program, do not run.
	program := programOf(&p)
	if _, err := w.role.Do(t.Context(), runOf(program)); !core.Is(err, core.Forbidden) {
		t.Errorf("a draft that is called: %v", err)
	}
}

func TestTry(t *testing.T) {
	w := newWorld(t)
	w.invented("files_read", catalog.Files, nil)
	runner := w.rt.Runner()
	s := spec(codestore.Capabilities{Tools: []string{"files_read", "api_crm_get"}, Workspaces: []string{"notes"}})
	s.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["n"],"properties":{"n":{"type":"integer"},"d":{"type":"string","default":"filled in"}}}`)
	out := s
	out.Output = json.RawMessage(`{"type":"object","required":["a"],"properties":{"a":{"type":"integer"}}}`)
	read := func(result string) codestore.Answer {
		return codestore.Answer{Function: "files.read", Result: json.RawMessage(result)}
	}
	many := codestore.Trial{Answers: []codestore.Answer{read(`"` + strings.Repeat("x", 100_000) + `"`)}}
	for name, c := range map[string]struct {
		spec    codestore.Spec
		code    string
		trial   codestore.Trial
		outcome codestore.Outcome
		output  string
		error   string
		check   func(*codestore.Tried) bool
	}{
		"default":    {spec: s, code: "return input", outcome: codestore.Finished, output: `{"d":"filled in","n":1}`},
		"log":        {spec: s, code: "print('hello')\n    return None", outcome: codestore.Finished, output: "null", check: func(x *codestore.Tried) bool { return x.Log == "hello\n" && x.Steps > 0 }},
		"fail":       {spec: s, code: "fail('my own words')", outcome: codestore.Failed, error: "my own words", check: func(x *codestore.Tried) bool { return strings.Contains(x.Error, "tool.star:2") }},
		"input":      {spec: s, code: "return 1", trial: codestore.Trial{Input: json.RawMessage(`{"n":"x"}`)}, outcome: codestore.Failed, error: "the input does not fit the input schema"},
		"no input":   {spec: s, code: "return 1", trial: codestore.Trial{Input: json.RawMessage(`{}`)}, outcome: codestore.Failed, error: "the input does not fit"},
		"output":     {spec: out, code: "return {'a': 1}", outcome: codestore.Finished, output: `{"a":1}`},
		"bad output": {spec: out, code: "return {'a': 'x'}", outcome: codestore.Failed, output: `{"a":"x"}`, error: "the output does not fit the output schema"},
		"no dict":    {spec: out, code: "return 'text'", outcome: codestore.Failed, output: `"text"`, error: "it has to return a dict"},
		"steps":      {spec: s, code: "for i in range(1 << 40):\n        pass", outcome: codestore.Stopped, error: "too many steps"},
		"in order":   {spec: s, code: "return [files.read('notes', 'a') for i in range(4)]", trial: codestore.Trial{Answers: []codestore.Answer{read("1"), read("2")}}, outcome: codestore.Finished, output: "[1,2,2,2]"},
		"by argument": {spec: s, code: "return [files.read('notes', 'b'), files.read('notes', 'a', limit=1.0)]", trial: codestore.Trial{Answers: []codestore.Answer{
			{Function: "files.read", Args: map[string]json.RawMessage{"path": json.RawMessage(`"\u0061"`), "limit": json.RawMessage(`1`), "offset": json.RawMessage(`null`)}, Result: json.RawMessage(`"a"`)}, read(`"other"`),
		}}, outcome: codestore.Finished, output: `["other","a"]`},
		"error": {
			spec: s, code: "return attempt(files.read, 'notes', 'a')", trial: codestore.Trial{Answers: []codestore.Answer{{Function: "files.read", Error: &codestore.Failure{Kind: "not_found", Message: "gone"}}}},
			outcome: codestore.Finished, output: `{"ok":false,"error":{"kind":"not_found","message":"gone"}}`,
		},
		"unhandled":  {spec: s, code: "return files.read('notes', 'a')", trial: codestore.Trial{Answers: []codestore.Answer{{Function: "files.read", Error: &codestore.Failure{Kind: "not_found", Message: "gone"}}}}, outcome: codestore.Failed, error: "files.read: gone"},
		"undeclared": {spec: s, code: "return attempt(files.read, 'secret', 'a')", trial: codestore.Trial{Answers: []codestore.Answer{read("1")}}, outcome: codestore.Failed, error: `does not declare the workspace "secret"`},
		"operation":  {spec: s, code: "return attempt(http.call, 'crm', 'delete')", trial: codestore.Trial{Answers: []codestore.Answer{{Function: "http.call"}}}, outcome: codestore.Failed, error: "does not declare the tool api_crm_delete"},
		"much": {spec: s, code: "for i in range(50):\n        files.read('notes', 'a')", trial: many, outcome: codestore.Finished, output: "null", check: func(x *codestore.Tried) bool {
			b, _ := json.Marshal(x)
			return len(x.Calls) == 50 && len(b) < 2*maxShown && len(x.Calls[0].Result) > 0 && len(x.Calls[49].Result) == 0
		}},
	} {
		if c.trial.Input == nil {
			c.trial.Input = json.RawMessage(`{"n":1}`)
		}
		p, _ := drafted(t, "ops/draft", codestore.Tool, c.spec, "def main(input):\n    "+c.code+"\n")
		got, err := runner.Try(t.Context(), p, c.trial)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Outcome != c.outcome || c.output != "" && string(got.Output) != c.output || !strings.Contains(got.Error, c.error) || got.At.IsZero() || c.check != nil && !c.check(got) {
			t.Errorf("%s: %s %.300s %q, %d calls", name, got.Outcome, got.Output, got.Error, len(got.Calls))
		}
	}
	p, _ := drafted(t, "ops/draft", codestore.Tool, s, returns1)
	for name, x := range map[string]codestore.Trial{
		"kind":   {Input: json.RawMessage(`{"n":1}`), Answers: []codestore.Answer{{Function: "files.read", Error: &codestore.Failure{Kind: "internal", Message: "x"}}}},
		"both":   {Input: json.RawMessage(`{"n":1}`), Answers: []codestore.Answer{{Function: "files.read", Result: json.RawMessage("1"), Error: &codestore.Failure{Kind: "invalid", Message: "x"}}}},
		"values": {Input: json.RawMessage(`{"n":1}`), Store: map[string]json.RawMessage{"": json.RawMessage("1")}},
	} {
		if _, err := runner.Try(t.Context(), p, x); !core.Is(err, core.Invalid) || core.Public(err).Field == "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	module, _ := drafted(t, "ops/draft", codestore.Module, codestore.Spec{}, "x = 1\n")
	if _, err := runner.Try(t.Context(), module, codestore.Trial{}); !core.Is(err, core.Invalid) {
		t.Errorf("a module: %v", err)
	}
	evil, _ := drafted(t, "ops/draft", codestore.Tool, s, "#!attack undeclared")
	w.logs.take()
	if got, err := runner.Try(t.Context(), evil, codestore.Trial{Input: json.RawMessage(`{"n":1}`)}); err != nil || got.Outcome != codestore.Stopped || !strings.Contains(w.logs.take(), "ALARM") {
		t.Errorf("a hostile draft: %+v, %v", got, err)
	}
}

// However many people try out drafts, they have half of the places, and the tools that others use have the rest.
func TestDraftsLeavePlaces(t *testing.T) {
	w := newWorld(t, func(s *setting) { s.executor.Slots = 2 })
	open, inside := make(chan struct{}), make(chan struct{})
	p, _ := drafted(t, "ops/draft", codestore.Tool, spec(codestore.Capabilities{KV: true}), "def main(input):\n    return 1\n")
	done := make(chan error, 1)
	go func() {
		held := programOf(&codestore.Program{Manifest: p.Manifest, Code: "def main(input):\n    return kv.get('a')\n"})
		held.SetUnsignedTestRun(true)
		_, err := w.role.Do(t.Context(), executor.Run{Program: held, Functions: []string{"kv.get"}, Shares: []string{tests}, Call: func(context.Context, string, jsontext.Value) (jsontext.Value, error) {
			close(inside)
			<-open
			return nil, nil
		}})
		done <- err
	}()
	<-inside
	try := func() error {
		_, err := w.rt.Runner().Try(t.Context(), p, codestore.Trial{Input: json.RawMessage(`{}`)})
		return err
	}
	if err := try(); !rpcrole.IsBusy(err) || core.Public(err).Message == "" {
		t.Errorf("a second test run: %v", err)
	}
	w.program("one", spec(codestore.Capabilities{}), returns1)
	w.reload()
	if _, err := w.call("ops_one", `{}`); err != nil {
		t.Errorf("a tool: %v", err)
	}
	close(open)
	if err := <-done; err != nil {
		t.Error(err)
	}
	if err := try(); err != nil {
		t.Errorf("after that: %v", err)
	}
}

func TestTryDeclarative(t *testing.T) {
	w := newWorld(t)
	w.invented("api_crm_get", catalog.API, nil)
	s := codestore.Spec{
		Runtime: codestore.Declarative, Description: "x", Input: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"order":{"type":"integer"}}}`),
		Call: &codestore.Fixed{Tool: "api_crm_get", Args: map[string]codestore.Value{"id": {From: "order"}, "all": {Value: json.RawMessage("true")}}},
	}
	p, _ := drafted(t, "ops/order", codestore.Tool, s, "")
	answer := codestore.Answer{Function: "api_crm_get", Args: map[string]json.RawMessage{"id": json.RawMessage("4")}, Result: json.RawMessage(`{"total":1}`)}
	got, err := w.rt.Runner().Try(t.Context(), p, codestore.Trial{Input: json.RawMessage(`{"order":4}`), Answers: []codestore.Answer{answer}})
	if err != nil || got.Outcome != codestore.Finished || string(got.Output) != `{"total":1}` || len(got.Calls) != 1 || string(got.Calls[0].Args["all"]) != "true" {
		t.Errorf("%+v, %v", got, err)
	}
	if got, err = w.rt.Runner().Try(t.Context(), p, codestore.Trial{Input: json.RawMessage(`{"order":5}`), Answers: []codestore.Answer{answer}}); err != nil || got.Outcome != codestore.Failed || got.Calls[0].Answered {
		t.Errorf("%+v, %v", got, err)
	}
	if len(w.calledTools()) > 0 {
		t.Error("the operation was called")
	}
}

// A test run refuses arguments that the tool would refuse, whatever answer the author has written for the call.
func TestTryRefusesWhatTheToolRefuses(t *testing.T) {
	w := newWorld(t)
	var asked []string
	small := func(tool string, args json.RawMessage) error {
		asked = append(asked, tool+" "+string(args))
		if strings.Contains(string(args), "100000") {
			return &core.Error{Kind: core.Invalid, Field: "limit", Message: `"limit" is over 5000`}
		}
		return nil
	}
	s := spec(codestore.Capabilities{Tools: []string{"files_read"}, Workspaces: []string{"notes"}})
	p, _ := drafted(t, "ops/draft", codestore.Tool, s, "def main(input):\n    files.read('notes', 'a')\n    return files.read('notes', 'a', limit=100000)\n")
	p.Fits = small
	trial := codestore.Trial{Input: json.RawMessage(`{}`), Answers: []codestore.Answer{{Function: "files.read", Result: json.RawMessage(`"x"`)}, {Function: "api_crm_get", Result: json.RawMessage(`"x"`)}}}
	got, err := w.rt.Runner().Try(t.Context(), p, trial)
	if err != nil || got.Outcome != codestore.Failed || !strings.Contains(got.Error, `"limit" is over 5000`) || !strings.Contains(got.Error, "tool.star:3") {
		t.Fatalf("%+v, %v", got, err)
	}
	if c := got.Calls; len(c) != 2 || !c[0].Answered || c[1].Answered || c[1].Error == nil || c[1].Error.Kind != string(core.Invalid) ||
		!strings.HasPrefix(asked[0], "files_read {") || !strings.Contains(asked[0], `"workspace":"notes"`) {
		t.Errorf("%+v, %q", c, asked)
	}

	fixed := codestore.Spec{
		Runtime: codestore.Declarative, Description: "x", Input: json.RawMessage(`{"type":"object","additionalProperties":false}`),
		Call: &codestore.Fixed{Tool: "api_crm_get", Args: map[string]codestore.Value{"n": {Value: json.RawMessage("100000")}}},
	}
	p, _ = drafted(t, "ops/order", codestore.Tool, fixed, "")
	p.Fits = small
	if got, err = w.rt.Runner().Try(t.Context(), p, trial); err != nil || got.Outcome != codestore.Failed || !strings.Contains(got.Error, "is over 5000") || got.Calls[0].Answered {
		t.Errorf("a declarative tool: %+v, %v", got, err)
	}
}

// The limits that hold come from an executor. Nobody waits for one that is not there, twice.
func TestLimitsOfTheInstallation(t *testing.T) {
	w := newWorld(t)
	r := w.rt.Runner()
	got, err := r.Limits(t.Context())
	if err != nil || got.TimeoutMS <= 0 || got.MemoryBytes <= 0 || got.MaxOutput <= 0 || got.MaxCalls <= 0 {
		t.Fatalf("%+v, %v", got, err)
	}
	p, _ := drafted(t, "ops/draft", codestore.Tool, spec(codestore.Capabilities{}), returns1)
	if c, err := r.Check(t.Context(), p); err != nil || c.Limits != got {
		t.Errorf("a check says %+v, %v", c, err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if again, err := r.Limits(ended); err != nil || again != got {
		t.Errorf("a minute later: %+v, %v", again, err)
	}
}

func TestCheck(t *testing.T) {
	w := newWorld(t)
	check := func(kind codestore.Kind, s codestore.Spec, code string, modules ...codestore.ModuleCode) *codestore.Checked {
		t.Helper()
		p, _ := drafted(t, "ops/thing", kind, s, code, modules...)
		got, err := w.rt.Runner().Check(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	caps := codestore.Capabilities{Tools: []string{"files_read", "files_write"}, Workspaces: []string{"notes"}}
	if got := check(codestore.Tool, spec(caps), "def main(input):\n    return attempt(files.read, 'notes', 'a')\n"); len(got.Problems) > 0 || len(got.Used) != 1 || got.Used[0] != "files.read" {
		t.Errorf("%+v", got)
	}
	lib := codestore.ModuleCode{Load: codestore.Load{Module: "lib/text", Version: 1}, Code: "def x(:\n"}
	for name, c := range map[string]struct {
		got           *codestore.Checked
		message, file string
		line          int
		field         string
	}{
		"syntax":      {check(codestore.Tool, spec(caps), "def main(input):\n    return (\n"), "got", "", 3, ""},
		"module":      {check(codestore.Tool, spec(caps), "load('lib/text', 'x')\n"+returns1, lib), "got", "lib/text", 1, ""},
		"undeclared":  {check(codestore.Tool, spec(caps), "def main(input):\n    return files.list('notes')\n"), "files.list needs the tool files_list", "", 2, "capabilities"},
		"changes":     {check(codestore.Tool, spec(caps), "def main(input):\n    return files.write('notes', 'a', 'b')\n"), "files.write changes something", "", 2, "mutates"},
		"unknown":     {check(codestore.Tool, spec(caps), "def main(input):\n    return files.raed('notes')\n"), "There is no function files.raed", "", 2, ""},
		"misspelled":  {check(codestore.Tool, spec(caps), "def main(input):\n    names = []\n    nmaes.append('a')\n    return names\n"), "undefined: nmaes", "", 3, ""},
		"bare module": {check(codestore.Tool, spec(caps), "def main(input):\n    return files\n"), "files can only be used with one of its functions", "", 2, ""},
		"kv":          {check(codestore.Tool, spec(caps), "def main(input):\n    return kv.get('a')\n"), "kv.get needs the store", "", 2, "capabilities"},
		"http":        {check(codestore.Tool, spec(caps), "def main(input):\n    return http.call('a', 'b')\n"), "http.call needs the operation of a connector", "", 2, "capabilities"},
		"no code":     {check(codestore.Tool, spec(caps), " \n"), "There is no code", "", 1, ""},
		"of a module": {check(codestore.Module, codestore.Spec{}, "x = 1\ny = z\n"), "undefined: z", "", 2, ""},
	} {
		if len(c.got.Problems) == 0 {
			t.Errorf("%s: no problem", name)
			continue
		}
		p := c.got.Problems[0]
		if !strings.Contains(p.Message, c.message) || p.File != c.file || p.Line != c.line || p.Field != c.field || p.Warning {
			t.Errorf("%s: %+v", name, c.got.Problems)
		}
	}
	if got := check(codestore.Module, codestore.Spec{Capabilities: caps}, "def save(x):\n    files.write('notes', 'a', x)\n"); len(got.Problems) > 0 || len(got.Used) != 1 {
		t.Errorf("a good module: %+v", got)
	}
	declarative := codestore.Spec{Runtime: codestore.Declarative, Call: &codestore.Fixed{Tool: "files_read"}}
	for name, got := range map[string]*codestore.Checked{"declarative": check(codestore.Tool, declarative, ""), "document": check(codestore.Document, codestore.Spec{}, "def main(")} {
		if len(got.Problems) > 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestAccepts(t *testing.T) {
	w := newWorld(t)
	p, b := drafted(t, "ops/new", codestore.Tool, spec(codestore.Capabilities{}), returns1)
	sign := func(s *codetest.Store) []byte {
		t.Helper()
		_, key, err := s.Signer(keys.ManifestSigning)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := manifest.Sign(key, b.Raw)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	runner := w.rt.Runner()
	if err := runner.Accepts(t.Context(), p, b.Raw, sign(w.code), codetest.KeyID); err != nil {
		t.Error(err)
	}
	other := sign(codetest.New(t, w.db))
	for name, err := range map[string]error{
		"unknown key": runner.Accepts(t.Context(), p, b.Raw, other, "code-9"), "another key with the same id": runner.Accepts(t.Context(), p, b.Raw, other, codetest.KeyID),
	} {
		if !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "executor.manifest_keys") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := runner.Accepts(t.Context(), p, b.Raw, nil, codetest.KeyID); err == nil {
		t.Error("without a signature")
	}
	module, _ := drafted(t, "ops/lib", codestore.Module, codestore.Spec{}, "x = 1\n")
	if err := runner.Accepts(t.Context(), module, nil, nil, ""); err != nil {
		t.Errorf("a module: %v", err)
	}
}
