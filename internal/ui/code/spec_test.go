package code

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"example.com/gatehouse/internal/codestore"
)

func TestSchemas(t *testing.T) {
	for name, c := range map[string]struct {
		schema string
		simple bool
	}{
		"nothing":          {`{"type":"object","properties":{},"additionalProperties":false}`, true},
		"one of each":      {`{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"},"c":{"type":"number"},"d":{"type":"boolean"},"e":{"type":"array","items":{"type":"string"}}},"required":["a","e"],"additionalProperties":false}`, true},
		"another order":    {`{"additionalProperties":false,"properties":{"b":{"description":"x","type":"string"},"a":{"type":"string"}},"type":"object"}`, true},
		"open":             {`{"type":"object","properties":{}}`, false},
		"a list of values": {`{"type":"object","properties":{"a":{"type":"string","enum":["x"]}},"additionalProperties":false}`, false},
		"in a field":       {`{"type":"object","properties":{"a":{"type":"object","properties":{}}},"additionalProperties":false}`, false},
		"a limit":          {`{"type":"object","properties":{"a":{"type":"string","maxLength":3}},"additionalProperties":false}`, false},
		"two lines":        {`{"type":"object","properties":{"a":{"type":"string","description":"x\ny"}},"additionalProperties":false}`, false},
		"spaces":           {`{"type":"object","properties":{" a":{"type":"string"}},"additionalProperties":false}`, false},
		"needs what isn't": {`{"type":"object","properties":{},"required":["a"],"additionalProperties":false}`, false},
		"a title":          {`{"type":"object","title":"x","properties":{},"additionalProperties":false}`, false},
		"no object":        {`[1]`, false},
		"no JSON":          {`{`, false},
		"empty":            {``, false},
		"twice":            {`{"type":"object","properties":{"a":{"type":"string"},"a":{"type":"string"}},"additionalProperties":false}`, false},
	} {
		x, ok := rowsOf(json.RawMessage(c.schema))
		if ok != c.simple {
			t.Errorf("%s: %v", name, ok)
		}
		if !ok {
			continue
		}
		if again, err := x.schema("in"); err != nil || !equal(again, json.RawMessage(c.schema)) {
			t.Errorf("%s: %s %v", name, again, err)
		}
	}
	for want, x := range map[string]rows{
		"in: A line has a description and no name.": {Names: []string{""}, About: []string{"x"}},
		"in: Two lines have the name “a”.":          {Names: []string{"a", "a"}},
		"in: This type is not possible here.":       {Names: []string{"a"}, Types: []string{"object"}},
	} {
		if _, err := x.schema("in"); err == nil || err.Error() != want {
			t.Errorf("%v, want %s", err, want)
		}
	}
}

// Whatever a schema is: the form shows it only when it can give the same one back.
func FuzzSchemas(f *testing.F) {
	f.Add(`{"type":"object","properties":{"a":{"type":"string","description":"x"}},"required":["a"],"additionalProperties":false}`)
	f.Add(`{"type":"object","properties":{"":{"type":"string"}},"additionalProperties":false}`)
	f.Add(`{"properties":null}`)
	f.Add("{\"type\":\"object\",\"properties\":{\"\\ud800\":{\"type\":\"string\"}},\"additionalProperties\":false}")
	f.Fuzz(func(t *testing.T, schema string) {
		x, ok := rowsOf(json.RawMessage(schema))
		if !ok {
			return
		}
		again, err := x.schema("in")
		if err != nil || !equal(again, json.RawMessage(schema)) {
			t.Errorf("%q became %q: %v", schema, again, err)
		}
	})
}

func TestValues(t *testing.T) {
	for text, want := range map[string]codestore.Value{
		"{name}":           {From: "name"},
		"{a b}":            {From: "a b"},
		"done":             {Value: json.RawMessage(`"done"`)},
		"12":               {Value: json.RawMessage(`12`)},
		`"12"`:             {Value: json.RawMessage(`"12"`)},
		"true":             {Value: json.RawMessage(`true`)},
		"null":             {Value: json.RawMessage(`null`)},
		`{"a":[1,"b"]}`:    {Value: json.RawMessage(`{"a":[1,"b"]}`)},
		`"{name}"`:         {Value: json.RawMessage(`"{name}"`)},
		`""`:               {Value: json.RawMessage(`""`)},
		"{}":               {Value: json.RawMessage(`{}`)},
		`"a\nb"`:           {Value: json.RawMessage(`"a\nb"`)},
		`"\u202eabc"`:      {Value: json.RawMessage(`"\u202eabc"`)},
		"see {name} there": {Value: json.RawMessage(`"see {name} there"`)},
	} {
		if got := readValue(text); got.From != want.From || string(got.Value) != string(want.Value) {
			t.Errorf("%q is %+v", text, got)
		}
		if got := writeValue(want); got != text {
			t.Errorf("%+v is written as %q, want %q", want, got, text)
		}
	}
}

// What the form shows of a value is read as the same value, whatever it is.
func FuzzValues(f *testing.F) {
	for _, x := range []string{`"a"`, `"{a}"`, `" "`, `"null"`, `[1, 2]`, `"\t"`, `{"a":{"b":1}}`, `1.0`, `"\u202e"`, `"1"`} {
		f.Add(x)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if !json.Valid([]byte(value)) || !utf8.ValidString(value) {
			return
		}
		v := codestore.Value{Value: json.RawMessage(value)}
		var plain, again any
		if text := writeValue(v); text != strings.TrimSpace(text) || strings.ContainsAny(text, "\r\n") {
			t.Errorf("%s is written as %q, which a field of a form does not keep", value, text)
		} else if got := readValue(text); got.From != "" || json.Unmarshal(got.Value, &again) != nil || json.Unmarshal([]byte(value), &plain) != nil || !same2(plain, again) {
			t.Errorf("%s is written as %q, which is %+v", value, text, got)
		}
	})
}

func same2(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestAmounts(t *testing.T) {
	for _, c := range []struct {
		text    string
		units   []unit
		without string
		want    int64
		ok      bool
	}{
		{"", spans, "s", 0, true},
		{"30", spans, "s", 30_000, true},
		{"30 s", spans, "s", 30_000, true},
		{"1.5 min", spans, "s", 90_000, true},
		{"1,5s", spans, "s", 1500, true},
		{"250ms", spans, "s", 250, true},
		{"0", spans, "s", 0, false},
		{"-1", spans, "s", 0, false},
		{"30 h", spans, "s", 0, false},
		{"1e9", spans, "s", 0, false},
		{"128", sizes, "MiB", 128 << 20, true},
		{"128 MiB", sizes, "MiB", 128 << 20, true},
		{"128mb", sizes, "MiB", 128 << 20, true},
		{"1 G", sizes, "MiB", 1 << 30, true},
		{"900000000000000 GiB", sizes, "MiB", 0, false},
		{"999999999999999", sizes, "KiB", 999999999999999 << 10, true},
		{"10 bytes", sizes, "MiB", 10, true},
		{"0.0000001 s", spans, "s", 0, false},
	} {
		if got, ok := readAmount(c.text, c.units, c.without); got != c.want || ok != c.ok {
			t.Errorf("%q: %d %v", c.text, got, ok)
		}
	}
	for _, n := range []int64{1, 999, 1000, 1500, 60_000, 90_000, math.MaxInt32} {
		if got, ok := readAmount(amount(n, spans), spans, "s"); got != n || !ok {
			t.Errorf("%d ms: %q is %d", n, amount(n, spans), got)
		}
		if got, ok := readAmount(amount(n, sizes), sizes, "MiB"); got != n || !ok {
			t.Errorf("%d bytes: %q is %d", n, amount(n, sizes), got)
		}
	}
}

func FuzzAmounts(f *testing.F) {
	f.Add("1.5 min")
	f.Add("99999999999999 GiB")
	f.Fuzz(func(t *testing.T, s string) {
		for _, units := range [][]unit{spans, sizes} {
			if n, ok := readAmount(s, units, units[0].name); n < 0 || ok && s != "" && n == 0 {
				t.Errorf("%q is %d", s, n)
			}
		}
	})
}

// Each kind has only what is its own, whatever else the browser sends along.
func TestSpecOfEachKind(t *testing.T) {
	f := fields{
		Title: "T", About: "A", Runtime: codestore.Starlark, Effect: destroys, Idempotent: true, OpenWorld: true, InNames: []string{"a"}, OutNames: []string{"b"}, Tools: []string{"files_read"},
		Workspaces: []string{"w"}, Repos: []string{"r"}, KV: true, Timeout: "5", Memory: "64", MaxOut: "10", MaxCalls: "3", Modules: []string{"ops/text", ""}, Versions: []string{"1", ""},
		Call: "files_read", ArgNames: []string{"x"}, ArgValues: []string{"1"}, Arguments: []string{"q"}, MIMEType: "text/plain",
	}
	for kind, runtime := range map[codestore.Kind]string{codestore.Tool: codestore.Starlark, codestore.Module: "", codestore.Prompt: "", codestore.Document: "", "call": codestore.Declarative} {
		f.Runtime = runtime
		id := codestore.Identity{Collection: "ops", Item: "x", Kind: kind, Number: 1}
		if kind == "call" {
			id.Kind = codestore.Tool
		}
		x, faults := f.spec(id.Kind)
		if len(faults) > 0 {
			t.Errorf("%s: %v", kind, faults)
		}
		if _, err := codestore.Build(id, x, "", nil); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestFaultsOfTheForm(t *testing.T) {
	for want, f := range map[string]fields{
		"load":          {Modules: []string{"ops/text"}, Versions: []string{"x"}},
		"timeout":       {Timeout: "soon"},
		"memory":        {Memory: "1024 GiB1"},
		"calls":         {MaxCalls: "-1"},
		"in":            {InNames: []string{"a", "a"}},
		"output_schema": {OutAs: asJSON, Output: "{"},
		"arg":           {Runtime: codestore.Declarative, ArgNames: []string{"a", "a"}, ArgValues: []string{"1", "2"}},
	} {
		if _, faults := f.spec(codestore.Tool); len(faults) != 1 || faults[0].Field != want {
			t.Errorf("%s: %v", want, faults)
		}
	}
	if _, faults := (&fields{Arguments: []string{""}, ArgumentAbout: []string{"x"}}).spec(codestore.Prompt); len(faults) != 1 {
		t.Error(faults)
	}
}

// Every word that the service can use has one for people.
func TestWordsAreComplete(t *testing.T) {
	for _, r := range codestore.Rules {
		if deeds[r.Step] == "" {
			t.Errorf("there is no word for %s", r.Step)
		}
		if _, asks := stepWords[r.Step]; !asks && r.Step != codestore.Save && r.Step != codestore.SignAgain && r.Step != codestore.Comment && r.Step != codestore.Approve && r.Step != codestore.Reject {
			t.Errorf("no page asks before %s", r.Step)
		}
	}
	for _, s := range codestore.Statuses {
		if statusWords[s].Name == "" {
			t.Errorf("there is no word for %s", s)
		}
	}
	for _, k := range codestore.Kinds {
		if kindWords[k].Name == "" {
			t.Errorf("there is no word for %s", k)
		}
	}
	for _, name := range boxes {
		if toolWords[name].does == "" {
			t.Errorf("there are no words for %s", name)
		}
	}
	// The fields that a comparison names.
	all := codestore.Spec{
		Title: "x", Description: "x", Runtime: codestore.Starlark, Input: json.RawMessage(`{}`), Output: json.RawMessage(`{}`), Mutates: true, Destructive: true, Idempotent: true, OpenWorld: true,
		Limits: codestore.Limits{TimeoutMS: 1, MemoryBytes: 1, MaxOutput: 1, MaxCalls: 1}, Call: &codestore.Fixed{Tool: "x", Args: map[string]codestore.Value{"a": {From: "b"}}},
		Capabilities: codestore.Capabilities{Tools: []string{"x"}, Workspaces: []string{"x"}, Repos: []string{"x"}, KV: true}, Loads: []codestore.Load{{Module: "a/b", Version: 1}},
		Arguments: []codestore.Argument{{Name: "a"}}, MIMEType: "text/plain",
	}
	for _, c := range codestore.Compare(codestore.Side{}, codestore.Side{Manifest: &codestore.Manifest{Spec: all, Versions: map[string]int{"a/b": 1}}}).Fields {
		if fieldName(c.Field) == c.Field {
			t.Errorf("there is no word for the field %s", c.Field)
		}
	}
}
