package codestore_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/codestore"
)

// The keys here were made for this test and open nothing.
const madeUpKey = "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a"

func TestSuspicions(t *testing.T) {
	for name, c := range map[string]struct {
		text     string
		blocking []int // lines
		warnings []int
	}{
		"ordinary code":       {text: "def main(input):\n\treturn files.read(path=\"a\")\n"},
		"other languages":     {text: "Grüße, привет, 日本語, Δt = 5, می\u200cخواهم, 👩\u200d💻 ❤\ufe0f\n"},
		"a zero width space":  {text: "a\nb\u200bc\n", blocking: []int{2}},
		"a line turned round": {text: "x = 1 # \u202e )gnihton\n", blocking: []int{1}},
		"a tag":               {text: "hello\U000e0041\U000e0042\n", blocking: []int{1, 1}},
		"a row of selectors":  {text: "x\ufe00\ufe01\ufe02\n", blocking: []int{1}},
		"a carriage return":   {text: "good\rbad\n", blocking: []int{1}},
		"an escape":           {text: "\x1b[8mhidden\n", blocking: []int{1}},
		"look-alikes":         {text: "one\nрassword = 1\n", warnings: []int{2}}, // the first letter is Cyrillic
		"a known form":        {text: "one\ntwo\nx = \"" + madeUpKey + "\"\n", blocking: []int{3}},
		"a private key":       {text: "k = \"\"\"\n-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n\"\"\"\n", blocking: []int{2}},
		"typed in":            {text: "x = 1\npassword = \"Tr0ub4dor&3x\"\n", warnings: []int{2}},
		"typed in as JSON":    {text: "{\"api_key\": \"a81kd93jd02m\"}\n", warnings: []int{1}},
		"a gap to fill in":    {text: "password = \"<your password 123>\"\ntoken = \"${TOKEN_1234}\"\nsecret_name = \"db2-prod-1234\"\ntoken = \"example-1234567\"\n"},
		"names of fields":     {text: "token = input[\"token\"]\npassword_field = \"password12345\"\nsecret = \"not a secret\"\n"},
	} {
		var blocking, warnings []int
		for _, p := range codestore.Suspicions(c.text) {
			if p.Warning {
				warnings = append(warnings, p.Line)
			} else {
				blocking = append(blocking, p.Line)
			}
			if strings.Contains(p.Message, "ghp_") || strings.Contains(p.Message, "Tr0ub") {
				t.Errorf("%s: the message quotes the secret: %s", name, p.Message)
			}
		}
		if !slices.Equal(blocking, c.blocking) || !slices.Equal(warnings, c.warnings) {
			t.Errorf("%s: blocking in lines %v and warnings in %v, want %v and %v", name, blocking, warnings, c.blocking, c.warnings)
		}
	}
	if got := codestore.Suspicions(strings.Repeat("\u200b\n", 1000)); len(got) > 10 {
		t.Errorf("%d problems of one kind", len(got))
	}
}

// Every text of a version is looked at, also where an escape in JSON hides what stands there.
func TestTextsOfEveryField(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}`)
	hidden, sealed := "a\u200bb", madeUpKey
	tool := codestore.Spec{Description: "Does it.", Input: schema}
	for name, c := range map[string]struct {
		field string
		kind  codestore.Kind
		code  string
		edit  func(*codestore.Spec)
	}{
		"title":       {"title", codestore.Tool, "x = 1\n", func(s *codestore.Spec) { s.Title = hidden }},
		"description": {"description", codestore.Tool, "x = 1\n", func(s *codestore.Spec) { s.Description = "Use " + sealed }},
		"escape in input": {"input_schema", codestore.Tool, "x = 1\n", func(s *codestore.Spec) {
			s.Input = json.RawMessage(`{"type":"object","properties":{"a":{"type":"string","description":"x\u200by"}},"additionalProperties":false}`)
		}},
		"output": {"output_schema", codestore.Tool, "x = 1\n", func(s *codestore.Spec) {
			s.Output = json.RawMessage(`{"type":"object","description":"\u202Ex"}`)
		}},
		"value of a call": {"call.args.a", codestore.Tool, "", func(s *codestore.Spec) {
			s.Runtime, s.Call = codestore.Declarative, &codestore.Fixed{Tool: "wiki_get", Args: map[string]codestore.Value{"a": {Value: json.RawMessage(`"` + sealed + `"`)}}}
		}},
		"argument of a prompt": {"arguments", codestore.Prompt, "Say {{a}}.", func(s *codestore.Spec) {
			s.Input, s.Arguments = nil, []codestore.Argument{{Name: "a", Description: hidden}}
		}},
		"code":     {"", codestore.Tool, "x = \"" + sealed + "\"\n", func(*codestore.Spec) {}},
		"document": {"", codestore.Document, "Read " + hidden, func(s *codestore.Spec) { s.Input = nil }},
	} {
		spec := tool
		c.edit(&spec)
		b, err := codestore.Build(codestore.Identity{Collection: "ops", Item: "greet", Kind: c.kind, Number: 1}, spec, c.code, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.ContainsFunc(b.Problems(c.code), func(p codestore.Problem) bool { return p.Field == c.field && !p.Warning }) {
			t.Errorf("%s: %+v", name, b.Problems(c.code))
		}
	}
}

// The names of arguments are such that every app takes the tool.
func TestArgumentNames(t *testing.T) {
	for name, want := range map[string]bool{"path": true, "max-size.v2": true, "größe": false, "a b": false, strings.Repeat("x", 65): false, "": false} {
		in, err := json.Marshal(map[string]any{"type": "object", "properties": map[string]any{name: map[string]any{"type": "string"}}, "additionalProperties": false})
		if err != nil {
			t.Fatal(err)
		}
		b, err := codestore.Build(codestore.Identity{Collection: "ops", Item: "greet", Kind: codestore.Tool, Number: 1}, codestore.Spec{Description: "Does it.", Input: in}, "x = 1\n", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := !codestore.Blocking(b.Problems("x = 1\n")); got != want {
			t.Errorf("%q: %t, want %t", name, got, want)
		}
	}
}

func FuzzSuspicions(f *testing.F) {
	for _, s := range []string{"a\u200bb", "\xff\xfe", "рay", "password = \"Tr0ub4dor&3x\"", "\ufe00\ufe01", madeUpKey, "-----BEGIN PRIVATE KEY-----"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		lines := strings.Count(s, "\n") + 1
		for _, p := range codestore.Suspicions(s) {
			if p.Line < 1 || p.Line > lines || p.Message == "" {
				t.Fatalf("%q: %+v", s, p)
			}
		}
		codestore.SuspicionsInJSON(json.RawMessage(s))
	})
}
