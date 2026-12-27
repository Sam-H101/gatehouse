package mcpwire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"example.com/gatehouse/internal/schema"
)

func TestArguments(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{
			"nothing to do", `{"type":"object","properties":{"b":{"type":"string","pattern":"^a+$"},"a":{"type":"integer","default":5}},"required":["b"],"additionalProperties":false}`,
			`{"type":"object","properties":{"b":{"type":"string","pattern":"^a+$"},"a":{"type":"integer","default":5}},"required":["b"],"additionalProperties":false}`,
		},
		{"empty", `{}`, `{"type":"object","properties":{},"additionalProperties":false}`},
		{"address and dialect", `{"$schema":"http://json-schema.org/draft-07/schema#","$id":"https://example.com/a","type":"object","properties":{}}`, `{"type":"object","properties":{},"additionalProperties":false}`},
		{"open", `{"type":"object","additionalProperties":{"type":"string"},"properties":{"a":true}}`, `{"type":"object","additionalProperties":false,"properties":{"a":true}}`},
		{
			"combinators at the top", `{"type":"object","properties":{"a":{},"b":{}},"anyOf":[{"required":["a"]},{"required":["b"]}],"allOf":[{}],"required":["a","c"]}`,
			`{"type":"object","properties":{"a":{},"b":{}},"required":["a"],"additionalProperties":false}`,
		},
		{
			"the top is a reference", `{"$ref":"#/definitions/Args","definitions":{"Args":{"type":"object","properties":{"a":{"$ref":"#/definitions/A"}}},"A":{"type":"string"}},"$schema":"http://json-schema.org/draft-07/schema#"}`,
			`{"definitions":{"Args":{"type":"object","properties":{"a":{"$ref":"#/definitions/A"}}},"A":{"type":"string"}},"type":"object","properties":{"a":{"$ref":"#/definitions/A"}},"additionalProperties":false}`,
		},
		{
			"recursion", `{"type":"object","properties":{"n":{"$ref":"#/$defs/N"}},"$defs":{"N":{"type":"object","properties":{"v":{},"next":{"$ref":"#/$defs/N","description":"d"}}}}}`,
			`{"type":"object","properties":{"n":{"$ref":"#/$defs/N"}},"$defs":{"N":{"type":"object","properties":{"v":{},"next":{"description":"d"}}}},"additionalProperties":false}`,
		},
		{"the top contains itself", `{"type":"object","properties":{"all":{"type":"array","items":{"$ref":"#"}}}}`, `{"type":"object","properties":{"all":{"type":"array","items":{}}},"additionalProperties":false}`},
		{"recursion below not", `{"type":"object","properties":{"n":{"not":{"type":"array","items":{"$ref":"#/properties/n"}}}}}`, `{"type":"object","properties":{"n":{}},"additionalProperties":false}`},
		{"reference to nothing", `{"type":"object","properties":{"a":{"$ref":"#/$defs/X"},"b":{"$ref":"#anchor"},"c":{"$ref":5}}}`, `{"type":"object","properties":{"a":{},"b":{},"c":{}},"additionalProperties":false}`},
		{"escaped reference", `{"type":"object","properties":{"a":{"$ref":"#/$defs/List%3CT%3E"}},"$defs":{"List<T>":{"type":"array"}}}`, `{"type":"object","properties":{"a":{"$ref":"#/$defs/List<T>"}},"$defs":{"List<T>":{"type":"array"}},"additionalProperties":false}`},
		{"pattern of JavaScript", `{"type":"object","properties":{"a":{"type":"string","pattern":"^(?!x)","maxLength":5}}}`, `{"type":"object","properties":{"a":{"type":"string","maxLength":5}},"additionalProperties":false}`},
		{"expensive pattern", `{"type":"object","properties":{"a":{"type":"string","pattern":"(?:a?){1000}"}}}`, `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}`},
		{"pattern of names", `{"type":"object","properties":{"a":{"patternProperties":{"^(?!x)":{}},"additionalProperties":false,"type":"object"}}}`, `{"type":"object","properties":{"a":{"type":"object"}},"additionalProperties":false}`},
		{
			"keywords that are not supported", `{"type":"object","properties":{"a":{"$id":"x","id":"y","$anchor":"z","$dynamicAnchor":"q","$dynamicRef":"#q","type":"string"},"id":{"type":"string"}}}`,
			`{"type":"object","properties":{"a":{"type":"string"},"id":{"type":"string"}},"additionalProperties":false}`,
		},
		{"a default that is none", `{"type":"object","properties":{"a":{"type":"string","default":null},"b":{"type":["string","null"],"default":null}}}`, `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":["string","null"],"default":null}},"additionalProperties":false}`},
		{"a default that does not fit", `{"type":"object","properties":{"a":{"type":"string","default":5},"b":{"default":1}}}`, `{"type":"object","properties":{"a":{"type":"string"},"b":{}},"additionalProperties":false}`},
		{
			"draft 4", `{"$schema":"http://json-schema.org/draft-04/schema#","type":"object","properties":{"a":{"minimum":5,"exclusiveMinimum":true},"b":{"items":[{"type":"string"}],"additionalItems":false,"type":"array"},"c":{"type":"string","required":true}}}`,
			`{"type":"object","properties":{"a":{"exclusiveMinimum":5},"b":{"prefixItems":[{"type":"string"}],"items":false,"type":"array"},"c":{"type":"string"}},"additionalProperties":false}`,
		},
		{"wrong forms", `{"type":"object","properties":{"a":{"type":"any","enum":[],"description":null,"title":5,"minLength":"3","items":"string"},"b":null}}`, `{"type":"object","properties":{"a":{"items":{}},"b":{}},"additionalProperties":false}`},
		{"number out of range", `{"type":"object","properties":{"a":{"maximum":1e999,"minimum":0,"x-y":{"z":[1e999]}}}}`, `{"type":"object","properties":{"a":{"minimum":0}},"additionalProperties":false}`},
		{"header", `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}}}`, `{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"A"}},"additionalProperties":false}`},
		{
			"hidden text", `{"type":"object","properties":{"a\u200b":{"description":"be\u200bgood\u202e\n\u00e9","enum":["x\u2028","\ud83d\ude00","\udb40\udc41"]}}}`,
			`{"type":"object","properties":{"a\u200b":{"description":"begood\né","enum":["x\u2028","😀","\udb40\udc41"]}},"additionalProperties":false}`,
		},
	} {
		b, err := Arguments(t.Context(), []byte(tc.in))
		if err != nil || string(b) != tc.want {
			t.Errorf("%s: %v\n%s\n%s", tc.name, err, b, tc.want)
			continue
		}
		if again, err := Arguments(t.Context(), b); err != nil || string(again) != string(b) {
			t.Errorf("%s: a second time makes %s, %v", tc.name, again, err)
		}
	}
	for in, want := range map[string]string{
		`{"type":"string"}`: "object", `[]`: "no object", `{`: "not valid JSON", `{"type":"object","type":"object"}`: "twice", `5`: "no object",
		`{"type":"object","oneOf":[{"properties":{"a":{}}}]}`:                                             "oneOf",
		`{"type":"object","properties":{},"allOf":[{"properties":{"a":{}}}]}`:                             "allOf",
		`{"type":"object","properties":{"a":{"$ref":"https://example.com/a.json"}}}`:                      "another document",
		`{"type":"object","properties":{"a":{"$ref":"other.json#/a"}}}`:                                   "another document",
		`{"properties":{"a":` + strings.Repeat(`{"items":`, 250) + `{}` + strings.Repeat(`}`, 250) + `}}`: "levels",
		`{"type":"object","properties":{"` + strings.Repeat("a", 70_000) + `":{}}}`:                       "larger",
		`{"type":"object","description":"` + strings.Repeat("a", maxSchema) + `"}`:                        "larger",
	} {
		if b, err := Arguments(t.Context(), []byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.80s: %.100s, %v", in, b, err)
		}
	}
}

// A schema that is too large in one way loses that, and not the tool.
func TestLargeSchemas(t *testing.T) {
	object := func(n int, one string) string {
		var parts []string
		for i := range n {
			parts = append(parts, fmt.Sprintf(`"a%d":%s`, i, one))
		}
		return `{"type":"object","properties":{` + strings.Join(parts, ",") + `}`
	}
	double := `,"$defs":{"d0":{"type":"string"}` // each has the one before twice: the last has thousands
	for i := 1; i <= 14; i++ {
		double += fmt.Sprintf(`,"d%d":{"type":"object","properties":{"l":{"$ref":"#/$defs/d%d"},"r":{"$ref":"#/$defs/d%d"}}}`, i, i-1, i-1)
	}
	for name, in := range map[string]string{
		"patterns":         object(100, `{"type":"string","pattern":"^[a-z]{1,90}$"}`) + `}`,
		"formats":          object(600, `{"type":"string","format":"date"}`) + `}`,
		"descriptions":     object(100, `{"type":"string","description":"`+strings.Repeat("long ", 200)+`"}`) + `}`,
		"many values":      `{"type":"object","properties":{"a":{"enum":[` + strings.Repeat(`0,`, 6000) + `1]}}}`,
		"references":       `{"type":"object","properties":{"a":{"$ref":"#/$defs/d14"}}` + double + `}}`,
		"chain":            `{"type":"object","properties":{"a":{"$ref":"#/$defs/c0"}},"$defs":{` + chain(300) + `}}`,
		"large definition": `{"type":"object","properties":{"a":{"type":"string"}},"$defs":{"x":` + object(3000, `{"type":"string"}`) + `}}}`,
	} {
		b, err := Arguments(t.Context(), []byte(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		s, err := schema.CompileInput(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := s.Decode([]byte(`{"nobody":1}`)); err == nil {
			t.Errorf("%s: an unknown argument is accepted", name)
		}
	}
}

// What a server sends costs a moment and not minutes, whatever is in it: a page of its list holds hundreds of schemas.
func TestHostileSchemas(t *testing.T) {
	many := func(n int, one string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = strings.ReplaceAll(one, "N", strconv.Itoa(i))
		}
		return strings.Join(parts, ",")
	}
	patterns := func(n int, one string) string {
		return `{"type":"object","properties":{"a":{"allOf":[` + many(n, `{"pattern":"`+one+`"}`) + `]}}}`
	}
	for name, tc := range map[string]struct{ in, want string }{
		"names beside a reference": {`{"$ref":"#/$defs/A",` + many(40_000, `"nN":1`) + `,"$defs":{"A":{"type":"object"}}}`, "parts"},
		"names behind a reference": {`{"$ref":"#/$defs/A","$defs":{"A":{"type":"object",` + many(40_000, `"nN":1`) + `}}}`, "parts"},
		"many definitions":         {`{"$ref":"#/$defs/n1","$defs":{` + many(40_000, `"nN":{}`) + `}}`, "parts"},
		"many arguments":           {`{"type":"object","properties":{` + many(20_000, `"nN":{}`) + `},"required":[` + many(20_000, `"nN"`) + `]}`, "parts"},
		"many numbers":             {`{"type":"object","$defs":{"a":{"enum":[` + many(100_000, `1e9`) + `]}}}`, "parts"},
		"too large":                {`{"type":"object","description":"` + strings.Repeat("a", maxSchema) + `"}`, "larger"},
		// Just small enough to be read.
		"names behind, fewer": {`{"$ref":"#/$defs/A","$defs":{"A":{"type":"object",` + many(9_900, `"nN":1`) + `}}}`, "larger"},
		"arguments, fewer":    {`{"type":"object","properties":{` + many(6_600, `"nN":{}`) + `},"required":[` + many(6_600, `"nN"`) + `]}`, "larger"},
		"keywords that go":    {`{"type":"object","properties":{"a":{` + many(9_900, `"nN":1e999`) + `}}}`, ""},
		// Few parts, and each of them takes long to read.
		"sets of characters":          {patterns(900, `[`+strings.Repeat(`\\pL`, 120)+`]`), ""},
		"sets in any case":            {patterns(900, `(?i)[`+strings.Repeat(`\\pL`, 120)+`]`), ""},
		"ranges in any case":          {patterns(900, `(?i)[`+strings.Repeat(`B-\\x{1e942}`, 35)+`]`), ""},
		"ranges in any case, written": {patterns(900, `(?s-i:a)(?mi)[`+strings.Repeat(`é-𞥂`, 60)+`]`), ""},
		"repetitions":                 {patterns(4_000, `((a{9}){9}){18}`), ""},
		"names that are patterns":     {`{"type":"object","properties":{"a":{"allOf":[` + many(900, `{"patternProperties":{"[`+strings.Repeat(`\\pL`, 120)+`]":{}}}`) + `]}}}`, ""},
	} {
		start := time.Now()
		_, err := Arguments(t.Context(), []byte(tc.in))
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("%s takes %v", name, took)
		}
		if tc.want == "" != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	left, leave := context.WithCancel(t.Context())
	leave()
	if _, err := Arguments(left, []byte(`{"type":"object"}`)); !errors.Is(err, context.Canceled) {
		t.Errorf("nobody waits for it any more: %v", err)
	}
	if b := Answer(left, []byte(`{"type":"object"}`)); b != nil {
		t.Errorf("nobody waits for the answer any more: %s", b)
	}
}

// A schema keeps dozens of ordinary patterns, and few of those that take long to read: as many on a slow machine as on a fast one.
func TestPriceOfPatterns(t *testing.T) {
	for p, want := range map[string]int{`(?i)^[a-z]+$`: 100, `^[a-z][a-z0-9_-]{0,20}$`: 69, `a{400}`: 13, `^\p{L}+$`: 6, `(?i)[é-ü]`: 0} {
		s, kept := &shaper{work: maxWork}, 0
		for range 100 {
			if s.matches(p) {
				kept++
			}
		}
		if kept != want {
			t.Errorf("%.30s stays %d times, want %d", p, kept, want)
		}
	}
}

func chain(n int) string {
	var parts []string
	for i := range n {
		parts = append(parts, fmt.Sprintf(`"c%d":{"items":{"$ref":"#/$defs/c%d"}}`, i, i+1))
	}
	return strings.Join(append(parts, fmt.Sprintf(`"c%d":{}`, n)), ",")
}

func TestAnswer(t *testing.T) {
	if b := Answer(t.Context(), []byte(`{"$schema":"x","type":"object","anyOf":[{"properties":{"a":{}}}]}`)); string(b) != `{"type":"object","anyOf":[{"properties":{"a":{}}}]}` {
		t.Errorf("%s", b)
	}
	for _, in := range []string{`{"type":"array"}`, `{`, `true`, `{"$ref":"https://example.com/a"}`} {
		if b := Answer(t.Context(), []byte(in)); b != nil {
			t.Errorf("%s: %s", in, b)
		}
	}
}

// What the server accepts is never refused by the schema that was made of its own, as long as all arguments are named at the top.
func TestLooser(t *testing.T) {
	for _, tc := range []struct {
		in   string
		good []string
	}{
		{`{"properties":{"a":{"oneOf":[{"type":"object","required":["k"],"properties":{"k":{"$ref":"#/properties/a"}}},{"type":"string"}]}}}`, []string{`{"a":"x"}`, `{"a":{"k":"x"}}`, `{"a":{"k":{"k":"x"}}}`}},
		{`{"properties":{"a":{"not":{"pattern":"^(?!x)"}}}}`, []string{`{"a":5}`, `{"a":"x"}`}},
		{`{"properties":{"a":{"if":{"pattern":"(?=x)"},"then":{"minLength":5},"else":{"maxLength":2}}}}`, []string{`{"a":"b"}`, `{"a":"xxxxx"}`}},
		{`{"properties":{"a":{"contains":{"pattern":"(?=x)"},"maxContains":1}}}`, []string{`{"a":["b","c","x"]}`}},
		{`{"properties":{"a":{"allOf":[{"$ref":"#/$defs/r"}],"unevaluatedProperties":false}},"$defs":{"r":{"properties":{"p":{"$ref":"#/$defs/r"},"q":{}}}}}`, []string{`{"a":{"p":{"q":1},"q":2}}`}},
		{`{"properties":{"a":{"oneOf":[{"pattern":"(?=x)"},{"pattern":"(?=y)"}],"anyOf":[{"type":"string"},{"type":"null"}]}}}`, []string{`{"a":"x"}`}},
		{`{"properties":{"a":{"additionalProperties":false,"patternProperties":{"(?=x)":{}}}}}`, []string{`{"a":{"x":1}}`}},
		{`{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"a":{"not":{"format":"ipv4"}}}}`, []string{`{"a":"x"}`}},
		{`{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"a":{"$ref":"#/definitions/s","maxLength":1}},"definitions":{"s":{"type":"string"}}}`, []string{`{"a":"long"}`}},
		{`{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"a":{"items":[{"type":"string"},{"type":"integer"}],"additionalItems":{"type":"boolean"}}}}`, []string{`{"a":["x",1,true]}`, `{"a":["x"]}`}},
		{`{"$schema":"http://json-schema.org/draft-07/schema#","properties":{"a":{"not":{"dependencies":{"x":["y"]}}}}}`, []string{`{"a":{"x":1}}`}},
	} {
		b, err := Arguments(t.Context(), []byte(tc.in))
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		s, err := schema.CompileInput(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range tc.good {
			if err := reference(tc.in, v); err != nil {
				if !errors.Is(err, errCannot) {
					t.Errorf("the example is wrong: %s with %s: %v", tc.in, v, err)
				}
			}
			if _, err := s.Decode([]byte(v)); err != nil {
				t.Errorf("%s: refuses %s: %v", b, v, err)
			}
		}
	}
}

var errCannot = errors.New("the library cannot read the schema")

// reference checks a value with the schema as the server sent it.
func reference(raw, value string) error {
	read := func(s string) any {
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(s))
		if err != nil {
			return nil
		}
		return v
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if c.AddResource("mem:///x.json", read(raw)) != nil {
		return errCannot
	}
	s, err := c.Compile("mem:///x.json")
	if err != nil {
		return errCannot
	}
	return s.Validate(read(value))
}

func FuzzArguments(f *testing.F) {
	for _, s := range []string{
		`{"type":"object","properties":{"a":{"oneOf":[{"$ref":"#/$defs/r"},{"type":"string","pattern":"(?!x)"}],"default":null}},"$defs":{"r":{"items":{"$ref":"#/$defs/r"}}}}`,
		`{"$ref":"#/definitions/a","definitions":{"a":{"properties":{"b":{"not":{"enum":[1]}},"c":{"if":{"const":1},"then":false}}}}}`,
		`{"properties":{"a":{"type":["string","null"],"x-mcp-header":"a"},"b":{"dependentRequired":{"x":["y"]},"unevaluatedProperties":false,"allOf":[{"properties":{"x":{}}}]}},"required":["a"]}`,
		`{"$schema":"http://json-schema.org/draft-04/schema#","properties":{"a":{"items":[{}],"additionalItems":false,"minimum":1,"exclusiveMinimum":true}}}`,
	} {
		f.Add(s, `{"a":[1,"x",{"b":null}]}`)
	}
	f.Add(`{"propErties":{"a":{}}}`, `{"a":[]}`)
	f.Fuzz(func(t *testing.T, raw, value string) {
		Answer(t.Context(), []byte(raw))
		_, _ = Mirrors([]byte(raw))
		b, err := Arguments(t.Context(), []byte(raw))
		if err != nil {
			return
		}
		s, err := schema.CompileInput(b)
		if err != nil {
			t.Fatalf("%s made %s: %v", raw, b, err)
		}
		var top, known, args map[string]json.RawMessage // no struct: it would take "PROPERTIES" for "properties"
		if json.Unmarshal(b, &top) != nil || json.Unmarshal(top["properties"], &known) != nil || json.Unmarshal([]byte(value), &args) != nil || strings.Contains(raw, "$dynamicRef") {
			return
		}
		for name := range args {
			if _, ok := known[name]; !ok {
				return
			}
		}
		if _, err := s.Decode([]byte(value)); err != nil && reference(raw, value) == nil && !strings.Contains(err.Error(), "are not") && !strings.Contains(err.Error(), "too large") {
			t.Fatalf("%s accepts %s, and %s does not: %v", raw, value, b, err)
		}
	})
}
