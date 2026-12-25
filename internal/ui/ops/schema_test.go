package ops_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/ui/ops"
)

func TestReadSchema(t *testing.T) {
	for name, c := range map[string]struct {
		schema string
		want   []string // path type rules; * needed
		whole  bool
	}{
		"nothing":    {`{"type":"object"}`, nil, true},
		"empty":      {``, nil, true},
		"no object":  {`[1]`, nil, true},
		"yes":        {`true`, nil, true},
		"broken":     {`{"properties":{"a":`, nil, true},
		"a list too": {`{"properties":[1]}`, nil, false},
		"the order and what is needed": {
			`{"type":"object","required":["b"],"properties":{"b":{"type":"string"},"a":{"type":"integer"},"c":{"type":"boolean"},"d":{"type":"number"}}}`,
			[]string{"b* Text", "a Whole number", "c Yes or no", "d Number"},
			true,
		},
		"limits": {
			`{"properties":{"a":{"type":"string","minLength":1,"maxLength":1},"b":{"type":"string","minLength":1},"c":{"type":"string","minLength":0,"maxLength":5},"d":{"type":"integer","minimum":1,"maximum":1e3},
			"e":{"type":"number","exclusiveMinimum":0,"exclusiveMaximum":1.5,"multipleOf":0.1},"f":{"type":"array","minItems":2,"uniqueItems":true,"items":{"type":"string","maxLength":9}}}}`,
			[]string{"a Text [exactly 1 character]", "b Text [at least 1 character]", "c Text [0 to 5 characters]", "d Whole number [1 to 1e3]", "e Number [more than 0; less than 1.5; a multiple of 0.1]", "f List of texts [each: at most 9 characters; at least 2 entries; no entry twice]"},
			true,
		},
		"values": {
			`{"properties":{"a":{"type":"string","enum":["x","two words",""],"default":"x"},"b":{"enum":[1,null,true]},"c":{"const":{"k":1}},"d":{"type":"string","format":"date-time"},"e":{"type":"string","format":"odd\u202e","pattern":"^a\u202e$","enum":["\u202e",{"\u202e":1}]}}}`,
			[]string{`a Text [one of x, "two words", ""; if missing: x]`, "b One of a few values [one of 1, null, true]", `c One of a few values [always {"k":1}]`, "d Text [a date and time such as 2026-01-31T09:30:00Z]", `e Text [of the format odd\u202e; fits the pattern ^a\u202e$; one of "\u202e", {"\u202e":1}]`},
			true,
		},
		"values that hide": {
			"{\"properties\":{\"a\":{\"enum\":[{\"\u2800\":1},\"\u2800\",\"\u202e\"]}}}", []string{`a One of a few values [one of {"\u2800":1}, "\u2800", "\u202e"]`}, true,
		},
		"within": {
			`{"properties":{"o":{"type":"object","required":["p"],"properties":{"p":{"type":"array","items":{"type":"object","properties":{"q":{"type":"string"}}}}}},"m":{"type":"object","additionalProperties":{"type":"integer"}},"l":{"type":"array"},"ll":{"type":"array","items":{"type":"array","items":{"type":"string"}}}}}`,
			[]string{"o Object", "o.p* List of objects", "o.p[].q Text", "m Object with names of your choice and whole numbers", "l List", "ll List of lists of texts"},
			true,
		},
		"may be null": {
			`{"properties":{"a":{"type":["string","null"]},"b":{"anyOf":[{"type":"integer","minimum":3},{"type":"null"}]},"c":{"type":["string","integer"]},"d":{"oneOf":[{"type":"null"},{"$ref":"#/$defs/x"}]}},"$defs":{"x":{"type":"object","properties":{"y":{"type":"boolean"}}}}}`,
			[]string{"a Text", "b Whole number [at least 3]", "c Text or Whole number", "d Object", "d.y Yes or no"},
			true,
		},
		"references": {
			`{"properties":{"a":{"$ref":"#/$defs/a~1b","description":"mine"},"b":{"$ref":"https://example.com/x"},"c":{"$ref":"#/$defs/none"}},"$defs":{"a/b":{"type":"string","description":"theirs"}}}`,
			[]string{"a Text (mine)", "b Anything", "c Anything"},
			false,
		},
		"in circles": {
			`{"properties":{"a":{"$ref":"#/$defs/a"},"t":{"$ref":"#/$defs/tree"}},"$defs":{"a":{"$ref":"#/$defs/a"},"tree":{"type":"object","properties":{"left":{"$ref":"#/$defs/tree"}}}}}`,
			[]string{"a Anything", "t Object", "t.left Object", "t.left.left Object", "t.left.left.left Object", "t.left.left.left.left Object", "t.left.left.left.left.left Object"},
			false,
		},
		"more than a table can say": {`{"properties":{"a":{"oneOf":[{"type":"string"},{"type":"integer"}]},"b":true}}`, []string{"a Anything", "b Anything"}, false},
		"of other types": {
			`{"required":"a","properties":{"a":{"type":7,"minLength":"x","description":[],"enum":{},"items":3},"b":{"type":"odd\u202e"}}}`, []string{"a One of a few values", `b odd\u202e`}, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := ops.ReadSchema(json.RawMessage(c.schema))
			var lines []string
			for _, f := range got.Fields {
				line := f.Path
				if f.Must {
					line += "*"
				}
				line += " " + f.Type
				if len(f.Rules) > 0 {
					line += " [" + strings.Join(f.Rules, "; ") + "]"
				}
				if f.Text != "" {
					line += " (" + f.Text + ")"
				}
				lines = append(lines, line)
			}
			if !slices.Equal(lines, c.want) || got.Whole != c.whole {
				t.Errorf("whole: %v, fields:\n%s", got.Whole, strings.Join(lines, "\n"))
			}
		})
	}

	// Short schemas without an end.
	for _, s := range []string{
		`{"properties":{"a":{"type":["array","object"],"items":{"$ref":"#/properties/a"},"additionalProperties":{"$ref":"#/properties/a"},"properties":{"b":{"$ref":"#/properties/a"},"c":{"$ref":"#/properties/a"}}}}}`,
		`{"properties":{"a":{"anyOf":[{"$ref":"#/properties/a"},{"type":"null"}],"oneOf":[{"$ref":"#/properties/a"},{"type":"null"}],"items":{"$ref":"#/properties/a"}}}}`,
		`{"properties":{"a":{"type":"object","additionalProperties":{"$ref":"#/properties/a"}}}}`,
		`{"properties":{"a":{"type":["array"` + strings.Repeat(`,"array"`, 50) + `],"items":{"$ref":"#/properties/a"}}}}`,
	} {
		began := time.Now()
		got := ops.ReadSchema(json.RawMessage(s))
		if spent := time.Since(began); got.Whole || len(got.Fields) == 0 || len(got.Fields) > ops.SchemaFields || spent > 3*time.Second {
			t.Errorf("%s: %d fields after %s, whole: %v", s, len(got.Fields), spent, got.Whole)
		}
		for _, f := range got.Fields {
			if n := len(strings.Join(f.Rules, "")) + len(f.Type); n > 20_000 {
				t.Errorf("%s: %d characters about one field", s, n)
			}
		}
	}

	// A long definition that many arguments use, each of them several times.
	big := `{"properties":{"p0":{"$ref":"#/$defs/list"}`
	for i := range 199 {
		big += fmt.Sprintf(`,"p%d":{"$ref":"#/$defs/list"}`, i+1)
	}
	big += `},"$defs":{"list":{"type":"array","items":{"$ref":"#/$defs/long"}},"long":{"type":"string","description":"` + strings.Repeat("long ", 40_000) + `"}}}`
	if got := ops.ReadSchema(json.RawMessage(big)); got.Whole || len(got.Fields) == 0 {
		t.Errorf("%d fields without an end to the work, whole: %v", len(got.Fields), got.Whole)
	}

	var many strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&many, `,"f%d":{"type":"string"}`, i)
	}
	if got := ops.ReadSchema(json.RawMessage(`{"properties":{` + many.String()[1:] + `}}`)); len(got.Fields) != ops.SchemaFields || got.Whole {
		t.Errorf("%d fields, whole: %v", len(got.Fields), got.Whole)
	}
}

// Schemas of stored tools come from people. Whatever they write, the page of the tool is small, comes at once and is harmless.
func FuzzSchema(f *testing.F) {
	for _, s := range []string{
		ticketSchema, filesSchema, `{"properties":{"a":{"$ref":"#/$defs/a"}},"$defs":{"a":{"$ref":"#/$defs/a"}}}`, `{"properties":{"a":{"items":{"items":{"items":{}}}}}}`, `{"properties":{"a\u202e<script>":{"type":"string","enum":["</td>"]}}}`,
		`{"properties":{"a":{"anyOf":[{"anyOf":[{"anyOf":[]}]}]}}}`, `{"$ref":"#"}`, `{"properties":{"a":{"type":["array","object"],"items":{"$ref":"#/properties/a"},"properties":{"b":{"$ref":"#/properties/a"}}}}}`, `{"a":1,"a":2}`, "\xff", `{"properties":{"\ud800":{}}}`,
	} {
		f.Add([]byte(s))
	}
	w := newWorld(noon)
	a := newApp(f, w)
	f.Fuzz(func(t *testing.T, raw []byte) {
		got := ops.ReadSchema(raw)
		if len(got.Fields) > ops.SchemaFields {
			t.Errorf("%d fields", len(got.Fields))
		}
		if len(raw) > 5000 {
			return
		}
		w.set(func() { w.tools[0].Input, w.tools[0].Output = raw, raw })
		page := a.visitor(t).get("/tools/" + w.tools[0].Name).is(200)
		if m := hidden.FindString(page.body); m != "" || strings.Count(page.body, "<script") != 2 { // those of the frame
			t.Errorf("%q hides something or runs something: %+q", raw, m)
		}
	})
}
