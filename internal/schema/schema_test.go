package schema_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/schema"
)

var _ catalog.Validator = (*schema.Schema)(nil)

func compile(t testing.TB, raw string) *schema.Schema {
	t.Helper()
	s, err := schema.Compile(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("%.200s: %v", raw, err)
	}
	return s
}

func TestDecode(t *testing.T) {
	s := compile(t, `{"type":"object","properties":{
		"n":{"type":"integer","maximum":9007199254740992},
		"f":{"type":"number","minimum":1.1},
		"l":{"type":"array","items":{"type":"number","minimum":5}},
		"p":{"type":"string","maxLength":5},
		"d":{"type":"integer","default":7},
		"any":{}},"additionalProperties":false}`)
	for _, tc := range []struct {
		name, in string
		kind     core.Kind // empty: accepted
	}{
		{"empty", ``, ""},
		{"null", `null`, ""},
		{"exactly 2^53", `{"n":9007199254740992}`, ""},
		{"2^53+1 over the maximum", `{"n":9007199254740993}`, core.Invalid},
		{"integer 3.0", `{"n":3.0}`, ""},
		{"boundary 1.1", `{"f":1.1}`, ""},
		{"below 1.1", `{"f":1.09}`, core.Invalid},
		{"huge exponent", `{"l":[` + strings.Repeat("1e999999,", 10000) + `6]}`, core.Invalid},
		{"25-digit integer", `{"any":1234567890123456789012345}`, core.Invalid},
		{"duplicate name", `{"p":"a","p":"b"}`, core.Invalid},
		{"duplicate through an escape", `{"p":"a","\u0070":"b"}`, core.Invalid},
		{"other case", `{"P":"a"}`, core.Invalid},
		{"too deep", `{"any":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`, core.Invalid},
		{"trailing data", `{} {}`, core.Invalid},
		{"trailing garbage", `{} x`, core.Invalid},
		{"array root", `[]`, core.Invalid},
		{"text root", `"{}"`, core.Invalid},
		{"invalid UTF-8", "{\"p\":\"\xff\"}", core.Invalid},
		{"cut off", `{"p":"a"`, core.Invalid},
	} {
		start := time.Now()
		_, err := s.Decode(json.RawMessage(tc.in))
		if tc.kind == "" && err != nil || tc.kind != "" && !core.Is(err, tc.kind) {
			t.Errorf("%s: %v", tc.name, err)
		}
		inTime(t, tc.name, 200*time.Millisecond, time.Since(start), func() { _, _ = s.Decode(json.RawMessage(tc.in)) })
	}
}

func TestSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, schema, in string
		ok               bool
	}{
		{"optional object with an inner default and a required field, not sent", `{"type":"object","properties":{"opts":{"type":"object","required":["id"],"properties":{"id":{"type":"string"},"limit":{"type":"integer","default":5}}}}}`, `{}`, true},
		{"19.99 is a multiple of 0.01", `{"type":"object","properties":{"price":{"type":"number","multipleOf":0.01}}}`, `{"price":19.99}`, true},
		{"0.3 is a multiple of 0.1", `{"type":"object","properties":{"price":{"type":"number","multipleOf":0.1}}}`, `{"price":0.3}`, true},
		{"enum of integers", `{"type":"object","properties":{"n":{"enum":[1,2]}}}`, `{"n":2}`, true},
		{"enum 2^53+1, exact value", `{"type":"object","properties":{"n":{"enum":[9007199254740993]}}}`, `{"n":9007199254740993}`, true},
		{"enum 2^53+1, neighbour", `{"type":"object","properties":{"n":{"enum":[9007199254740993]}}}`, `{"n":9007199254740992}`, false},
		{"int64 bounds", `{"type":"object","properties":{"n":{"type":"integer","minimum":-9223372036854775808,"maximum":9223372036854775807}}}`, `{"n":9223372036854775807}`, true},
		{"draft-07", `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","definitions":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/definitions/a"}}}`, `{"x":"y"}`, true},
		{"draft-07 with an integer", `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","definitions":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/definitions/a"}}}`, `{"x":1}`, false},
		{"keyword in another case is unknown", `{"type":"object","properties":{"x":{"type":"string","maxlength":2}}}`, `{"x":"abc"}`, true},
		{"format is a comment", `{"type":"object","properties":{"x":{"type":"string","format":"email"}}}`, `{"x":"abc"}`, true},
		{"unique objects", `{"type":"object","properties":{"x":{"uniqueItems":true}}}`, `{"x":[{"a":1},{"a":1}]}`, false},
	} {
		_, err := compile(t, tc.schema).Decode(json.RawMessage(tc.in))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestValuesAreExact(t *testing.T) {
	s := compile(t, `{"type":"object","properties":{"d":{"type":"integer","default":7},"big":{"type":"integer","default":9007199254740993}}}`)
	want := map[string]any{"d": int64(7), "big": int64(9007199254740993)}
	for _, in := range []string{`{}`, `{"d":7,"big":9007199254740993}`} {
		if got, err := s.Decode(json.RawMessage(in)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %#v, %v", in, got, err)
		}
	}
	got, err := s.Decode(json.RawMessage(`{"u":18446744073709551615,"f":0.5,"e":1e2,"l":[1,"a",null,true]}`))
	want = map[string]any{"d": int64(7), "big": int64(9007199254740993), "u": uint64(18446744073709551615), "f": 0.5, "e": int64(100), "l": []any{int64(1), "a", nil, true}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%#v, %v", got, err)
	}
	// Beyond 64 bits a whole number is good when it keeps all its digits.
	if got, err = s.Decode(json.RawMessage(`{"a":200000000000000000000}`)); err != nil || got["a"] != 2e20 {
		t.Errorf("%#v, %v", got, err)
	}
	if got, err = s.Decode(json.RawMessage(`{"a":100000000000000000001}`)); !core.Is(err, core.Invalid) {
		t.Errorf("a digit was lost: %#v, %v", got, err)
	}
}

func TestDefaultsAreNotShared(t *testing.T) {
	s := compile(t, `{"type":"object","properties":{"o":{"type":"object","default":{"l":[1,2]},"properties":{"n":{"default":3}}}}}`)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			m, err := s.Decode(nil)
			if err != nil || fmt.Sprint(m) != "map[o:map[l:[1 2] n:3]]" {
				t.Errorf("%v %v", m, err)
				return
			}
			m["o"].(map[string]any)["l"].([]any)[0] = "changed"
			m["o"].(map[string]any)["x"] = true
		})
	}
	wg.Wait()
}

func TestErrorNamesTheArgument(t *testing.T) {
	s := compile(t, `{"type":"object","required":["path"],"additionalProperties":false,"properties":{
		"path":{"type":"string","minLength":2,"maxLength":10},
		"mode":{"enum":["fast","safe"]},
		"limit":{"type":"integer","minimum":1,"maximum":100},
		"ref":{"type":"string","pattern":"^[a-z]+$"},
		"kind":{"const":"x"},
		"tags":{"type":"array","uniqueItems":true,"maxItems":2,"items":{"type":"string"}},
		"edit":{"type":"object","required":["old","new"],"properties":{"old":{"type":"string"},"new":{"type":"string"}}},
		"when":{"anyOf":[{"type":"string"},{"type":"null"}]},
		"target":{"oneOf":[{"type":"string"},{"type":"object","required":["id"],"properties":{"id":{"type":"integer"}}}]}}}`)
	const secret = "MARKER-SECRET-VALUE"
	for _, tc := range []struct{ in, field, text string }{
		{`{}`, "path", `"path" is missing`},
		{`{"path":"` + secret + `"}`, "path", `"path" must have at most 10 characters, it has 19`},
		{`{"path":7}`, "path", `"path" must be string, not number`},
		{`{"path":"ok","mode":"` + secret + `"}`, "mode", `"mode" must be one of "fast", "safe"`},
		{`{"path":"ok","limit":1000}`, "limit", `"limit" must be at most 100`},
		{`{"path":"ok","ref":"` + secret + `"}`, "ref", `"ref" does not match the pattern ^[a-z]+$`},
		{`{"path":"ok","kind":"` + secret + `"}`, "kind", `"kind" must be "x"`},
		{`{"path":"ok","tags":["a","a"]}`, "tags", `"tags" has two equal items, 0 and 1`},
		{`{"path":"ok","tags":["a",1]}`, "tags.1", `"tags.1" must be string, not number`},
		{`{"path":"ok","edit":{"old":"a"}}`, "edit.new", `"edit.new" is missing`},
		{`{"path":"ok","pathh":"` + secret + `"}`, "pathh", `"pathh" is not known`},
		{`{"path":"ok","when":4}`, "when", `"when" must match one of the allowed forms`},
		{`{"path":"ok","target":{"id":"` + secret + `"}}`, "target.id", `"target.id" must be integer, not string`},
		{`{"path":"ok","\u0007\n":1}`, "??", `"??" is not known`},
		{`{"limit":0,"mode":1,"ref":"A","path":"ok"}`, "limit", `"limit" must be at least 1; "mode" must be one of "fast", "safe"; "ref" does not match`},
	} {
		for range 5 { // map order must not show
			_, err := s.Decode(json.RawMessage(tc.in))
			var e *core.Error
			if !errors.As(err, &e) || e.Kind != core.Invalid || e.Field != tc.field || !strings.Contains(e.Message, tc.text) {
				t.Errorf("%s\n got %v (field %q)\nwant %s (field %q)", tc.in, err, e.Field, tc.text, tc.field)
				break
			}
			if strings.Contains(err.Error(), "MARKER") || len(err.Error()) > 1000 {
				t.Errorf("%s: the error quotes the value: %v", tc.in, err)
			}
		}
	}
	long := `{"path":"ok","` + strings.Repeat("n", 100_000) + `":1}`
	if _, err := s.Decode(json.RawMessage(long)); err == nil || len(err.Error()) > 300 {
		t.Errorf("a long name: %d bytes", len(fmt.Sprint(err)))
	}
}

func TestCompileRefuses(t *testing.T) {
	expo := `{"type":"object","$defs":{` + chain(40, "$ref", "#/$defs/") + `},"properties":{"a":{"$ref":"#/$defs/d0"}}}`
	for name, raw := range map[string]string{
		"empty":                             ``,
		"not an object":                     `[]`,
		"no type":                           `{}`,
		"another type":                      `{"type":"string"}`,
		"duplicate name":                    `{"type":"object","type":"object"}`,
		"http reference":                    `{"type":"object","properties":{"a":{"$ref":"http://192.0.2.1/x"}}}`,
		"file reference":                    `{"type":"object","properties":{"a":{"$ref":"file:///etc/passwd"}}}`,
		"unknown $schema":                   `{"$schema":"http://192.0.2.1/x","type":"object"}`,
		"look-ahead":                        `{"type":"object","properties":{"a":{"pattern":"(?!x)"}}}`,
		"2^40 through references":           expo,
		"recursive":                         `{"type":"object","properties":{"child":{"$ref":"#"}}}`,
		"recursive pair":                    `{"type":"object","$defs":{"a":{"properties":{"x":{"$ref":"#/$defs/b"}}},"b":{"items":{"$ref":"#/$defs/a"}}},"properties":{"r":{"$ref":"#/$defs/a"}}}`,
		"anchor":                            `{"type":"object","properties":{"a":{"$ref":"#here"}}}`,
		"dynamic reference":                 `{"type":"object","$dynamicRef":"#x"}`,
		"dangling reference":                `{"type":"object","properties":{"a":{"$ref":"#/$defs/none"}}}`,
		"too large":                         `{"type":"object","description":"` + strings.Repeat("x", 64<<10) + `"}`,
		"percent escape in a pointer":       `{"type":"object","$defs":{"a%62":{},"ab":{"minLength":1}},"properties":{"x":{"$ref":"#/$defs/a%62"}}}`,
		"nested $id":                        `{"type":"object","properties":{"a":{"$id":"http://x.example/a"}}}`,
		"recursion through a data name":     `{"type":"object","properties":{"default":{"items":{"$ref":"#/properties/default"}}}}`,
		"huge number":                       `{"type":"object","properties":{"a":{"multipleOf":1e-999999999}}}`,
		"another huge number":               `{"type":"object","properties":{"a":{"maximum":1e999999999}}}`,
		"default that breaks its schema":    `{"type":"object","properties":{"a":{"type":"integer","default":"x"}}}`,
		"reference into data":               `{"type":"object","properties":{"a":{"enum":[{"$ref":"#/properties/a/enum/0"}]},"b":{"$ref":"#/properties/a/enum/0"}}}`,
		"expression from the caller":        `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"a":{"format":"regex"}}}`,
		"long pattern":                      `{"type":"object","properties":{"a":{"pattern":"` + strings.Repeat("a", 513) + `"}}}`,
		"pattern that expands":              `{"type":"object","properties":{"a":{"pattern":"` + strings.Repeat("(?:[ab]?){1000}", 10) + `"}}}`,
		"many names required":               `{"type":"object","properties":{"l":{"items":{"required":[` + numbered(6000) + `]}}}}`,
		"many names required by one":        `{"type":"object","properties":{"l":{"items":{"dependentRequired":{"a":[` + numbered(6000) + `]}}}}}`,
		"many names required by one, older": `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"l":{"items":{"dependencies":{"a":[` + numbered(6000) + `]}}}}}`,
		"defaults that multiply":            multiplied(800, 5000),
	} {
		start := time.Now()
		_, err := schema.Compile(json.RawMessage(raw))
		if !core.Is(err, core.Invalid) && !core.Is(err, core.TooLarge) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && len(err.Error()) > 700 {
			t.Errorf("%s: an error of %d bytes", name, len(err.Error()))
		}
		inTime(t, name, 300*time.Millisecond, time.Since(start), func() { _, _ = schema.Compile(json.RawMessage(raw)) })
	}
	for name, raw := range map[string]string{
		"shared definition":            `{"type":"object","$defs":{"id":{"type":"string","maxLength":64}},"properties":{"a":{"$ref":"#/$defs/id"},"b":{"$ref":"#/$defs/id"}}}`,
		"property that is called $ref": `{"type":"object","properties":{"$ref":{"type":"string"}}}`,
		"root $id":                     `{"$id":"https://example.com/s","type":"object"}`,
		"names of keywords":            `{"type":"object","properties":{"id":{},"enum":{},"required":{},"default":{},"$id":{}}}`,
		"format regex as a comment":    `{"type":"object","properties":{"a":{"format":"regex"}}}`,
	} {
		if _, err := schema.Compile(json.RawMessage(raw)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// chain builds n definitions, each of which uses the next one twice.
func chain(n int, ref, prefix string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `"d%d":{"allOf":[{%q:"%sd%d"},{%q:"%sd%d"}]},`, i, ref, prefix, i+1, ref, prefix, i+1)
	}
	fmt.Fprintf(&b, `"d%d":{}`, n)
	return b.String()
}

func numbered(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `"%d",`, i)
	}
	return strings.TrimSuffix(b.String(), ",")
}

func rep(n int, s string) string { return strings.TrimSuffix(strings.Repeat(s+",", n), ",") }

// multiplied uses one definition with a long default in many places.
func multiplied(places, length int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"type":"object","$defs":{"b":{"type":"object","properties":{"x":{"default":[%s]}}}},"properties":{`, rep(length, "1"))
	for i := range places {
		fmt.Fprintf(&b, `"p%d":{"default":{},"$ref":"#/$defs/b"},`, i)
	}
	return strings.TrimSuffix(b.String(), ",") + `}}`
}

// Ways to hide exponential work from the walk that counts it.
func TestCostCannotBeHidden(t *testing.T) {
	const n = 24
	cheap := func() string {
		var b strings.Builder
		for i := range n + 1 {
			fmt.Fprintf(&b, `"d%d":{},`, i)
		}
		return strings.TrimSuffix(b.String(), ",")
	}()
	for _, tc := range []struct{ name, schema, in string }{
		{"below a property called enum", `{"type":"object","properties":{"enum":{"$defs":{` + chain(n, "$ref", "#/properties/enum/$defs/") + `},"$ref":"#/properties/enum/$defs/d0"}}}`, `{"enum":1}`},
		{"below a property called default", `{"type":"object","properties":{"default":{"$defs":{` + chain(n, "$ref", "#/properties/default/$defs/") + `},"$ref":"#/properties/default/$defs/d0"}}}`, `{"default":1}`},
		{"keyword in another case", `{"type":"object","$defs":{` + chain(n, "$REF", "#/$defs/") + `},"properties":{"a":{"$REF":"#/$defs/d0"}}}`, `{"a":1}`},
		{"nested $id moves the base", `{"type":"object","$defs":{` + cheap + `},"properties":{"a":{"$id":"http://x.example/a","$defs":{` + chain(n, "$ref", "#/$defs/") + `},"$ref":"#/$defs/d0"}}}`, `{"a":1}`},
		{"recursion on the depth of the data", `{"type":"object","properties":{"const":{"$defs":{"n":{"allOf":[{"items":{"$ref":"#/properties/const/$defs/n"}},{"items":{"$ref":"#/properties/const/$defs/n"}}]}},"$ref":"#/properties/const/$defs/n"}}}`, `{"const":` + strings.Repeat("[", 24) + strings.Repeat("]", 24) + `}`},
	} {
		s, err := schema.Compile(json.RawMessage(tc.schema))
		if err != nil {
			continue
		}
		start := time.Now()
		_, _ = s.Decode(json.RawMessage(tc.in))
		inTime(t, tc.name, time.Second, time.Since(start), func() { _, _ = s.Decode(json.RawMessage(tc.in)) })
	}
}

// inTime fails the test when something took too long. Before it does, it measures twice more: a busy machine is slow once, a
// missing bound every time.
func inTime(t *testing.T, name string, limit, took time.Duration, again func()) {
	t.Helper()
	for try := 1; try < 3 && took > limit; try++ {
		start := time.Now()
		again()
		took = min(took, time.Since(start))
	}
	if took > limit {
		t.Errorf("%s took %v", name, took)
	}
}
