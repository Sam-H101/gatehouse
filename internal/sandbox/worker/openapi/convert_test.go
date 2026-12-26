package openapi

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/schema"
)

// one reads a schema as the body of an operation and returns what became of it.
func one(t *testing.T, version, body string, answer bool) string {
	t.Helper()
	doc := `{"openapi":"` + version + `","paths":{"/a":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","additionalProperties":{},"properties":{"x":` + body + `}}}}}}}},` +
		`"components":{"schemas":{"Node":{"type":"object","description":"A node.","properties":{"next":{"$ref":"#/components/schemas/Node"}}},"Id":{"type":"string","minLength":3}}}}`
	if answer {
		doc = strings.Replace(doc, `"requestBody":{"required":true,`, `"responses":{"200":{`, 1)
		doc = strings.Replace(doc, `}}}}}}}},"components"`, `}}}}}}}}},"components"`, 1)
	}
	root, err := parse([]byte(doc))
	if err != nil {
		t.Fatal(err, doc)
	}
	d := &document{root: root, found: map[string]any{}}
	at := "#/paths/~1a/post/requestBody/content/application~1json/schema/properties/x"
	if answer {
		at = "#/paths/~1a/post/responses/200/content/application~1json/schema/properties/x"
	}
	v, err := d.find(at)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.fit([]int{4}, 32<<10, answer, func(s *shaper) (*object, error) {
		x, err := s.shape(v, 0)
		props := &object{}
		props.set("x", x)
		return &object{names: []string{"type", "properties"}, values: map[string]any{"type": "object", "properties": props}}, err
	})
	if err != nil {
		return err.Error()
	}
	return strings.TrimSuffix(strings.TrimPrefix(string(b), `{"type":"object","properties":{"x":`), "}}")
}

func TestSchemas(t *testing.T) {
	long := `["` + strings.Join(strings.Split(strings.TrimSuffix(numbered("v%d,", 201), ","), ","), `","`) + `"]`
	for _, c := range []struct{ name, in, want string }{
		{"plain", `{"type":"string"}`, `{"type":"string"}`},
		{"everything goes", `{}`, `{}`},
		{"unknown words", `{"type":"string","xml":{},"x-a":1,"discriminator":{},"$comment":"c"}`, `{"type":"string"}`},
		{"unknown type", `{"type":"file"}`, `{}`},
		{"null in 3.0", `{"type":"string","nullable":true}`, `{"type":["string","null"]}`},
		{"null in 3.1", `{"type":["string","null"]}`, `{"type":["string","null"]}`},
		{"null as a form", `{"anyOf":[{"type":"integer"},{"type":"null"}]}`, `{"type":["integer","null"]}`},
		{"null in enum", `{"type":"string","nullable":true,"enum":["a","b"]}`, `{"type":["string","null"],"enum":["a","b",null]}`},
		{"no type, properties", `{"properties":{"a":{}}}`, `{"type":"object","properties":{"a":{}}}`},
		{"no type, items", `{"items":{"type":"string"}}`, `{"type":"array","items":{"type":"string"}}`},
		{"a list of anything", `{"type":"array"}`, `{"type":"array","items":{}}`},
		{"integer and number", `{"type":["integer","number"]}`, `{"type":"number"}`},
		{"limits of 3.0", `{"type":"integer","minimum":1,"exclusiveMinimum":true,"maximum":9,"exclusiveMaximum":false}`, `{"type":"integer","exclusiveMinimum":1,"maximum":9}`},
		{"limits of 3.1", `{"type":"number","exclusiveMinimum":0.5}`, `{"type":"number","exclusiveMinimum":0.5}`},
		{"limits without sense", `{"type":"string","minLength":-1,"maxLength":1.5,"multipleOf":0,"minimum":"3"}`, `{"type":"string"}`},
		{"known format", `{"type":"string","format":"date"}`, `{"type":"string","format":"date"}`},
		{"other format", `{"type":"string","format":"password"}`, `{"type":"string"}`},
		{"default", `{"type":"integer","default":5}`, `{"type":"integer","description":"Default: 5."}`},
		{"example", `{"type":"string","example":"a"}`, `{"type":"string","examples":["a"]}`},
		{"pattern", `{"type":"string","pattern":"^a+$"}`, `{"type":"string","pattern":"^a+$"}`},
		{"pattern of JavaScript", `{"type":"string","pattern":"^(?!a)b$"}`, `{"type":"string","description":"Pattern: ^(?!a)b$"}`},
		{"long enum", `{"type":"string","enum":` + long + `}`, `{"type":"string","description":"One of 201 values, for example \"v0\", \"v1\", \"v2\", \"v3\", \"v4\"."}`},
		{"enum of YAML", `{"type":"string","enum":[false,1.0,"a","a"]}`, `{"type":"string","enum":["false","1.0","a"]}`},
		{"enum of objects", `{"enum":[{"a":1}]}`, `{}`},
		{"read-only", `{"type":"object","required":["a","b","c"],"properties":{"a":{"type":"string","readOnly":true},"b":{"type":"string","writeOnly":true}}}`, `{"type":"object","properties":{"b":{"type":"string"}},"required":["b"]}`},
		{"closed", `{"type":"object","properties":{"a":{}},"additionalProperties":false}`, `{"type":"object","properties":{"a":{}},"additionalProperties":false}`},
		{"closed, with patterns", `{"type":"object","patternProperties":{"^x":{}},"additionalProperties":false}`, `{"type":"object"}`},
		{"a map", `{"type":"object","additionalProperties":{"type":"integer"}}`, `{"type":"object","additionalProperties":{"type":"integer"}}`},
		{"reference", `{"$ref":"#/components/schemas/Id"}`, `{"type":"string","minLength":3}`},
		{"reference with a text", `{"$ref":"#/components/schemas/Id","description":"Whose."}`, `{"type":"string","minLength":3,"description":"Whose."}`},
		{"recursion", `{"$ref":"#/components/schemas/Node"}`, `{"type":"object","description":"A node.","properties":{"next":{"type":"object","description":"Another Node, in the form that is described above."}}}`},
		{
			"allOf", `{"allOf":[{"$ref":"#/components/schemas/Id"},{"maxLength":9}],"description":"Both."}`,
			`{"description":"Both.","type":"string","minLength":3,"maxLength":9}`,
		},
		{
			"allOf of objects", `{"allOf":[{"type":"object","required":["a"],"properties":{"a":{"type":"string"}},"additionalProperties":false},{"type":"object","required":["b"],"properties":{"b":{"type":"string"},"a":{"maxLength":2}}}]}`,
			`{"type":"object","properties":{"a":{"type":"string","maxLength":2},"b":{"type":"string"}},"required":["a","b"]}`,
		},
		{"oneOf", `{"oneOf":[{"type":"string"},{"type":"integer"}]}`, `{"anyOf":[{"type":"string"},{"type":"integer"}]}`},
		{"one form", `{"oneOf":[{"type":"string"}]}`, `{"type":"string"}`},
		{"a form that is anything", `{"anyOf":[{"type":"string"},{}]}`, `{}`},
		{"not", `{"type":"string","not":{"enum":["a"]}}`, `{"type":"string"}`},
		{"tuple", `{"type":"array","prefixItems":[{"type":"string"}],"items":false}`, `{"type":"array","items":{}}`},
		{"a schema that is a word", `"string"`, `{}`},
		{"deep", `{"items":{"items":{"items":{"items":{"items":{"items":{"type":"string"}}}}}}}`, `{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"array","items":{}}}}}}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := one(t, "3.1.0", c.in, false); got != c.want {
				t.Errorf("\n got %s\nwant %s", got, c.want)
			}
		})
	}
	for _, c := range []struct{ name, in, want string }{
		{"nothing is required", `{"type":"object","required":["a"],"properties":{"a":{"type":"string","enum":["x"],"maxLength":3}},"additionalProperties":false}`, `{"type":["object","null"],"properties":{"a":{"type":["string","null"]}}}`},
		{"write-only", `{"type":"object","properties":{"a":{"writeOnly":true},"b":{"readOnly":true}}}`, `{"type":["object","null"],"properties":{"b":{}}}`},
		{"forms", `{"oneOf":[{"type":"string"},{"type":"integer"}]}`, `{}`},
	} {
		t.Run("answer, "+c.name, func(t *testing.T) {
			if got := one(t, "3.0.0", c.in, true); got != c.want {
				t.Errorf("\n got %s\nwant %s", got, c.want)
			}
		})
	}
}

// Whatever the document allows, the tool allows. A call that is refused here for something else than a mistake of its caller could never be made.
func TestNothingGoodIsRefused(t *testing.T) {
	for _, c := range []struct {
		in   string
		good []string
	}{
		{`{"oneOf":[{"type":"object","properties":{"a":{"type":"string"}}},{"type":"object","properties":{"b":{"type":"string"}}}]}`, []string{`{}`, `{"a":"1"}`, `{"a":"1","b":"2"}`}},
		{`{"allOf":[{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false},{"properties":{"b":{"type":"string"}}}]}`, []string{`{"a":"1","b":"2"}`}},
		{`{"type":"string","enum":["a"],"nullable":true}`, []string{`"a"`, `null`}},
		{`{"$ref":"#/components/schemas/Node"}`, []string{`{"next":{"next":{"next":{}}}}`}},
		{`{"type":"string","pattern":"^(?=a).*$"}`, []string{`"abc"`}},
		{`{"type":"array","prefixItems":[{"type":"string"},{"type":"integer"}]}`, []string{`["a",1]`}},
		{`{"type":"object","patternProperties":{"^x-":{"type":"string"}},"additionalProperties":false}`, []string{`{"x-a":"b"}`}},
		{`{"anyOf":[{"$ref":"#/components/schemas/Id"},{"type":"null"}]}`, []string{`"abc"`, `null`}},
		{`{"type":"object","required":["id"],"properties":{"id":{"type":"string","readOnly":true}}}`, []string{`{}`}},
	} {
		s, err := schema.Compile([]byte(one(t, "3.1.0", `{"type":"object","properties":{"v":`+c.in+`}}`, false)))
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range c.good {
			if _, err := s.Decode([]byte(`{"v":` + v + `}`)); err != nil {
				t.Errorf("%s refuses %s: %v", c.in, v, err)
			}
		}
	}
}

func TestStyles(t *testing.T) {
	list, object := `{"type":"array","items":{"type":"string"}}`, `{"type":"object","properties":{"a":{"type":"string"}}}`
	for _, c := range []struct{ in, more, schema, want string }{
		{"query", ``, `{"type":"string"}`, ``},
		{"query", ``, list, `repeat`},
		{"query", `"explode":false,`, list, `comma`},
		{"query", `"style":"form","explode":true,`, list, `repeat`},
		{"query", `"style":"spaceDelimited","explode":false,`, list, `space`},
		{"query", `"style":"pipeDelimited","explode":false,`, list, `pipe`},
		{"query", `"style":"deepObject","explode":true,`, list, `deep`},
		{"query", `"style":"deepObject","explode":true,`, object, `deep`},
		{"query", ``, object, `spread`},
		{"query", `"explode":false,`, object, `-`},
		{"query", ``, `{"type":"array","items":{"type":"object"}}`, `-`},
		{"path", ``, list, `comma`},
		{"path", `"style":"matrix",`, list, `!`},
		{"path", ``, object, `!`},
		{"header", ``, list, `comma`},
		{"header", ``, object, `-`},
		{"body", ``, list, `!`},
	} {
		path := "/a"
		if c.in == "path" {
			path = "/a/{p}"
		}
		d, err := Read(fmt.Appendf(nil, `{"openapi":"3.0.0","paths":{%q:{"get":{"parameters":[{"in":%q,"name":"p","required":%v,%s"schema":%s}]}}}}`, path, c.in, c.in == "path" || c.in == "body", c.more, c.schema))
		if err != nil {
			t.Fatal(err)
		}
		sound(t, d)
		got := "!" // the whole operation is left out
		if len(d.Operations) == 1 {
			var at map[string]map[string]string
			if err := json.Unmarshal(d.Operations[0].Params, &at); err != nil {
				t.Fatal(err)
			}
			got = "-" // only the parameter
			if p, ok := at["p"]; ok {
				got = p["style"]
			} else if !strings.Contains(d.Operations[0].Description, "Not available here: p.") {
				t.Errorf("%+v: nobody hears that the parameter is missing: %s", c, d.Operations[0].Description)
			}
		}
		if got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestNames(t *testing.T) {
	for id, want := range map[string]string{
		"getUserByID":      "get_user_by_id",
		"HTTPServerStart":  "http_server_start",
		"list-things":      "list_things",
		"Users.get_by_id":  "users_get_by_id",
		"listOAuthClients": "list_oauth_clients",
		"getURLs":          "get_urls",
		"123go":            "post_123go",
		"":                 "post_v1_items_id",
		"!?":               "post_v1_items_id",
		"PostCustomersCustomerBankAccountsIdVerify":              "post_bank_accounts_id_verify",
		"thisIsAnExtremelyLongOperationNameThatNobodyCanEverUse": "this_name_that_nobody_can_ever_use",
		strings.Repeat("x", 200):                                 strings.Repeat("x", 35),
		"списокКниг":                                             "post_v1_items_id",
	} {
		if got := (slugs{}).name(id, "POST", "/v1/items/{id}"); got != want {
			t.Errorf("%q: %q, want %q", id, got, want)
		}
	}
	taken := slugs{}
	var all []string
	for range 12 {
		all = append(all, taken.name(strings.Repeat("ab", 30), "GET", "/"))
	}
	if n := len(slices.Compact(slices.Sorted(slices.Values(all)))); n != 12 || len(all[11]) > maxSlug {
		t.Error(all)
	}
	for name, want := range map[string]string{
		"filter[status]": "filter_status", "X-Trace-Id": "X_Trace_Id", "$top": "top", "ids[]": "ids", "2nd": "query_2nd", "...": "query", "名前": "query",
		"_id": "id", strings.Repeat("a", 100): strings.Repeat("a", 64),
	} {
		if got := argument(name, "query"); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	if got := argument("X-Trace-Id", "header"); got != "x_trace_id" {
		t.Error(got)
	}
}
