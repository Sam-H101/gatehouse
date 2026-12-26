package openapi

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/sandbox/wire"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/tools/connector/params"
)

var update = flag.Bool("update", false, "write testdata/*.golden")

var slugForm = regexp.MustCompile(`^[a-z][a-z0-9_]{0,34}$`)

// sound checks what has to be true for everything that comes out, whatever went in.
func sound(t *testing.T, d *Document) {
	t.Helper()
	ids := map[string]bool{}
	if len(d.Operations)+len(d.Skipped) > wire.MaxOperations || len(d.Servers) > wire.MaxServers || !plain(d.Title) {
		t.Errorf("%d operations, %d left out, %d servers, title %q", len(d.Operations), len(d.Skipped), len(d.Servers), d.Title)
	}
	for _, s := range d.Skipped {
		if s.Reason == "" || len(s.Reason) > wire.MaxReason || !plain(s.Reason) || len(s.Path) > wire.MaxPath || !plain(s.Path) {
			t.Errorf("left out without a good reason: %+v", s)
		}
	}
	for _, o := range d.Operations {
		name := o.Method + " " + o.Path
		if !slugForm.MatchString(o.ID) || ids[o.ID] {
			t.Errorf("%s: the name %q", name, o.ID)
		}
		ids[o.ID] = true
		if o.Description == "" || len(o.Description) > maxDescription+300 || !plain(strings.ReplaceAll(o.Description, "\n", "")) || len(o.Summary) > maxTitle || !plain(o.Summary) {
			t.Errorf("%s: the texts %q, %q", name, o.Summary, o.Description)
		}
		if o.Mutates != (o.Method != "GET" && o.Method != "HEAD") || o.Destructive && !o.Mutates {
			t.Errorf("%s: mutates %v, destructive %v", name, o.Mutates, o.Destructive)
		}
		if len(o.Input) > maxInput || len(o.Output) > maxOutput {
			t.Errorf("%s: %d and %d bytes of schema", name, len(o.Input), len(o.Output))
		}
		if _, err := schema.Compile(o.Input); err != nil {
			t.Errorf("%s: the input schema: %v", name, err)
		}
		if o.Output != nil {
			if _, err := schema.Compile(o.Output); err != nil {
				t.Errorf("%s: the output schema: %v", name, err)
			}
		}
		// Clients and models refuse anything but a plain object at the top, and many do not follow references.
		for _, b := range [][]byte{o.Input, o.Output} {
			var top map[string]json.RawMessage
			if b == nil {
				continue
			}
			if err := json.Unmarshal(b, &top); err != nil || string(top["type"]) != `"object"` || top["properties"] == nil {
				t.Errorf("%s: no plain object: %v %s", name, err, b)
			}
			for _, word := range []string{"oneOf", "anyOf", "allOf", "not", "enum", "$ref", "$defs"} {
				if top[word] != nil {
					t.Errorf("%s: %s at the top", name, word)
				}
			}
			if strings.Contains(string(b), `"$ref":`) && !strings.Contains(string(b), `"$ref":{`) || strings.Contains(string(b), `"oneOf":[`) {
				t.Errorf("%s: %s", name, b)
			}
		}
		// The connector takes it as it is, or the executor says why not. Only things about the path may be left to that.
		p, err := params.Parse(o.Params)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := p.Check(o.Method, o.Path, o.Input); err != nil {
			if _, bad := params.ParseTemplate(o.Path); bad == nil {
				t.Errorf("%s: %v\n%s\n%s", name, err, o.Params, o.Input)
			}
		}
	}
}

// show is a form of the result that people can compare.
func show(d *Document) string {
	var b strings.Builder
	fmt.Fprintf(&b, "title %q\nservers %q\n", d.Title, d.Servers)
	for _, o := range d.Operations {
		fmt.Fprintf(&b, "\n%s %s = %s", o.Method, o.Path, o.ID)
		if o.Mutates {
			b.WriteString(", mutates")
		}
		if o.Destructive {
			b.WriteString(", destructive")
		}
		fmt.Fprintf(&b, "\n  summary     %q\n  description %q\n  input       %s\n  params      %s\n  output      %s\n", o.Summary, o.Description, o.Input, o.Params, o.Output)
	}
	b.WriteString("\n")
	for _, s := range d.Skipped {
		fmt.Fprintf(&b, "left out: %s %s: %s\n", s.Method, s.Path, s.Reason)
	}
	return b.String()
}

// Documents of very different styles. What comes out is in the files *.golden, to be read by people.
func TestDocuments(t *testing.T) {
	files, err := filepath.Glob("testdata/*.*")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, ".golden") {
			continue
		}
		n++
		t.Run(filepath.Base(f), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			d, err := Read(b)
			if err != nil {
				t.Fatal(err)
			}
			sound(t, d)
			golden := f + ".golden"
			if *update {
				if err := os.WriteFile(golden, []byte(show(d)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got := show(d); got != string(want) {
				t.Errorf("it changed; if that is right, run the test with -update\n%s", got)
			}
		})
	}
	if n < 4 {
		t.Errorf("only %d documents", n)
	}
}

// Documents of real APIs, as they are in the test data of a module that this repository uses anyway, and our own.
func TestRealDocuments(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/getkin/kin-openapi").Output()
	if err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(string(out))
	for name, want := range map[string]struct {
		operations int
		reason     string // of those that are left out
	}{
		dir + "/openapi3/testdata/oai_v3_stoplight.json":        {334, ""},
		dir + "/openapi3/testdata/lxkns.yaml":                   {3, ""},
		dir + "/openapi3filter/testdata/fixtures/petstore.json": {25, ""},
		"../../../../api/openapi.json":                          {60, "application/octet-stream"},
	} {
		t.Run(filepath.Base(name), func(t *testing.T) {
			t.Parallel()
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			d, err := Read(b)
			if err != nil {
				t.Fatal(err)
			}
			sound(t, d)
			other := slices.ContainsFunc(d.Skipped, func(x Skipped) bool { return want.reason == "" || !strings.Contains(x.Reason, want.reason) })
			if len(d.Operations) < want.operations || other {
				t.Errorf("%d operations, left out %+v", len(d.Operations), d.Skipped)
			}
		})
	}
}

func TestRefusedDocuments(t *testing.T) {
	const head = `{"openapi":"3.0.0","info":{},"paths":`
	for name, c := range map[string]struct{ doc, want string }{
		"nothing":          {"", "empty"},
		"spaces":           {" \n\t", "empty"},
		"text":             {"hello", "not an OpenAPI document"},
		"list":             {"[]", "not an OpenAPI document"},
		"binary":           {"\x00\x01\x02\x03", "not valid"},
		"other JSON":       {`{"a":1}`, "no \"openapi\""},
		"swagger":          {`{"swagger":"2.0","paths":{}}`, "Swagger 2.0"},
		"version 4":        {`{"openapi":"4.0.0","paths":{}}`, `"4.0.0"`},
		"version 30":       {`{"openapi":"30","paths":{}}`, `"30"`},
		"no paths":         {head + `{}}`, "no paths"},
		"paths is a list":  {head + `[]}`, "no paths"},
		"broken JSON":      {head + `{"/a":{"get":}}}`, "byte"},
		"more after it":    {head + `{"/a":{"get":{}}}} {}`, "more follows"},
		"a name twice":     {head + `{"/a":{"get":{},"get":{}}}}`, "twice"},
		"a name twice, Y":  {"openapi: 3.0.0\npaths:\n  /one:\n    get: {}\n    get: {}\n", "line 5"},
		"200 and '200'":    {"openapi: 3.0.0\npaths: {/a: {get: {responses: {200: {}, '200': {}}}}}\n", "twice"},
		"a list as a name": {"openapi: 3.0.0\npaths: {[1, 2]: {}}\n", "not a text"},
		"unknown anchor":   {"openapi: 3.0.0\npaths: *x\n", "line 2: unknown anchor"},
		"anchor in itself": {"openapi: 3.0.0\npaths: &x {/a: *x}\n", ""},
		"template":         {"openapi: 3.0.0\npaths: {{ .Paths }}\n", ""},
		"not UTF-8":        {head + "{\"/\xff\":{}}}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Read([]byte(c.doc))
			e, ok := errors.AsType[Error](err)
			if !ok || !strings.Contains(e.Error(), c.want) || len(e) > wire.MaxReason || !plain(string(e)) {
				t.Errorf("%#v", err)
			}
		})
	}
}

// Documents that try to use up memory or time. The limits of the process are not at work here, so whatever is stopped is stopped by the reader itself.
func TestBombs(t *testing.T) {
	yamlHead := "openapi: 3.0.0\npaths:\n"
	laughs := yamlHead + "  /a: {get: {requestBody: {content: {application/json: {schema: {properties: {x: *j}}}}}}}\n"
	defs := "x-a: &a {type: object, properties: {p: {type: string}}}\n"
	for i := 'b'; i <= 'j'; i++ {
		defs += fmt.Sprintf("x-%c: &%c {type: object, properties: {%s}}\n", i, i, strings.TrimSuffix(numbered("p%d: *"+string(i-1)+", ", 10), ", "))
	}
	wide := `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/S0"}}}}}}},"components":{"schemas":{`
	for i := range 60 {
		wide += fmt.Sprintf(`"S%d":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/S%d"},"b":{"$ref":"#/components/schemas/S%d"}}},`, i, i+1, i+1)
	}
	wide += `"S60":{"type":"string"}}}}`
	allOf := `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/S0"}}}}}}},"components":{"schemas":{`
	for i := range 60 {
		allOf += fmt.Sprintf(`"S%d":{"allOf":[{"$ref":"#/components/schemas/S%d"},{"$ref":"#/components/schemas/S%d"}]},`, i, i+1, i+1)
	}
	allOf += `"S60":{"type":"string"}}}}`
	callback := `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{"post":{"responses":{"200":{"description":""}},"callbacks":{"c":{"$ref":"#/components/callbacks/c"}}}}},` +
		`"components":{"callbacks":{"c":{"x":{"post":{"responses":{"200":{"description":""}},"callbacks":{"c":{"$ref":"#/components/callbacks/c"}}}}}}}}`
	var many strings.Builder
	many.WriteString(`{"openapi":"3.0.0","paths":{`)
	for i := range wire.MaxOperations + 1 {
		fmt.Fprintf(&many, `"/a%d":{"get":{}},`, i)
	}
	many.WriteString(`"/z":{}}}`)
	for name, c := range map[string]struct {
		doc        string
		refused    string // of the whole document
		operations int
		skipped    string
	}{
		"a billion laughs":           {defs + laughs, "", 1, ""},
		"a schema that doubles":      {wide, "", 1, ""},
		"allOf that doubles":         {allOf, "", 0, "too large"},
		"a callback that has itself": {callback, "", 1, ""},
		"levels of JSON":             {`{"openapi":"3.0.0","paths":` + strings.Repeat(`{"a":`, 100_000), "deeper than", 0, ""},
		"levels of lists":            {`{"openapi":"3.0.0","paths":` + strings.Repeat(`[`, 100_000), "", 0, ""},
		"levels of YAML":             {yamlHead + "  " + strings.Repeat("[", 9_000) + strings.Repeat("]", 9_000), "", 0, ""},
		"values":                     {`{"openapi":"3.0.0","x":[` + strings.Repeat("1,", 1_100_000) + `1],"paths":{}}`, "more than 1000000 values", 0, ""},
		"operations":                 {many.String(), "more than 2000 operations", 0, ""},
		"merges":                     {yamlHead + "  /a: {get: {}}\n" + mergeBomb(), "more than 1000000 values", 0, ""},
		"parameters":                 {`{"openapi":"3.0.0","paths":{"/a":{"get":{"parameters":[` + strings.TrimSuffix(numbered(`{"in":"query","name":"p%d"},`, 101), ",") + `]}}}}`, "", 0, "100"},
		"references in a circle":     {`{"openapi":"3.0.0","paths":{"/a":{"$ref":"#/paths/~1b"},"/b":{"$ref":"#/paths/~1a"}}}`, "", 0, "refers to itself"},
		"a long number":              {`{"openapi":"3.0.0","paths":{"/a":{"get":{"parameters":[{"in":"query","name":"n","schema":{"type":"integer","maximum":1` + strings.Repeat("0", 100_000) + `,"minimum":1e999999999}}]}}}}`, "", 1, ""},
		"a pattern that costs":       {`{"openapi":"3.0.0","paths":{"/a":{"get":{"parameters":[{"in":"query","name":"n","schema":{"type":"string","pattern":"((a{1,1000}){1,1000}){1,1000}"}}]}}}}`, "", 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, err := Read([]byte(c.doc))
			if err != nil {
				if e, ok := errors.AsType[Error](err); !ok || c.operations > 0 || c.skipped != "" || !strings.Contains(e.Error(), c.refused) {
					t.Fatalf("%#v", err)
				}
				return
			}
			sound(t, d)
			if c.refused != "" || len(d.Operations) != c.operations || (len(d.Skipped) > 0) != (c.skipped != "") || c.skipped != "" && !strings.Contains(d.Skipped[0].Reason, c.skipped) {
				t.Errorf("%d operations, left out %+v", len(d.Operations), d.Skipped)
			}
		})
	}
}

func numbered(format string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, format, i)
	}
	return b.String()
}

// mergeBomb is a mapping with many names that many others take over.
func mergeBomb() string {
	return "x: &x {" + strings.TrimSuffix(numbered("n%d: 1, ", 2_000), ", ") + "}\ny:\n" + strings.Repeat("  - {<<: *x}\n", 1_000)
}

// Nothing outside of the document is ever read: that would be a request from inside of the network, or a file of the server.
func TestReferencesStayInside(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "schema.json")
	if err := os.WriteFile(secret, []byte(`{"type":"object","properties":{"s3cret":{"type":"string"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{secret, "file://" + secret, "http://127.0.0.1:1/x.json", "https://example.com/x.yaml#/a", "other.yaml", "//example.com/x", "", "x", "#name", "../../../../etc/passwd"} {
		for where, doc := range map[string]string{
			"path":      `{"openapi":"3.0.0","paths":{"/a":{"$ref":%q}}}`,
			"parameter": `{"openapi":"3.0.0","paths":{"/a":{"get":{"parameters":[{"$ref":%q}]}}}}`,
			"body":      `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"$ref":%q}}}}}`,
			"schema":    `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":%q}}}}}}}}`,
			"property":  `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"x":{"$ref":%q}}}}}}}}}}`,
		} {
			d, err := Read(fmt.Appendf(nil, doc, ref))
			if err != nil {
				t.Fatal(err)
			}
			sound(t, d)
			if len(d.Operations) != 0 || len(d.Skipped) != 1 || !strings.Contains(d.Skipped[0].Reason, "refers to") {
				t.Errorf("%s in a %s: %+v", ref, where, d)
			}
		}
	}
}

// What a model will read must show itself on the page where a person looks at it first.
func TestHiddenText(t *testing.T) {
	const zero, tag, override = "\u200b", "\U000E0041", "\u202e"
	d, err := Read(fmt.Appendf(nil, `{"openapi":"3.0.0","info":{"title":"A%[1]s"},"paths":{"/a":{"post":{"operationId":"x%[1]sy","summary":"S%[2]s","description":"D%[3]s\u0007",`+
		`"parameters":[{"in":"query","name":"q%[1]s","schema":{"type":"string"}},{"in":"query","name":"r","description":"R%[2]s","schema":{"type":"string","enum":["a%[1]s"]}}],`+
		`"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"p%[1]s":{"type":"string"},"q":{"type":"string","description":"%[3]s"}}}}}}}}}}`, zero, tag, override))
	if err != nil {
		t.Fatal(err)
	}
	sound(t, d)
	if len(d.Operations) != 1 {
		t.Fatalf("%+v", d)
	}
	if s := show(d); strings.ContainsAny(s, zero+tag+override+"\a") || strings.Contains(s, `\u`) || strings.Contains(s, `\U`) {
		t.Error(s)
	}
}

// The reader knows by itself which headers belong to the connector, because it does not link the package that has the list.
func TestOwnHeaders(t *testing.T) {
	names := append(slices.Clone(ownHeaders), "X-Forwarded-Host", "x_forwarded_for", "Proxy-Authorization", "Sec-Fetch-Site", "X_Real_IP", "X-Trace", "Accept-Language", "If-Match", "a b", "", "é", "X-HTTP-Method-Override")
	for _, name := range names {
		if got, want := settable(name), params.ValidHeader(name); got != want {
			t.Errorf("%q: %v here, %v in the connector", name, got, want)
		}
	}
}
