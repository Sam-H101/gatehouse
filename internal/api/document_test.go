package api

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var update = flag.Bool("update", false, "write api/openapi.json again")

const documentFile = "../../api/openapi.json"

// The committed document is what the table says. After a change that is meant, "go test ./internal/api -update" writes it, and the
// difference belongs into the review: it is what callers have to cope with.
func TestDocumentIsUpToDate(t *testing.T) {
	got := newWorld(t).api.Document()
	if *update {
		if err := os.WriteFile(documentFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(documentFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("api/openapi.json does not belong to the table: run go test ./internal/api -update and look at the difference")
	}
}

func TestDocumentIsValid(t *testing.T) {
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = false
	doc, err := loader.LoadFromData(newWorld(t).api.Document())
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(t.Context()); err != nil { // the examples as well
		t.Error(err)
	}
	if !doc.IsOpenAPI31OrLater() {
		t.Error("not OpenAPI 3.1")
	}
}

func TestDocumentHasEverything(t *testing.T) {
	w := newWorld(t)
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData(w.api.Document())
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, item := range doc.Paths.Map() {
		total += len(item.Operations())
	}
	if total != len(w.api.ops) {
		t.Errorf("the document has %d operations, the table %d", total, len(w.api.ops))
	}
	for i := range w.api.ops {
		op := &w.api.ops[i]
		o := doc.Paths.Value(op.path).GetOperation(op.method)
		if o == nil {
			t.Errorf("%s is not in the document", op.at)
			continue
		}
		if o.OperationID != op.id || o.Summary == "" || len(o.Parameters) != len(op.params) || (o.RequestBody != nil) != (op.body != nil || op.content != nil) {
			t.Errorf("%s is described wrongly", op.at)
		}
		if o.Responses.Status(op.status) == nil {
			t.Errorf("%s: the document has no answer %d", op.at, op.status)
		}
		for _, name := range op.content {
			if o.RequestBody == nil || o.RequestBody.Value.Content[name] == nil {
				t.Errorf("%s: the document does not say that it takes %s", op.at, name)
			}
		}
		if op.body != nil {
			for _, m := range members(op.body) {
				if m.tag.Get("doc") == "" {
					t.Errorf("%s: nobody says what %s means", op.at, m.name)
				}
			}
		}
	}
}

func TestDocumentIsServed(t *testing.T) {
	w := newWorld(t)
	rec := w.send("GET", documentPath, "")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), w.api.Document()) || rec.Header().Get("Content-Type") != jsonType {
		t.Errorf("answered %d with %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := w.send("GET", documentPath, "", "Authorization", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a caller: %d", rec.Code)
	}
}

// rules checks requests and answers against the document.
type rules struct {
	t        testing.TB
	compiler *jsonschema.Compiler
	known    map[string]*jsonschema.Schema
	document any
}

// newRules forbids unknown members everywhere, so that an answer with a member that nobody has described is found.
func newRules(t testing.TB, document []byte) *rules {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	var whole any
	if err := json.Unmarshal(document, &whole); err != nil {
		t.Fatal(err)
	}
	var closeAll func(v any)
	closeAll = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if v["properties"] != nil && v["additionalProperties"] == nil && v["type"] == "object" {
				v["additionalProperties"] = false
			}
			for _, e := range v {
				closeAll(e)
			}
		case []any:
			for _, e := range v {
				closeAll(e)
			}
		}
	}
	closeAll(doc)
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("https://example.com/openapi.json", doc); err != nil {
		t.Fatal(err)
	}
	return &rules{t, c, map[string]*jsonschema.Schema{}, whole}
}

func (r *rules) check(at string, body []byte) error {
	s := r.known[at]
	if s == nil {
		var err error
		if s, err = r.compiler.Compile("https://example.com/openapi.json#" + at); err != nil {
			r.t.Fatalf("%s: %v", at, err)
		}
		r.known[at] = s
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return err
	}
	return s.Validate(v)
}

func pointer(parts ...string) string {
	for i, p := range parts {
		parts[i] = strings.NewReplacer("~", "~0", "/", "~1", "{", "%7B", "}", "%7D", "+", "%2B").Replace(p)
	}
	return "/" + strings.Join(parts, "/")
}

func (r *rules) request(op *operation, body []byte) error {
	return r.check(pointer("paths", op.path, strings.ToLower(op.method), "requestBody", "content", jsonType, "schema"), body)
}

func (r *rules) answer(op *operation, status int, body []byte) error {
	return r.check(pointer("paths", op.path, strings.ToLower(op.method), "responses", strconv.Itoa(status), "content", jsonType, "schema"), body)
}

func (r *rules) problem(body []byte) error { return r.check("/components/schemas/Problem", body) }

// The check of the answers is worth something only if it finds what is wrong.
func TestRulesFindMistakes(t *testing.T) {
	w := newWorld(t)
	r := newRules(t, w.api.Document())
	op := w.op("createGroup")
	for body, good := range map[string]bool{
		`{"id":"` + id1 + `","name":"x","members":1,"revision":1}`:              true,
		`{"id":"` + id1 + `","name":"x","members":1,"revision":1,"secret":"y"}`: false,
		`{"id":"` + id1 + `","name":"x","revision":1}`:                          false,
		`{"id":"no-id","name":"x","members":1,"revision":1}`:                    false,
		`{"id":"` + id1 + `","name":"x","members":"1","revision":1}`:            false,
	} {
		if err := r.answer(op, http.StatusCreated, []byte(body)); (err == nil) != good {
			t.Errorf("%s: %v", body, err)
		}
	}
	if r.request(op, []byte(`{"description":"without a name"}`)) == nil || r.problem([]byte(`{"kind":"something"}`)) == nil {
		t.Error("a wrong request or problem passes")
	}
}

// What a type has and the document cannot say is an error at the start and not a gap in the document.
func TestDescribeRefuses(t *testing.T) {
	type secret struct {
		C chan int `json:"c"`
	}
	ops := operations()
	ops[0].out = reflect.TypeFor[secret]()
	if _, err := describe(ops); err == nil || !strings.Contains(err.Error(), "chan int cannot be described") {
		t.Errorf("got %v", err)
	}
	ops = operations()
	ops = slices.DeleteFunc(ops, func(op operation) bool { return op.tag == "Agents" })
	if _, err := describe(ops); err == nil || !strings.Contains(err.Error(), "which is no member") {
		t.Errorf("a text without its member: %v", err)
	}
	if _, err := json.Marshal(errorAnswers); err != nil {
		t.Error(err)
	}
}

// has says whether an object in the document has a member.
func (r *rules) has(at, name string) bool {
	v := r.document
	unescape := strings.NewReplacer("~1", "/", "~0", "~", "%7B", "{", "%7D", "}", "%2B", "+")
	for p := range strings.SplitSeq(strings.TrimPrefix(at, "/"), "/") {
		o, _ := v.(map[string]any)
		v = o[unescape.Replace(p)]
	}
	o, _ := v.(map[string]any)
	_, ok := o[name]
	return ok
}

func typeOf[T any]() reflect.Type { return reflect.TypeFor[T]() }
