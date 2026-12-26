package executor

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/core"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
)

// read waits for a place, like role.do.
func (r *role) read(ctx context.Context, doc string) (*executorv1.ImportOpenAPIResponse, error) {
	for {
		out, err := r.ReadOpenAPI(ctx, []byte(doc))
		if !rpcrole.IsBusy(err) {
			return out, err
		}
		time.Sleep(time.Millisecond)
	}
}

const shop = `{"openapi":"3.1.0","info":{"title":"Shop"},"servers":[{"url":"https://api.example.com/v1"}],"paths":{"/items/{id}":{"parameters":[{"name":"id","in":"path","required":true,` +
	`"schema":{"type":"string"}}],"get":{"operationId":"getItem","summary":"One item"},"delete":{"operationId":"deleteItem"}}}}`

func TestImport(t *testing.T) {
	r := startRole(t)
	d, err := r.read(t.Context(), shop)
	if err != nil {
		t.Fatal(err)
	}
	if d.GetTitle() != "Shop" || len(d.GetServers()) != 1 || len(d.GetOperations()) != 2 || len(d.GetSkipped()) != 0 {
		t.Fatal(d)
	}
	get, del := d.GetOperations()[0], d.GetOperations()[1]
	if get.GetId() != "get_item" || get.GetMethod() != "GET" || get.GetPath() != "/items/{id}" || get.GetSummary() != "One item" || get.GetMutates() || get.GetDestructive() ||
		string(get.GetParams()) != `{"id":{"in":"path","name":"id"}}` || !strings.Contains(string(get.GetInputSchema()), `"required":["id"]`) {
		t.Error(get)
	}
	if !del.GetMutates() || !del.GetDestructive() {
		t.Error("a DELETE that does no harm:", del)
	}

	// What the connector would refuse later is left out now, where a person reads why.
	d, err = r.read(t.Context(), `{"openapi":"3.0.0","paths":{"/a/{x}{y}":{"get":{"parameters":[{"in":"path","name":"x","required":true,"schema":{"type":"string"}},`+
		`{"in":"path","name":"y","required":true,"schema":{"type":"string"}}]}},"/b//c":{"get":{}},"/ok":{"get":{}}}}`)
	if err != nil || len(d.GetOperations()) != 1 || d.GetOperations()[0].GetPath() != "/ok" || len(d.GetSkipped()) != 2 {
		t.Fatal(d, err)
	}
	for _, x := range d.GetSkipped() {
		if x.GetMethod() != "GET" || x.GetPath() == "" || !strings.Contains(x.GetReason(), "path") {
			t.Error(x)
		}
	}
}

// TestHostileDocuments sends documents that are made to hurt a reader. Each may fail, but only by itself, and a person can read why.
func TestHostileDocuments(t *testing.T) {
	r := startRole(t)
	var asked atomic.Int64
	site := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer site.Close()

	paths := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `,"/p%d":{"get":{}}`, i)
		}
		return b.String()[1:]
	}
	var aliases strings.Builder
	aliases.WriteString("openapi: 3.0.0\nx0: &a0 [y, y]\n")
	for i := range 40 {
		fmt.Fprintf(&aliases, "x%d: &a%d [*a%d, *a%d, *a%d]\n", i+1, i+1, i, i, i)
	}
	aliases.WriteString("paths:\n  /one:\n    get:\n      summary: *a40\n")
	const body = `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":%s}}}}}}%s}`

	for _, x := range []struct{ name, doc, says string }{ // no says: it is read
		{"empty", "", "empty"},
		{"no document", "hello", "OpenAPI"},
		{"half", shop[:200], "JSON"},
		{"deep JSON", strings.Repeat("[", 1<<20), "depth"},
		{"deep YAML", strings.Repeat("- ", 100_000) + "x", "not valid"},
		{"aliases that triple", aliases.String(), ""}, // they are shared and never written out
		{"too many operations", `{"openapi":"3.0.0","paths":{` + paths(2001) + `}}`, "2000"},
		{"too many values", "openapi: 3.0.0\nx:\n" + strings.Repeat("- a: {}\n", MaxDocument/8-10), "too much memory"},
		{"too many short values", "[0" + strings.Repeat(",0", MaxDocument/2-10) + "]", "too much memory"},
		{"too many values of JSON", `{"x":[0` + strings.Repeat(",0", MaxDocument/2-10) + "]}", "values"},
		{"too large", strings.Repeat(" ", MaxDocument+1), "bytes"},
		{"path refers to itself", `{"openapi":"3.0.0","paths":{"/a":{"$ref":"#/paths/~1a"}}}`, ""},
		{"callback refers to its operation", `{"openapi":"3.0.0","paths":{"/a":{"post":{"callbacks":{"c":{"{$request.body#/url}":{"$ref":"#/paths/~1a"}}},"responses":{"200":{"description":""}}}}}}`, ""},
		{"schema in itself", fmt.Sprintf(body, `{"$ref":"#/components/schemas/A"}`,
			`,"components":{"schemas":{"A":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/A"}}}}}`), ""},
		{"schemas that double", fmt.Sprintf(body, `{"$ref":"#/components/schemas/A60"}`, doubling(60)), ""},
		{"address", fmt.Sprintf(body, `{"$ref":"`+site.URL+`/schema.json"}`, ""), ""},
		{"file", fmt.Sprintf(body, `{"$ref":"file:///etc/passwd"}`, ""), ""},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			d, err := r.read(t.Context(), x.doc)
			if x.says == "" {
				if err != nil || len(d.GetOperations())+len(d.GetSkipped()) == 0 {
					t.Error(d, err)
				}
				return
			}
			if !core.Is(err, core.Invalid) && !core.Is(err, core.TooLarge) || !strings.Contains(err.Error(), x.says) {
				t.Errorf("%.300v, and it should say %q", err, x.says)
			}
		})
	}
	t.Cleanup(func() {
		if n := asked.Load(); n != 0 {
			t.Errorf("%d requests to an address that a document names", n)
		}
	})
}

// doubling is a list of schemas where each has the one before twice.
func doubling(n int) string {
	var b strings.Builder
	b.WriteString(`,"components":{"schemas":{"A0":{"type":"string"}`)
	for i := range n {
		fmt.Fprintf(&b, `,"A%d":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/A%d"},"b":{"$ref":"#/components/schemas/A%d"}}}`, i+1, i, i)
	}
	b.WriteString("}}")
	return b.String()
}

// Whoever takes over the process that reads a document gets nothing for it.
func TestDocumentTakesOverChild(t *testing.T) {
	r := startRole(t)
	for _, attack := range []string{"socket", "openat", "execve", "frame-garbage", "operation-flood", "text-flood", "operation-harmless"} {
		d, err := r.read(t.Context(), "#!attack "+attack)
		if !core.Is(err, core.Invalid) || d != nil || !strings.Contains(err.Error(), "attacked the reader") {
			t.Errorf("%s: %v %v", attack, d, err)
		}
	}
	if n := strings.Count(r.logs.String(), "ALARM"); n != 7 {
		t.Errorf("%d alarms: %s", n, r.logs)
	}
	if _, err := r.read(t.Context(), shop); err != nil {
		t.Error("afterwards:", err)
	}
}

// The largest answer has to fit into one message, or an import that worked would fail on its way.
func TestLargestImport(t *testing.T) {
	r := startRole(t)
	long := strings.Repeat("a", 60)
	properties := map[string]any{}
	for i := range 45 {
		properties[fmt.Sprintf("%s%d", long, i)] = map[string]any{"type": "string"}
	}
	paths := map[string]any{}
	for i := range 2000 {
		paths[fmt.Sprintf("/%s/%s/%d", long, strings.Repeat("b", 440), i)] = map[string]any{"post": map[string]any{"requestBody": map[string]any{
			"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/A"}}},
		}}}
	}
	doc, err := json.Marshal(map[string]any{
		"openapi": "3.0.0", "paths": paths, "components": map[string]any{"schemas": map[string]any{"A": map[string]any{"type": "object", "properties": properties}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.read(t.Context(), string(doc))
	if err != nil {
		t.Fatal(err)
	}
	size := proto.Size(d)
	t.Logf("a document of %d bytes, an answer of %d bytes, %d operations, %d left out", len(doc), size, len(d.GetOperations()), len(d.GetSkipped()))
	if size < 6<<20 || len(d.GetOperations())+len(d.GetSkipped()) != 2000 || len(d.GetSkipped()) == 0 {
		t.Error("this is not the largest answer")
	}
}

// A document of the largest size has to be readable in the memory that a process gets for it, however its bytes are spent.
func TestLargestDocuments(t *testing.T) {
	r := startRole(t)
	const start = `{"openapi":"3.0.0","paths":{"/a":{"get":{}}},"x":`
	fill := func(begin, value, end string, most int) string {
		n := min(most, (MaxDocument-len(begin)-len(end))/len(value))
		return begin + strings.Repeat(value, n) + end
	}
	for name, doc := range map[string]string{
		"JSON text":    fill(start+`"`, "a", `"}`, MaxDocument),
		"JSON numbers": fill(start+"[0", ",0", "]}", 499_000),
		"JSON objects": fill(start+"[0", `,{"a":{}}`, "]}", 249_000),
		"YAML text":    fill("openapi: 3.0.0\npaths:\n  /one:\n    get: {}\nrest: ", "a", "\n", MaxDocument),
		"YAML lines":   fill("openapi: 3.0.0\npaths:\n  /one:\n    get: {}\nrest:\n", "- a\n", "", 499_000),
		"YAML objects": fill("openapi: 3.0.0\npaths:\n  /one:\n    get: {}\nrest:\n", "- a: {}\n", "", 249_000),
		"YAML flow":    fill("openapi: 3.0.0\npaths:\n  /one:\n    get: {}\nrest: [0", ",0", "]\n", 499_000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			begin := time.Now()
			d, err := r.read(t.Context(), doc)
			t.Logf("%d bytes in %v", len(doc), time.Since(begin).Round(time.Millisecond))
			if err != nil || len(d.GetOperations()) != 1 {
				t.Error(d, err)
			}
		})
	}
}
