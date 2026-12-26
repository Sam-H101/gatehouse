package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"example.com/gatehouse/internal/core"
)

// seen is a request as it arrived, before any router looked at it.
type seen struct {
	method, uri string
	header      http.Header
	body        string
}

type recorder struct {
	mu   sync.Mutex
	last *seen
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := req.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	r.mu.Lock()
	r.last = &seen{req.Method, req.RequestURI, req.Header, b.String()}
	r.mu.Unlock()
	reply(w, 200, `{"ok":true}`)
}

func (r *recorder) took() *seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.last
	r.last = nil
	return out
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// What callers try in order to make another request than the one that an administrator allowed.
var leaving = []string{
	"..", ".", "../admin", "../../admin", "a/../b", "/", "//", "//evil.example.com/", "a/b", "/etc/passwd", "a/", `a\b`, `..\admin`, "%2e%2e", "%2E%2E%2Fadmin", "%2f", "a%2fb",
	"%252e%252e%252f", "%25252e%25252e", "..%2f", "..%5c", "%5c", "..;", "..;/admin", "..;x=1", ";", ".;a", "\u2024\u2024/", "\uff0e\uff0e", "a\uff0fb", "a\u2215b", "a\u2044b", "\uff0e\uff0e\uff0fadmin",
	"a\r\nX-Evil: 1", "a\nb", "a\x00b", "a\x7f", "a\tb", "%0d%0aX-Evil:1", "%00", "",
}

// Odd values that are nobody's attack have to arrive as they are.
var staying = []string{
	"T-1001", "a?b=c", "a?admin=true", "a#b", "a#", "?", "#", "a&b=c", "a=b", "a;b", "a:b", "http:", "@evil", "user@example.com", "a b", " ", "+", "100%", "%", "%zz", "50%25", "ä", "日本", "\U0001f600",
	"a,b", "...", "..a", "a..", "a..b", "~", "'", `"`, "<script>", "{id}", "*", "$1", "|", "^", "`", "[x]", "-", "_", "null", "0",
}

func TestArgumentsStayInPlace(t *testing.T) {
	r := &recorder{}
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, r.ServeHTTP)))
	tool := w.tool(t, h, get())

	t.Run("path", func(t *testing.T) {
		for _, v := range leaving {
			_, err := run(t.Context(), tool, `{"id":`+quoted(v)+`}`)
			if s := r.took(); s != nil {
				t.Errorf("%q was sent as %s", v, s.uri)
			}
			if e := core.Public(err); e.Kind != core.Invalid || e.Field != "id" {
				t.Errorf("%q: %v", v, err)
			}
		}
		for _, v := range staying {
			if _, err := run(t.Context(), tool, `{"id":`+quoted(v)+`}`); err != nil {
				t.Errorf("%q: %v", v, err)
				continue
			}
			s := r.took()
			path, query, _ := strings.Cut(s.uri, "?")
			parts := strings.Split(path, "/")
			if len(parts) != 4 || query != "" {
				t.Fatalf("%q became %s", v, s.uri)
			}
			if got, err := url.PathUnescape(parts[3]); err != nil || got != v {
				t.Errorf("%q arrived as %q, %v", v, got, err)
			}
			// Nothing but letters, digits and - . _ ~ is left for a server to have an opinion about.
			if strings.ContainsAny(parts[3], ";=:@&+,!$'()*\\") {
				t.Errorf("%q is not encoded: %s", v, parts[3])
			}
		}
	})

	t.Run("query", func(t *testing.T) {
		for _, v := range append(append([]string{}, leaving...), staying...) {
			if _, err := run(t.Context(), tool, `{"id":"1","q":`+quoted(v)+`}`); err != nil {
				t.Errorf("%q: %v", v, err)
				continue
			}
			s := r.took()
			path, query, _ := strings.Cut(s.uri, "?")
			got, err := url.ParseQuery(query)
			if path != "/v1/tickets/1" || err != nil || len(got) != 1 || len(got["q"]) != 1 || got["q"][0] != v || strings.ContainsAny(query, "#;\\") {
				t.Errorf("%q became %s", v, s.uri)
			}
		}
	})

	t.Run("header", func(t *testing.T) {
		for _, v := range append(append([]string{}, leaving...), staying...) {
			_, err := run(t.Context(), tool, `{"id":"1","h":`+quoted(v)+`}`)
			s := r.took()
			if visible(v) {
				if err != nil || strings.TrimSpace(s.header.Get("X-Note")) != strings.TrimSpace(v) || s.header.Get("X-Evil") != "" {
					t.Errorf("%q: %v %v", v, err, s)
				}
			} else if kindOf(err) != core.Invalid || s != nil {
				t.Errorf("%q in a header: %v, sent: %v", v, err, s)
			}
		}
		if _, err := run(t.Context(), tool, `{"id":"1","h":"`+strings.Repeat("a", maxHeader+1)+`"}`); kindOf(err) != core.Invalid {
			t.Errorf("a long value: %v", err)
		}
	})

	t.Run("body", func(t *testing.T) {
		tool := w.tool(t, h, post())
		for _, v := range append(append([]string{}, leaving...), staying...) {
			must(t, tool, `{"title":`+quoted(v)+`}`)
			var got map[string]string
			if s := r.took(); s.uri != "/v1/tickets" || json.Unmarshal([]byte(s.body), &got) != nil || len(got) != 1 || got["title"] != v {
				t.Errorf("%q became %+v", v, s)
			}
		}
	})

	t.Run("form", func(t *testing.T) {
		tool := w.tool(t, h, post(func(o *Operation) {
			o.Params = json.RawMessage(`{"title":{"in":"body","name":"title","media":"application/x-www-form-urlencoded"},"body":{"in":"body","name":"body","media":"application/x-www-form-urlencoded"}}`)
		}))
		for _, v := range append(append([]string{}, leaving...), staying...) {
			must(t, tool, `{"title":`+quoted(v)+`}`)
			s := r.took()
			if got, err := url.ParseQuery(s.body); err != nil || len(got) != 1 || got.Get("title") != v || s.header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Errorf("%q became %+v", v, s)
			}
		}
	})

	t.Run("an argument that nobody declared", func(t *testing.T) {
		if _, err := run(t.Context(), tool, `{"id":"1","host":"evil.example.com"}`); kindOf(err) != core.Invalid || r.took() != nil {
			t.Errorf("%v", err)
		}
		op, err := get().compile()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.build(op, map[string]any{"id": "1", "host": "x"}); kindOf(err) != core.Invalid { // also when a schema let it through
			t.Errorf("%v", err)
		}
	})
}

// A person can allow slashes, for APIs that take "group/project" as one value. Steps up stay forbidden.
// Whatever the parts of an address were, the whole is looked at once more. Nothing gets this far, so the parts are made here.
func TestAddressStaysBelowTheConnector(t *testing.T) {
	h := newWorld(t).host(t, settings(t, "https://api.test.example"))
	for path, ok := range map[string]bool{
		"/tickets": true, "/tickets/a%2Fb": true, "/": true,
		".evil.example.com/": false, "@evil.example.com/": false, "/../admin": false, "/a/./b": false, "/a#b": false, "": false, "0/x": false,
	} {
		if u, err := h.address(path, ""); (err == nil) != ok {
			t.Errorf("%q: %v %v", path, u, err)
		}
	}
	h = newWorld(t).host(t, settings(t, "", func(s *Settings) { s.BaseURL = "https://api.test.example" }))
	for _, path := range []string{".evil.example.com/", "@evil.example.com/", ":444/"} {
		if u, err := h.address(path, ""); err == nil {
			t.Errorf("%q leads to %s", path, u)
		}
	}
}

func TestSlashesByPermission(t *testing.T) {
	r := &recorder{}
	w := newWorld(t)
	tool := w.tool(t, w.host(t, settings(t, serve(t, r.ServeHTTP))), get(func(o *Operation) {
		o.Params = json.RawMessage(`{"id":{"in":"path","name":"id","slashes":true},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"X-Note"}}`)
	}))
	must(t, tool, `{"id":"group/project"}`)
	if s := r.took(); s.uri != "/v1/tickets/group%2Fproject" {
		t.Errorf("%s", s.uri)
	}
	for _, v := range []string{"..", "../x", "a/../b", "a/..", "/a", "a/", "a//b", `a\b`, "a/%2e%2e/b", "a/..;/b", "a/.", "a\n/b"} {
		if _, err := run(t.Context(), tool, `{"id":`+quoted(v)+`}`); kindOf(err) != core.Invalid || r.took() != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestStyles(t *testing.T) {
	r := &recorder{}
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, r.ServeHTTP)))
	const list, object = `["a","b,c",1]`, `{"x":"1&2","y":true}`
	for name, tt := range map[string]struct{ params, args, uri, header string }{
		"list":              {`{"in":"query","name":"q"}`, list, "?q=a&q=b%2Cc&q=1", ""},
		"repeated":          {`{"in":"query","name":"q[]","style":"repeat"}`, list, "?q%5B%5D=a&q%5B%5D=b%2Cc&q%5B%5D=1", ""},
		"commas":            {`{"in":"query","name":"q","style":"comma"}`, list, "?q=a,b%2Cc,1", ""},
		"blanks":            {`{"in":"query","name":"q","style":"space"}`, list, "?q=a%20b%2Cc%201", ""},
		"pipes":             {`{"in":"query","name":"q","style":"pipe"}`, list, "?q=a%7Cb%2Cc%7C1", ""},
		"list as JSON":      {`{"in":"query","name":"q","style":"json"}`, `["a&b"]`, "?q=%5B%22a%26b%22%5D", ""},
		"text as JSON":      {`{"in":"query","name":"q","style":"json"}`, `"a"`, "?q=%22a%22", ""},
		"object":            {`{"in":"query","name":"q"}`, object, "?q=%7B%22x%22%3A%221%262%22%2C%22y%22%3Atrue%7D", ""},
		"spread":            {`{"in":"query","name":"q","style":"spread"}`, `{"x":"1&2","y":[1,2],"z=z":{"a":1}}`, "?x=1%262&y=1&y=2&z%3Dz=%7B%22a%22%3A1%7D", ""},
		"deep":              {`{"in":"query","name":"q","style":"deep"}`, `{"x":"1&2","y":{"gte":3},"z":["a",{"b":true}],"n":null}`, "?q%5Bx%5D=1%262&q%5By%5D%5Bgte%5D=3&q%5Bz%5D%5B0%5D=a&q%5Bz%5D%5B1%5D%5Bb%5D=true", ""},
		"deep, and a value": {`{"in":"query","name":"q","style":"deep"}`, `"a"`, "?q=a", ""},
		"object in a list":  {`{"in":"query","name":"q"}`, `[{"a":1}]`, "?q=%7B%22a%22%3A1%7D", ""},
		"odd name":          {`{"in":"query","name":"filter[a]&b"}`, `1.5`, "?filter%5Ba%5D%26b=1.5", ""},
		"large number":      {`{"in":"query","name":"q"}`, `9007199254740993`, "?q=9007199254740993", ""},
		"null is nothing":   {`{"in":"query","name":"q"}`, `null`, "", ""},
		"empty":             {`{"in":"query","name":"q"}`, `""`, "?q=", ""},
		"empty list":        {`{"in":"query","name":"q"}`, `[]`, "", ""},
		"header":            {`{"in":"header","name":"X-List"}`, list, "", "a,b,c,1"},
		"JSON in a header":  {`{"in":"header","name":"X-List","style":"json"}`, object, "", `{"x":"1&2","y":true}`},
	} {
		t.Run(name, func(t *testing.T) {
			tool := w.tool(t, h, get(func(o *Operation) {
				o.Path = "/list"
				o.Input, o.Params = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"q":{}}}`), json.RawMessage(`{"q":`+tt.params+`}`)
			}))
			must(t, tool, `{"q":`+tt.args+`}`)
			if s := r.took(); s.uri != "/v1/list"+tt.uri || s.header.Get("X-List") != tt.header {
				t.Errorf("%s, header %q", s.uri, s.header.Get("X-List"))
			}
		})
	}
	for args, want := range map[string]string{`["a","b;c"]`: "/v1/tickets/a,b%3Bc", `{"k":"v/w"}`: "", `{"k":"v"}`: "/v1/tickets/%7B%22k%22%3A%22v%22%7D", `[]`: "", `7`: "/v1/tickets/7"} {
		_, err := run(t.Context(), w.tool(t, h, get()), `{"id":`+args+`}`)
		if s := r.took(); want == "" && (kindOf(err) != core.Invalid || s != nil) || want != "" && (err != nil || s.uri != want) {
			t.Errorf("%s in the path: %v, %+v", args, err, s)
		}
	}
}

func TestBodies(t *testing.T) {
	r := &recorder{}
	w := newWorld(t)
	h := w.host(t, settings(t, serve(t, r.ServeHTTP)))
	whole := func(kind string) func(*Operation) {
		return func(o *Operation) {
			o.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"title":{}}}`)
			o.Params = json.RawMessage(`{"title":{"in":"body","media":"` + kind + `"}}`)
		}
	}
	for name, tt := range map[string]struct {
		op         *Operation
		args       string
		body, kind string
	}{
		"members":        {post(), `{"title":"a","body":null}`, `{"body":null,"title":"a"}`, "application/json"},
		"no members":     {post(), `{}`, `{}`, "application/json"},
		"numbers":        {post(), `{"title":9007199254740993,"body":[1.5,-0.25]}`, `{"body":[1.5,-0.25],"title":9007199254740993}`, "application/json"},
		"the whole body": {post(whole("application/json")), `{"title":[1,{"a":"b"}]}`, `[1,{"a":"b"}]`, "application/json"},
		"another JSON":   {post(whole("application/merge-patch+json")), `{"title":{"a":null}}`, `{"a":null}`, "application/merge-patch+json"},
		"no body":        {post(whole("application/json")), `{}`, ``, ""},
		"text":           {post(whole("text/plain")), `{"title":"a\nb"}`, "a\nb", "text/plain; charset=utf-8"},
		"a form": {
			post(func(o *Operation) {
				const form = `"media":"application/x-www-form-urlencoded"`
				o.Params = json.RawMessage(`{"title":{"in":"body","name":"title",` + form + `,"style":"deep"},"body":{"in":"body","name":"text",` + form + `}}`)
			}), `{"title":{"a":[1]},"body":"a b&c=d"}`, `text=a+b%26c%3Dd&title%5Ba%5D%5B0%5D=1`, "application/x-www-form-urlencoded",
		},
		"a form of a whole": {post(whole("application/x-www-form-urlencoded")), `{"title":{"a":["1","2"],"b":{"c":1},"d":null}}`, `a=1&a=2&b=%7B%22c%22%3A1%7D`, "application/x-www-form-urlencoded"},
	} {
		t.Run(name, func(t *testing.T) {
			must(t, w.tool(t, h, tt.op), tt.args)
			if s := r.took(); s.body != tt.body || s.header.Get("Content-Type") != tt.kind || s.method != "POST" {
				t.Errorf("%+v", s)
			}
		})
	}
	small := w.host(t, settings(t, "https://api.test.example", func(s *Settings) { s.MaxRequest = 1024 }))
	if _, err := run(t.Context(), w.tool(t, small, post()), `{"title":"`+strings.Repeat("a", 1100)+`"}`); kindOf(err) != core.TooLarge {
		t.Errorf("a large body: %v", err)
	}
	if _, err := run(t.Context(), w.tool(t, h, get()), `{"id":"1","q":"`+strings.Repeat("a", maxURL)+`"}`); kindOf(err) != core.TooLarge {
		t.Errorf("a long address: %v", err)
	}
	if _, err := run(t.Context(), w.tool(t, h, post(whole("text/plain"))), `{"title":1}`); kindOf(err) != core.Invalid {
		t.Errorf("a number as a text: %v", err)
	}
	form := post(whole("application/x-www-form-urlencoded"))
	spread := get(func(o *Operation) {
		o.Params = json.RawMessage(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q","style":"spread"},"h":{"in":"header","name":"X-Note"}}`)
	})
	for name, tt := range map[string]struct {
		op   *Operation
		args string
	}{"form": {form, `{"title":{"_method":"DELETE"}}`}, "query": {spread, `{"id":"1","q":{"_Method":"DELETE"}}`}} {
		if _, err := run(t.Context(), w.tool(t, h, tt.op), tt.args); kindOf(err) != core.Invalid || r.took() != nil {
			t.Errorf("another method in a %s: %v", name, err)
		}
	}
}

// What is not refused when an operation is stored would only show when somebody calls it.
func TestOperationsThatCannotWork(t *testing.T) {
	in := func(s string) func(*Operation) { return func(o *Operation) { o.Input = json.RawMessage(s) } }
	par := func(s string) func(*Operation) { return func(o *Operation) { o.Params = json.RawMessage(s) } }
	for name, tt := range map[string]struct {
		field  string
		change func(*Operation)
	}{
		"method":               {"method", func(o *Operation) { o.Method = "CONNECT" }},
		"no schema":            {"input_schema", in(`{}`)},
		"oneOf at the top":     {"input_schema", in(`{"type":"object","additionalProperties":false,"oneOf":[{}],"properties":{"id":{},"q":{},"h":{}},"required":["id"]}`)},
		"a $ref at the top":    {"input_schema", in(`{"type":"object","additionalProperties":false,"$ref":"#/$defs/a","$defs":{"a":{}},"properties":{"id":{},"q":{},"h":{}},"required":["id"]}`)},
		"open schema":          {"input_schema", in(`{"type":"object","properties":{"id":{},"q":{},"h":{}},"required":["id"]}`)},
		"optional in the path": {"params", in(`{"type":"object","additionalProperties":false,"properties":{"id":{},"q":{},"h":{}}}`)},
		"no place":             {"params", par(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"}}`)},
		"no property":          {"params", in(`{"type":"object","additionalProperties":false,"properties":{"id":{},"q":{}},"required":["id"]}`)},
		"a body with GET":      {"params", par(`{"id":{"in":"path","name":"id"},"q":{"in":"body","name":"q"},"h":{"in":"header","name":"X-Note"}}`)},
		"unknown member":       {"params", par(`{"id":{"in":"path","name":"id","url":"https://evil.example.com"},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"X-Note"}}`)},
		"Authorization":        {"params", par(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"Authorization"}}`)},
		"Host":                 {"params", par(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"hOsT"}}`)},
		"another method":       {"params", par(`{"id":{"in":"path","name":"id"},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"X_HTTP_Method_Override"}}`)},
		"a path up":            {"path", func(o *Operation) { o.Path = "/../{id}" }},
		"output":               {"output_schema", func(o *Operation) { o.Output = json.RawMessage(`{"type":"array"}`) }},
		"keep":                 {"keep_fields", func(o *Operation) { o.Keep = []string{"name"} }},
	} {
		t.Run(name, func(t *testing.T) {
			var e *core.Error
			if err := get(tt.change).Check(); !errors.As(err, &e) || e.Kind != core.Invalid || e.Field != tt.field {
				t.Errorf("%v", err)
			}
		})
	}
	if err := get().Check(); err != nil {
		t.Error(err)
	}
}

// Whatever the arguments are: the host, the number of parts of the path and the names in the query stay.
func FuzzRequest(f *testing.F) {
	for _, v := range append(append([]string{}, leaving...), staying...) {
		f.Add(v, v, v)
	}
	w := newWorld(f)
	h, err := w.newHost(settings(f, "https://api.test.example"))
	if err != nil {
		f.Fatal(err)
	}
	op, err := get(func(o *Operation) {
		o.Path = "/a/{id}.json/{id2}/end"
		o.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["id","id2"],"properties":{"id":{},"id2":{},"q":{},"h":{}}}`)
		o.Params = json.RawMessage(`{"id":{"in":"path","name":"id"},"id2":{"in":"path","name":"id2","slashes":true},"q":{"in":"query","name":"q"},"h":{"in":"header","name":"X-Note"}}`)
	}).compile()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, id, id2, value string) {
		q, err := h.build(op, map[string]any{"id": id, "id2": id2, "q": value, "h": value})
		if err != nil {
			if k := kindOf(err); k != core.Invalid && k != core.TooLarge {
				t.Fatalf("%v", err)
			}
			return
		}
		u, err := url.Parse(q.url.String()) // as the transport will write it
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(u.EscapedPath(), "/")
		if u.Scheme != "https" || u.Host != "api.test.example" || u.User != nil || u.Fragment != "" || len(parts) != 6 || parts[1] != "v1" || parts[2] != "a" || parts[5] != "end" {
			t.Fatalf("%q %q became %s", id, id2, q.url)
		}
		for decoded, i := u.EscapedPath(), 0; i < 4; i++ { // however often somebody decodes it
			for _, part := range strings.FieldsFunc(decoded, func(r rune) bool { return r == '/' || r == '\\' }) {
				if part, _, _ = strings.Cut(part, ";"); part == ".." || part == "." {
					t.Fatalf("%q %q has a step in it: %s", id, id2, decoded)
				}
			}
			if decoded, err = url.PathUnescape(decoded); err != nil {
				break
			}
		}
		if got, err := url.ParseQuery(u.RawQuery); err != nil || len(got) != 1 || len(got["q"]) != 1 {
			t.Fatalf("%q became %s", value, u.RawQuery)
		}
		for name, values := range q.header {
			if name != "X-Note" || len(values) != 1 || strings.ContainsAny(values[0], "\r\n\x00") {
				t.Fatalf("%q became %q", value, q.header)
			}
		}
	})
}

func TestCallerWhoLeaves(t *testing.T) {
	w := newWorld(t)
	arrived := make(chan struct{})
	h := w.host(t, settings(t, serve(t, func(_ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	})))
	tool := w.tool(t, h, get())
	for range trips + 1 {
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-arrived; cancel() }()
		if _, err := run(ctx, tool, `{"id":"1"}`); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	if s := h.breaker.health(); s.State != Working || s.Failures != 0 {
		t.Errorf("callers who left count against the API: %+v", s)
	}
}
