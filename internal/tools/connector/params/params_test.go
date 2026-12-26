package params

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/core"
)

const one = `{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}}`

func field(err error) string {
	if err == nil {
		return ""
	}
	return core.Public(err).Field
}

func TestCheck(t *testing.T) {
	many := map[string]any{}
	manyParams := Params{}
	for i := range MaxArgs + 1 {
		name := "a" + strings.Repeat("b", i%60) + string(rune('0'+i%10)) + string(rune('a'+i%26)) + strings.Repeat("c", i/60)
		many[name], manyParams[name] = map[string]any{}, Place{In: Query, Name: name}
	}
	schema, err := json.Marshal(map[string]any{"properties": many})
	if err != nil {
		t.Fatal(err)
	}
	manyText, err := json.Marshal(manyParams)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct{ method, path, params, input, field string }{
		"path":              {"GET", "/x/{a}", `{"a":{"in":"path","name":"a"}}`, one, ""},
		"no arguments":      {"GET", "/x", `{}`, `{"type":"object"}`, ""},
		"other name":        {"GET", "/x/{the id}", `{"a":{"in":"path","name":"the id"}}`, one, ""},
		"query":             {"GET", "/x", `{"a":{"in":"query","name":"filter[a]"}}`, one, ""},
		"deep object":       {"GET", "/x", `{"a":{"in":"query","name":"f","style":"deep"}}`, one, ""},
		"pipes":             {"GET", "/x", `{"a":{"in":"query","name":"f","style":"pipe"}}`, one, ""},
		"header":            {"GET", "/x", `{"a":{"in":"header","name":"X-Request-Source"}}`, one, ""},
		"body":              {"POST", "/x", `{"a":{"in":"body","name":"a"}}`, one, ""},
		"whole body":        {"POST", "/x", `{"a":{"in":"body"}}`, one, ""},
		"form":              {"POST", "/x", `{"a":{"in":"body","name":"a","media":"application/x-www-form-urlencoded"}}`, one, ""},
		"merge patch":       {"PATCH", "/x", `{"a":{"in":"body","media":"application/merge-patch+json"}}`, one, ""},
		"text":              {"POST", "/x", `{"a":{"in":"body","media":"text/plain"}}`, one, ""},
		"DELETE with body":  {"DELETE", "/x", `{"a":{"in":"body","name":"a"}}`, one, ""},
		"slashes":           {"GET", "/x/{a}", `{"a":{"in":"path","name":"a","slashes":true}}`, one, ""},
		"no JSON":           {"GET", "/x", `{`, one, "params"},
		"a list":            {"GET", "/x", `[]`, one, "params"},
		"unknown member":    {"GET", "/x", `{"a":{"in":"query","name":"a","reserved":true}}`, one, "params"},
		"cookie":            {"GET", "/x", `{"a":{"in":"cookie","name":"a"}}`, one, "params"},
		"no place":          {"GET", "/x", `{"a":{"name":"a"}}`, one, "params"},
		"no name":           {"GET", "/x", `{"a":{"in":"query"}}`, one, "params"},
		"line in the name":  {"GET", "/x", `{"a":{"in":"query","name":"a\nb"}}`, one, "params"},
		"forgotten":         {"GET", "/x", `{}`, one, "params"},
		"too much":          {"GET", "/x", `{"a":{"in":"query","name":"a"},"b":{"in":"query","name":"b"}}`, one, "params"},
		"same place":        {"GET", "/x", `{"a":{"in":"header","name":"X-A"},"b":{"in":"header","name":"x-a"}}`, `{"properties":{"a":{},"b":{}}}`, "params"},
		"strange argument":  {"GET", "/x", `{"a b":{"in":"query","name":"a"}}`, `{"properties":{"a b":{}}}`, "params"},
		"not in the path":   {"GET", "/x", `{"a":{"in":"path","name":"a"}}`, one, "params"},
		"path not filled":   {"GET", "/x/{b}", `{"a":{"in":"query","name":"a"}}`, one, "params"},
		"path not required": {"GET", "/x/{a}", `{"a":{"in":"path","name":"a"}}`, `{"properties":{"a":{}}}`, "params"},
		"body of GET":       {"GET", "/x", `{"a":{"in":"body","name":"a"}}`, one, "params"},
		"body twice":        {"POST", "/x", `{"a":{"in":"body"},"b":{"in":"body","name":"b"}}`, `{"properties":{"a":{},"b":{}}}`, "params"},
		"two types":         {"POST", "/x", `{"a":{"in":"body","name":"a"},"b":{"in":"body","name":"b","media":"application/x-www-form-urlencoded"}}`, `{"properties":{"a":{},"b":{}}}`, "params"},
		"files":             {"POST", "/x", `{"a":{"in":"body","name":"a","media":"multipart/form-data"}}`, one, "params"},
		"type with a line":  {"POST", "/x", `{"a":{"in":"body","media":"text/plain; charset=utf-8\r\nX: 1"}}`, one, "params"},
		"part of a text":    {"POST", "/x", `{"a":{"in":"body","name":"a","media":"text/plain"}}`, one, "params"},
		"type of a query":   {"GET", "/x", `{"a":{"in":"query","name":"a","media":"application/json"}}`, one, "params"},
		"slashes in query":  {"GET", "/x", `{"a":{"in":"query","name":"a","slashes":true}}`, one, "params"},
		"style of a body":   {"POST", "/x", `{"a":{"in":"body","name":"a","style":"comma"}}`, one, "params"},
		"matrix":            {"GET", "/x/{a}", `{"a":{"in":"path","name":"a","style":"matrix"}}`, one, "params"},
		"style of OpenAPI":  {"GET", "/x", `{"a":{"in":"query","name":"a","style":"pipeDelimited"}}`, one, "params"},
		"deep in a header":  {"GET", "/x", `{"a":{"in":"header","name":"X-A","style":"deep"}}`, one, "params"},
		"deep in a form":    {"POST", "/x", `{"a":{"in":"body","name":"a","media":"application/x-www-form-urlencoded","style":"deep"}}`, one, ""},
		"method in a query": {"POST", "/x", `{"a":{"in":"query","name":"_METHOD"}}`, one, "params"},
		"method in a form":  {"POST", "/x", `{"a":{"in":"body","name":"_method","media":"application/x-www-form-urlencoded"}}`, one, "params"},
		"no schema":         {"GET", "/x", `{}`, `[]`, "input_schema"},
		"bad path":          {"GET", "/x/../y", `{}`, `{}`, "path"},
		"too many":          {"GET", "/x", string(manyText), string(schema), "params"},
	} {
		p, err := Parse(json.RawMessage(tt.params))
		if err == nil {
			err = p.Check(tt.method, tt.path, json.RawMessage(tt.input))
		}
		if field(err) != tt.field || err != nil && core.Public(err).Kind != core.Invalid {
			t.Errorf("%s: %v (field %q)", name, err, field(err))
		}
	}
}

func TestHeadersThatNobodyMaySet(t *testing.T) {
	for _, h := range []string{
		"Authorization", "authorization", "Cookie", "Host", "Content-Length", "Transfer-Encoding", "Connection", "Upgrade", "Proxy-Authorization", "Sec-Fetch-Site",
		"X-Forwarded-For", "X_Forwarded_Host", "X-HTTP-Method-Override", "X_Real_IP", "X-Original-URL", "Forwarded", "", "a b", "a:b", "a\r\nb", "ä", strings.Repeat("a", 201),
	} {
		if ValidHeader(h) {
			t.Errorf("%q", h)
		}
	}
	for _, h := range []string{"X-Request-Id", "Idempotency-Key", "Prefer", "If-Match", "Accept-Language"} {
		if !ValidHeader(h) {
			t.Errorf("%q", h)
		}
	}
}

func TestParseTemplate(t *testing.T) {
	for path, want := range map[string][]string{
		"/":                       nil,
		"/a/b":                    nil,
		"/a/":                     nil, // some APIs demand the slash at the end
		"/{a}":                    {"a"},
		"/a/{b}/c/{d}":            {"b", "d"},
		"/v1/{name}:search":       {"name"},
		"/f/{a}.{b}":              {"a", "b"},
		"/a%20b/$metadata":        nil,
		"/users('{id}')/messages": {"id"},
	} {
		if tpl, err := ParseTemplate(path); err != nil || !slices.Equal(tpl.Names(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{
		"", "a", "//evil.example.com/x", "/a//b", "/a/../b", "/..", "/a/./b", "/a/%2e%2e/b", "/a/.%2e", "/a%2fb", "/a%5cb", `/a\b`, "/a?b=1", "/a#b", "/a%3fb", "/a%23b", "/a%25b", "/a%00b",
		"/a%0ab", "/a%", "/a%2", "/a%zz", "/a b", "/a;b", "/ä", "/a\nb", "/{a", "/{}", "/{a}{b}", "/{a}/{a}", "/a}", "/{{a}}", "/{+a}", "/{a*}", "/{?a}", "/" + strings.Repeat("a", 1000), "/{a\n}",
	} {
		if _, err := ParseTemplate(path); field(err) != "path" {
			t.Errorf("%q: %v", path, err)
		}
	}
}

// Whatever a value is: when it is accepted, the address has the shape of the template, also for a server that decodes it once or twice.
func FuzzFill(f *testing.F) {
	for _, v := range []string{"1", "..", "a/b", "%2e%2e", "%252e%252e%252f", `..\x`, "a;b", "..;", "\uff0e\uff0e", "é", "a b", "?x=1", "#", "a%", "%", ".", "\x00", "a\r\nb", "\u2215"} {
		f.Add(v, "x", false)
		f.Add(v, v, true)
	}
	tpl, err := ParseTemplate("/v1/{a}/of/{b}.json/end")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, a, b string, slashes bool) {
		got, err := tpl.Fill(func(name string) (Value, error) {
			v := map[string]string{"a": a, "b": b}[name]
			return Value{Plain: v, Encoded: EscapeSegment(v), Slashes: slashes && name == "a"}, nil
		})
		if err != nil {
			if e := core.Public(err); e.Kind != core.Invalid || e.Field != "a" && e.Field != "b" {
				t.Fatalf("%v", err)
			}
			return
		}
		if want := "/v1/" + EscapeSegment(a) + "/of/" + EscapeSegment(b) + ".json/end"; got != want {
			t.Fatalf("%q, want %q", got, want)
		}
		if strings.Count(got, "/") != 5 || strings.ContainsAny(got, "?#;\\ \r\n\x00") {
			t.Fatalf("%q has another form", got)
		}
		u, err := http.NewRequest("GET", "https://api.example.com"+got, http.NoBody)
		if err != nil || u.URL.Host != "api.example.com" || u.URL.EscapedPath() != got {
			t.Fatalf("%q: %v", got, err)
		}
		for form := got; ; {
			for part := range strings.SplitSeq(form, "/") {
				if part, _, _ = strings.Cut(part, ";"); part == ".." || part == "." {
					t.Fatalf("%q leads up as %q", got, form)
				}
			}
			next, err := url.PathUnescape(form)
			if err != nil || next == form {
				break
			}
			if form = next; !slashes && strings.Count(form, "/") != 5 {
				t.Fatalf("%q has more parts as %q", got, form)
			}
		}
	})
}

func TestFillRefuses(t *testing.T) {
	tpl, err := ParseTemplate("/{a}")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{
		"", ".", "..", "a/b", `a\b`, "%2e%2e", "%2E.", "a%2fb", "a%252fb", "%25252525252e", "..;x", ";", "\uff0e\uff0e", "a\uff0fb", "a\nb", "a%0ab", "\x7f",
	} {
		if got, err := tpl.Fill(func(string) (Value, error) { return Value{Plain: v, Encoded: EscapeSegment(v)}, nil }); field(err) != "a" {
			t.Errorf("%q became %q: %v", v, got, err)
		}
	}
	for v, want := range map[string]string{"group/project": "/group%2Fproject", "a/../b": "", "/a": "", "a/": "", "a//b": "", `a\b`: "", "a%2f..": ""} {
		got, err := tpl.Fill(func(string) (Value, error) { return Value{Plain: v, Encoded: EscapeSegment(v), Slashes: true}, nil })
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q with slashes became %q: %v", v, got, err)
		}
	}
}
