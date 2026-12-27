package mcpwire

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func pieces(r *Result) (out []string, err error) {
	err = r.Pieces(func(p *Piece) error {
		s := fmt.Sprintf("%s|%s|%s|%s|%s", p.Kind, p.Text, p.MIME, p.Name, p.URI)
		if p.File {
			b, err := p.Decode()
			s += fmt.Sprintf("|%s,%v", b, err)
		}
		out = append(out, s)
		return nil
	})
	return out, err
}

func TestParseResult(t *testing.T) {
	r, err := ParseResult([]byte(`{"_meta":{"secret":1},"isError":true,"structuredContent":{"a":1,"a":2},"content":[
		{"type":"text","text":"hello","annotations":{"audience":["user"]}},
		{"type":"image","data":"aGk=","mimeType":"image/png"},
		{"type":"audio","data":"aGk","mimeType":"audio/wav"},
		{"type":"image","data":"aG\nk=","mimeType":"image/png"},
		{"type":"image","data":"aGl=","mimeType":"image/png"},
		{"type":"image"},
		{"type":"resource_link","uri":"file:///a","name":"a","description":"x","mimeType":"text/plain"},
		{"type":"resource","resource":{"uri":"file:///b","mimeType":"text/plain","text":"inside"}},
		{"type":"resource","resource":{"uri":"file:///c","mimeType":"application/pdf","blob":"aGk="}},
		{"type":"hologram","data":"x"}]}`))
	if err != nil || !r.Failed || string(r.Structured) != `{"a":1,"a":2}` {
		t.Fatalf("%+v, %v", r, err)
	}
	got, err := pieces(r)
	if want := []string{
		"text|hello|||", "image||image/png|||hi,<nil>", "audio||audio/wav|||,not base64", "image||image/png|||,not base64", "image||image/png|||,not base64", "image|||||,not base64",
		"resource_link||text/plain|a|file:///a", "resource|inside|text/plain||file:///b", "resource||application/pdf||file:///c|hi,<nil>", "hologram||||",
	}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%v\n%s", err, strings.Join(got, "\n"))
	}

	for in, want := range map[string]string{
		`{}`: "", `{"content":[]}`: "", `{"content":null,"structuredContent":null,"isError":null}`: "", `{"resultType":"complete","content":[]}`: "",
		`{"resultType":"input_required","inputRequests":{"a":{"method":"elicitation/create","params":{}}}}`: "asks elicitation/create",
		`{"resultType":"input_required","requestState":"x"}`:                                                "asks ",
		`{"resultType":"input_required","inputRequests":{"a":5}}`:                                           "asks ",
		`{"resultType":"task","content":[]}`:                                                                "broken",
		`{"resultType":5}`:                                                                                  "broken",
		`{"content":{}}`:                                                                                    "broken",
		`{"content":"text"}`:                                                                                "broken",
		`{"content":[],"content":[]}`:                                                                       "broken",
		`{"content":[5]}`:                                                                                   "broken",
		`{"content":[{"text":"x"}]}`:                                                                        "broken",
		`{"content":[{"type":"text"}]}`:                                                                     "broken",
		`{"content":[{"type":"text","text":"a","text":"b"}]}`:                                               "broken",
		`{"content":[{"type":"resource"}]}`:                                                                 "broken",
		`{"content":[{"type":"resource_link"}]}`:                                                            "broken",
		`[]`:                                                                                                "broken",
	} {
		r, err := ParseResult([]byte(in))
		if err == nil {
			_, err = pieces(r)
		}
		got, asks := "", (*Asks)(nil)
		if errors.As(err, &asks) {
			got = "asks " + asks.Method
		} else if errors.Is(err, ErrBroken) {
			got = "broken"
		}
		if got != want {
			t.Errorf("%s: %q (%v), want %q", in, got, err, want)
		}
	}
}

func TestParseTools(t *testing.T) {
	var got []string
	read := func(in string) (string, bool, error) {
		got = nil
		return ParseTools([]byte(in), func(x *Tool) error {
			got = append(got, fmt.Sprintf("%s|%s|%s|%s|%s|%v|%v|%s", x.Name, x.Title, x.Description, x.Input, string(x.Output), x.ReadOnly, x.Destructive, x.Problem))
			return nil
		})
	}
	cursor, more, err := read(`{"tools":[
		{"name":"a","title":"A","description":"d","inputSchema":{"type":"object"},"outputSchema":{"type":"object"},"annotations":{"title":"B","readOnlyHint":true}},
		{"name":"b","inputSchema":{},"annotations":{"title":"B","destructiveHint":false}},
		{"name":"c","inputSchema":{},"annotations":{"readOnlyHint":"true","destructiveHint":0},"execution":{"taskSupport":"optional"}},
		{"name":"d","inputSchema":{},"execution":{"taskSupport":"required"}},
		{"name":"e"},{"name":""},{"name":"f\u200bg","inputSchema":{}},{"name":"h\ni","inputSchema":{}},{"name":"j","name":"k","inputSchema":{}},5,
		{"name":"l","inputSchema":{},"annotations":{"readOnlyHint":true,"readOnlyHint":false}},
		{"name":"` + strings.Repeat("é", 200) + `","inputSchema":{}},{"name":"` + strings.Repeat("m", 201) + `","inputSchema":{}}],"nextCursor":""}`)
	if cursor != "" || !more || err != nil {
		t.Errorf("%q %v %v", cursor, more, err)
	}
	for i, want := range []string{
		`a|A|d|{"type":"object"}|{"type":"object"}|true|true|`, `b|B||{}||false|false|`, `c|||{}||false|true|`, `as a task`, `which arguments`, `is missing`, `nobody can see`, `nobody can see`,
		`nobody can read`, `nobody can read`, `two different things`, `|{}||false|true|`, `longer than 200`,
	} {
		if i >= len(got) || !strings.Contains(got[i], want) {
			t.Errorf("%d: want %q in %.200q", i, want, got[min(i, len(got)-1)])
		}
	}
	for in, want := range map[string]string{`{"tools":[]}`: "", `{"tools":[],"nextCursor":null}`: "", `{"tools":[],"nextCursor":"x"}`: "x"} {
		if cursor, more, err := read(in); err != nil || cursor != want || more != (want != "") {
			t.Errorf("%s: %q %v %v", in, cursor, more, err)
		}
	}
	for _, in := range []string{`{}`, `{"tools":{}}`, `{"tools":[],"nextCursor":5}`, `{"tools":[],"nextCursor":"` + strings.Repeat("x", maxCursor+1) + `"}`, `{"tools":[],"tools":[]}`, `{"tools":[}`} {
		if _, _, err := read(in); !errors.Is(err, ErrBroken) {
			t.Errorf("%.50s: %v", in, err)
		}
	}
}

func TestHeaderValue(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "get-item": "get-item", "a b": "a b", " a": "=?base64?IGE=?=", "a\t": "=?base64?YQk=?=", "zürich": "=?base64?esO8cmljaA==?=", "a\r\nX: y": "=?base64?YQ0KWDogeQ==?=",
		"=?base64?eA==?=": "=?base64?PT9iYXNlNjQ/ZUE9PT89?=", "=?base64?": "=?base64?",
	} {
		if got := HeaderValue(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestMirrors(t *testing.T) {
	m, err := Mirrors([]byte(`{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"},"x-mcp-header":{"type":"string"},
		"at":{"type":"object","properties":{"n":{"type":"integer","x-mcp-header":"N"},"b":{"type":"boolean","x-mcp-header":"b!"}}}}}`))
	if err != nil || len(m) != 3 {
		t.Fatalf("%+v, %v", m, err)
	}
	for i, tc := range []struct {
		header string
		args   map[string]any
		value  string
		there  bool
		wrong  bool
	}{
		{"Mcp-Param-Region", map[string]any{"region": "a\nb"}, "=?base64?YQpi?=", true, false},
		{"Mcp-Param-Region", map[string]any{"region": ""}, "", true, false},
		{"Mcp-Param-Region", map[string]any{"region": nil}, "", false, false},
		{"Mcp-Param-Region", map[string]any{}, "", false, false},
		{"Mcp-Param-Region", map[string]any{"region": []any{}}, "", false, true},
		{"Mcp-Param-N", map[string]any{"at": map[string]any{"n": int64(-5)}}, "-5", true, false},
		{"Mcp-Param-N", map[string]any{"at": map[string]any{"n": 1e3}}, "1000", true, false},
		{"Mcp-Param-N", map[string]any{"at": map[string]any{"n": int64(1 << 53)}}, "", false, true},
		{"Mcp-Param-N", map[string]any{"at": "x"}, "", false, false},
		{"Mcp-Param-b!", map[string]any{"at": map[string]any{"b": false}}, "false", true, false},
	} {
		for _, x := range m {
			if x.Header != tc.header {
				continue
			}
			if v, there, err := x.Value(tc.args); v != tc.value || there != tc.there || (err != nil) != tc.wrong {
				t.Errorf("%d: %q %v %v", i, v, there, err)
			}
		}
	}
	for _, in := range []string{
		`{"x-mcp-header":"A"}`,
		`{"properties":{"a":{"type":"number","x-mcp-header":"A"}}}`,
		`{"properties":{"a":{"type":["string","null"],"x-mcp-header":"A"}}}`,
		`{"properties":{"a":{"x-mcp-header":"A"}}}`,
		`{"properties":{"a":{"type":"string","x-mcp-header":""}}}`,
		`{"properties":{"a":{"type":"string","x-mcp-header":5}}}`,
		`{"properties":{"a":{"type":"string","x-mcp-header":"a b"}}}`,
		`{"properties":{"a":{"type":"string","x-mcp-header":"a\r\nHost: b"}}}`,
		`{"properties":{"a":{"type":"string","x-mcp-header":"` + strings.Repeat("a", 101) + `"}}}`,
		`{"properties":{"a":{"type":"string","x-mcp-header":"A"},"b":{"type":"string","x-mcp-header":"a"}}}`,
		`{"properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"A"}}}}`,
		`{"properties":{"a":{"anyOf":[{"type":"string","x-mcp-header":"A"}]}}}`,
		`{"$defs":{"a":{"type":"string","x-mcp-header":"A"}}}`,
		`{"properties":{"a":{"items":[{"type":"string","x-mcp-header":"A"}]}}}`,
		`{`,
	} {
		if m, err := Mirrors([]byte(in)); err == nil {
			t.Errorf("%s: %+v", in, m)
		}
	}
}

func TestValidSession(t *testing.T) {
	for id, want := range map[string]bool{
		"0123456789abcdef": true, "!~345678": true, "1234567": false, "": false, "12345678 9": false, "1234567\r\n8": false, "12345678é": false,
		strings.Repeat("a", MaxSession): true, strings.Repeat("a", MaxSession+1): false,
	} {
		if ValidSession(id) != want {
			t.Errorf("%.20q", id)
		}
	}
}
