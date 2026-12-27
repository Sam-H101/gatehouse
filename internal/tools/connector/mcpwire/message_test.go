package mcpwire

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRequest(t *testing.T) {
	who := Implementation{"Gatehouse", "1.2"}
	for _, tc := range []struct {
		id               int64
		method, revision string
		params           map[string]any
		want             string
	}{
		{7, CallTool, "2025-06-18", map[string]any{"name": "a", "arguments": map[string]any{"b": int64(9007199254740993), "a": "<&>"}}, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"a":"<&>","b":9007199254740993},"name":"a"}}`},
		{0, Initialized, "2025-06-18", nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
		{1, Initialize, "", Hello(who), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"Gatehouse","version":"1.2"},"protocolVersion":"2025-11-25"}}`},
		{1, Discover, Modern, nil, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"Gatehouse","version":"1.2"},"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`},
	} {
		if b, err := Request(tc.id, tc.method, tc.revision, who, tc.params); err != nil || string(b) != tc.want {
			t.Errorf("%s: %s, %v", tc.method, b, err)
		}
	}
	params := map[string]any{"name": "a"}
	if _, err := Request(1, CallTool, Modern, who, params); err != nil || len(params) != 1 {
		t.Errorf("the next message has something of this one: %v, %v", params, err)
	}
}

func TestFind(t *testing.T) {
	const ours = `{"jsonrpc":"2.0","id":7,"result":{"a":1}}`
	for _, tc := range []struct {
		name, in, want string // want: the result, "error CODE MESSAGE", "asks METHOD", "broken", or nothing
	}{
		{"ours", ours, `{"a":1}`},
		{"with blanks", " \n" + ours + "\n ", `{"a":1}`},
		{"other members", `{"x":{"id":8},"jsonrpc":"2.0","result":{},"id":7,"_meta":{}}`, `{}`},
		{"a name written with an escape", `{"jsonrpc":"2.0","\u0069d":7,"result":{}}`, `{}`},
		{"bytes that are no UTF-8", "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"\xff\"}", "\"\xff\""},
		{"another id", `{"jsonrpc":"2.0","id":8,"result":{}}`, ""},
		{"the id as a text", `{"jsonrpc":"2.0","id":"7","result":{}}`, ""},
		{"a result without an id", `{"jsonrpc":"2.0","result":{}}`, ""},
		{"a result with the id null", `{"jsonrpc":"2.0","id":null,"result":{}}`, ""},
		{"error", `{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Unknown tool"}}`, "error -32602 Unknown tool own"},
		{"error without an id", `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`, "error -32700 parse"},
		{"error of another request", `{"jsonrpc":"2.0","id":8,"error":{"code":1}}`, ""},
		{"error without a code", `{"jsonrpc":"2.0","id":7,"error":{"message":"x"}}`, "broken"},
		{"error that is a text", `{"jsonrpc":"2.0","id":7,"error":"no"}`, "broken"},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/progress","params":{"id":7}}`, ""},
		{"ping", `{"jsonrpc":"2.0","id":7,"method":"ping"}`, ""},
		{"question", `{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{}}`, "asks sampling/createMessage"},
		{"question with a result", `{"jsonrpc":"2.0","id":7,"method":"ping","result":{}}`, "broken"},
		{"list", `[{"jsonrpc":"2.0","method":"n"},{"jsonrpc":"2.0","id":8,"result":1},` + ours + `]`, `{"a":1}`},
		{"list with a question before", `[{"jsonrpc":"2.0","id":1,"method":"roots/list"},` + ours + `]`, "asks roots/list"},
		{"list without ours", `[]`, ""},
		{"list that is cut off", `[` + ours, "broken"},
		{"two results", `{"jsonrpc":"2.0","id":7,"result":{"a":1},"result":{"a":2}}`, "broken"},
		{"two results, one with an escape", `{"jsonrpc":"2.0","id":7,"result":{"a":1},"resul\u0074":{"a":2}}`, "broken"},
		{"two ids", `{"jsonrpc":"2.0","id":8,"id":7,"result":{}}`, "broken"},
		{"result and error", `{"jsonrpc":"2.0","id":7,"result":{},"error":{"code":1}}`, "broken"},
		{"neither", `{"jsonrpc":"2.0","id":7}`, "broken"},
		{"no version", `{"id":7,"result":{}}`, "broken"},
		{"old version", `{"jsonrpc":"1.0","id":7,"result":{}}`, "broken"},
		{"cut off", ours[:len(ours)-1], "broken"},
		{"two messages", ours + ours, "broken"},
		{"page", `<html>`, "broken"},
		{"text", `"hello"`, "broken"},
		{"nothing", ``, "broken"},
	} {
		r, err := Find([]byte(tc.in), 7)
		got := ""
		var asks *Asks
		switch {
		case errors.As(err, &asks):
			got = "asks " + asks.Method
		case errors.Is(err, ErrBroken):
			got = "broken"
		case err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case r != nil && r.Error != nil:
			got = describe(r.Error)
		case r != nil:
			got = string(r.Result)
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func describe(e *Error) string {
	s := "error " + itoa(e.Code) + " " + e.Message
	if e.Own {
		s += " own"
	}
	return s
}

func TestFault(t *testing.T) {
	for in, want := range map[string]*Error{
		`{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Session not found"}}`:                                                 {Code: -32600, Message: "Session not found"},
		`{"jsonrpc":"2.0","id":7,"error":{"code":-32022,"message":"no","data":{"supported":["2025-11-25",5,"2099-01-01"],"requested":"2026-07-28"}}}`: {Code: -32022, Message: "no", Known: []string{"2025-11-25", "2099-01-01"}, Own: true},
		`{"error":{"code":-32600}}`:                 nil,
		`{"error":"not found"}`:                     nil,
		`{"jsonrpc":"2.0","id":7,"result":{}}`:      nil,
		`Bad Request: No valid session ID provided`: nil,
		``: nil,
	} {
		if got := Fault([]byte(in), 7); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v", in, got)
		}
	}
}

func TestHail(t *testing.T) {
	d, err := ParseDiscover([]byte(`{"resultType":"complete","supportedVersions":["2025-11-25","2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"Inventory","version":"1.2","title":"x"}}}`))
	if err != nil || Pick(d.Revisions) != Modern || d.Server != "Inventory 1.2" {
		t.Errorf("%+v, %v", d, err)
	}
	if d, err = ParseDiscover([]byte(`{"supportedVersions":["2099-01-01","2025-03-26"]}`)); err != nil || Pick(d.Revisions) != "2025-03-26" || d.Server != "" {
		t.Errorf("%+v, %v", d, err)
	}
	for _, in := range []string{`{}`, `{"supportedVersions":"2026-07-28"}`, `{"resultType":"later","supportedVersions":[]}`, `[]`} {
		if _, err := ParseDiscover([]byte(in)); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: %v", in, err)
		}
	}
	i, err := ParseInitialize([]byte(`{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"Inventory"}}`))
	if err != nil || Pick(i.Revisions) != "2025-06-18" || i.Server != "Inventory" {
		t.Errorf("%+v, %v", i, err)
	}
	if i, err = ParseInitialize([]byte(`{"protocolVersion":"2024-11-05"}`)); err != nil || Pick(i.Revisions) != Old {
		t.Errorf("%+v, %v", i, err)
	}
	if Pick([]string{Old, "2025-03-26"}) != "2025-03-26" || Pick([]string{"2024-10-07"}) != "" {
		t.Error("the newest revision that both know counts")
	}
	long := strings.Repeat("n", 100_000)
	if i, err = ParseInitialize([]byte(`{"protocolVersion":"2025-06-18","serverInfo":{"name":"` + long + `","version":"` + long + `"}}`)); err != nil || len(i.Server) > 500 || !strings.HasPrefix(i.Server, "nnn") {
		t.Errorf("%d bytes of a name are kept, %v", len(i.Server), err)
	}
	if _, err := ParseInitialize([]byte(`{"serverInfo":{}}`)); !errors.Is(err, ErrBroken) {
		t.Error(err)
	}
}

func TestAsks(t *testing.T) {
	for method, want := range map[string]string{"sampling/createMessage": "language model", "elicitation/create": "a person", "roots/list": "directories", "evil\u202etext": "did not name"} {
		if e := (&Asks{Method: method}).Error(); !strings.Contains(e, want) || strings.Contains(e, method) {
			t.Errorf("%s: %s", method, e)
		}
	}
}

// Whatever a server sends is read or refused. What is found is a part of the message.
func FuzzFind(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"x"}]}}`, `[{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"x","data":{"supported":["a"]}}}]`,
		`{"jsonrpc":"2.0","id":7,"method":"x"}`, `{"jsonrpc":"2.0","id":7,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"roots/list"}}}}`,
		`{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"a","inputSchema":{"type":"object"}}],"nextCursor":""}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		Fault(b, 7)
		r, err := Find(b, 7)
		if err != nil || r == nil || r.Error != nil {
			return
		}
		if !strings.Contains(string(b), string(r.Result)) {
			t.Fatalf("%q is not in %q", r.Result, b)
		}
		_, _ = ParseDiscover(r.Result)
		_, _ = ParseInitialize(r.Result)
		_, _, _ = ParseTools(r.Result, func(tool *Tool) error {
			if tool.Problem == "" && CheckName(tool.Name) != nil {
				t.Fatalf("%q", tool.Name)
			}
			return nil
		})
		if res, err := ParseResult(r.Result); err == nil {
			_ = res.Pieces(func(p *Piece) error {
				if b, err := p.Decode(); err == nil && (!p.File || len(b) == 0) {
					t.Fatalf("%+v", p)
				}
				return nil
			})
		}
	})
}
