package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/invoke"
)

// want is an expected answer. The two groups of revisions often differ.
type want struct{ status, code int }

type wireCase struct {
	name string
	make func(version string) *message
	now  want  // 2026-07-28
	old  *want // before; nil: the same
	has  string
}

func wireCases() []wireCase {
	list := func(v string) *message { return msg(v, "tools/list", "") }
	refused := &want{200, -32601}
	return []wireCase{
		{name: "a valid request", make: list, now: want{200, 0}, has: "whoami"},
		{name: "a call", make: func(v string) *message { return call(v, "whoami", "{}") }, now: want{200, 0}, has: "ran for alice"},
		{name: "GET", make: func(v string) *message { m := list(v); m.verb, m.body = "GET", ""; return m }, now: want{405, -32600}},
		{name: "DELETE", make: func(v string) *message { m := list(v); m.verb, m.body = "DELETE", ""; return m }, now: want{405, -32600}},
		{name: "a session id is ignored", make: func(v string) *message { return list(v).with("Mcp-Session-Id", "abc") }, now: want{200, 0}},
		{name: "Last-Event-ID is ignored", make: func(v string) *message { return list(v).with("Last-Event-ID", "9") }, now: want{200, 0}},

		{name: "no version header", make: func(v string) *message { return list(v).with("MCP-Protocol-Version", "") }, now: want{400, -32020}, has: `"id":7`},
		{name: "two version headers", make: func(v string) *message { m := list(v); m.header.Add("MCP-Protocol-Version", v); return m }, now: want{400, -32020}, has: "exactly one"},
		{name: "the header differs from _meta", make: func(string) *message { return list(v2026).with("MCP-Protocol-Version", v2511) }, now: want{400, -32020}},
		{name: "a newer version", make: func(v string) *message { return list(v).with("MCP-Protocol-Version", "2099-01-01") }, now: want{400, -32022}, has: `"requested":"2099-01-01"`},
		{name: "an older version", make: func(v string) *message { return list(v).with("MCP-Protocol-Version", "2025-03-26") }, now: want{400, -32022}, has: `"supported":["2026-07-28","2025-11-25","2025-06-18"]`},
		{name: "a newer version in both places", make: func(string) *message {
			return list(v2026).bodyFrom(v2026, "2099-01-01").with("MCP-Protocol-Version", "2099-01-01")
		}, now: want{400, -32022}},

		{name: "an unknown method", make: func(v string) *message { return msg(v, "nope/nope", "") }, now: want{404, -32601}, old: refused},
		{name: "ping", make: func(v string) *message { return msg(v, "ping", "") }, now: want{404, -32601}, old: &want{200, 0}},
		{name: "completion", make: func(v string) *message {
			return msg(v, "completion/complete", `"ref":{"type":"ref/prompt","name":"x"},"argument":{"name":"a","value":"b"}`)
		}, now: want{404, -32601}, old: refused},
		{name: "log level", make: func(v string) *message { return msg(v, "logging/setLevel", `"level":"debug"`) }, now: want{404, -32601}, old: refused},
		{name: "resource subscription", make: func(v string) *message { return msg(v, "resources/subscribe", `"uri":"code://a/b@1"`) }, now: want{404, -32601}, old: refused},
		{name: "end of a subscription", make: func(v string) *message { return msg(v, "resources/unsubscribe", `"uri":"code://a/b@1"`) }, now: want{404, -32601}, old: refused},

		{name: "Mcp-Method is missing", make: func(v string) *message { return list(v).with("Mcp-Method", "") }, now: want{400, -32020}, old: &want{200, 0}},
		{name: "Mcp-Method differs", make: func(v string) *message { return list(v).with("Mcp-Method", "prompts/list") }, now: want{400, -32020}, old: &want{200, 0}},
		{name: "Mcp-Method in another case", make: func(v string) *message { return list(v).with("Mcp-Method", "Tools/List") }, now: want{400, -32020}, old: &want{200, 0}},
		{name: "two Mcp-Method headers", make: func(v string) *message { m := list(v); m.header.Add("Mcp-Method", "tools/call"); return m }, now: want{400, -32020}, old: &want{200, 0}},
		{name: "Mcp-Name is missing", make: func(v string) *message { return call(v, "whoami", "{}").with("Mcp-Name", "") }, now: want{400, -32020}, old: &want{200, 0}},
		{name: "Mcp-Name differs", make: func(v string) *message { return call(v, "whoami", "{}").with("Mcp-Name", "files_read") }, now: want{400, -32020}, old: &want{200, 0}},
		{name: "Mcp-Name in Base64", make: func(v string) *message { return call(v, "whoami", "{}").with("Mcp-Name", b64("whoami")) }, now: want{200, 0}},
		{name: "a parameter header that nobody asked for", make: func(v string) *message {
			return call(v, "files_write", `{"path":"a"}`).with("Mcp-Param-Path", "b")
		}, now: want{200, 0}},

		{name: "_meta without capabilities", make: func(string) *message {
			return list(v2026).bodyFrom(`,"io.modelcontextprotocol/clientCapabilities":{}`, "")
		}, now: want{400, -32602}},
		{name: "no _meta", make: func(string) *message { return list(v2026).bodyFrom(metaFor(v2026, noCaps), "") }, now: want{400, -32602}},

		{name: "malformed JSON", make: func(v string) *message { m := list(v); m.body = `{"jsonrpc":`; return m }, now: want{400, -32700}},
		{name: "no body", make: func(v string) *message { m := list(v); m.body = ""; return m }, now: want{400, -32700}},
		{name: "a batch", make: func(v string) *message { m := list(v); m.body = "[" + m.body + "]"; return m }, now: want{400, -32600}, has: "batches"},
		{name: "id null", make: func(v string) *message { return list(v).bodyFrom(`"id":7`, `"id":null`) }, now: want{400, -32600}},
		{name: "no jsonrpc member", make: func(v string) *message { return list(v).bodyFrom(`"jsonrpc":"2.0",`, "") }, now: want{400, -32600}},
		{name: "a name twice", make: func(v string) *message { return list(v).bodyFrom(`"id":7`, `"id":7,"id":8`) }, now: want{400, -32700}, has: `"id":7`},
		{name: "a name twice, escaped and nested", make: func(v string) *message {
			return call(v, "whoami", `{"x":1,"\u0078":2}`)
		}, now: want{400, -32700}},
		{name: "data after the message", make: func(v string) *message { m := list(v); m.body += " x"; return m }, now: want{400, -32700}},
		{name: "invalid UTF-8", make: func(v string) *message { return call(v, "whoami", "{\"x\":\"\xff\"}") }, now: want{400, -32700}},
		{name: "a method that is not a string", make: func(v string) *message { return list(v).bodyFrom(`"method":"tools/list"`, `"method":5`) }, now: want{400, -32600}},
		{name: "nested too deeply", make: func(v string) *message {
			return call(v, "whoami", `{"x":`+strings.Repeat("[", 80)+strings.Repeat("]", 80)+`}`)
		}, now: want{400, -32600}, has: `"id":7`},
		{name: "too large", make: func(v string) *message { return call(v, "whoami", `{"x":"`+strings.Repeat("a", 1<<20)+`"}`) }, now: want{413, -32600}, has: `"id":7`},

		{name: "Accept without the stream", make: func(v string) *message { return list(v).with("Accept", "application/json") }, now: want{400, -32600}, has: "text/event-stream"},
		{name: "Accept anything", make: func(v string) *message { return list(v).with("Accept", "*/*") }, now: want{200, 0}},
		{name: "another Content-Type", make: func(v string) *message { return list(v).with("Content-Type", "text/plain") }, now: want{415, -32600}},
		{name: "Content-Type with a character set", make: func(v string) *message { return list(v).with("Content-Type", "application/json; charset=utf-8") }, now: want{200, 0}},

		{name: "a foreign Origin", make: func(v string) *message { return list(v).with("Origin", "https://evil.example.net") }, now: want{403, -32600}},
		{name: "Origin null", make: func(v string) *message { return list(v).with("Origin", "null") }, now: want{403, -32600}},
		{name: "an allowed Origin", make: func(v string) *message { return list(v).with("Origin", "https://app.example.com") }, now: want{200, 0}},
		{name: "a foreign Host", make: func(v string) *message { return list(v).with("X-Test-Host", "evil.example.net") }, now: want{403, -32600}},
		{name: "a rebound name", make: func(v string) *message {
			return list(v).with("X-Test-Host", "evil.example.net").with("Origin", "http://evil.example.net")
		}, now: want{403, -32600}},

		{name: "an unknown tool", make: func(v string) *message { return call(v, "nope", "{}") }, now: want{400, -32602}, old: &want{200, -32602}, has: "unknown tool"},
		{name: "a tool without a grant", make: func(v string) *message { return call(v, "secret_admin", "{}") }, now: want{400, -32602}, old: &want{200, -32602}, has: "unknown tool"},
		{name: "an unknown resource", make: func(v string) *message { return msg(v, "resources/read", `"uri":"code://x/y@1"`) }, now: want{400, -32602}, old: &want{200, -32602}},
		{name: "a resource that is no URI", make: func(v string) *message { return msg(v, "resources/read", `"uri":"../etc/passwd"`) }, now: want{400, -32602}, old: &want{200, -32602}},
		{name: "an unknown prompt", make: func(v string) *message { return msg(v, "prompts/get", `"name":"x"`) }, now: want{400, -32602}, old: &want{200, -32602}},
		{name: "a bad cursor", make: func(v string) *message { return msg(v, "tools/list", `"cursor":"!!!"`) }, now: want{400, -32602}, old: &want{200, -32602}},
		{name: "an empty cursor", make: func(v string) *message { return msg(v, "tools/list", `"cursor":""`) }, now: want{200, 0}, has: "whoami"},

		{name: "no token", make: func(v string) *message { return list(v).with("Authorization", "") }, now: want{401, -32600}},
		{name: "a wrong token", make: func(v string) *message { return list(v).as("nope") }, now: want{401, -32600}},
		{name: "an expired token", make: func(v string) *message { return list(v).as("tok-old") }, now: want{401, -32600}},
		{name: "two tokens", make: func(v string) *message { m := list(v); m.header.Add("Authorization", "Bearer tok-bob"); return m }, now: want{401, -32600}},
		{name: "another scheme", make: func(v string) *message { return list(v).with("Authorization", "Basic dG9rLWFsaWNl") }, now: want{401, -32600}},
		{name: "a token without the base scope", make: func(v string) *message { return list(v).as("tok-noscope") }, now: want{403, -32600}},
		{name: "a scope is missing", make: func(v string) *message { return call(v, "files_write", "{}").as("tok-weak") }, now: want{403, -32600}, has: `"id":7`},
		{name: "a string as id", make: func(v string) *message {
			return call(v, "files_write", "{}").as("tok-weak").bodyFrom(`"id":7`, `"id":"a\"b"`)
		}, now: want{403, -32600}, has: `"id":"a\"b"`},
	}
}

// malformed holds, for every method, params that its type cannot take.
func malformed() map[string][]string {
	all := []string{`5`, `"marker-params"`, `[]`, `true`, `{"_meta":5}`, `{"_meta":["marker-params"]}`, `{"_meta":{"x":1e999}}`}
	of := func(more ...string) []string { return append(more, all...) }
	return map[string][]string{
		"server/discover": all, "ping": all, "notifications/initialized": all, "notifications/roots/list_changed": all,
		"initialize":               of(`{"protocolVersion":5}`, `{"capabilities":"marker-params"}`, `{"clientInfo":["marker-params"]}`, `{"clientInfo":{"name":5}}`),
		"notifications/cancelled":  of(`{"reason":5}`, `{"reason":{"a":"marker-params"}}`),
		"tools/list":               of(`{"cursor":5}`, `{"cursor":{"a":"marker-params"}}`),
		"resources/list":           of(`{"cursor":5}`),
		"resources/templates/list": of(`{"cursor":[]}`),
		"prompts/list":             of(`{"cursor":true}`),
		"resources/read":           of(`{"uri":5}`, `{"uri":["marker-params"]}`),
		"prompts/get":              of(`{"name":5}`, `{"name":"x","arguments":{"a":5}}`, `{"name":"x","arguments":["marker-params"]}`),
		"tools/call": of(`{"name":5}`, `{"name":["marker-params"],"arguments":{}}`, `{"name":"whoami","arguments":{"x":1e999}}`,
			`{"name":"whoami","requestState":5}`, `{"name":"whoami","inputResponses":5}`, `{"name":"whoami","inputResponses":{"marker-params":{}}}`,
			`{"name":"whoami","inputResponses":{"confirm":{"action":5}}}`),
		"subscriptions/listen": of(`{"notifications":5}`, `{"notifications":["marker-params"]}`, `{"notifications":{"toolsListChanged":"marker-params"}}`,
			`{"notifications":{"resourceSubscriptions":"marker-params"}}`),
	}
}

// Params that cannot be decoded are answered as what they are, and not as a wrong header. The answer names no type of the
// program and repeats nothing of the request.
func TestMalformedParams(t *testing.T) {
	g := start(t, nil)
	cases := malformed()
	for method := range allowed {
		if len(cases[method]) == 0 || forms[method] == nil {
			t.Errorf("%s: no malformed params in this test, or no form", method)
		}
	}
	if len(forms) != len(allowed) || len(cases) != len(allowed) {
		t.Errorf("%d methods, %d forms, %d with malformed params", len(allowed), len(forms), len(cases))
	}
	for method, bodies := range cases {
		for _, v := range versions {
			for _, params := range bodies {
				m := msg(v, method, "")
				if modern(v) && strings.HasSuffix(params, "}") && !strings.Contains(params, `"_meta"`) {
					params = strings.TrimSuffix(params, "}") + "," + metaFor(v, noCaps) + "}"
				}
				m.header.Set("Mcp-Name", "whoami")
				id, status := `"id":7,`, http.StatusOK
				if modern(v) {
					status = http.StatusBadRequest
				}
				if strings.HasPrefix(method, "notifications/") {
					id, status = "", http.StatusBadRequest
				}
				m.body = `{"jsonrpc":"2.0",` + id + `"method":"` + method + `","params":` + params + `}`
				r := g.send(m)
				if r.status != status || r.code() != -32602 || (id != "") != (string(r.ID) == "7") {
					t.Errorf("%s %s %s: %d %s", v, method, params, r.status, r.raw)
				}
				for _, leak := range []string{"unmarshal", "mcp.", "Go ", "marker-params"} {
					if strings.Contains(r.raw, leak) {
						t.Errorf("%s %s %s: %q in %s", v, method, params, leak, r.raw)
					}
				}
			}
		}
	}
	if n := g.ran("whoami"); n != 0 {
		t.Errorf("%d calls ran", n)
	}
	// The first message of an older client has no header that names the revision.
	first := msg(v2511, "initialize", `"protocolVersion":5,"clientInfo":"marker-params"`).with("MCP-Protocol-Version", "")
	if r := g.send(first); r.status != 200 || r.code() != -32602 || strings.Contains(r.raw, "marker-params") || strings.Contains(r.raw, "mcp.") {
		t.Errorf("initialize: %d %s", r.status, r.raw)
	}
	// What says nothing is not malformed, and neither is a name that nobody knows.
	for _, params := range []string{"", `,"params":null`, `,"params":{}`, `,"params":{"unknown":[1.5,{}],"Cursor":5}`} {
		m := msg(v2511, "tools/list", "")
		m.body = `{"jsonrpc":"2.0","id":7,"method":"tools/list"` + params + `}`
		if r := g.send(m); r.status != 200 || r.code() != 0 {
			t.Errorf("%q: %d %s", params, r.status, r.raw)
		}
	}
}

// An answer has exactly the id of its request, or the request is refused: a client waits for ever for another one.
func TestIDsComeBack(t *testing.T) {
	g := start(t, nil)
	for id, want := range map[string]string{
		`0`: `0`, `-1`: `-1`, `9007199254740993`: `9007199254740993`, `9223372036854775807`: `9223372036854775807`,
		`-9223372036854775808`: `-9223372036854775808`, `1.0`: `1`, `1e2`: `100`, `"1.5"`: `"1.5"`, `""`: `""`,
	} {
		for _, v := range versions {
			r := g.send(msg(v, "tools/list", "").bodyFrom(`"id":7`, `"id":`+id))
			if r.status != 200 || r.code() != 0 || string(r.ID) != want {
				t.Errorf("%s %s: %d, id %s", v, id, r.status, r.ID)
			}
		}
	}
	for id, back := range map[string]string{
		`1.5`: `1.5`, `-0.1`: `-0.1`, `9223372036854775808`: `9223372036854775808`, `-9223372036854775809`: `-9223372036854775809`, `1e19`: `1e19`,
		`1e999`: `1e999`, `null`: "", `true`: "", `{}`: "", `{"a":7}`: "", `[7]`: "",
	} {
		for _, v := range versions {
			r := g.send(call(v, "whoami", "{}").bodyFrom(`"id":7`, `"id":`+id))
			if r.status != 400 || r.code() != -32600 || string(r.ID) != back {
				t.Errorf("%s %s: %d %s", v, id, r.status, r.raw)
			}
		}
	}
	if n := g.ran("whoami"); n != 0 {
		t.Errorf("%d calls ran", n)
	}
}

// TestWire is the checklist for Streamable HTTP, on every revision and over both HTTP versions.
func TestWire(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startWith(t, newWorld(), proto, nil)
		for _, v := range versions {
			for _, c := range wireCases() {
				t.Run(proto+"/"+v+"/"+c.name, func(t *testing.T) {
					m := c.make(v)
					w := c.now
					if !modern(v) && c.old != nil {
						w = *c.old
					}
					r, err := g.try(t.Context(), m)
					if err != nil {
						t.Fatal(err)
					}
					if r.status != w.status || r.code() != w.code {
						t.Fatalf("got %d and %d, want %d and %d: %s", r.status, r.code(), w.status, w.code, r.raw)
					}
					if !strings.Contains(r.raw, c.has) {
						t.Errorf("%q is not in %s", c.has, r.raw)
					}
					if r.header.Get("Mcp-Session-Id") != "" {
						t.Error("a session id was made")
					}
					if strings.Contains(r.raw, `"id":null`) {
						t.Error("id null ends the session of older clients: " + r.raw)
					}
					if w.status != 200 && r.header.Get("Content-Type") != "application/json" {
						t.Errorf("a refusal as %q makes clients fall back to an older revision", r.header.Get("Content-Type"))
					}
					if strings.Contains(r.raw, "marker-secret") {
						t.Error("the reason of the verifier reached the client")
					}
				})
			}
		}
	}
}

func TestHeadersOfAnswers(t *testing.T) {
	g := start(t, nil)
	r := g.send(msg(v2026, "tools/list", ""))
	if got := r.header.Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type %q", got)
	}
	if got := r.header.Get("X-Accel-Buffering"); got != "no" {
		t.Errorf("X-Accel-Buffering %q", got)
	}
	if r.Result.ResultType != "complete" || r.Result.Meta["io.modelcontextprotocol/serverInfo"] == nil {
		t.Errorf("resultType or serverInfo is missing: %s", r.raw)
	}

	const meta = `resource_metadata="https://gatehouse.example.com/.well-known/oauth-protected-resource/mcp"`
	r = g.send(msg(v2026, "tools/list", "").with("Authorization", ""))
	if got := r.header.Get("WWW-Authenticate"); got != "Bearer "+meta+`, scope="mcp"` {
		t.Errorf("challenge without a token: %s", got)
	}
	r = g.send(msg(v2026, "tools/list", "").as("nope"))
	if got := r.header.Get("WWW-Authenticate"); !strings.Contains(got, `error="invalid_token"`) || !strings.Contains(got, meta) {
		t.Errorf("challenge for a wrong token: %s", got)
	}
	// The next token must keep what this one has, and get what the call needs, in one step.
	g.callers["tok-weak"].Scopes = []string{core.ScopeMCP, core.ScopeRepoRead}
	r = g.send(call(v2026, "files_write", "{}").as("tok-weak"))
	if got := r.header.Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope", scope="mcp files:write repo:read", `+meta {
		t.Errorf("challenge for a scope: %s", got)
	}
	m := msg(v2026, "tools/list", "")
	m.verb, m.body = "GET", ""
	if r = g.send(m); r.header.Get("Allow") != "POST" {
		t.Errorf("Allow %q", r.header.Get("Allow"))
	}
}

func TestPreflight(t *testing.T) {
	g := start(t, nil)
	for origin, status := range map[string]int{"https://app.example.com": 204, "https://evil.example.net": 403} {
		m := &message{"OPTIONS", http.Header{"Origin": {origin}, "Access-Control-Request-Method": {"POST"}}, ""}
		r := g.send(m)
		if r.status != status || (status == 204) != (r.header.Get("Access-Control-Allow-Origin") == origin) {
			t.Errorf("%s: %d %v", origin, r.status, r.header)
		}
	}
	r := g.send(msg(v2026, "tools/list", "").with("Origin", "https://app.example.com"))
	if r.header.Get("Access-Control-Allow-Origin") != "https://app.example.com" || r.header.Get("Vary") != "Origin" {
		t.Errorf("%v", r.header)
	}
}

func TestNotifications(t *testing.T) {
	g := start(t, nil)
	note := func(v, method, params string) *message {
		return msg(v, method, params).bodyFrom(`"id":7,`, "")
	}
	for _, c := range []struct {
		name string
		m    *message
		want want
	}{
		{"cancelled", note(v2026, "notifications/cancelled", `"requestId":1`), want{202, 0}},
		{"cancelled, older", note(v2511, "notifications/cancelled", `"requestId":1`), want{202, 0}},
		{"initialized", note(v2506, "notifications/initialized", ""), want{202, 0}},
		{"unknown", note(v2026, "notifications/nope", ""), want{400, -32600}},
		{"unknown, older", note(v2511, "notifications/nope", ""), want{400, -32600}},
		{"without a version", note(v2511, "notifications/initialized", "").with("MCP-Protocol-Version", ""), want{400, -32020}},
	} {
		if r := g.send(c.m); r.status != c.want.status || r.code() != c.want.code || c.want.status == 202 && r.raw != "" {
			t.Errorf("%s: %d %s", c.name, r.status, r.raw)
		}
	}
	// A client must not send responses. There is nothing to refuse either: no request of ours is open.
	m := msg(v2026, "tools/list", "")
	m.body = `{"jsonrpc":"2.0","id":7,"result":{}}`
	if r := g.send(m); r.status != 202 {
		t.Errorf("a response: %d %s", r.status, r.raw)
	}
}

func TestTokenInTheAddressIsIgnored(t *testing.T) {
	g := start(t, nil)
	g.url += "?access_token=tok-alice"
	if r := g.send(msg(v2026, "tools/list", "").with("Authorization", "")); r.status != 401 {
		t.Error(r.status)
	}
}

// TestScopeBypass: every way to make two parsers disagree about which tool is called. None may run the tool.
func TestScopeBypass(t *testing.T) {
	g := start(t, nil)
	const args = `"arguments":{"path":"p"}`
	for name, c := range map[string]struct{ version, body string }{
		"plain":                       {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `,META}}`},
		"Method in another case":      {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `,META},"Method":"x"}`},
		"Name in another case":        {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write","Name":"whoami",` + args + `,META}}`},
		"wrong type in a shadow name": {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write","NAME":5,` + args + `,META}}`},
		"bytes after the value":       {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `,META}} x`},
		"an escaped name":             {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write","na\u006de":"whoami",` + args + `,META}}`},
		"a name twice":                {v2026, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"whoami","name":"files_write",` + args + `,META}}`},
		"a batch, 2025-03-26":         {"2025-03-26", `[{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `}}]`},
		"a batch, no version":         {"", `[{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `}}]`},
		"a batch, 2025-06-18":         {v2506, `[{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `}}]`},
		"Method, older":               {v2511, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `},"Method":"x"}`},
		"the headers lie, older":      {v2511, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"files_write",` + args + `}}`},
	} {
		for _, h := range []struct{ method, name string }{{"tools/call", "files_write"}, {"tools/list", ""}, {"tools/call", "whoami"}} {
			m := msg(v2026, h.method, `"name":"`+h.name+`"`).as("tok-weak").with("MCP-Protocol-Version", c.version)
			m.body = strings.Replace(c.body, "META", metaFor(v2026, noCaps), 1)
			if r := g.send(m); r.status == 200 && r.code() == 0 {
				t.Errorf("%s: %s", name, r.raw)
			}
		}
	}
	two := call(v2506, "files_write", "{}").as("tok-weak")
	two.header["Mcp-Protocol-Version"] = []string{"2025-03-26", v2026}
	two.body = "[" + two.body + "]"
	g.send(two)
	if n := g.ran("files_write"); n != 0 {
		t.Errorf("the tool ran %d times without its scope", n)
	}
	// The control: with the scope it runs, so the requests above were not refused for something else.
	if r := g.send(call(v2026, "files_write", "{}")); r.text() != "files_write ran for alice" {
		t.Error(r.raw)
	}
}

// TestHugeBatch: 20,000 calls in one request.
func TestHugeBatch(t *testing.T) {
	g := start(t, func(d *Deps) { d.Config.MaxBody = 8 << 20 })
	for _, v := range []string{"", "2025-03-26", v2506, v2026} {
		m := call(v2506, "whoami", "{}").with("MCP-Protocol-Version", v)
		m.body = "[" + strings.TrimSuffix(strings.Repeat(m.body+",", 20_000), ",") + "]"
		if r := g.send(m); r.status != 400 {
			t.Errorf("%q: %d", v, r.status)
		}
	}
	if n := g.ran("whoami"); n != 0 {
		t.Errorf("%d calls ran", n)
	}
}

// TestSlowBody: a client that sends a part of its body holds a connection only for a while, with and without a token.
func TestSlowBody(t *testing.T) {
	short := timing{body: 300 * time.Millisecond, write: 10 * time.Second, recheck: time.Minute, beat: time.Minute}
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startTimed(t, newWorld(), proto, short, nil)
		for _, token := range []string{"tok-alice", "nope"} {
			pr, pw := io.Pipe()
			go func() { _, _ = pw.Write([]byte("{")) }()
			req, _ := http.NewRequest("POST", g.url, pr)
			req.Header = msg(v2026, "tools/list", "").as(token).header
			begin := time.Now()
			if res, err := g.hc.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if token == "nope" && res.StatusCode != 401 || token != "nope" && res.StatusCode != 400 {
					t.Errorf("%s %s: %d", proto, token, res.StatusCode)
				}
			}
			if d := time.Since(begin); d > 3*time.Second {
				t.Errorf("%s %s: held for %v", proto, token, d)
			}
			pw.Close()
		}
	}
	// Raw, to see that the connection itself is freed although nobody ever sends the rest.
	g := startTimed(t, newWorld(), "HTTP/1.1", short, nil)
	for _, token := range []string{"tok-alice", "nope"} {
		c, err := net.Dial("tcp", g.ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "POST /mcp HTTP/1.1\r\nHost: gatehouse.example.com\r\nAuthorization: Bearer "+token+
			"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Errorf("%s: the connection stays open: %v", token, err)
		}
		c.Close()
	}
}

// TestBodyBehindTheServer: in the program httpx.LimitBody stands in front and says why a body ended. That is no reason for a 503, which tells an app to send
// the same once more, and an operator that something is wrong here.
func TestBodyBehindTheServer(t *testing.T) {
	short := timing{body: 300 * time.Millisecond, write: 10 * time.Second, recheck: time.Minute, beat: time.Minute}
	g := startTimed(t, newWorld(), "HTTP/1.1", short, nil)
	ts := httptest.NewServer(httpx.LimitBody(64<<10, time.Minute)(g.s))
	defer ts.Close()
	for name, c := range map[string]struct {
		body   string
		status int
	}{
		"slow":                 {"Content-Length: 100\r\n\r\n{", http.StatusBadRequest},
		"broken":               {"Transfer-Encoding: chunked\r\n\r\nno number\r\n", http.StatusBadRequest},
		"too large, in pieces": {"Transfer-Encoding: chunked\r\n\r\n20000\r\n" + strings.Repeat("a", 0x20000) + "\r\n0\r\n\r\n", http.StatusRequestEntityTooLarge},
	} {
		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		_, _ = io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: gatehouse.example.com\r\nAuthorization: Bearer tok-alice\r\nContent-Type: application/json\r\n"+c.body)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if res.Body.Close(); res.StatusCode != c.status {
			t.Errorf("%s: %d, want %d", name, res.StatusCode, c.status)
		}
		conn.Close()
	}
}

// TestSlowReader: a client that asks for a big answer and does not read it is dropped.
func TestSlowReader(t *testing.T) {
	short := timing{body: 10 * time.Second, write: 300 * time.Millisecond, recheck: time.Minute, beat: time.Minute}
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startTimed(t, newWorld(), proto, short, nil)
		g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) {
			return &catalog.Result{Text: strings.Repeat("x", 16<<20)}, nil
		})
		m := call(v2026, "whoami", "{}")
		req, _ := http.NewRequest("POST", g.url, strings.NewReader(m.body))
		req.Header = m.header
		res, err := g.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, proto+": the end of the handler", func() bool { return g.running.Load() == 0 })
		res.Body.Close()
	}
}

// TestIdleStream: the deadlines of one request must not end a stream that is open and quiet, nor the next request on the
// connection.
func TestIdleStream(t *testing.T) {
	short := timing{body: 200 * time.Millisecond, write: 200 * time.Millisecond, recheck: time.Minute, beat: time.Minute}
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		g := startTimed(t, newWorld(), proto, short, nil)
		st := g.listen("tok-alice", v2026, `"toolsListChanged":true`)
		time.Sleep(700 * time.Millisecond)
		if n := g.s.Streams(); n != 1 {
			t.Errorf("%s: %d streams after a quiet time", proto, n)
		}
		g.grant("alice", "whoami")
		if !st.sees("tools/list_changed", 5*time.Second) {
			t.Errorf("%s: no notice after a quiet time", proto)
		}
		st.close()
		for range 3 {
			if r := g.send(msg(v2026, "tools/list", "")); r.status != 200 {
				t.Errorf("%s: %d", proto, r.status)
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
}

// TestDisconnectCancels: the work ends when the client goes away, on every revision.
func TestDisconnectCancels(t *testing.T) {
	for _, v := range versions {
		g := start(t, nil)
		began, cancelled := make(chan struct{}), make(chan struct{})
		g.handle("whoami", func(ctx context.Context, _ invoke.Request) (*catalog.Result, error) {
			close(began)
			<-ctx.Done()
			close(cancelled)
			return nil, core.Errorf(core.Internal, "cancelled").Because(ctx.Err())
		})
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _, _ = g.try(ctx, call(v, "whoami", "{}")) }()
		<-began
		cancel()
		select {
		case <-cancelled:
		case <-time.After(2 * time.Second):
			t.Errorf("%s: the tool runs on", v)
		}
	}
}

func TestVerifierIsDown(t *testing.T) {
	g := start(t, nil)
	e := core.Errorf(core.Unavailable, "the database is away").Because(io.ErrUnexpectedEOF)
	e.RetryAfter = 2500 * time.Millisecond
	g.verifyErr = e
	r := g.send(msg(v2026, "tools/list", ""))
	if r.status != 503 || r.header.Get("Retry-After") != "3" || r.code() != 503 || r.header.Get("WWW-Authenticate") != "" {
		t.Errorf("%d %v %s", r.status, r.header, r.raw)
	}
}

// waiting is a verifier that needs longer than its client has patience.
type waiting struct{ began chan struct{} }

func (w waiting) Authenticate(ctx context.Context, _ string, _ netip.Addr) (*core.Principal, error) {
	w.began <- struct{}{}
	<-ctx.Done()
	return nil, core.Errorf(core.Unavailable, "try again").Because(ctx.Err())
}

// Whoever can make the server write errors by leaving early can fill its log without a token.
func TestLeavingEarlyIsNoError(t *testing.T) {
	v := waiting{make(chan struct{})}
	g := startWith(t, newWorld(), "HTTP/2", func(d *Deps) { d.Verifier = v })
	ctx, leave := context.WithCancel(t.Context())
	go func() { _, _ = g.try(ctx, msg(v2026, "tools/list", "")) }()
	<-v.began
	leave()
	eventually(t, "the end of the request", func() bool { return g.running.Load() == 0 })
	if log := g.log.String(); strings.Contains(log, "level=ERROR") {
		t.Error(log)
	}
}

func TestNewRefusesIncompleteSettings(t *testing.T) {
	w := newWorld()
	for name, change := range map[string]func(*Deps){
		"no check of Host":  func(d *Deps) { d.Hosts = nil },
		"no verifier":       func(d *Deps) { d.Verifier = nil },
		"no audit log":      func(d *Deps) { d.Audit = nil },
		"no body limit":     func(d *Deps) { d.Config.MaxBody = 0 },
		"no stream limit":   func(d *Deps) { d.Config.StreamsPerUser = 0 },
		"no public address": func(d *Deps) { d.PublicURL = "" },
	} {
		d := w.deps(io.Discard)
		change(&d)
		if _, err := New(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	d := w.deps(io.Discard)
	d.Hosts, d.Origins, d.EdgeChecked = nil, nil, true
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	// With middleware in front this server looks at neither header.
	rec := httptest.NewRecorder()
	m := msg(v2026, "tools/list", "").with("Origin", "https://elsewhere.example.net")
	req := httptest.NewRequest("POST", "http://any.example.net/mcp", strings.NewReader(m.body))
	req.Header = m.header
	s.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Error(rec.Code, rec.Body)
	}
}

func FuzzEnvelope(f *testing.F) {
	for _, v := range []string{v2026, v2511} {
		for _, c := range wireCases() {
			if m := c.make(v); len(m.body) < 4096 {
				f.Add([]byte(m.body))
			}
		}
	}
	f.Add([]byte(`{"id":1e999,"method":"a"}`))
	f.Add([]byte(`{"method":{"method":"x"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		env, bad := readEnvelope(b, 16)
		if env.id != nil && !json.Valid(env.id) {
			t.Fatalf("the id %q is not JSON", env.id)
		}
		if body := errorBody(env.id, internalError()); !json.Valid(body) {
			t.Fatalf("the answer %q is not JSON", body)
		}
		if bad != nil {
			return
		}
		// What passes must mean the same to every parser.
		if !json.Valid(b) {
			t.Fatalf("accepted: %q", b)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("accepted something that is not an object: %q", b)
		}
		var method string
		_ = json.Unmarshal(m["method"], &method)
		if method != env.method {
			t.Fatalf("method %q, but another parser reads %q", env.method, method)
		}
		if depth(b) > 16 {
			t.Fatalf("accepted a depth of %d", depth(b))
		}
	})
}

func depth(b []byte) (most int) {
	d, n := json.NewDecoder(bytes.NewReader(b)), 0
	for {
		tok, err := d.Token()
		if err != nil {
			return most
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			n++
			most = max(most, n)
		case json.Delim('}'), json.Delim(']'):
			n--
		}
	}
}

func TestSendsNoReservedCodes(t *testing.T) {
	// -32002 and -32042 must never be sent, and -32000 to -32099 belong to the specification.
	ours := []int{codeLimited, codeUnavailable}
	if slices.ContainsFunc(ours, func(c int) bool { return c >= -32768 && c <= -32000 }) {
		t.Error("a code of ours is in the reserved range")
	}
}
