package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
)

func names(r reply) (out []string) {
	for _, x := range r.Result.Tools {
		out = append(out, x.Name)
	}
	return out
}

func TestToolListPerCaller(t *testing.T) {
	g := start(t, nil)
	g.callers["tok-search"] = func() *core.Principal { p := *g.callers["tok-alice"]; p.DiscoveryMode = true; return &p }()
	for _, v := range versions {
		for token, want := range map[string]string{
			"tok-alice":  "api_tickets_get files_delete files_read files_write report_weekly whoami",
			"tok-weak":   "api_tickets_get files_delete files_read files_write report_weekly whoami", // it can step up
			"tok-bob":    "files_read whoami",
			"tok-robot":  "whoami",                                                                   // files_write is granted, but this token can never get the scope
			"tok-search": "api_tickets_get files_delete files_read files_write report_weekly whoami", // there is no search
		} {
			r := g.send(msg(v, "tools/list", "").as(token))
			if got := strings.Join(names(r), " "); got != want {
				t.Errorf("%s %s: %s", v, token, got)
			}
			if r.Result.CacheScope != "private" || r.Result.TTLMs == nil || *r.Result.TTLMs != 30_000 {
				t.Errorf("%s: caching hints: %.300s", v, r.raw)
			}
			if strings.Contains(r.raw, "x-mcp-header") {
				t.Errorf("%s: a header annotation is offered, but nobody would check it", v)
			}
		}
		// Older revisions know only objects as output, and some clients drop the whole list over one other schema.
		r := g.send(msg(v, "tools/list", ""))
		if got := strings.Contains(r.raw, `"outputSchema":{"type":"array"}`); got != modern(v) {
			t.Errorf("%s: array output offered: %v", v, got)
		}
		if !strings.Contains(r.raw, `"destructiveHint":true`) || strings.Count(r.raw, `"openWorldHint"`) != 6 {
			t.Errorf("%s: annotations are missing: %s", v, r.raw)
		}
	}
}

// Only the marks go. Whoever wrote the arguments put them into an order, and an argument can have the name of the mark.
func TestMarksAreRemoved(t *testing.T) {
	for _, x := range []struct{ name, in, want string }{
		{"no mark", `{"type": "object", "properties": {"b": {}, "a": {}}}`, `{"type": "object", "properties": {"b": {}, "a": {}}}`},
		{
			"order and digits", `{"type":"object","properties":{"zeta":{"x-mcp-header":"Zeta","type":"integer","maximum":12345678901234567890.10},"alpha":{"const":1e2}}}`,
			`{"type":"object","properties":{"zeta":{"type":"integer","maximum":12345678901234567890.10},"alpha":{"const":1e2}}}`,
		},
		{
			"an argument of that name", `{"properties":{"x-mcp-header":{"type":"string","x-mcp-header":"A"}},"required":["x-mcp-header"]}`,
			`{"properties":{"x-mcp-header":{"type":"string"}},"required":["x-mcp-header"]}`,
		},
		{"in a list", `{"anyOf":[{"x-mcp-header":"A"},{"title":"x-mcp-header"},true,null]}`, `{"anyOf":[{},{"title":"x-mcp-header"},true,null]}`},
		{"spelled in another way", `{"x-mcp-header":"A","x\u002dmcp-header":"B"}`, `{}`},
	} {
		if got, ok := plainSchema([]byte(x.in)); !ok || string(got) != x.want {
			t.Errorf("%s: %v %s", x.name, ok, got)
		}
	}
	for _, bad := range []string{``, `{"x-mcp-header":"A"`, `{"x-mcp-header":}`, `{"x-mcp-header":"A"} {}`} {
		if got, ok := plainSchema([]byte(bad)); ok {
			t.Errorf("%s was taken: %s", bad, got)
		}
	}
}

// An agent in discovery mode gets the short list only when it can search for the rest. Otherwise it would never hear of them.
func TestDiscoveryNeedsTheSearch(t *testing.T) {
	g := start(t, nil)
	g.callers["tok-search"] = func() *core.Principal { p := *g.callers["tok-alice"]; p.DiscoveryMode = true; return &p }()
	list := func(token string) string {
		return strings.Join(names(g.send(msg(v2026, "tools/list", "").as(token))), " ")
	}
	all := tools()
	for _, name := range discovery {
		all = append(all, &catalog.Tool{Name: name, Family: catalog.System, InputSchema: schema(""), Scopes: []string{core.ScopeMCP}})
	}
	g.replace(all)
	if got := list("tok-search"); !strings.Contains(got, "report_weekly") {
		t.Errorf("it may not use the search, and gets %s", got)
	}
	g.grant("alice", "api_tickets_get", "files_read", "report_weekly", "tool_search", "whoami")
	if got := list("tok-search"); got != "api_tickets_get files_read report_weekly whoami" {
		t.Errorf("it finds tools and cannot call them, and gets %s", got)
	}
	g.grant("alice", "api_tickets_get", "files_read", "report_weekly", "tool_describe", "tool_invoke", "tool_search", "whoami")
	if got := list("tok-search"); got != "files_read tool_describe tool_invoke tool_search whoami" {
		t.Errorf("with the search it gets %s", got)
	}
	if got := list("tok-alice"); got != "api_tickets_get files_read report_weekly whoami" {
		t.Errorf("everybody else gets %s", got)
	}
}

func TestToolPages(t *testing.T) {
	g := start(t, func(d *Deps) { d.PageSize = 2 })
	first := g.send(msg(v2026, "tools/list", ""))
	second := func() string {
		return strings.Join(names(g.send(msg(v2026, "tools/list", `"cursor":"`+first.Result.NextCursor+`"`))), " ")
	}
	if got := second(); got != "files_read files_write" {
		t.Errorf("second page: %s", got)
	}
	// The tool that the cursor names may go away, and others may come: nothing is sent twice or left out.
	g.grant("alice", "api_tickets_get", "files_read", "report_weekly", "whoami")
	if got := second(); got != "files_read report_weekly" {
		t.Errorf("second page after a change: %s", got)
	}
	// Somebody else's cursor only shows their own list.
	r := g.send(msg(v2026, "tools/list", `"cursor":"`+first.Result.NextCursor+`"`).as("tok-bob"))
	if got := strings.Join(names(r), " "); got != "files_read whoami" || r.Result.NextCursor != "" {
		t.Errorf("bob with alice's cursor: %s", got)
	}
}

// A page ends when it is large, and not only when it is long. A tool that is larger than a page has one of its own.
func TestLargeToolsAreOnMorePages(t *testing.T) {
	g := start(t, nil)
	large := func(name string, bytes int) *catalog.Tool {
		return &catalog.Tool{Name: name, InputSchema: schema(`"a":{"type":"string","description":"` + strings.Repeat("x", bytes) + `"}`)}
	}
	g.replace([]*catalog.Tool{large("api_tickets_get", 600<<10), large("files_read", 300<<10), large("files_write", 300<<10), large("report_weekly", 2<<20), large("whoami", 1)})
	g.grant("alice", "api_tickets_get", "files_read", "files_write", "report_weekly", "whoami")
	var pages []string
	for cursor, n := "", 0; n < 10; n++ {
		r := g.send(msg(v2026, "tools/list", `"cursor":"`+cursor+`"`))
		pages = append(pages, strings.Join(names(r), " "))
		if cursor = r.Result.NextCursor; cursor == "" {
			break
		}
	}
	if got := strings.Join(pages, " | "); got != "api_tickets_get files_read | files_write | report_weekly | whoami" {
		t.Errorf("the pages are %s", got)
	}
}

func TestBrokenToolIsLeftOut(t *testing.T) {
	g := start(t, nil)
	bad := []*catalog.Tool{
		{Name: "files_read", InputSchema: json.RawMessage(`{"type":"object"`)},
		{Name: "files_write", InputSchema: json.RawMessage(`{"type":"array"}`)},
		{Name: "files_delete", InputSchema: schema(""), OutputSchema: json.RawMessage(`nope`)},
		{Name: "whoami", InputSchema: schema("")},
	}
	g.replace(bad)
	if got := strings.Join(names(g.send(msg(v2026, "tools/list", ""))), " "); got != "whoami" {
		t.Error(got)
	}
	if n := strings.Count(g.log.String(), "a tool is not offered"); n != 3 {
		t.Errorf("%d lines in the log", n)
	}
}

func TestDiscoverAndInitialize(t *testing.T) {
	g := start(t, func(d *Deps) { d.Instructions = "Be careful." })
	r := g.send(msg(v2026, "server/discover", ""))
	if strings.Join(r.Result.SupportedVersions, " ") != "2026-07-28 2025-11-25 2025-06-18" || r.Result.Instructions != "Be careful." ||
		r.Result.CacheScope != "private" || r.Result.TTLMs == nil || r.Result.ResultType != "complete" {
		t.Error(r.raw)
	}
	for _, c := range []string{"tools", "resources", "prompts"} {
		if r.Result.Capabilities[c]["listChanged"] != true {
			t.Errorf("%s: no change notices offered: %s", c, r.raw)
		}
	}
	for _, c := range []string{"logging", "completions"} {
		if _, ok := r.Result.Capabilities[c]; ok {
			t.Errorf("%s is offered", c)
		}
	}
	if strings.Contains(r.raw, "subscribe") {
		t.Error("resource subscriptions are offered")
	}
	for asked, got := range map[string]string{v2511: v2511, v2506: v2506} {
		m := msg(v2511, "initialize", `"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"old","version":"1"}`).with("MCP-Protocol-Version", "")
		r := g.send(m)
		if r.status != 200 || r.Result.ProtocolVersion != got || r.Result.Instructions != "Be careful." {
			t.Errorf("%s: %d %s", asked, r.status, r.raw)
		}
		if strings.Contains(r.raw, "listChanged") || len(r.Result.Capabilities) != 3 {
			t.Errorf("%s: promises that cannot be kept: %s", asked, r.raw)
		}
	}
	// A revision that is not served: the client hears which one it can have.
	m := msg(v2511, "initialize", `"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"old","version":"1"}`).with("MCP-Protocol-Version", "")
	if r := g.send(m); r.code() == 0 && r.Result.ProtocolVersion != v2511 {
		t.Errorf("%d %s", r.status, r.raw)
	}
}

// TestErrorsOfTools: who gets to see which error, on the wire.
func TestErrorsOfTools(t *testing.T) {
	limited := core.Errorf(core.Limited, "60 calls per minute are allowed")
	limited.RetryAfter = 1500 * time.Millisecond
	paused := core.Errorf(core.Limited, "X does not answer. Gatehouse tries it again in 10 seconds")
	paused.RetryAfter = 10 * time.Second
	inTool := func(e *core.Error) error {
		in := *e
		in.InTool = true
		return &in
	}
	invalid := core.Errorf(core.Invalid, "must be a path")
	invalid.Field = "path"
	cause := errors.New("marker-secret: dial tcp 10.0.0.7:5432: password authentication failed") // neutral:allow a leak marker
	for name, c := range map[string]struct {
		err    error
		tool   string // text of a result with isError
		now    want   // otherwise
		old    want
		header string // Retry-After
	}{
		"invalid":     {err: invalid, tool: "path: must be a path"},
		"forbidden":   {err: core.Errorf(core.Forbidden, "not with these arguments"), tool: "not with these arguments"},
		"not found":   {err: core.Missing("file"), tool: "file not found"},
		"conflict":    {err: core.Errorf(core.Conflict, "the file changed"), tool: "the file changed"},
		"too large":   {err: core.Errorf(core.TooLarge, "at most 1 MiB"), tool: "at most 1 MiB"},
		"timeout":     {err: core.Errorf(core.Timeout, "not finished in 5s"), tool: "not finished in 5s"},
		"upstream":    {err: core.Errorf(core.Upstream, "the Git host failed").Because(cause), tool: "the Git host failed"},
		"limited":     {err: limited, now: want{429, 429}, old: want{429, 429}, header: "2"},
		"API limited": {err: inTool(limited), tool: "60 calls per minute are allowed. Wait 2 seconds before you repeat the call"},
		"API paused":  {err: inTool(paused), tool: "X does not answer. Gatehouse tries it again in 10 seconds"},
		"API away":    {err: inTool(core.Errorf(core.Unavailable, "the datanode cannot be reached").Because(cause)), tool: "the datanode cannot be reached"},
		"unavailable": {err: core.Errorf(core.Unavailable, "x").Because(cause), now: want{503, 503}, old: want{503, 503}, header: "1"},
		"no caller":   {err: core.Errorf(core.Unauthenticated, "revoked"), now: want{401, -32600}, old: want{401, -32600}},
		"internal":    {err: core.Errorf(core.Internal, "internal error").Because(cause), now: want{200, -32603}, old: want{200, -32603}},
		"plain":       {err: cause, now: want{200, -32603}, old: want{200, -32603}},
		"wrapped":     {err: fmt.Errorf("marker-secret: %w", core.Errorf(core.Conflict, "busy")), tool: "busy"},
		"rpc inside":  {err: fmt.Errorf("marker-secret: %w", &jsonrpc.Error{Code: 1, Message: "marker-secret"}), now: want{200, -32603}, old: want{200, -32603}},
	} {
		g := start(t, nil)
		g.handle("files_read", func(context.Context, invoke.Request) (*catalog.Result, error) { return nil, c.err })
		for _, v := range versions {
			r := g.send(call(v, "files_read", "{}"))
			w := c.now
			if !modern(v) {
				w = c.old
			}
			if c.tool != "" {
				w = want{200, 0}
				if !r.Result.IsError || r.text() != c.tool {
					t.Errorf("%s %s: %s", v, name, r.raw)
				}
			}
			if r.status != w.status || r.code() != w.code || r.header.Get("Retry-After") != c.header {
				t.Errorf("%s %s: %d %d %q %s", v, name, r.status, r.code(), r.header.Get("Retry-After"), r.raw)
			}
			if strings.Contains(r.raw, "marker-secret") {
				t.Errorf("%s %s: leaks: %s", v, name, r.raw)
			}
			if w.code == -32603 && !strings.Contains(r.raw, `"requestId":"`) {
				t.Errorf("%s %s: no request id to look for in the log: %s", v, name, r.raw)
			}
		}
	}
}

// TestScopeOfStaticToken: an API token cannot step up, so a 403 would lead nowhere. The model hears about it.
func TestScopeOfStaticToken(t *testing.T) {
	g := start(t, nil)
	for _, v := range versions {
		r := g.send(call(v, "files_write", "{}").as("tok-robot"))
		if r.status != 200 || !r.Result.IsError || !strings.Contains(r.text(), "files:write") || r.header.Get("WWW-Authenticate") != "" {
			t.Errorf("%s: %d %s", v, r.status, r.raw)
		}
	}
}

type panics struct{}

func (panics) MarshalJSON() ([]byte, error) { panic("marker-secret") }

type leaks struct{}

func (leaks) MarshalJSON() ([]byte, error) { return nil, errors.New("marker-secret") }

// TestHostileResults: nothing that a handler does ends the process or gets its own words to the client.
func TestHostileResults(t *testing.T) {
	structured := func(v any) *mcp.CallToolResult { return &mcp.CallToolResult{StructuredContent: v} }
	extension := map[string]func() (mcp.Result, error){
		"panic":           func() (mcp.Result, error) { panic("marker-secret") },
		"nil pointer":     func() (mcp.Result, error) { var m map[string]int; m["a"] = 1; return nil, nil }, //nolint:staticcheck // on purpose
		"panic in goexit": func() (mcp.Result, error) { panic(fmt.Errorf("marker-secret")) },
		"wrapped rpc": func() (mcp.Result, error) {
			return nil, fmt.Errorf("marker-secret: %w", &jsonrpc.Error{Code: 5, Message: "fine"})
		},
		"joined rpc": func() (mcp.Result, error) {
			return nil, errors.Join(errors.New("marker-secret"), &jsonrpc.Error{Code: 5, Message: "fine"})
		},
		"NaN":              func() (mcp.Result, error) { return structured(math.NaN()), nil },
		"bad raw JSON":     func() (mcp.Result, error) { return structured(json.RawMessage(`{"marker-secret":`)), nil },
		"error in marshal": func() (mcp.Result, error) { return structured(leaks{}), nil },
		"panic in marshal": func() (mcp.Result, error) { return structured(panics{}), nil },
		"nil content":      func() (mcp.Result, error) { return &mcp.CallToolResult{Content: []mcp.Content{nil}}, nil },
		"typed nil":        func() (mcp.Result, error) { return (*mcp.CallToolResult)(nil), nil },
	}
	g := start(t, func(d *Deps) {
		d.Extensions = []mcp.Middleware{func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if r, ok := req.(*mcp.CallToolRequest); ok && extension[r.Params.Name] != nil {
					return extension[r.Params.Name]()
				}
				return next(ctx, method, req)
			}
		}}
	})
	for name := range extension {
		for _, v := range versions {
			r := g.send(call(v, name, "{}"))
			if r.code() == 0 || strings.Contains(r.raw, "marker-secret") {
				t.Errorf("%s %s: %d %s", v, name, r.status, r.raw)
			}
		}
	}
	// The same from a tool behind the invoker.
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) { panic("marker-secret") })
	g.handle("files_read", func(context.Context, invoke.Request) (*catalog.Result, error) { return nil, nil })
	g.handle("report_weekly", func(context.Context, invoke.Request) (*catalog.Result, error) {
		return &catalog.Result{Structured: json.RawMessage(`{"marker-secret`)}, nil
	})
	for _, tool := range []string{"whoami", "files_read", "report_weekly"} {
		if r := g.send(call(v2026, tool, "{}")); r.code() != -32603 || strings.Contains(r.raw, "marker-secret") {
			t.Errorf("%s: %s", tool, r.raw)
		}
	}
	if log := g.log.String(); !strings.Contains(log, "stack=") || !strings.Contains(log, "what=string") || strings.Contains(log, "what=marker-secret") {
		t.Error("a panic must be logged with its stack and its type, without its text")
	}
}

func TestResults(t *testing.T) {
	g := start(t, nil)
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) {
		return &catalog.Result{Text: "two\xff", Truncated: true, Structured: json.RawMessage(`[9007199254740993]`), Blobs: []catalog.Blob{
			{MIMEType: "image/png", Data: []byte{1}},
			{MIMEType: "audio/wav", Data: []byte{2}},
			{MIMEType: "text/csv", Data: []byte("a,b"), URI: "files://x/y.csv"},
			{MIMEType: "application/zip", Data: []byte{3}},
		}}, nil
	})
	for _, v := range versions {
		r := g.send(call(v, "whoami", "{}"))
		for _, part := range []string{
			`"type":"image"`, `"type":"audio"`, `"uri":"files://x/y.csv"`, `"text":"a,b"`, `"uri":"attachment:4"`, `"blob":"Aw=="`,
			`"gatehouse/truncated":true`, `"gatehouse/requestId":"`,
		} {
			if !strings.Contains(r.raw, part) {
				t.Errorf("%s: %s is not in %s", v, part, r.raw)
			}
		}
		if r.text() != "two\uFFFD" {
			t.Errorf("%q", r.text())
		}
		if got := string(r.Result.StructuredContent); modern(v) && got != "[9007199254740993]" || !modern(v) && got != "" {
			t.Errorf("%s: structured %s", v, got)
		}
	}
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) {
		return &catalog.Result{Structured: json.RawMessage(`{"id":9007199254740993}`), IsError: true}, nil
	})
	r := g.send(call(v2506, "whoami", "{}"))
	if r.text() != `{"id":9007199254740993}` || string(r.Result.StructuredContent) != r.text() || !r.Result.IsError {
		t.Error(r.raw)
	}
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) { return &catalog.Result{}, nil })
	if r := g.send(call(v2026, "whoami", "{}")); !strings.Contains(r.raw, `"content":[]`) {
		t.Error("an empty result needs an empty list: " + r.raw)
	}
}

func TestWhatTheInvokerGets(t *testing.T) {
	g := start(t, nil)
	const parent = `"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"`
	meta := func(m *message, members string) *message { return m.bodyFrom(`"_meta":{`, `"_meta":{`+members+`,`) }
	r := g.send(meta(call(v2026, "whoami", `{"n":9007199254740993}`), parent+`,"gatehouse/idempotencyKey":"order-17"`))
	if r.status != 200 {
		t.Fatal(r.raw)
	}
	c := g.calls[0]
	if c.Via != "mcp" || string(c.Args) != `{"n":9007199254740993}` || c.IdempotencyKey != "order-17" ||
		fmt.Sprintf("%x", c.TraceID) != "0af7651916cd43dd8448eb211c80319c" || c.Progress == nil || c.Within != nil {
		t.Errorf("%+v", c)
	}
	if got := r.Result.Meta["gatehouse/requestId"]; got != c.ID.String() {
		t.Errorf("request id %v, want %v", got, c.ID)
	}
	if c.Principal.UserName != "alice" || c.Principal.AgentName != "agent-1" || !c.Principal.SourceIP.IsLoopback() {
		t.Errorf("%+v", c.Principal)
	}
	for _, args := range []string{"null", "{}"} {
		g.send(call(v2026, "whoami", args))
	}
	if len(g.calls[1].Args) != 0 || string(g.calls[2].Args) != "{}" {
		t.Errorf("%q %q", g.calls[1].Args, g.calls[2].Args)
	}
	for _, key := range []string{`""`, `5`, `"a b"`, `"` + strings.Repeat("x", 201) + `"`, `"\u0000"`, `"é"`, `null`} {
		if r := g.send(meta(call(v2026, "whoami", "{}"), `"gatehouse/idempotencyKey":`+key)); r.code() != -32602 {
			t.Errorf("key %.20s: %s", key, r.raw)
		}
	}
	for _, bad := range []string{
		`"traceparent":5`, `"traceparent":"00-0-0-0"`, `"traceparent":"00-00000000000000000000000000000000-0000000000000000-01"`,
		// A later version may have more fields, but telemetry.ParseTraceContext takes 128 characters at most.
		`"traceparent":"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-` + strings.Repeat("a", 100) + `"`,
	} {
		if r := g.send(meta(call(v2026, "whoami", "{}"), bad)); r.status != 200 || g.calls[len(g.calls)-1].TraceID != [16]byte{} {
			t.Errorf("%s: %s", bad, r.raw)
		}
	}
}

func TestProgress(t *testing.T) {
	var late func(float64, float64, string)
	g := start(t, func(d *Deps) {
		d.Extensions = []mcp.Middleware{func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				res, err := next(ctx, method, req)
				if late != nil {
					late(11, 11, "after the handler") // the result is not written yet, so this would arrive in front of it
				}
				return res, err
			}
		}}
	})
	g.handle("whoami", func(_ context.Context, r invoke.Request) (*catalog.Result, error) {
		late = r.Progress
		r.Progress(math.NaN(), 0, "")
		r.Progress(1, 10, "one")
		r.Progress(1, 10, "not more")
		for i := range 100 {
			r.Progress(1+float64(i)/50, 10, "too often")
		}
		time.Sleep(progressEvery + 20*time.Millisecond)
		r.Progress(5, 10, "five")
		time.Sleep(progressEvery + 20*time.Millisecond)
		r.Progress(4, 10, "backwards")
		r.Progress(10, 10, "ten")
		return &catalog.Result{Text: "done"}, nil
	})
	for _, v := range versions {
		m := call(v, "whoami", "{}")
		if modern(v) {
			m.bodyFrom(`"_meta":{`, `"_meta":{"progressToken":"p1",`)
		} else {
			m.bodyFrom(`"params":{`, `"params":{"_meta":{"progressToken":"p1"},`)
		}
		r := g.send(m)
		var got []string
		for _, s := range r.all[:len(r.all)-1] {
			var n struct {
				Method string
				Params struct {
					ProgressToken string
					Progress      float64
					Total         float64
					Message       string
				}
			}
			if err := json.Unmarshal([]byte(s), &n); err != nil || n.Method != "notifications/progress" || n.Params.ProgressToken != "p1" || n.Params.Total != 10 {
				t.Errorf("%s: %s", v, s)
			}
			got = append(got, n.Params.Message)
		}
		if strings.Join(got, " ") != "one five ten" || r.text() != "done" {
			t.Errorf("%s: %v %s", v, got, r.raw)
		}
		late(12, 12, "after the result") // must not panic
		late = nil
		if r := g.send(call(v, "whoami", "{}")); len(r.all) != 1 {
			t.Errorf("%s: progress without a token: %s", v, r.raw)
		}
	}
}

func TestDeadline(t *testing.T) {
	w := newWorld()
	g := startWith(t, w, "HTTP/1.1", func(d *Deps) { d.Config.CallTimeout = 100 * time.Millisecond })
	// The grace on top is for the invoker's own answer; a test need not wait for it.
	h := g.s.bounding(func(ctx context.Context, method string, _ mcp.Request) (mcp.Result, error) {
		if method == "late" {
			<-ctx.Done()
			return &mcp.CallToolResult{}, nil // a commit that did not look at the context
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	begin := time.Now()
	res, err := h(t.Context(), "tools/list", &mcp.ListToolsRequest{})
	if rpc, ok := errors.AsType[*jsonrpc.Error](err); !ok || rpc.Message != "the request took too long" || res != nil {
		t.Errorf("a list: %v %v", res, err)
	}
	if d := time.Since(begin); d > time.Second {
		t.Errorf("a list may take %v", d)
	}
	if _, err := h(t.Context(), "late", &mcp.ListToolsRequest{}); err != nil {
		t.Errorf("a result that came late was thrown away: %v", err)
	}
	if got := g.s.limit(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "whoami"}}); got != 100*time.Millisecond+callGrace {
		t.Errorf("limit of a call: %v", got)
	}
	w.cat.Get("whoami").Timeout = time.Minute
	if got := g.s.limit(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "whoami", RequestState: "x"}}); got != time.Minute+callGrace+300*time.Millisecond {
		t.Errorf("limit of a slow tool that waits for a person: %v", got)
	}
	// Through tool_invoke a tool has the time that it always has.
	for args, want := range map[string]time.Duration{`{"tool":"whoami"}`: time.Minute, `{"tool":"nothing"}`: 100 * time.Millisecond, `{"tool":5}`: 100 * time.Millisecond, ``: 100 * time.Millisecond} {
		if got := g.s.limit(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: catalog.InvokeTool, Arguments: json.RawMessage(args)}}); got != want+callGrace {
			t.Errorf("limit of tool_invoke with %s: %v", args, got)
		}
	}
}

// TestSharedNothing: many equal calls at once. The library writes into results and their metadata, so any sharing is a race.
func TestSharedNothing(t *testing.T) {
	g := start(t, nil)
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) { return &catalog.Result{Text: "x"}, nil })
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for range 30 {
				v := versions[i%3]
				for _, m := range []*message{
					call(v, "whoami", "{}"), call(v, "nope", "{}"), msg(v, "tools/list", ""), msg(v, "prompts/list", ""),
					msg(v2026, "server/discover", ""), call(v, "files_write", "{}").as("tok-weak"),
				} {
					if _, err := g.try(context.Background(), m); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			g.replace(tools())
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
}

// TestAllowedMethods: the library must never see a method that nobody decided about, whatever the HTTP checks let through.
func TestAllowedMethods(t *testing.T) {
	reached := 0
	h := allowing(func(context.Context, string, mcp.Request) (mcp.Result, error) {
		reached++
		return nil, nil
	})
	for _, method := range []string{
		"", "completion/complete", "logging/setLevel", "resources/subscribe", "resources/unsubscribe", "tasks/list",
		"notifications/progress", "notifications/anything", "Tools/List", "tools/list ",
	} {
		_, err := h(t.Context(), method, nil)
		if rpc, ok := errors.AsType[*jsonrpc.Error](err); !ok || rpc.Code != jsonrpc.CodeMethodNotFound {
			t.Errorf("%q: %v", method, err)
		}
	}
	if reached != 0 {
		t.Errorf("%d methods reached the library", reached)
	}
	if _, err := h(t.Context(), "tools/list", nil); err != nil || reached != 1 {
		t.Errorf("tools/list: %v", err)
	}
}

// TestLogIsClean: no token, argument, result or resource address in any line, also not at debug level.
func TestLogIsClean(t *testing.T) {
	g := start(t, nil)
	g.handle("whoami", func(context.Context, invoke.Request) (*catalog.Result, error) {
		return nil, core.Errorf(core.Internal, "internal error").Because(io.ErrUnexpectedEOF)
	})
	for _, v := range versions {
		g.send(call(v, "whoami", `{"x":"marker-argument"}`))
		g.send(call(v, "files_read", `{"x":"marker-argument"}`))
		g.send(msg(v, "resources/read", `"uri":"code://marker-uri/x@1"`))
		g.send(msg(v, "marker-method", ""))
		g.send(call(v, "whoami", "{}").as("marker-token"))
	}
	log := g.log.String()
	for _, marker := range []string{"marker-argument", "marker-uri", "marker-token", "tok-alice"} {
		if strings.Contains(log, marker) {
			t.Errorf("%s is in the log", marker)
		}
	}
	for line := range strings.Lines(log) {
		if !strings.Contains(line, "level=DEBUG") && !strings.Contains(line, "a tool call failed") {
			t.Errorf("a mistake of a client is in the log of a normal day: %s", line)
		}
	}
	if !strings.Contains(log, "a tool call failed") || !strings.Contains(log, "unexpected EOF") {
		t.Error("the cause of an internal error is not in the log")
	}
}

func FuzzCursor(f *testing.F) {
	f.Add(sealCursor("files_read"))
	f.Add("")
	f.Add("!!!")
	f.Add("MT\rp0")
	f.Fuzz(func(t *testing.T, s string) {
		after, err := openCursor(s)
		if err == nil && s != "" && sealCursor(after) != s {
			t.Fatalf("%q opens as %q, which is written differently", s, after)
		}
	})
}
