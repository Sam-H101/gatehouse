package connector

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

func TestReadTools(t *testing.T) {
	first := `{"tools":[{"name":"z","title":"Z","description":"last","inputSchema":{"type":"object","properties":{"b":{},"a":{}}},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"destructiveHint":true}},
		{"name":"twice","inputSchema":{}},{"name":"task","inputSchema":{},"execution":{"taskSupport":"required"}}],"nextCursor":""}`
	second := `{"tools":[{"name":"adds","inputSchema":{"$schema":"x"},"outputSchema":{"type":"array"},"annotations":{"title":"Adds","destructiveHint":false}},{"name":"twice","inputSchema":{}},{"name":"twice","inputSchema":{}},
		{"name":"any","inputSchema":{"type":"object","anyOf":[{}]}},{"name":"mirror","inputSchema":{"properties":{"a":{"type":"number","x-mcp-header":"a"}}}},{"name":"deletes","inputSchema":{}}]}`
	s := &speaker{revision: mcpwire.Newest, session: func() string { return aSession }, answer: func(w http.ResponseWriter, m *asked) {
		switch {
		case m.Method != mcpwire.ListTools:
			t.Errorf("%s", m.Method)
		case m.Params.Cursor == nil:
			m.result(w, first)
		case *m.Params.Cursor == "":
			event(w, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+second+`}`)
		default:
			t.Errorf("%q", *m.Params.Cursor)
		}
	}}
	w := newWorld(t)
	x := settings(t, serve(t, s.ServeHTTP), server(func(s *Settings) { s.MaxResponse = MinSize })) // that is for calls
	got, err := w.ReadTools(t.Context(), x)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, o := range got.Tools {
		lines = append(lines, fmt.Sprintf("%s|%s|%s|%s|%s|%v|%v", o.Name, o.Title, o.Description, o.Input, string(o.Output), o.Mutates, o.Destructive))
	}
	if want := []string{
		`z|Z|last|{"type":"object","properties":{"b":{},"a":{}},"additionalProperties":false}|{"type":"object"}|false|false`,
		`adds|Adds||{"type":"object","properties":{},"additionalProperties":false}||true|false`,
		`deletes|||{"type":"object","properties":{},"additionalProperties":false}||true|true`,
	}; !slices.Equal(lines, want) {
		t.Errorf("%s", strings.Join(lines, "\n"))
	}
	lines = nil
	for _, o := range got.Skipped {
		lines = append(lines, o.Name+": "+o.Reason)
	}
	for i, want := range []string{"task: it runs only as a task", "any: the schema must not have anyOf at the top", "mirror: its schema wants an argument in a header", "twice: the server has 3 tools with this name"} {
		if i >= len(lines) || !strings.HasPrefix(lines[i], want) || len(lines) != 4 {
			t.Fatalf("%s", strings.Join(lines, "\n"))
		}
	}
	if got.Server != "Inventory 1.2" || got.Protocol != mcpwire.Newest || got.Bytes < 500 || got.Bytes > len(first)+len(second) || got.Sum == [32]byte{} {
		t.Errorf("%+v", got)
	}
	if s.ends.Load() != 1 || s.seen("DELETE")[0].header.Get("Mcp-Session-Id") != aSession {
		t.Errorf("the session was ended %d times", s.ends.Load())
	}
	if again, err := w.ReadTools(t.Context(), x); err != nil || again.Sum != got.Sum {
		t.Errorf("%v: the same list has another sum", err)
	}
	second = strings.Replace(second, `"Adds"`, `"Adds."`, 1)
	if again, err := w.ReadTools(t.Context(), x); err != nil || again.Sum == got.Sum {
		t.Errorf("%v: another list has the same sum", err)
	}
	if n, err := w.reg.Gather(); err != nil || len(n) != 0 {
		t.Errorf("figures of a connector without tools: %v, %v", n, err)
	}
}

func TestReadHostileLists(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	page := func(tools, next string) string { return `{"tools":[` + tools + `],"nextCursor":` + quoted(next) + `}` }
	many := func(n int, extra string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `,{"name":"t%d","inputSchema":{}%s}`, i, extra)
		}
		return b.String()[1:]
	}
	var n atomic.Int64
	for _, tc := range []struct {
		name   string
		answer func(w http.ResponseWriter, m *asked)
		kind   core.Kind
		text   string
		most   int64 // questions
	}{
		{"the same cursor", func(w http.ResponseWriter, m *asked) { m.result(w, page("", "a")) }, core.Upstream, "same page", 2},
		{"cursors in a circle", func(w http.ResponseWriter, m *asked) {
			next := "a"
			if c := m.Params.Cursor; c != nil && *c == "a" {
				next = "b"
			}
			m.result(w, page("", next))
		}, core.Upstream, "same page", 3},
		{"cursors without end", func(w http.ResponseWriter, m *asked) { m.result(w, page("", strconv.FormatInt(n.Add(1), 10))) }, core.Upstream, "more than 50 pages", 50},
		{"many tools", func(w http.ResponseWriter, m *asked) {
			m.result(w, page(many(1500, ""), strconv.FormatInt(n.Add(1), 10)))
		}, core.TooLarge, "more than 2000 tools", 2},
		{"long pages", func(w http.ResponseWriter, m *asked) {
			m.result(w, page(many(30, `,"description":"`+strings.Repeat("x", 100_000)+`"`), strconv.FormatInt(n.Add(1), 10)))
		}, core.TooLarge, "longer than 4194304 bytes", 2},
		{"a long page", func(w http.ResponseWriter, m *asked) { m.result(w, words(strings.Repeat("x", 5<<20))) }, core.TooLarge, "longer than 4194304 bytes", 1},
		{"no list", func(w http.ResponseWriter, m *asked) { m.result(w, `{"tools":"many"}`) }, core.Upstream, "no message of MCP", 1},
		{"no tools", func(w http.ResponseWriter, m *asked) { m.fault(w, 200, -32601, "Method not found") }, core.Upstream, "offers no tools", 1},
		{"refused", func(w http.ResponseWriter, m *asked) { m.fault(w, 200, -32000, "told by the server") }, core.Upstream, "with the error -32000", 1},
		{"forbidden", func(w http.ResponseWriter, _ *asked) { reply(w, 403, `{"message":"told by the server"}`) }, core.Upstream, "does not let Gatehouse in", 1},
		{"asks", func(w http.ResponseWriter, _ *asked) {
			event(w, `{"jsonrpc":"2.0","id":1,"method":"roots/list"}`)
			<-stop
		}, core.Upstream, "wanted a list of directories", 1},
		{"a page of HTML", func(w http.ResponseWriter, _ *asked) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>")
		}, core.Upstream, "Look at the path: it is often /mcp", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &speaker{revision: mcpwire.Newest, session: func() string { return aSession }, answer: tc.answer}
			w := newWorld(t)
			got, err := w.ReadTools(t.Context(), settings(t, serve(t, s.ServeHTTP), server()))
			if got != nil || kindOf(err) != tc.kind || !strings.Contains(core.Public(err).Message, tc.text) || strings.Contains(core.Public(err).Message, "told by") {
				t.Errorf("%+v, %v", got, err)
			}
			if asked := int64(len(s.seen(mcpwire.ListTools))); asked > tc.most || asked == 0 {
				t.Errorf("it asked %d times", asked)
			}
			if s.ends.Load() != 1 {
				t.Errorf("the session was ended %d times", s.ends.Load())
			}
			if used, _ := w.answers.Used(); used != 0 {
				t.Errorf("%d bytes are still set aside", used)
			}
		})
	}
	w := newWorld(t)
	if _, err := w.ReadTools(cancelled(t.Context()), settings(t, "https://api.test.example:1", server())); err == nil {
		t.Error("it read tools for somebody who has left")
	}
	if _, err := w.ReadTools(t.Context(), settings(t, "https://api.test.example:1", server())); kindOf(err) != core.Upstream || !strings.Contains(err.Error(), "The MCP server does not answer") || strings.Contains(core.Public(err).Message, "refused") {
		t.Error(err)
	}
}

func TestProbeServer(t *testing.T) {
	const notMCP = "Something answers, but not as an MCP server. Look at the path: it is often /mcp."
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	old := func(first string, revision ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if m := (&asked{}); r.Method != http.MethodGet && len(revision) > 0 && json.NewDecoder(r.Body).Decode(m) == nil && m.Method == mcpwire.Initialize {
				m.result(w, `{"protocolVersion":"`+revision[0]+`","capabilities":{}}`)
				return
			}
			if r.Method != http.MethodGet {
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, first)
			_ = http.NewResponseController(w).Flush()
			<-stop
		}
	}
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/x")
			reply(w, code, `{"message":"told by the server"}`)
		}
	}
	signed := signsWith(Auth{Kind: Header, Header: "X-Api-Key"}, "planted-secret")
	for name, tc := range map[string]struct {
		h       http.HandlerFunc
		change  func(*Settings)
		reached bool
		status  int
		problem string
	}{
		"page": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html>")
		}, nil, true, 200, notMCP},
		"API":            {func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, `{"ok":true}`) }, nil, true, 200, notMCP},
		"nothing there":  {status(404), nil, true, 404, notMCP},
		"old transport":  {old("event: endpoint\ndata: /messages?session=1\n\n"), nil, true, 405, "The MCP server speaks only the old transport of revision 2024-11-05"},
		"old revision":   {old("", "2024-10-07"), nil, true, 200, "speaks no revision of MCP that Gatehouse knows. Look for another version of the server."},
		"another stream": {old("data: {}\n\n"), nil, true, 405, notMCP},
		"wants more":     {status(401), nil, true, 401, "The MCP server answers, and it wants a credential. Choose how Gatehouse signs in."},
		"wrong secret":   {status(401), signed, true, 401, "The MCP server answers, but it does not accept the credential. Enter a valid one."},
		"forbidden":      {status(403), signed, true, 403, "does not let Gatehouse in"},
		"wrong host":     {status(421), nil, true, 421, "does not let Gatehouse in"},
		"busy":           {status(429), nil, true, 429, "too many requests"},
		"away":           {status(503), nil, true, 503, "the MCP server itself is not there"},
		"broken":         {status(500), nil, true, 500, "an error of its own"},
		"redirect":       {status(307), nil, true, 307, "Correct the address"},
		"refuses": {func(w http.ResponseWriter, r *http.Request) {
			reply(w, 200, `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"told by the server"}}`)
		}, nil, true, 200, "with the error -32000"},
		"silent": {func(http.ResponseWriter, *http.Request) { <-stop }, func(s *Settings) { s.Timeout = 500 * time.Millisecond }, false, 0, "The MCP server does not answer."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var changes []func(*Settings)
			if tc.change != nil {
				changes = append(changes, tc.change)
			}
			got := newWorld(t).Probe(t.Context(), settings(t, serve(t, tc.h), server(changes...)))
			if got.Reached != tc.reached || got.Status != tc.status || !strings.Contains(got.Problem, tc.problem) || strings.Contains(got.Problem, "told by") || got.Server != "" || got.Protocol != "" || (got.Took > 0) != tc.reached {
				t.Errorf("%+v", got)
			}
		})
	}

	// The id of a session that cannot be used is no reason to say that nobody answers.
	bad := &speaker{revision: mcpwire.Newest, session: func() string { return "short" }}
	if got := newWorld(t).Probe(t.Context(), settings(t, serve(t, bad.ServeHTTP), server())); !got.Reached || got.Status != 200 || !strings.Contains(got.Problem, "gave the session an id") {
		t.Errorf("%+v", got)
	}

	// A test that went well ends the pause of the tools.
	s := &speaker{revision: mcpwire.Newest, session: func() string { return aSession }}
	w := newWorld(t)
	x := settings(t, serve(t, s.ServeHTTP), server())
	h := w.host(t, x)
	w.hosts[x.ID] = h
	for range trips {
		done, _ := h.breaker.enter()
		done(failed)
	}
	if got := w.Probe(t.Context(), x); got.Problem != "" || got.Server != "Inventory 1.2" || got.Protocol != mcpwire.Newest || s.ends.Load() != 1 {
		t.Errorf("%+v, %d sessions were ended", got, s.ends.Load())
	}
	if got, _ := w.Health(x.ID); got.State != Working {
		t.Errorf("%+v", got)
	}
}
