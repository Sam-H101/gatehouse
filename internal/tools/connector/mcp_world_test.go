package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

// asked is a message that arrived at a server of a test.
type asked struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
		Cursor    *string        `json:"cursor"`
		Meta      map[string]any `json:"_meta"`
		Version   string         `json:"protocolVersion"`
		Request   int64          `json:"requestId"`
	} `json:"params"`

	body   string
	header http.Header
}

// speaker is an MCP server written by hand. It greets as it should, and what it says to the rest is up to the test.
type speaker struct {
	revision string // the one that it speaks
	session  func() string
	hail     func(w http.ResponseWriter, m *asked) bool // answers a greeting, a ping or the end of a call in another way; false: as it should
	answer   func(w http.ResponseWriter, m *asked)

	calls, greetings, ends atomic.Int64

	mu  sync.Mutex
	all []*asked
}

func (s *speaker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	m := &asked{body: string(b), header: r.Header.Clone()}
	if r.Method == http.MethodDelete {
		s.ends.Add(1)
		m.Method = "DELETE"
	} else if json.Unmarshal(b, m) != nil {
		http.Error(w, "no JSON", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.all = append(s.all, m)
	s.mu.Unlock()
	switch m.Method {
	case mcpwire.Discover, mcpwire.Initialize, mcpwire.Initialized, mcpwire.Cancelled, mcpwire.Ping:
		if m.Method == mcpwire.Initialize {
			s.greetings.Add(1)
		}
		if s.hail != nil && s.hail(w, m) {
			return
		}
	case "DELETE":
		w.WriteHeader(http.StatusNoContent)
		return
	}
	switch m.Method {
	case mcpwire.Discover:
		if s.revision != mcpwire.Modern {
			http.Error(w, "Bad Request: Mcp-Session-Id header is required", http.StatusBadRequest)
			return
		}
		m.result(w, `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"Inventory","version":"1.2"}}}`)
	case mcpwire.Initialize:
		if s.session != nil {
			w.Header().Set("Mcp-Session-Id", s.session())
		}
		m.result(w, `{"protocolVersion":"`+s.revision+`","capabilities":{},"serverInfo":{"name":"Inventory","version":"1.2"}}`)
	case mcpwire.Initialized, mcpwire.Cancelled:
		w.WriteHeader(http.StatusAccepted)
	case mcpwire.Ping:
		m.result(w, `{}`)
	default:
		if m.Method == mcpwire.CallTool {
			s.calls.Add(1)
		}
		s.answer(w, m)
	}
}

// seen are the messages with a method.
func (s *speaker) seen(method string) (out []*asked) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.all {
		if m.Method == method {
			out = append(out, m)
		}
	}
	return out
}

func (m *asked) result(w http.ResponseWriter, result string) {
	reply(w, 200, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+result+`}`)
}

func (m *asked) fault(w http.ResponseWriter, status, code int, message string) {
	reply(w, status, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%s}}`, m.ID, code, quoted(message)))
}

// event writes one into a stream at once.
func event(w http.ResponseWriter, data string) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
	}
	_, _ = io.WriteString(w, "event: message\ndata: "+strings.ReplaceAll(data, "\n", "\ndata: ")+"\n\n")
	_ = http.NewResponseController(w).Flush()
}

func words(s string) string { return `{"content":[{"type":"text","text":` + quoted(s) + `}]}` }

// server are settings for an MCP server at address/mcp.
func server(change ...func(*Settings)) func(*Settings) {
	return func(s *Settings) {
		s.Kind, s.Name, s.Slug = MCP, "Inventory server", "inventory"
		s.BaseURL = strings.TrimSuffix(s.BaseURL, "/v1") + "/mcp"
		for _, f := range change {
			f(s)
		}
	}
}

const anyArguments = `{"type":"object","properties":{"id":{},"n":{}},"additionalProperties":false}`

// look only reads, and change changes something.
func look(change ...func(*Operation)) *Operation {
	o := &Operation{Slug: "get_item", Description: "Read an item.", Remote: "Get-Item", Input: json.RawMessage(anyArguments), Params: json.RawMessage(`{}`), AuditArgs: "redacted"}
	for _, f := range change {
		f(o)
	}
	return o
}

func alter(change ...func(*Operation)) *Operation {
	return look(append([]func(*Operation){func(o *Operation) { o.Slug, o.Remote, o.Mutates = "add_item", "Add-Item", true }}, change...)...)
}

func keeping(pointers ...string) func(*Operation) {
	return func(o *Operation) { o.Keep = pointers }
}

// meets makes a runtime and the way to a server written by hand.
func meets(t testing.TB, s *speaker, change ...func(*Settings)) (*world, *host) {
	t.Helper()
	w := newWorld(t)
	return w, w.host(t, settings(t, serve(t, s.ServeHTTP), server(change...)))
}

func cancelled(ctx context.Context) context.Context {
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	return ctx
}
