package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

// official is a server made with the official library, which can be started anew at the same address.
type official struct {
	revision   string
	stateless  bool
	json       bool
	added      atomic.Int64
	withoutAdd bool
	handler    atomic.Pointer[mcp.StreamableHTTPHandler]
}

func (o *official) restart() {
	s := mcp.NewServer(&mcp.Implementation{Name: "Inventory", Version: "1.2"}, &mcp.ServerOptions{SupportedProtocolVersions: []string{o.revision}, PageSize: 2})
	add := func(name string, notes *mcp.ToolAnnotations, input string, f mcp.ToolHandler) {
		s.AddTool(&mcp.Tool{Name: name, Title: "Title of " + name, Description: "What " + name + " does.", Annotations: notes, InputSchema: json.RawMessage(input)}, f)
	}
	args := func(r *mcp.CallToolRequest) (out struct{ ID, Note string }) {
		_ = json.Unmarshal(r.Params.Arguments, &out)
		return out
	}
	const input = `{"type":"object","properties":{"note":{"type":"string"},"id":{"type":"string","x-mcp-header":"Item"}},"required":["id"]}`
	add("Get-Item", &mcp.ToolAnnotations{ReadOnlyHint: true}, input, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		_ = r.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: "x", Progress: 1})
		b := json.RawMessage(fmt.Sprintf(`{"id":%q,"stock":9007199254740993}`, args(r).ID))
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}, StructuredContent: b}, nil
	})
	if !o.withoutAdd {
		add("Add-Item", &mcp.ToolAnnotations{DestructiveHint: new(false)}, input, func(_ context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("added %s as number %d", args(r).ID, o.added.Add(1))}}}, nil
		})
	}
	add("fail", nil, input, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "no such item"}}}, nil
	})
	add("zürich", nil, input, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, errors.New("closed today")
	})
	add("picture", nil, `{"type":"object"}`, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{MIMEType: "image/png", Data: []byte("\x89PNG")}}}, nil
	})
	o.handler.Store(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{
		Stateless: o.stateless, JSONResponse: o.json, DisableLocalhostProtection: true,
	}))
}

// Every revision, with and without sessions, with answers as JSON and as events: the tools are read, called, and called again after the server was started
// anew, which ends all sessions.
func TestOfficialServer(t *testing.T) {
	for _, revision := range []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"} {
		for _, stateless := range []bool{true, false} {
			if revision == mcpwire.Modern && !stateless {
				continue // there are no sessions any more
			}
			for _, asJSON := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s stateless=%v json=%v", revision, stateless, asJSON), func(t *testing.T) {
					t.Parallel()
					o := &official{revision: revision, stateless: stateless, json: asJSON}
					o.restart()
					var methods atomic.Int64
					address := serve(t, func(w http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodDelete {
							methods.Add(1)
						}
						o.handler.Load().ServeHTTP(w, r)
					})
					w := newWorld(t)
					s := settings(t, address, server())

					if got := w.Probe(t.Context(), s); !got.Reached || got.Problem != "" || got.Server != "Inventory 1.2" || got.Protocol != revision || got.Status != 200 {
						t.Fatalf("%+v", got)
					}
					offer, err := w.ReadTools(t.Context(), s)
					if err != nil {
						t.Fatal(err)
					}
					if offer.Server != "Inventory 1.2" || offer.Protocol != revision || len(offer.Tools) != 5 || len(offer.Skipped) != 0 || offer.Bytes < 500 {
						t.Fatalf("%+v", offer)
					}
					if want := int64(2); !stateless && revision >= leaves && methods.Load() != want {
						t.Errorf("%d sessions were ended, want %d", methods.Load(), want)
					}

					h := w.host(t, s)
					calls := func(name, args string) (string, string, bool) {
						t.Helper()
						for _, x := range offer.Tools {
							if x.Name != name {
								continue
							}
							r, err := run(t.Context(), w.tool(t, h, &Operation{Slug: "x", Remote: x.Name, Input: x.Input, Output: x.Output, Params: json.RawMessage(`{}`), Mutates: x.Mutates}), args)
							if err != nil {
								t.Fatalf("%s: %v", name, err)
							}
							if len(r.Blobs) > 0 {
								return string(r.Blobs[0].Data), r.Blobs[0].MIMEType, false
							}
							return r.Text, string(r.Structured), r.IsError
						}
						t.Fatalf("no tool %s", name)
						return "", "", false
					}
					all := func(n int) {
						t.Helper()
						if text, structured, failed := calls("Get-Item", `{"id":"é\n7"}`); structured != `{"id":"é\n7","stock":9007199254740993}` || text != structured || failed {
							t.Errorf("%s | %s", text, structured)
						}
						if text, _, failed := calls("Add-Item", `{"id":"7"}`); !strings.Contains(text, fmt.Sprintf("added 7 as number %d\n", n)) || failed {
							t.Errorf("%s", text)
						}
						if text, _, failed := calls("fail", `{"id":"7"}`); !strings.Contains(text, "no such item") || !failed {
							t.Errorf("%s", text)
						}
						if text, _, failed := calls("zürich", `{"id":""}`); !strings.Contains(text, "closed today") || !failed {
							t.Errorf("%s", text)
						}
						if data, kind, _ := calls("picture", `{}`); data != "\x89PNG" || kind != "image/png" {
							t.Errorf("%q %s", data, kind)
						}
					}
					all(1)
					o.restart()
					if text, _, failed := calls("Add-Item", `{"id":"7"}`); !strings.Contains(text, "added 7 as number 2\n") || failed || o.added.Load() != 2 {
						t.Errorf("after the restart: %s, %d were added", text, o.added.Load())
					}
					all(3)
					o.withoutAdd = true
					o.restart()
					if text, _, failed := calls("Add-Item", `{"id":"7"}`); !failed || !strings.Contains(text, "does not have this tool any more") || !strings.Contains(text, "-32602") {
						t.Errorf("a tool that is gone: %s", text)
					}
				})
			}
		}
	}
}

// Another version of the server runs suddenly, and speaks only another revision.
func TestOfficialServerChangesItsRevision(t *testing.T) {
	order := []string{"2025-06-18", "2026-07-28", "2025-11-25", "2025-03-26", "2026-07-28"}
	for _, stateless := range []bool{true, false} {
		o := &official{revision: order[0], stateless: stateless}
		o.restart()
		w := newWorld(t)
		h := w.host(t, settings(t, serve(t, func(w http.ResponseWriter, r *http.Request) { o.handler.Load().ServeHTTP(w, r) }), server()))
		tool := w.tool(t, h, alter(func(o *Operation) {
			o.Input = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string","x-mcp-header":"Item"}}}`)
		}))
		for i, revision := range order {
			o.revision, o.stateless = revision, stateless || revision == mcpwire.Modern
			o.restart()
			if r := must(t, tool, `{"id":"7"}`); r.IsError || h.greeter.now.revision != revision || o.added.Load() != int64(i+1) {
				t.Errorf("stateless=%v, %s: %s, %d were added", stateless, revision, r.Text, o.added.Load())
			}
		}
	}
}

// The library refuses a name of a host that it does not expect at a local address. The message has to help with that.
func TestOfficialServerWithAnotherHost(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "Inventory", Version: "1.2"}, nil)
	w := newWorld(t)
	got := w.Probe(t.Context(), settings(t, serve(t, mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil).ServeHTTP), server()))
	if !got.Reached || got.Status != 403 || !strings.Contains(got.Problem, "name of a host") {
		t.Errorf("%+v", got)
	}
}

func TestReadToolsOnlyFromServers(t *testing.T) {
	if _, err := newWorld(t).ReadTools(t.Context(), settings(t, "https://api.test.example")); kindOf(err) != core.Conflict {
		t.Error(err)
	}
}
