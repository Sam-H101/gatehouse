package main

import (
	"bytes"
	"image/png"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// connect opens the inventory in each way that it can be served.
func connect(t *testing.T, way string) *mcp.ClientSession {
	t.Helper()
	server := newServer()
	var transport mcp.Transport
	if way == "pipe" {
		ours, theirs := mcp.NewInMemoryTransports()
		s, err := server.Connect(t.Context(), theirs, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		transport = ours
	} else {
		web := httptest.NewServer(handler(server, way == "sessions"))
		t.Cleanup(web.Close)
		transport = &mcp.StreamableClientTransport{Endpoint: web.URL}
	}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestInventory(t *testing.T) {
	for _, way := range []string{"pipe", "sessions", "no sessions"} {
		t.Run(way, func(t *testing.T) {
			s := connect(t, way)
			if has := s.ID() != ""; has != (way == "sessions") {
				t.Errorf("a session: %v", has)
			}
			list, err := s.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			effects := map[string]string{}
			for _, x := range list.Tools {
				switch a := x.Annotations; {
				case a.ReadOnlyHint:
					effects[x.Name] = "reads"
				case a.DestructiveHint != nil && !*a.DestructiveHint:
					effects[x.Name] = "adds"
				default:
					effects[x.Name] = "deletes"
				}
				if (x.OutputSchema != nil) != (x.Name == "get-item") {
					t.Errorf("%s has the output schema %v", x.Name, x.OutputSchema)
				}
			}
			for name, want := range map[string]string{"list-items": "reads", "get-item": "reads", "add-item": "adds", "remove-item": "deletes", "label": "reads"} {
				if effects[name] != want {
					t.Errorf("%s %s and not %s", name, effects[name], want)
				}
			}
			for _, c := range []struct {
				tool   string
				args   map[string]any
				failed bool
				says   string
			}{
				{"list-items", map[string]any{}, false, "A-101  Ladder  4\nA-102  Paint, white  18\nA-103  Paint brush  40"},
				{"list-items", map[string]any{"search": "PAINT"}, false, "A-102  Paint, white  18\nA-103  Paint brush  40"},
				{"list-items", map[string]any{"search": "piano"}, false, "There is no such item."},
				{"get-item", map[string]any{"id": "A-101"}, false, `"shelf":"North 1"`},
				{"get-item", map[string]any{"id": "A-1"}, true, `there is no item "A-1"`},
				{"add-item", map[string]any{"name": "Rope", "count": 2}, false, "A-104 is new: Rope, 2 on Counter."},
				{"add-item", map[string]any{"name": " ", "count": 2}, true, "an item needs a name"},
				{"remove-item", map[string]any{"id": "A-104"}, false, "A-104 is gone."},
				{"remove-item", map[string]any{"id": "A-104"}, true, "there is no item"},
				{"label", map[string]any{"id": "A-101"}, false, "The label of A-101, Ladder."},
			} {
				res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: c.tool, Arguments: c.args})
				if err != nil {
					t.Fatalf("%s: %v", c.tool, err)
				}
				said := res.Content[0].(*mcp.TextContent).Text
				if res.IsError != c.failed || !strings.Contains(said, c.says) {
					t.Errorf("%s(%v) failed: %v, and says %q", c.tool, c.args, res.IsError, said)
				}
				if c.tool == "label" {
					picture := res.Content[1].(*mcp.ImageContent)
					if m, err := png.Decode(bytes.NewReader(picture.Data)); err != nil || m.Bounds().Dx() != 136 || picture.MIMEType != "image/png" {
						t.Errorf("the picture: %v", err)
					}
				}
				if m, ok := res.StructuredContent.(map[string]any); c.tool == "get-item" && !c.failed && (!ok || m["name"] != "Ladder") {
					t.Errorf("structured: %v", res.StructuredContent)
				}
			}
		})
	}
}
