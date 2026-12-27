// Command mockmcp is the sample MCP server of the local stack: a small inventory that speaks over its standard input and output, as most MCP servers do. It
// knows nothing of Gatehouse or of its bridge. With --http it serves the same over Streamable HTTP itself. Its data is in memory.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	address := flag.String("http", "", "serve Streamable HTTP at /mcp of this `address`, and not the standard input and output")
	sessions := flag.Bool("sessions", false, "with --http: begin a session for each app")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := run(ctx, *address, *sessions)
	stop()
	if err != nil {
		slog.Error("mockmcp", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, address string, sessions bool) error {
	server := newServer()
	if address == "" {
		slog.Info("the inventory is open", "over", "standard input and output")
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
			return err
		}
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", handler(server, sessions))
	s := &http.Server{Addr: address, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	slog.Info("the inventory is open", "over", address, "sessions", sessions)
	if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func handler(server *mcp.Server, sessions bool) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: !sessions})
}

type item struct {
	ID    string `json:"id" jsonschema:"such as A-101"`
	Name  string `json:"name" jsonschema:"what it is"`
	Count int    `json:"count" jsonschema:"how many there are"`
	Shelf string `json:"shelf" jsonschema:"where they are"`
}

type inventory struct {
	mu    sync.Mutex
	last  int
	items map[string]item
}

type (
	listItems struct {
		Search string `json:"search,omitempty" jsonschema:"part of the name; all items when it is missing"`
	}
	oneItem struct {
		ID string `json:"id" jsonschema:"the id of the item, such as A-101"`
	}
	addItem struct {
		Name  string `json:"name" jsonschema:"what it is"`
		Count int    `json:"count" jsonschema:"how many there are"`
		Shelf string `json:"shelf,omitempty" jsonschema:"where they are; the counter when it is missing"`
	}
)

func newServer() *mcp.Server {
	v := &inventory{last: 103, items: map[string]item{
		"A-101": {"A-101", "Ladder", 4, "North 1"}, "A-102": {"A-102", "Paint, white", 18, "North 2"}, "A-103": {"A-103", "Paint brush", 40, "South 1"},
	}}
	s := mcp.NewServer(&mcp.Implementation{Name: "inventory", Title: "Inventory", Version: "1.0.0"}, &mcp.ServerOptions{
		Instructions: "What the warehouse has. Look an item up before you change it.",
	})
	yes, no := true, false
	mcp.AddTool(s, &mcp.Tool{
		Name: "list-items", Title: "List the items", Description: "Lists the items of the inventory, one per line: id, name and number.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &no},
	}, v.list)
	mcp.AddTool(s, &mcp.Tool{
		Name: "get-item", Title: "Look at an item", Description: "Returns one item with its number and its shelf.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &no},
	}, v.get)
	mcp.AddTool(s, &mcp.Tool{
		Name: "add-item", Title: "Add an item", Description: "Adds an item and returns its new id.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: &no, OpenWorldHint: &no},
	}, v.add)
	mcp.AddTool(s, &mcp.Tool{
		Name: "remove-item", Title: "Remove an item", Description: "Removes an item from the inventory. It cannot be brought back.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes, IdempotentHint: true, OpenWorldHint: &no},
	}, v.remove)
	mcp.AddTool(s, &mcp.Tool{
		Name: "label", Title: "Print a label", Description: "Returns the label of an item as a picture.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &no},
	}, v.label)
	return s
}

func text(format string, args ...any) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}}}
}

func (v *inventory) list(_ context.Context, _ *mcp.CallToolRequest, in listItems) (*mcp.CallToolResult, any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var lines []string
	for _, id := range slices.Sorted(maps.Keys(v.items)) {
		if x := v.items[id]; strings.Contains(strings.ToLower(x.Name), strings.ToLower(in.Search)) {
			lines = append(lines, fmt.Sprintf("%s  %s  %d", x.ID, x.Name, x.Count))
		}
	}
	if lines == nil {
		return text("There is no such item."), nil, nil
	}
	return text("%s", strings.Join(lines, "\n")), nil, nil
}

func (v *inventory) one(id string) (item, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	x, ok := v.items[id]
	if !ok {
		return item{}, fmt.Errorf("there is no item %q", id)
	}
	return x, nil
}

func (v *inventory) get(_ context.Context, _ *mcp.CallToolRequest, in oneItem) (*mcp.CallToolResult, item, error) {
	x, err := v.one(in.ID)
	return nil, x, err
}

func (v *inventory) add(_ context.Context, _ *mcp.CallToolRequest, in addItem) (*mcp.CallToolResult, any, error) {
	if strings.TrimSpace(in.Name) == "" || in.Count < 0 {
		return nil, nil, errors.New("an item needs a name, and a number that is not below zero")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.items) >= 1000 {
		return nil, nil, errors.New("the inventory is full")
	}
	v.last++
	x := item{fmt.Sprintf("A-%d", v.last), in.Name, in.Count, in.Shelf}
	if x.Shelf == "" {
		x.Shelf = "Counter"
	}
	v.items[x.ID] = x
	return text("%s is new: %s, %d on %s.", x.ID, x.Name, x.Count, x.Shelf), nil, nil
}

func (v *inventory) remove(_ context.Context, _ *mcp.CallToolRequest, in oneItem) (*mcp.CallToolResult, any, error) {
	if _, err := v.one(in.ID); err != nil {
		return nil, nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.items, in.ID)
	return text("%s is gone.", in.ID), nil, nil
}

// label draws stripes that belong to the id. No scanner reads them.
func (v *inventory) label(_ context.Context, _ *mcp.CallToolRequest, in oneItem) (*mcp.CallToolResult, any, error) {
	x, err := v.one(in.ID)
	if err != nil {
		return nil, nil, err
	}
	const width, height, stripe = 136, 48, 4
	m := image.NewPaletted(image.Rect(0, 0, width, height), color.Palette{color.White, color.Black})
	sum := sha256.Sum256([]byte(x.ID))
	for i := range 32 {
		if sum[i/8]>>(i%8)&1 == 0 {
			continue
		}
		for n := range stripe * (height - 8) {
			m.SetColorIndex(4+i*stripe+n%stripe, 4+n/stripe, 1)
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, m); err != nil {
		return nil, nil, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.TextContent{Text: "The label of " + x.ID + ", " + x.Name + "."}, &mcp.ImageContent{Data: b.Bytes(), MIMEType: "image/png"},
	}}, nil, nil
}
