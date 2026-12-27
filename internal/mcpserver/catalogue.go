package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"hash/maphash"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// answering is innermost and serves everything that depends on the caller. The rest (discover, initialize, ping) falls through
// to the library.
func (s *Server) answering(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		p := core.PrincipalFrom(ctx)
		if p == nil {
			return nil, core.Errorf(core.Unauthenticated, "nobody is signed in")
		}
		switch r := req.(type) {
		case *mcp.ListToolsRequest:
			return result(s.listTools(ctx, p, cursorOf(r, func() string { return r.Params.Cursor }), modern(r.ProtocolVersion())))
		case *mcp.CallToolRequest:
			return result(s.call(ctx, p, r))
		case *mcp.ListResourcesRequest:
			return result(s.listResources(ctx, p, cursorOf(r, func() string { return r.Params.Cursor })))
		case *mcp.ListResourceTemplatesRequest:
			return result(s.listTemplates(ctx, p, cursorOf(r, func() string { return r.Params.Cursor })))
		case *mcp.ReadResourceRequest:
			return result(s.readResource(ctx, p, r))
		case *mcp.ListPromptsRequest:
			return result(s.listPrompts(ctx, p, cursorOf(r, func() string { return r.Params.Cursor })))
		case *mcp.GetPromptRequest:
			return result(s.getPrompt(ctx, p, r))
		}
		res, err := next(ctx, method, req)
		if init, ok := res.(*mcp.InitializeResult); ok && init != nil && err == nil {
			return withoutNotices(init), nil
		}
		return res, err
	}
}

// result keeps a nil pointer from becoming a non-nil mcp.Result.
func result[R mcp.Result](r R, err error) (mcp.Result, error) {
	if err != nil {
		return nil, err
	}
	return r, nil
}

func modern(version string) bool { return version >= v2026 }

func cursorOf(r mcp.Request, get func() string) string {
	if !mcp.HasParams(r) {
		return ""
	}
	return get()
}

// withoutNotices takes back the promise of change notices. Clients of older revisions would wait for them on a GET stream,
// which does not exist without sessions, and would keep an outdated list without knowing it.
func withoutNotices(r *mcp.InitializeResult) *mcp.InitializeResult {
	out := *r
	out.Capabilities = &mcp.ServerCapabilities{
		Tools: &mcp.ToolCapabilities{}, Resources: &mcp.ResourceCapabilities{}, Prompts: &mcp.PromptCapabilities{},
	}
	return &out
}

// rendered is a catalogue in the form that clients receive. It is shared between requests and never changes.
type rendered struct {
	of    *catalog.Catalog
	tools map[string]*renderedTool
}

type renderedTool struct {
	tool   *mcp.Tool
	legacy *mcp.Tool // for revisions before 2026-07-28
	size   int       // bytes of its JSON
	digest uint64
	hidden bool
	// generated tools come from connectors and stored code. There can be hundreds of them, so an agent in discovery mode does
	// not get them listed: it finds them with catalog.SearchTool.
	generated bool
}

var digestSeed = maphash.MakeSeed()

func (s *Server) render(c *catalog.Catalog) *rendered {
	if r := s.rendered.Load(); r != nil && r.of == c {
		return r
	}
	s.renderMu.Lock()
	defer s.renderMu.Unlock()
	if r := s.rendered.Load(); r != nil && r.of == c {
		return r
	}
	out := &rendered{of: c, tools: make(map[string]*renderedTool, len(c.All()))}
	for _, t := range c.All() {
		if r := renderTool(t); r != nil {
			out.tools[t.Name] = r
		} else {
			s.log.Error("a tool is not offered: its schema is not a JSON object of type object", "tool", t.Name)
		}
	}
	s.rendered.Store(out)
	return out
}

func renderTool(t *catalog.Tool) *renderedTool {
	input, ok := plainSchema(t.InputSchema)
	if !ok || !describesObject(input) {
		return nil
	}
	out := &mcp.Tool{
		Name: t.Name, Title: t.Title, Description: t.Description, InputSchema: input,
		// All four are always there: the defaults describe a dangerous tool.
		Annotations: &mcp.ToolAnnotations{
			Title: t.Title, ReadOnlyHint: !t.Mutates, IdempotentHint: t.Idempotent || !t.Mutates,
			DestructiveHint: new(t.Destructive), OpenWorldHint: new(t.OpenWorld),
		},
	}
	legacy := out
	if len(t.OutputSchema) > 0 {
		output, ok := plainSchema(t.OutputSchema)
		if !ok {
			return nil
		}
		if !describesObject(output) {
			// Older revisions allow only objects, and a client that checks this drops the whole list.
			copied := *out
			legacy = &copied
		}
		out.OutputSchema = output
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return &renderedTool{
		tool: out, legacy: legacy, size: len(b), digest: maphash.Bytes(digestSeed, b), hidden: t.Hidden,
		generated: t.Family == catalog.API || t.Family == catalog.Stored,
	}
}

// headerMark tells an app to repeat an argument in a header. The library compares the two only for tools that are registered with it.
const headerMark = "x-mcp-header"

// plainSchema removes these marks. Everything else stays, also the order of the arguments: whoever wrote them put the important ones first.
func plainSchema(raw json.RawMessage) (json.RawMessage, bool) {
	if !strings.Contains(string(raw), headerMark) {
		return raw, json.Valid(raw)
	}
	var out bytes.Buffer
	twice := jsontext.AllowDuplicateNames(true)
	d, e := jsontext.NewDecoder(bytes.NewReader(raw), twice), jsontext.NewEncoder(&out, twice)
	for {
		of, n := d.StackIndex(d.StackDepth())
		t, err := d.ReadToken()
		if errors.Is(err, io.EOF) {
			return bytes.TrimSpace(out.Bytes()), json.Valid(out.Bytes())
		}
		if err != nil {
			return nil, false
		}
		if of == '{' && n%2 == 0 && t.Kind() == '"' { // the name of a member
			name := t.String()
			if name == headerMark && d.PeekKind() == '"' { // an argument of that name has a schema there, and not a text
				if d.SkipValue() != nil {
					return nil, false
				}
				continue
			}
			t = jsontext.String(name)
		}
		if e.WriteToken(t) != nil {
			return nil, false
		}
	}
}

func describesObject(schema json.RawMessage) bool {
	var s map[string]json.RawMessage
	return json.Unmarshal(schema, &s) == nil && string(s["type"]) == `"object"`
}

// discovery are the tools that an agent has for finding others. Whoever gets the whole list has no use for them, and a model would only be led astray.
var discovery = []string{catalog.SearchTool, catalog.DescribeTool, catalog.InvokeTool}

// visible returns what the caller may list now, sorted by name. An agent in discovery mode gets the built-in tools and the search, and finds those of
// connectors and stored code with it. Every other one gets all of them, without the search.
func (s *Server) visible(p *core.Principal) ([]*renderedTool, error) {
	snap, err := s.d.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	all := s.render(snap.Catalog).tools
	names := snap.Policy.VisibleTools(p, s.d.Now())
	// Without the search, tools that are not listed could not be found at all.
	search := p.DiscoveryMode && !slices.ContainsFunc(discovery, func(n string) bool { return all[n] == nil || !slices.Contains(names, n) })
	out := make([]*renderedTool, 0, len(names))
	for _, n := range names {
		if t := all[n]; t != nil && !t.hidden && (search && !t.generated || !search && !slices.Contains(discovery, n)) {
			out = append(out, t)
		}
	}
	return out, nil
}

// listTools answers one page. Pages stay right on every replica and across changes, because a cursor names the last tool sent
// and the list is computed for the caller each time.
func (s *Server) listTools(ctx context.Context, p *core.Principal, cursor string, modern bool) (*mcp.ListToolsResult, error) {
	after, err := openCursor(cursor)
	if err != nil {
		return nil, err
	}
	tools, err := s.visible(p)
	if err != nil {
		return nil, err
	}
	from := 0
	if after != "" {
		i, found := slices.BinarySearchFunc(tools, after, func(t *renderedTool, name string) int { return strings.Compare(t.tool.Name, name) })
		if found {
			i++
		}
		from = i
	}
	page := tools[from:min(len(tools), from+s.d.PageSize)]
	n, size := fitting(page, func(t *renderedTool) int { return t.size })
	if err := s.room(ctx, size); err != nil {
		return nil, err
	}
	page = page[:n]
	res := &mcp.ListToolsResult{Cacheable: s.cacheable(), Tools: make([]*mcp.Tool, 0, len(page))}
	if from+len(page) < len(tools) {
		res.NextCursor = sealCursor(page[len(page)-1].tool.Name)
	}
	for _, t := range page {
		if modern {
			res.Tools = append(res.Tools, t.tool)
		} else {
			res.Tools = append(res.Tools, t.legacy)
		}
	}
	return res, nil
}

// maxList is the most that one page of a list has, in bytes of JSON. A tool can have a schema of many KiB, and a count alone would let some hundred
// of them make an answer that apps do not read.
const maxList = 1 << 20

// fitting says how many of these entries go onto one page, and how large it is: at least one, so that a list comes to an end whatever is in it.
func fitting[T any](list []T, size func(T) int) (n, total int) {
	for i, x := range list {
		next := size(x)
		if total+next > maxList && i > 0 {
			return i, total
		}
		total += next
	}
	return len(list), total
}

// sizeOf is the size of an entry in JSON. One that cannot be written fails with the answer.
func sizeOf[T any](x T) int {
	b, _ := json.Marshal(x)
	return len(b)
}

const (
	cursorPrefix = "1:" // the version of the format
	maxCursor    = 4096
)

// sealCursor makes an opaque cursor. It holds a position and no permission, so it needs no signature.
func sealCursor(after string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursorPrefix + after))
}

func openCursor(cursor string) (after string, err error) {
	if cursor == "" {
		return "", nil
	}
	bad := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid cursor"}
	if len(cursor) > maxCursor {
		return "", bad
	}
	b, derr := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if derr != nil || !utf8.Valid(b) || strings.ContainsAny(cursor, "\r\n") { // the decoder skips line breaks
		return "", bad
	}
	after, ok := strings.CutPrefix(string(b), cursorPrefix)
	if !ok || after == "" {
		return "", bad
	}
	return after, nil
}

// digestOf identifies a list by the names and the content of its tools, in order.
func digestOf(tools []*renderedTool) uint64 {
	var h maphash.Hash
	h.SetSeed(digestSeed)
	for _, t := range tools {
		_ = binary.Write(&h, binary.NativeEndian, t.digest)
	}
	return h.Sum64()
}
