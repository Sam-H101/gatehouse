package mcpserver

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel/trace"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/telemetry"
)

// Keys in "_meta", see the package comment.
const (
	metaIdempotencyKey = "gatehouse/idempotencyKey"
	metaRequestID      = "gatehouse/requestId"
	metaTruncated      = "gatehouse/truncated"

	maxIdempotencyKey = 200
)

// call runs a tool. The invoker decides everything; this translates the request, the result and the errors.
func (s *Server) call(ctx context.Context, p *core.Principal, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	key, err := idempotencyKey(req.Params.Meta)
	if err != nil {
		return nil, err
	}
	ctx = telemetry.ContextFromMeta(ctx, req.Params.Meta)
	args := req.Params.Arguments
	if string(args) == "null" {
		args = nil
	}

	var confirmed uuid.UUID
	if req.Params.RequestState != "" && modern(req.ProtocolVersion()) {
		id, answer, err := s.resume(ctx, p, req, args)
		if err != nil || answer != nil {
			return answer, err
		}
		defer s.claims.Delete(id)
		confirmed = id
	}

	progress := &progress{ctx: ctx, session: req.Session, token: req.Params.GetProgressToken()}
	defer progress.end()
	r := invoke.Request{
		Principal: p, Tool: req.Params.Name, Args: args, ID: requestID(ctx), Via: "mcp",
		TraceID: trace.SpanContextFromContext(ctx).TraceID(), IdempotencyKey: key, Progress: progress.report, Received: exchangeFrom(ctx).arrival(),
		Room: func(n int) bool { return s.room(ctx, n) == nil },
	}
	res, err := s.d.Invoker.Call(ctx, r)
	progress.end()
	if err != nil {
		return s.callError(ctx, p, req, r, confirmed, err)
	}
	if res == nil {
		return s.callError(ctx, p, req, r, confirmed, core.Errorf(core.Internal, "the invoker returned nothing"))
	}
	return toolResult(res, r.ID, modern(req.ProtocolVersion())), nil
}

// named is the tool that a call is about: for tool_invoke the one in its arguments. It is for the time that a call may take and for texts. The invoker
// decides by itself what runs.
func named(req *mcp.CallToolRequest) string {
	if req.Params.Name == catalog.InvokeTool {
		var args map[string]jsontext.Value
		var name string
		if jsonv2.Unmarshal(req.Params.Arguments, &args) == nil && jsonv2.Unmarshal(args[invoke.InvokeName], &name) == nil && catalog.ValidName(name) {
			return name
		}
	}
	return req.Params.Name
}

// requestID names the call in the audit log. A request holds one message, so its id is also that of the call, and the id in the
// answer's header, in the log and in the audit log are the same.
func requestID(ctx context.Context) uuid.UUID {
	if id := telemetry.RequestID(ctx); id != (uuid.UUID{}) {
		return id
	}
	return uuid.NewV7()
}

// callError sorts errors by who can do something about them. What the model can act on is a result with isError, because
// clients show only those to it. The rest goes to the client.
func (s *Server) callError(ctx context.Context, p *core.Principal, req *mcp.CallToolRequest, r invoke.Request, confirmed uuid.UUID, err error) (*mcp.CallToolResult, error) {
	switch e := core.Public(err); e.Kind {
	case core.NeedsDecision:
		return s.ask(ctx, p, req, r.Args, confirmed, e)
	case core.NotFound:
		if !s.offers(p, r.Tool) {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool"}
		}
		return failure(explain(e)), nil
	case core.MissingScope:
		if p.CanStepUp() {
			return nil, err
		}
		return failure("This token does not have the scopes that the tool needs: " + strings.Join(e.Scopes, " ") +
			". It cannot get more by itself: somebody has to issue a new token."), nil
	case core.Limited, core.Unavailable:
		if e.InTool {
			// An API or the datanode is busy or away. With an HTTP status, clients would take Gatehouse for the one that is, and some give up the
			// session with all its tools.
			return failure(later(e)), nil
		}
		return nil, err
	case core.Unauthenticated:
		return nil, err
	case core.Internal:
		if ctx.Err() == nil {
			s.log.ErrorContext(ctx, "a tool call failed", "tool", r.Tool, "request_id", r.ID.String(), "err", err)
		}
		return nil, &jsonrpc.Error{
			Code: jsonrpc.CodeInternalError, Message: "internal error",
			Data: json.RawMessage(`{"requestId":"` + r.ID.String() + `"}`),
		}
	default:
		return failure(explain(e)), nil
	}
}

// offers tells "no such tool" from "the tool did not find something". The two have different answers in MCP.
func (s *Server) offers(p *core.Principal, name string) bool {
	snap, err := s.d.Snapshots.Get()
	if err != nil || snap.Catalog.Get(name) == nil {
		return false
	}
	_, ok := slices.BinarySearch(snap.Policy.VisibleTools(p, s.d.Now()), name)
	return ok
}

// later adds to an error when the same call can go well, unless the text says it already.
func later(e *core.Error) string {
	text := explain(e)
	if e.RetryAfter <= 0 || strings.Contains(text, " second") {
		return text
	}
	return fmt.Sprintf("%s. Wait %d seconds before you repeat the call", strings.TrimSuffix(text, "."), int(math.Ceil(e.RetryAfter.Seconds())))
}

// failure is a result that tells the model what went wrong.
func failure(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: true}
}

// toolResult makes a new result and a new Meta map every time: the library writes into both.
func toolResult(r *catalog.Result, id uuid.UUID, modern bool) *mcp.CallToolResult {
	out := &mcp.CallToolResult{
		Meta: mcp.Meta{metaRequestID: id.String()}, Content: []mcp.Content{}, IsError: r.IsError,
	}
	if r.Truncated {
		out.Meta[metaTruncated] = true
	}
	text := r.Text
	if text == "" {
		text = string(r.Structured) // for clients that do not read structured content
	}
	if text != "" {
		out.Content = append(out.Content, &mcp.TextContent{Text: strings.ToValidUTF8(text, "\uFFFD")})
	}
	// Older revisions allow only objects.
	if len(r.Structured) > 0 && (modern || r.Structured[0] == '{') {
		out.StructuredContent = r.Structured
	}
	for i, b := range r.Blobs {
		out.Content = append(out.Content, blobContent(b, i))
	}
	return out
}

func blobContent(b catalog.Blob, i int) mcp.Content {
	switch {
	case strings.HasPrefix(b.MIMEType, "image/"):
		return &mcp.ImageContent{Data: b.Data, MIMEType: b.MIMEType}
	case strings.HasPrefix(b.MIMEType, "audio/"):
		return &mcp.AudioContent{Data: b.Data, MIMEType: b.MIMEType}
	}
	uri := b.URI
	if uri == "" {
		uri = "attachment:" + strconv.Itoa(i+1) // an embedded resource must have one
	}
	return &mcp.EmbeddedResource{Resource: resourceContents(Content{URI: uri, MIMEType: b.MIMEType, Data: b.Data})}
}

// resourceContents sends text as text, so that a model can read it, and everything else as base64.
func resourceContents(c Content) *mcp.ResourceContents {
	out := &mcp.ResourceContents{URI: c.URI, MIMEType: c.MIMEType}
	if textual(c.MIMEType) && utf8.Valid(c.Data) {
		out.Text = string(c.Data)
	} else {
		out.Blob = append([]byte{}, c.Data...) // nil would leave the member out
	}
	return out
}

func textual(mimeType string) bool {
	t, _, _ := strings.Cut(strings.ToLower(mimeType), ";")
	t = strings.TrimSpace(t)
	return strings.HasPrefix(t, "text/") || t == "application/json" || t == "application/xml" || t == "application/yaml" ||
		strings.HasSuffix(t, "+json") || strings.HasSuffix(t, "+xml")
}

func idempotencyKey(meta mcp.Meta) (string, error) {
	v, ok := meta[metaIdempotencyKey]
	if !ok {
		return "", nil
	}
	key, ok := v.(string)
	if !ok || key == "" || len(key) > maxIdempotencyKey || strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", core.Errorf(core.Invalid, "_meta %s must be 1 to %d printable ASCII characters without spaces", metaIdempotencyKey, maxIdempotencyKey)
	}
	return key, nil
}

// progressEvery limits how often a client hears about one call. The last step is always sent.
const progressEvery = 100 * time.Millisecond

// progress sends progress notices for a call whose client asked for them. The specification wants the value to grow with every
// notice and nothing after the result.
type progress struct {
	ctx     context.Context
	session *mcp.ServerSession
	token   any

	mu    sync.Mutex
	ended bool
	last  float64
	sent  time.Time
}

func (p *progress) report(done, total float64, message string) {
	if p.token == nil || math.IsNaN(done) || math.IsInf(done, 0) || math.IsNaN(total) || math.IsInf(total, 0) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	first, finished := p.sent.IsZero(), total > 0 && done >= total
	if p.ended || !first && (done <= p.last || now.Sub(p.sent) < progressEvery && !finished) {
		return
	}
	p.last, p.sent = done, now
	// A client that is gone ends the call through its context.
	_ = p.session.NotifyProgress(p.ctx, &mcp.ProgressNotificationParams{
		ProgressToken: p.token, Progress: done, Total: total, Message: strings.ToValidUTF8(message, "\uFFFD"),
	})
}

// end waits for a notice that is being sent.
func (p *progress) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ended = true
}
