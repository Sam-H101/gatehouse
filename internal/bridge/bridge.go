// Package bridge starts an MCP server that speaks over its standard input and output, and offers it to the network: over Streamable HTTP, behind a token.
// It is what the program gatehouse-bridge consists of, and no part of Gatehouse uses it: Gatehouse starts no command that anybody has entered.
//
// The bridge changes nothing of what the program offers and answers. It passes on tools only: no prompts, no resources, and no questions of the program.
package bridge

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	startWait  = time.Minute // how long the program may take to greet
	listWait   = time.Minute // and to list its tools
	listEvery  = time.Second // a program that says all the time that its tools have changed is not asked more often
	mostPages  = 1000
	mostTools  = 10_000
	wantsInput = "input_required" // the type of a result: the program wants to ask the person something before it goes on
)

// The revisions of the protocol that the bridge begins with. Nearly every program knows the older one, and some end or stay silent when the first message is
// not "initialize". A program that knows only the newer one answers "initialize" with an error, and is started again for the other.
var greetings = []string{"2025-11-25", "2026-07-28"}

// running is a program that has greeted, and the server that stands for it.
type running struct {
	p       *program
	wire    *wire
	session *mcp.ClientSession
	log     *slog.Logger
	changed chan struct{}              // the program says that its tools have changed
	server  atomic.Pointer[mcp.Server] // offers the tools as they were last read; replaced as a whole
}

// open starts the program, greets it and reads its tools.
func open(ctx context.Context, o *Options, environ []string) (*running, error) {
	var err error
	for _, revision := range greetings {
		var r *running
		if r, err = greet(ctx, o, environ, revision); err == nil {
			if err = r.readTools(ctx); err != nil {
				r.stop()
				return nil, err
			}
			return r, nil
		}
		if _, answered := errors.AsType[*jsonrpc.Error](err); !answered {
			break
		}
	}
	return nil, err
}

func greet(ctx context.Context, o *Options, environ []string, revision string) (*running, error) {
	p, err := start(o.Command, environ, o.patience)
	if err != nil {
		return nil, err
	}
	go func() {
		defer close(p.heard)
		logLines(p.stderr, o.Log)
	}()
	r := &running{
		p: p, log: o.Log, changed: make(chan struct{}, 1), wire: newWire(p, o),
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "gatehouse-bridge", Version: o.Version}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{}, // nothing: no roots, no sampling, no questions
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			select {
			case r.changed <- struct{}{}:
			default: // it is known already
			}
		},
	})
	within, cancel := context.WithTimeout(ctx, startWait)
	defer cancel()
	r.session, err = client.Connect(within, r.wire, &mcp.ClientSessionOptions{ProtocolVersion: revision})
	if err == nil {
		return r, nil
	}
	// A program that has refused the greeting may well end then, because its input has ended. It is still one that has answered.
	_, answered := errors.AsType[*jsonrpc.Error](err)
	ended := !answered && p.endedWithin(time.Second)
	p.stop()
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case ended:
		return nil, fmt.Errorf("the program ended before it answered as an MCP server (%s)", p.how())
	case r.wire.why() != nil:
		return nil, r.wire.why()
	case within.Err() != nil:
		return nil, fmt.Errorf("the program did not answer as an MCP server within %v", startWait)
	case answered:
		return nil, fmt.Errorf("the program refused the greeting: %w", err)
	default:
		return nil, fmt.Errorf("the program did not answer as an MCP server: %w", err)
	}
}

// wait returns why the program cannot be used any more, or nil when ctx ends first. Meanwhile it follows the changes of the tools.
func (r *running) wait(ctx context.Context) error {
	closed := make(chan struct{})
	go func() {
		_ = r.session.Wait()
		close(closed)
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.p.ended:
			select {
			case <-closed: // its last answers were read
			case <-time.After(lastWords): // something that it has started holds its output open, and no call gets an answer from that
				_ = r.wire.Close()
			}
			return fmt.Errorf("the program ended (%s)", r.p.how())
		case <-closed:
			if err := r.wire.why(); err != nil {
				return err
			}
			if r.p.endedWithin(time.Second) {
				return fmt.Errorf("the program ended (%s)", r.p.how())
			}
			return errors.New("the program closed its output")
		case <-r.changed:
		}
		if err := r.readTools(ctx); err != nil && ctx.Err() == nil {
			r.log.Error("the changed tools cannot be read, and the bridge goes on offering the old ones", "error", err)
		}
		pause(ctx, listEvery)
	}
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (p *program) endedWithin(d time.Duration) bool {
	select {
	case <-p.ended:
		return true
	case <-time.After(d):
		return false
	}
}

// stop ends the program in the order that p.stop describes. What it still says until then is read.
func (r *running) stop() {
	r.p.stop()
	_ = r.session.Close()
}

// who is what the program says about itself. The bridge says the same: apps shall see the server and not what stands before it.
func (r *running) who() *mcp.Implementation {
	if who := r.session.InitializeResult().ServerInfo; who != nil {
		return who
	}
	return &mcp.Implementation{Name: "unknown"}
}

// tool is what the bridge has to know about a tool beyond what it passes on.
type tool struct {
	InputSchema  jsontext.Value            `json:"inputSchema"`
	OutputSchema jsontext.Value            `json:"outputSchema"`
	Meta         map[string]jsontext.Value `json:"_meta"`
	Execution    struct {
		TaskSupport string `json:"taskSupport"`
	} `json:"execution"`
}

// readTools asks the program for its tools and offers them.
func (r *running) readTools(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, listWait)
	defer cancel()
	server := mcp.NewServer(r.who(), &mcp.ServerOptions{
		// Without listChanged: the endpoint has no sessions, and nobody could be told.
		Instructions: r.session.InitializeResult().Instructions, Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	server.AddReceivingMiddleware(onlyTools)
	seen, n, left := map[string]bool{}, 0, 0
	for cursor, page := "", 1; ; page++ {
		b, err := r.wire.ask(ctx, func(ctx context.Context) error {
			_, err := r.session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
			return err
		})
		if err != nil {
			return fmt.Errorf("the program does not list its tools: %w", err)
		}
		list, err := decode[struct {
			Tools      []jsontext.Value `json:"tools"`
			NextCursor string           `json:"nextCursor"`
		}](b)
		if err != nil {
			return fmt.Errorf("the list of the program's tools cannot be read: %w", err)
		}
		if n += len(list.Tools); n > mostTools || page > mostPages {
			return fmt.Errorf("the program lists more than %d tools or %d pages of them", mostTools, mostPages)
		}
		for _, b := range list.Tools {
			if name, err := r.offer(server, b); err != nil {
				left++
				r.log.Warn("a tool of the program is left out", "tool", name, "reason", err.Error())
			}
		}
		if cursor = list.NextCursor; cursor == "" {
			break
		}
		if seen[cursor] {
			return errors.New("the list of the program's tools comes back to a page that was there before")
		}
		seen[cursor] = true
	}
	r.server.Store(server)
	r.log.Info("the tools of the program are read", "offered", n-left, "left_out", left)
	return nil
}

// offer adds a tool as the program describes it. Its schemas go on as the bytes they are.
func (r *running) offer(server *mcp.Server, b jsontext.Value) (name string, err error) {
	t, err := decode[*mcp.Tool](b)
	if err != nil || t == nil {
		return "", errors.New("its description cannot be read")
	}
	name = t.Name // also for the panic below
	own, err := decode[tool](b)
	if err != nil {
		return name, errors.New("its description cannot be read")
	}
	if own.Execution.TaskSupport == "required" {
		return name, errors.New("it runs only as a task, and the bridge passes on plain calls")
	}
	if t.InputSchema, err = objectSchema(own.InputSchema); err != nil {
		return name, err
	}
	if t.OutputSchema = nil; own.OutputSchema.Kind() == '{' {
		t.OutputSchema = own.OutputSchema
	}
	t.Meta = meta(own.Meta)
	defer func() {
		if p := recover(); p != nil { // AddTool has no other way to say that it does not take a tool
			err = fmt.Errorf("%v", p)
		}
	}()
	server.AddTool(t, r.call)
	return name, nil
}

// objectSchema completes the schema of the arguments where a program is careless. Arguments are always an object, and the SDK insists that the schema says so.
func objectSchema(s jsontext.Value) (jsontext.Value, error) {
	if s.Kind() != '{' {
		if len(s) == 0 || s.Kind() == 'n' {
			return jsontext.Value(`{"type":"object"}`), nil
		}
		return nil, errors.New("the schema of its arguments is not an object")
	}
	members, err := decode[map[string]jsontext.Value](s)
	if err != nil {
		return nil, errors.New("the schema of its arguments cannot be read")
	}
	switch {
	case members["type"] != nil:
		return s, nil
	case len(members) == 0:
		return jsontext.Value(`{"type":"object"}`), nil
	}
	_, rest, _ := strings.Cut(string(s), "{")
	return jsontext.Value(`{"type":"object",` + rest), nil
}

func meta(m map[string]jsontext.Value) mcp.Meta {
	if m == nil {
		return nil
	}
	out := mcp.Meta{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// onlyTools refuses what the SDK's server would answer beyond tools. A subscription would hold one of the places for calls without an end.
func onlyTools(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch {
		case method == "initialize", method == "server/discover", method == "ping", method == "tools/list", method == "tools/call", strings.HasPrefix(method, "notifications/"):
			return next(ctx, method, req)
		}
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: fmt.Sprintf("this server offers tools only, and not %q", method)}
	}
}

// callerKey holds the context of the HTTP request. The context of a handler ends with it in one revision of the protocol and not in the others.
type callerKey struct{}

func withCaller(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), callerKey{}, r.Context()))
}

// result is the answer to a call as the program wrote it.
type result struct {
	Meta              map[string]jsontext.Value `json:"_meta"`
	Content           []jsontext.Value          `json:"content"`
	StructuredContent jsontext.Value            `json:"structuredContent"`
	IsError           bool                      `json:"isError"`
	ResultType        string                    `json:"resultType"`
}

// block is one piece of content that goes on as the program wrote it, whatever its type is.
type block struct {
	mcp.Content // the interface can only be met by a type of the SDK
	raw         jsontext.Value
}

func (b block) MarshalJSON() ([]byte, error) { return b.raw, nil }

// call passes a call to the program and its answer back. When the caller goes away, the program is told to stop.
func (r *running) call(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if caller, ok := ctx.Value(callerKey{}).(context.Context); ok {
		defer context.AfterFunc(caller, cancel)() //nolint:contextcheck // it is the context of the request, and its end is what counts
	}
	params := &mcp.CallToolParams{Name: req.Params.Name, Meta: maps.Clone(req.Params.Meta)}
	maps.DeleteFunc(params.Meta, func(k string, _ any) bool {
		// These are about the connection between the caller and the bridge. There is no way back for progress.
		return k == "progressToken" || strings.HasPrefix(k, "io.modelcontextprotocol/")
	})
	if len(req.Params.Arguments) > 0 {
		params.Arguments = req.Params.Arguments
	}
	b, err := r.wire.ask(ctx, func(ctx context.Context) error {
		_, err := r.session.CallTool(ctx, params)
		return err
	})
	switch refused, ok := errors.AsType[*jsonrpc.Error](err); {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case ok:
		return nil, &jsonrpc.Error{Code: refused.Code, Message: refused.Message, Data: refused.Data}
	case err != nil:
		return nil, internal("the program behind the bridge does not answer any more")
	}
	answer, err := decode[result](b)
	switch {
	case err != nil:
		return nil, internal("the program behind the bridge sent a result that cannot be read")
	case answer.ResultType == wantsInput:
		return nil, internal("the program behind the bridge wants to ask the person something, and the bridge does not pass on questions")
	}
	out := &mcp.CallToolResult{Meta: meta(answer.Meta), IsError: answer.IsError, Content: make([]mcp.Content, 0, len(answer.Content))}
	for _, c := range answer.Content {
		out.Content = append(out.Content, block{raw: c})
	}
	if len(answer.StructuredContent) > 0 {
		out.StructuredContent = answer.StructuredContent
	}
	return out, nil
}

func internal(message string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: message}
}

// endpoint serves the tools over HTTP. Each request stands for itself: there are no sessions, so any number of bridges can stand behind one address.
func (r *running) endpoint() http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return r.server.Load() }, &mcp.StreamableHTTPOptions{
		Stateless: true, MaxRequestBodyBytes: maxMessage,
		// It refuses names other than localhost for whoever comes over the loopback. The token does more, and a proxy on the same machine is no attack.
		DisableLocalhostProtection: true,
	})
}
