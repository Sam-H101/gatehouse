package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ratelimit"
)

// The methods that this package treats in its own way.
const (
	methodListen     = "subscriptions/listen"
	methodCall       = "tools/call"
	notifyListenOpen = "notifications/subscriptions/acknowledged"
)

// Access names the permission check behind a method. Every method needs a valid token with the scope mcp before that.
type Access string

const (
	// Connected: the token is enough, because the answer is the same for everybody.
	Connected Access = "connected"
	// Filtered: the answer holds only what the policy shows to this caller.
	Filtered Access = "filtered"
	// Decided: the policy decides about the very object of the request.
	Decided Access = "decided"
)

// allowed lists every method that is answered at all, whoever answers it. The library would answer more of them, some with an
// empty success. Anything new is refused until somebody decides about it here, and so is a method without an Access.
var allowed = map[string]Access{
	"server/discover": Connected, "initialize": Connected, "ping": Connected,
	"notifications/initialized": Connected, "notifications/cancelled": Connected, "notifications/roots/list_changed": Connected,
	"tools/list": Filtered, methodCall: Decided,
	"resources/list": Filtered, "resources/templates/list": Filtered, "resources/read": Decided,
	"prompts/list": Filtered, "prompts/get": Decided,
	methodListen: Filtered,
}

// Methods returns every method that is answered, with the check behind it.
func Methods() map[string]Access { return maps.Clone(allowed) }

func allowing(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if allowed[method] == "" {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "method not supported"}
		}
		return next(ctx, method, req)
	}
}

// recovering is outermost: handlers run in goroutines of the library, where a panic would end the process.
func (s *Server) recovering(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
		defer func() {
			if v := recover(); v != nil {
				s.logPanic(ctx, method, v)
				res, err = nil, internalError()
			}
		}()
		return next(ctx, method, req)
	}
}

// logPanic leaves out the text of a panic that does not come from the runtime: it can quote what the caller sent.
func (s *Server) logPanic(ctx context.Context, where string, v any) {
	what := fmt.Sprintf("%T", v)
	if e, ok := v.(runtime.Error); ok {
		what = e.Error()
	}
	s.log.ErrorContext(ctx, "panic", "in", where, "what", what, "stack", string(debug.Stack()))
}

// cleaning decides what leaves the server. Only our own errors carry text to a client, and results are encoded here as far as
// their encoding could fail: the library does it after all middleware has returned, where an error is sent with its full text
// and a panic ends the process.
func (s *Server) cleaning(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		if err != nil {
			return nil, s.protocolError(ctx, method, err)
		}
		r, ok := res.(*mcp.CallToolResult)
		if !ok {
			return res, nil
		}
		if r == nil || slices.ContainsFunc(r.Content, isNil) {
			s.log.ErrorContext(ctx, "a tool returned nothing", "method", method)
			return nil, internalError()
		}
		if r.Content == nil {
			r.Content = []mcp.Content{}
		}
		if raw, ok := r.StructuredContent.(json.RawMessage); r.StructuredContent != nil && (!ok || !json.Valid(raw)) {
			b, err := json.Marshal(r.StructuredContent)
			if err != nil {
				s.log.ErrorContext(ctx, "a result cannot be encoded", "method", method, "type", fmt.Sprintf("%T", r.StructuredContent))
				return nil, internalError()
			}
			r.StructuredContent = json.RawMessage(b)
		}
		return r, nil
	}
}

func isNil(c mcp.Content) bool { return c == nil }

// protocolError turns any error into one that may be sent, and sets the HTTP status where the specification or HTTP has one.
// For calls, toolError comes first.
func (s *Server) protocolError(ctx context.Context, method string, err error) error {
	if rpc, ok := errors.AsType[*jsonrpc.Error](err); ok {
		if error(rpc) != err { //nolint:errorlint // the question is whether something was wrapped around it
			s.log.ErrorContext(ctx, "request failed", "method", method, "err", err)
		}
		return rpc
	}
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return internalError() // nobody is there to read it
	}
	e := core.Public(err)
	x := exchangeFrom(ctx)
	switch e.Kind {
	case core.Invalid, core.NotFound:
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: explain(e)}
	case core.MissingScope:
		out := &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "insufficient scope: " + strings.Join(e.Scopes, " ")}
		if p := core.PrincipalFrom(ctx); p != nil && p.CanStepUp() {
			x.refuse(refusal{status: 403, challenge: s.challenge("insufficient_scope", stepUp(p, e.Scopes)), err: out})
		}
		return out
	case core.Unauthenticated:
		out := &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "a valid bearer token is needed"}
		x.refuse(refusal{status: 401, challenge: s.challenge("invalid_token", []string{core.ScopeMCP}), err: out})
		return out
	case core.Limited:
		r := tooMany(e)
		x.refuse(r)
		return r.err
	case core.Unavailable:
		s.log.WarnContext(ctx, "request refused", "method", method, "err", err)
		r := unavailable(e.RetryAfter, explain(e))
		x.refuse(r)
		return r.err
	case core.Timeout, core.Upstream:
		return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: explain(e)}
	case core.Forbidden, core.Conflict, core.TooLarge, core.NeedsDecision:
		return &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: explain(e)}
	}
	s.log.ErrorContext(ctx, "request failed", "method", method, "err", err)
	return internalError()
}

// explain is the text of an error for the caller.
func explain(e *core.Error) string {
	if e.Field != "" && !strings.HasPrefix(e.Message, e.Field) {
		return e.Field + ": " + e.Told()
	}
	return e.Told()
}

func (s *Server) challenge(reason string, scopes []string) string {
	return fmt.Sprintf(`Bearer error=%q, scope=%q, resource_metadata=%q`, reason, strings.Join(scopes, " "), s.metadata)
}

// stepUp names everything the next token should have: what this call needs and what the client has now. A client replaces its
// token, so naming only the new scopes would take the old ones away.
func stepUp(p *core.Principal, need []string) []string {
	var out []string
	for _, scope := range core.Scopes {
		if scope == core.ScopeMCP || slices.Contains(need, scope) || slices.Contains(p.Scopes, scope) {
			out = append(out, scope)
		}
	}
	for _, scope := range need {
		if !slices.Contains(out, scope) {
			out = append(out, scope)
		}
	}
	return out
}

// bounding gives every request except a listen stream an end. The invoker has its own, more exact limits; this one holds when
// something else hangs.
func (s *Server) bounding(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method == methodListen {
			return next(ctx, method, req)
		}
		limit := s.limit(req)
		bounded, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		res, err := next(bounded, method, req)
		if err == nil || ctx.Err() != nil || !errors.Is(bounded.Err(), context.DeadlineExceeded) {
			return res, err // finished, even if late, or the client went away
		}
		s.log.WarnContext(ctx, "request took too long", "method", method, "limit", limit, "err", err)
		if method == methodCall {
			return failure("The call did not finish in time. It is not known whether it took effect."), nil
		}
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "the request took too long"}
	}
}

// Requests of one caller that a replica takes, for each call that the configuration allows. Lists, reads and calls that the policy
// refuses count against no limit of the invoker, but they cost work, and refused calls fill the audit log.
const requestsPerCall = 4

// pacing refuses a caller who sends too many requests, before the body is read. It counts in this replica only, so that it costs
// nothing.
func (s *Server) pacing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rate := ratelimit.Rate{Key: core.PrincipalFrom(r.Context()).Key(), PerMinute: requestsPerCall * s.d.Limits.CallsPerMinute}
		if _, err := s.pace.Admit(r.Context(), []ratelimit.Rate{rate}, nil, nil); err != nil {
			e := core.Public(err)
			out := tooMany(e)
			if e.Kind != core.Limited { // nothing that this caller did
				out = unavailable(e.RetryAfter, tryAgain)
			}
			exchangeFrom(r.Context()).refuse(out)
			w.WriteHeader(out.status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func tooMany(e *core.Error) refusal {
	return refusal{status: http.StatusTooManyRequests, retryAfter: max(e.RetryAfter, time.Second), err: &jsonrpc.Error{Code: codeLimited, Message: explain(e)}}
}

// crowding bounds how many requests of one caller are here at once. It comes before the body, because requests that send theirs
// slowly are the cheapest way to have many. A listen stream gives its place back when it is open: it has a limit of its own.
func (s *Server) crowding(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, x := core.PrincipalFrom(r.Context()).Key(), exchangeFrom(r.Context())
		if !s.running.take(who) {
			out := tooMany(&core.Error{Message: "too many requests at once", RetryAfter: time.Second})
			x.refuse(out)
			w.WriteHeader(out.status)
			return
		}
		x.hold(func() { s.running.free(who) })
		next.ServeHTTP(w, r)
	})
}

// bodyMemory is what the bodies of all requests on a replica may take together, or four of the largest. What the library and
// the tools make of them needs a small multiple of it on top. One caller gets an eighth, or one body of the largest size.
const bodyMemory = 128 << 20

func bodyShares(largest int64) (total, share int64) {
	total = max(bodyMemory, 4*largest)
	return total, max(total/8, largest)
}

// Answers on their way to the apps of a replica. An app that does not read keeps its answer here for as long as a write may take, and with calls that
// it may make every second the next ones too, so without a bound a few of them could use up the memory of everybody.
const (
	answerMemory = 512 << 20
	answerCopies = 2        // while an app reads there is one copy left, and a text can have twice its size in JSON
	smallAnswer  = 16 << 10 // is always sent: large ones must not stand in the way of all others, and there is room for one to every call
)

// answerShares is what all answers may take together, and those for one caller: an eighth, or one of the largest size.
func answerShares(largest int64) (total, share int64) {
	one := answerCopies * max(largest, maxList)
	total = max(answerMemory, 4*one)
	return total, max(total/8, one)
}

// room sets memory aside for an answer of n bytes, until the app has it.
func (s *Server) room(ctx context.Context, n int) error {
	x := exchangeFrom(ctx)
	if n <= smallAnswer || x == nil {
		return nil
	}
	_, share := answerShares(s.d.Config.MaxOutput)
	who, size := core.PrincipalFrom(ctx).Key(), min(answerCopies*int64(n), share) // one always fits
	if s.answers.Take(who, size) != nil {
		return &core.Error{Kind: core.Limited, Message: "too many large answers are on their way at once, ask again in a moment", RetryAfter: time.Second}
	}
	x.hold(func() { s.answers.Free(who, size) })
	return nil
}

func (s *Server) limit(req mcp.Request) time.Duration {
	limit := s.d.Config.CallTimeout
	call, ok := req.(*mcp.CallToolRequest)
	if !ok {
		return limit
	}
	if snap, err := s.d.Snapshots.Get(); err == nil {
		if t := snap.Catalog.Get(named(call)); t != nil {
			limit = max(limit, t.Timeout)
		}
	}
	if call.Params.RequestState != "" {
		limit += s.d.Config.ConfirmWait
	}
	return limit + callGrace
}

// bridging ends the work when the client goes away, on every revision. The library does it for 2026-07-28 only; the older ones
// say that a disconnect is not a cancellation, but without sessions nobody could fetch the answer later.
func bridging(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if x := exchangeFrom(ctx); x != nil {
			joined, cancel := context.WithCancelCause(ctx)
			defer cancel(nil)
			defer context.AfterFunc(x.request, func() { cancel(context.Cause(x.request)) })() //nolint:contextcheck // joins the two contexts
			ctx = joined
		}
		return next(ctx, method, req)
	}
}
