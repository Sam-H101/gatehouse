package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// Our own error codes. The specification keeps -32768 to -32000 for itself; these say the same as the HTTP status.
const (
	codeLimited     = 429
	codeUnavailable = 503
)

// refusal is an answer that replaces whatever the library is about to write.
type refusal struct {
	status     int
	challenge  string // WWW-Authenticate
	retryAfter time.Duration
	err        *jsonrpc.Error
}

// exchange is one HTTP request and its response. It is the ResponseWriter that everything inside writes to, for three reasons:
//
//   - Each write has its own deadline, set only while it runs. A server-wide WriteTimeout would end listen streams, and so
//     would a deadline that is left standing on an idle HTTP/2 stream.
//   - Code inside the library can still choose the HTTP status with refuse, as long as nothing was written.
//   - Refusals in plain text become JSON-RPC errors. A client that finds no known error in a 400 falls back to an old revision.
type exchange struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	limit   time.Duration
	request context.Context // of the HTTP request, for bridging
	arrived time.Time

	token string // as presented, to check it again while a stream is open

	mu      sync.Mutex
	held    []func()        // gives back what the request takes of this replica
	id      json.RawMessage // of the JSON-RPC request, once it is known
	refusal *refusal
	started bool
	refused bool // the answer was a refusal; what the library still writes is dropped
}

type exchangeKey struct{}

func exchangeFrom(ctx context.Context) *exchange {
	x, _ := ctx.Value(exchangeKey{}).(*exchange)
	return x
}

func (x *exchange) arrival() time.Time {
	if x == nil {
		return time.Time{}
	}
	return x.arrived
}

func (s *Server) exchanging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x := &exchange{w: w, rc: http.NewResponseController(w), limit: s.timing.write, request: r.Context(), arrived: time.Now()}
		// Also for a request that is refused before its body is read: the HTTP server reads the rest of it afterwards.
		_ = x.rc.SetReadDeadline(time.Now().Add(s.timing.body))
		r = r.WithContext(context.WithValue(r.Context(), exchangeKey{}, x))
		r.Header = r.Header.Clone()
		r.Header.Del("Last-Event-ID") // "SHOULD ignore"; the library answers 400
		defer x.leave()
		next.ServeHTTP(x, r)
		_ = x.rc.SetWriteDeadline(time.Now().Add(x.limit)) // for the last flush, after the handler has returned
	})
}

// hold notes how to give something back that the request took. It happens when the request ends, or before that with leave.
func (x *exchange) hold(free func()) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.held = append(x.held, free)
}

// leave gives everything back that the request holds. The library returns only after its handlers have, also when the client is
// gone, so at the end of the request the work has ended too.
func (x *exchange) leave() {
	if x == nil {
		return
	}
	x.mu.Lock()
	held := x.held
	x.held = nil
	x.mu.Unlock()
	for _, free := range held {
		free()
	}
}

// refuse chooses the answer. It does nothing once the response has begun; the caller still returns the error to the library,
// which then sends it as an ordinary message.
func (x *exchange) refuse(r refusal) {
	if x == nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.started {
		x.refusal = &r
	}
}

func (x *exchange) know(id json.RawMessage) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.id = id
}

func (x *exchange) Header() http.Header         { return x.w.Header() }
func (x *exchange) Unwrap() http.ResponseWriter { return x.w }

func (x *exchange) WriteHeader(status int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.start(status)
}

func (x *exchange) start(status int) {
	if x.started {
		if !x.refused {
			x.w.WriteHeader(status) // net/http reports the superfluous call
		}
		return
	}
	x.started = true
	r := x.refusal
	if r == nil && status >= 400 && strings.HasPrefix(x.w.Header().Get("Content-Type"), "text/plain") {
		r = inJSON(status)
	}
	if r == nil {
		x.w.WriteHeader(status)
		return
	}
	x.refused = true
	h := x.w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Del("X-Accel-Buffering")
	if r.challenge != "" {
		h.Set("WWW-Authenticate", r.challenge)
	}
	if r.retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(int(math.Ceil(r.retryAfter.Seconds()))))
	}
	x.w.WriteHeader(r.status)
	_, _ = x.write(errorBody(x.id, r.err))
}

func (x *exchange) Write(b []byte) (int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.started {
		x.start(http.StatusOK)
	}
	if x.refused {
		return len(b), nil
	}
	return x.write(b)
}

func (x *exchange) write(b []byte) (int, error) {
	_ = x.rc.SetWriteDeadline(time.Now().Add(x.limit))
	n, err := x.w.Write(b) //nolint:gosec // JSON or an event stream, and it says so
	if err == nil {
		_ = x.rc.SetWriteDeadline(time.Time{})
	}
	return n, err
}

func (x *exchange) FlushError() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.flush()
}

func (x *exchange) flush() error {
	_ = x.rc.SetWriteDeadline(time.Now().Add(x.limit))
	err := x.rc.Flush()
	if err == nil {
		_ = x.rc.SetWriteDeadline(time.Time{})
	}
	return err
}

// alive sends a comment of the event stream. Another event cannot be in the middle: the library writes each with a single call.
func (x *exchange) alive() error {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if _, err := x.write([]byte(":\n\n")); err != nil {
		return err
	}
	return x.flush()
}

// inJSON replaces the library's plain-text refusals. Their own words may quote the request, so ours are fixed.
func inJSON(status int) *refusal {
	e := &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "not a valid MCP request"}
	switch status {
	case http.StatusUnauthorized:
		e.Message = "a valid bearer token is needed"
	case http.StatusForbidden:
		e.Message = "the token does not have the scope " + core.ScopeMCP
	case http.StatusMethodNotAllowed:
		e.Message = "only POST is supported"
	default:
		if status >= 500 {
			e = internalError()
		}
	}
	return &refusal{status: status, err: e}
}

func internalError() *jsonrpc.Error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "internal error"}
}

// errorBody leaves the id out when it is not known: clients of older revisions end their session on "id": null.
func errorBody(id json.RawMessage, e *jsonrpc.Error) []byte {
	b, err := json.Marshal(struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id,omitempty"`
		Error   *jsonrpc.Error  `json:"error"`
	}{"2.0", id, e})
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"internal error"}}`)
	}
	return b
}

// deny ends a request in front of the library.
func deny(w http.ResponseWriter, r *http.Request, status int, code int64, message string, data any) {
	e := &jsonrpc.Error{Code: code, Message: message}
	if data != nil {
		e.Data, _ = json.Marshal(data)
	}
	exchangeFrom(r.Context()).refuse(refusal{status: status, err: e})
	w.WriteHeader(status)
}

// checkEdge refuses unknown Host and Origin values (DNS rebinding, foreign pages) and answers preflight requests, which carry
// no token. Only for a server that has no middleware in front that does it.
func (s *Server) checkEdge(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(s.d.Hosts, strings.ToLower(r.Host)) {
			deny(w, r, http.StatusForbidden, jsonrpc.CodeInvalidRequest, "host not allowed", nil)
			return
		}
		if o := r.Header.Values("Origin"); len(o) > 0 {
			if len(o) > 1 || !slices.Contains(s.d.Origins, o[0]) {
				deny(w, r, http.StatusForbidden, jsonrpc.CodeInvalidRequest, "origin not allowed", nil)
				return
			}
			h := w.Header()
			h.Add("Vary", "Origin")
			h.Set("Access-Control-Allow-Origin", o[0])
			h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Retry-After")
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", "POST")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

const principalExtra = "gatehouse/principal"

// verify connects the library's bearer middleware with our verifier.
func (s *Server) verify(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
	x := exchangeFrom(ctx)
	if len(r.Header.Values("Authorization")) != 1 {
		return nil, auth.ErrInvalidToken // which of them a proxy looked at is unknown
	}
	ctx, cancel := context.WithTimeout(ctx, authTime)
	defer cancel()
	p, err := s.d.Verifier.Authenticate(ctx, token, s.d.ClientIP(r))
	switch {
	case err == nil && p != nil:
		x.token = token
		return &auth.TokenInfo{UserID: p.Key(), Scopes: p.Scopes, Expiration: p.ExpiresAt, Extra: map[string]any{principalExtra: p}}, nil
	case core.Is(err, core.Unauthenticated):
		return nil, auth.ErrInvalidToken
	}
	// The check itself failed. A 401 would make the client throw a good token away.
	if r.Context().Err() == nil { // otherwise the client left, and nothing is wrong here
		s.log.ErrorContext(ctx, "a token could not be checked", "err", err)
	}
	x.refuse(unavailable(core.Public(err).RetryAfter, tryAgain))
	return nil, errors.New("unavailable")
}

const tryAgain = "temporarily unavailable, try again shortly"

func unavailable(after time.Duration, text string) refusal {
	return refusal{
		status: http.StatusServiceUnavailable, retryAfter: max(after, time.Second), err: &jsonrpc.Error{Code: codeUnavailable, Message: text},
	}
}

func (s *Server) withPrincipal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p *core.Principal
		if ti := auth.TokenInfoFromContext(r.Context()); ti != nil {
			p, _ = ti.Extra[principalExtra].(*core.Principal)
		}
		if p == nil {
			deny(w, r, http.StatusInternalServerError, jsonrpc.CodeInternalError, "internal error", nil)
			return
		}
		next.ServeHTTP(w, r.WithContext(core.WithPrincipal(r.Context(), p)))
	})
}

// maxListenBody is far more than a listen request needs. It stays in memory as long as the stream is open.
const maxListenBody = 64 << 10

// readBody reads and checks the message. It comes after the token, so nobody without one makes the server parse anything, and
// after the limits on requests, so the bodies that wait here are few.
func (s *Server) readBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r) // 405 from the library
			return
		}
		x := exchangeFrom(r.Context())
		if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
			deny(w, r, http.StatusUnsupportedMediaType, jsonrpc.CodeInvalidRequest, "Content-Type must be application/json", nil)
			return
		}
		body, err := s.receive(x, r)
		if err != nil {
			// What stands in front (httpx.LimitBody) also says with a core.Error why a body ended, and that is the fault of the app.
			if e, _ := errors.AsType[*core.Error](err); e != nil && (e.Kind == core.Limited || e.Kind == core.Unavailable) {
				out := tooMany(e)
				if e.Kind != core.Limited {
					s.log.WarnContext(r.Context(), "request refused", "err", err)
					out = unavailable(e.RetryAfter, e.Message)
				}
				x.refuse(out)
				w.WriteHeader(out.status)
				return
			}
			if _, big := errors.AsType[*http.MaxBytesError](err); big {
				env, _ := readEnvelope(body, s.d.Config.MaxDepth) // the id is usually at the beginning
				x.know(env.id)
				deny(w, r, http.StatusRequestEntityTooLarge, jsonrpc.CodeInvalidRequest, "the request is too large", nil)
			} else {
				deny(w, r, http.StatusBadRequest, jsonrpc.CodeParseError, "the request could not be read", nil)
			}
			return
		}
		_ = x.rc.SetReadDeadline(time.Time{}) // a listen stream stays open for hours; net/http does this too, but does not promise it

		env, bad := readEnvelope(body, s.d.Config.MaxDepth)
		x.know(env.id)
		if bad != nil {
			deny(w, r, http.StatusBadRequest, bad.Code, bad.Message, nil)
			return
		}
		if !acceptsBoth(r.Header.Values("Accept")) {
			deny(w, r, http.StatusBadRequest, jsonrpc.CodeInvalidRequest, "Accept must contain application/json and text/event-stream", nil)
			return
		}
		switch v := r.Header.Values("Mcp-Protocol-Version"); {
		case len(v) == 0 && env.method == "initialize":
		case len(v) != 1:
			// Without the header the library assumes a revision that is not served, with batches and without checks.
			deny(w, r, http.StatusBadRequest, mcp.CodeHeaderMismatch, "exactly one MCP-Protocol-Version header is required", nil)
			return
		case !slices.Contains(versions, v[0]):
			deny(w, r, http.StatusBadRequest, mcp.CodeUnsupportedProtocolVersion, "unsupported protocol version",
				mcp.UnsupportedProtocolVersionData{Supported: versions, Requested: v[0]})
			return
		case env.id != nil && env.method != "" && allowed[env.method] == "":
			// Also refused inside, by allowing. The library answers older revisions with a 400 that does not say what is wrong.
			deny(w, r, env.status(v, http.StatusNotFound), jsonrpc.CodeMethodNotFound, "method not supported", nil)
			return
		case env.method == methodListen && len(body) > maxListenBody:
			deny(w, r, http.StatusRequestEntityTooLarge, jsonrpc.CodeInvalidRequest, "the request is too large", nil)
			return
		}
		if bad := env.checkParams(); bad != nil {
			deny(w, r, env.status(r.Header.Values("Mcp-Protocol-Version"), http.StatusBadRequest), bad.Code, bad.Message, nil)
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		next.ServeHTTP(w, r)
	})
}

// receive reads the body into memory that was set aside for it: as much as the client announced, or as much as it may send.
func (s *Server) receive(x *exchange, r *http.Request) ([]byte, error) {
	size, start := s.d.Config.MaxBody, int64(4<<10)
	if n := r.ContentLength; n >= 0 && n <= size {
		size, start = n, n
	}
	who := core.PrincipalFrom(r.Context()).Key()
	switch err := s.bodies.Take(who, size); {
	case errors.Is(err, httpx.ErrShare):
		return nil, &core.Error{Kind: core.Limited, Message: "too many large requests at once", RetryAfter: time.Second}
	case err != nil:
		return nil, &core.Error{Kind: core.Unavailable, Message: "too many large requests are being worked on, try again shortly", RetryAfter: time.Second}
	}
	b := bytes.NewBuffer(make([]byte, 0, start+bytes.MinRead))
	_, err := b.ReadFrom(http.MaxBytesReader(x.w, r.Body, s.d.Config.MaxBody))
	if used := int64(b.Cap()); used < size {
		s.bodies.Free(who, size-used)
		size = used
	}
	x.hold(func() { s.bodies.Free(who, size) })
	return b.Bytes(), err
}

func acceptsBoth(values []string) bool {
	var asJSON, asStream bool
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			t, _, _ := strings.Cut(part, ";")
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "*/*":
				asJSON, asStream = true, true
			case "application/json", "application/*":
				asJSON = true
			case "text/event-stream", "text/*":
				asStream = true
			}
		}
	}
	return asJSON && asStream
}

// envelope is what must be known about a message before the library sees it.
type envelope struct {
	id     json.RawMessage // a string or a number, nil when there is none
	method string
	params []byte // as they were sent, nil when there are none
	huge   bool   // a number is too large for a float64
}

// status is that of an answer that says what is wrong with the message. Before 2026-07-28 such an answer has the status 200:
// clients take another one for a broken connection. What has no id has no answer, so there the status must say it.
func (e *envelope) status(version []string, now int) int {
	if e.id == nil || len(version) == 1 && modern(version[0]) {
		return now
	}
	return http.StatusOK
}

// forms are the params of every method in allowed, in the types that the library decodes them into.
var forms = map[string]func() any{
	"server/discover": form[mcp.DiscoverParams], "initialize": form[mcp.InitializeParams], "ping": form[mcp.PingParams],
	"notifications/initialized": form[mcp.InitializedParams], "notifications/cancelled": form[mcp.CancelledParams],
	"notifications/roots/list_changed": form[mcp.RootsListChangedParams], //nolint:staticcheck // older clients still send it
	"tools/list":                       form[mcp.ListToolsParams], methodCall: form[mcp.CallToolParamsRaw],
	"resources/list": form[mcp.ListResourcesParams], "resources/templates/list": form[mcp.ListResourceTemplatesParams],
	"resources/read": form[mcp.ReadResourceParams],
	"prompts/list":   form[mcp.ListPromptsParams], "prompts/get": form[mcp.GetPromptParams],
	methodListen: form[mcp.SubscriptionsListenParams],
}

func form[T any]() any { return new(T) }

// checkParams refuses params that the library could not decode. It answers some of them as if a header were wrong, and the others
// with the name of a Go type and a copy of the request. Nothing is taken from what is decoded here: this can only refuse.
func (e *envelope) checkParams() *jsonrpc.Error {
	empty := forms[e.method]
	if empty == nil || e.params == nil || string(e.params) == "null" {
		return nil
	}
	bad := &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "params must be an object"}
	if e.params[0] != '{' {
		return bad
	}
	if e.huge {
		bad.Message = "a number in params is too large"
		return bad
	}
	err := jsonv2.Unmarshal(e.params, empty())
	if err == nil {
		return nil
	}
	bad.Message = "params do not have the form that this method needs"
	if where, ok := errors.AsType[*jsonv2.SemanticError](err); ok {
		for member := range where.JSONPointer.Tokens() { // the first one is a name that the method defines
			bad.Message = "params." + member + " does not have the form that this method needs"
			break
		}
	}
	return bad
}

// comesBack reports whether the library can answer with this id. It reads a number as an int64, so the answer to 1.5 would have
// the id 1, and the client would wait for ever.
func comesBack(number string) bool {
	if _, err := strconv.ParseInt(number, 10, 64); err == nil {
		return true
	}
	f, err := strconv.ParseFloat(number, 64)
	return err == nil && f == math.Trunc(f) && math.Abs(f) <= 1<<53 // such as 1.0, which is 1
}

// readEnvelope accepts exactly one object: valid UTF-8, no name twice in any object, bounded depth, nothing after it. The id is
// returned with an error too if it was seen by then: clients of older revisions end their session on an answer without it.
func readEnvelope(b []byte, maxDepth int) (env envelope, bad *jsonrpc.Error) {
	malformed := &jsonrpc.Error{Code: jsonrpc.CodeParseError, Message: "the body must be one valid JSON object without duplicate names"}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	switch d.PeekKind() {
	case '{':
	case '[':
		return env, &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "batches are not supported"}
	default:
		return env, malformed
	}
	badID := &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "the id must be a string or an integer"}
	name, value := "", int64(0) // the member that is being read, and where its value begins
	for {
		tok, err := d.ReadToken()
		if err != nil {
			return env, malformed
		}
		if tok.Kind() == '0' {
			if f, err := strconv.ParseFloat(tok.String(), 64); err != nil || math.IsInf(f, 0) {
				env.huge = true
			}
		}
		switch depth := d.StackDepth(); {
		case depth > maxDepth:
			return env, &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "the message is nested too deeply"}
		case depth == 0:
			if _, err := d.ReadToken(); !errors.Is(err, io.EOF) {
				return env, malformed
			}
			return env, nil
		case depth == 1:
			if _, n := d.StackIndex(1); n%2 == 1 {
				name, value = tok.String(), d.InputOffset()
				continue
			}
			switch k := tok.Kind(); { // for an object or an array, its end
			case name == "id" && k == '"':
				env.id, _ = json.Marshal(tok.String())
			case name == "id" && k == '0':
				env.id = json.RawMessage(tok.String())
				if !comesBack(tok.String()) {
					return env, badID
				}
			case name == "id":
				return env, badID
			case name == "params":
				env.params = bytes.TrimLeft(b[value:d.InputOffset()], ": \t\r\n")
			case name == "method" && k == '"':
				env.method = tok.String()
			case name == "method":
				return env, &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "the method must be a string"}
			}
		}
	}
}
