// Package api is the REST API of the administration, below /api/v1. It decides nothing: each operation names the one method of the
// service layer that it calls, and that method asks the policy and writes the audit log. The table in operations.go is the only place
// where an operation is described. Routes, decoding, answers and the OpenAPI document are made from it.
package api

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// Prefix is where the API lives.
const Prefix = "/api/v1"

const (
	normalWait = 30 * time.Second // for one request, unless its operation says something else
	normalBody = 64 << 10
	bodyWait   = 10 * time.Second // to receive a body, in the same way
)

// Services are the parts of the service layer. All are required. A family of tools has its services, its operations and everything else that
// belongs to them in one file of its own: resources.go, connectors.go and code.go.
//
// The tool console (admin.Console) is left out on purpose: whoever has a token calls the tools themselves at /mcp.
type Services struct {
	People    admin.People
	Policy    admin.Policy
	Explainer admin.Explainer
	Tokens    admin.Tokens
	Account   admin.Account
	AuditLog  interface {
		admin.AuditLog
		admin.AuditReach
	}
	Decisions admin.Decisions
	System    admin.System
	Clients   admin.Clients
	ResourceServices
	ConnectorServices
	CodeServices
}

// parts lists every service, also those that come with a family.
func (s *Services) parts() iter.Seq2[string, reflect.Value] {
	return func(yield func(string, reflect.Value) bool) {
		v := reflect.ValueOf(s).Elem()
		for _, f := range reflect.VisibleFields(v.Type()) {
			if !f.Anonymous && !yield(f.Name, v.FieldByIndex(f.Index)) {
				return
			}
		}
	}
}

// Options is what the API needs. Everything is required.
type Options struct {
	Services
	// Authenticate finds out who calls, by a bearer token or by a browser session, puts the caller into the context of the request, and
	// refuses everybody else: authn.Sessions.SessionOrToken, with authn.LimitRequests inside of it.
	Authenticate func(http.Handler) http.Handler
	// AtOnce counts the requests of each person that run. The web interface has the same one.
	AtOnce *authn.AtOnce
}

// API holds the operations.
type API struct {
	o        Options
	ops      []operation
	document []byte
	paths    *http.ServeMux // every path of the table without its methods, to tell "wrong method" from "not there"
}

// New checks the table and writes the document. An operation that does not say which method it calls stops the start.
func New(o Options) (*API, error) { return build(o, operations()) }

func build(o Options, ops []operation) (*API, error) {
	if o.Authenticate == nil {
		return nil, errors.New("api: nobody finds out who calls")
	}
	if o.AtOnce == nil {
		return nil, errors.New("api: nobody counts the requests that run")
	}
	for name, v := range o.parts() {
		if v.IsNil() {
			return nil, fmt.Errorf("api: the service %s is missing", name)
		}
	}
	if err := check(ops); err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	document, err := describe(ops)
	if err != nil {
		return nil, fmt.Errorf("api: the document: %w", err)
	}
	a := &API{o: o, ops: ops, document: document, paths: http.NewServeMux()}
	methods := map[string][]string{documentPath: {http.MethodGet}}
	for i := range ops {
		methods[ops[i].path] = append(methods[ops[i].path], ops[i].method)
	}
	for path, allowed := range methods {
		slices.Sort(allowed)
		a.paths.Handle(Prefix+path, notAllowed(allowed))
	}
	return a, nil
}

const documentPath = "/openapi.json"

// Document returns the OpenAPI document.
func (a *API) Document() []byte { return slices.Clone(a.document) }

// Routes adds every operation, the document, and an answer for everything else below Prefix. All of them need a caller.
func (a *API) Routes(handle func(pattern string, h http.Handler)) {
	for i := range a.ops {
		op := &a.ops[i]
		handle(op.method+" "+Prefix+op.path, a.guard(op.maxBody, op.bodyWithin, func(w http.ResponseWriter, r *http.Request) { a.serve(w, r, op) }))
	}
	handle("GET "+Prefix+documentPath, a.guard(normalBody, bodyWait, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(a.document)
	}))
	handle(Prefix+"/", a.guard(normalBody, bodyWait, func(w http.ResponseWriter, r *http.Request) {
		if h, pattern := a.paths.Handler(r); pattern != "" {
			h.ServeHTTP(w, r)
			return
		}
		httpx.WriteError(w, r, core.Errorf(core.NotFound, "there is nothing at this address"))
	}))
}

func notAllowed(methods []string) http.Handler {
	allow := strings.Join(methods, ", ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		refuse(w, r, &refusal{status: http.StatusMethodNotAllowed, text: "this address takes " + allow})
	})
}

// guard is around everything below Prefix, also around what is not there.
func (a *API) guard(maxBody int64, within time.Duration, h http.HandlerFunc) http.Handler {
	inner := a.o.Authenticate(known(httpx.LimitBody(maxBody, within)(httpx.CrossSite(sessionOf, nil)(h))))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store") // answers hold names, addresses and, once, the text of a token
		inner.ServeHTTP(w, r)
	})
}

// known is the last line of defence: whatever Authenticate does, nothing here runs without a caller.
func known(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := core.PrincipalFrom(r.Context())
		if p == nil || p.Credential == core.Session && authn.SessionToken(r) == "" { // without the cookie, CrossSite would see no session to protect
			httpx.WriteError(w, r, core.Errorf(core.Unauthenticated, "authentication is required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sessionOf returns the cookie of a request only when the caller was found by it. Another site can make a browser send a cookie, but never
// a bearer token. SessionOrToken makes the same check. It is here as well, because a way in that forgot it would look as if it worked.
func sessionOf(r *http.Request) string {
	if core.PrincipalFrom(r.Context()).Credential != core.Session {
		return ""
	}
	return authn.SessionToken(r)
}

func (a *API) serve(w http.ResponseWriter, r *http.Request, op *operation) {
	if (op.stream != nil || op.download != nil) && r.Method == http.MethodHead { // all the work, for an answer that nobody sees
		notAllowed([]string{http.MethodGet}).ServeHTTP(w, r)
		return
	}
	p := core.PrincipalFrom(r.Context())
	leave, err := a.o.AtOnce.Enter(r.Context(), p, op.within > normalWait, 0)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	defer leave()
	in, err := op.decode(r)
	if err != nil {
		refuse(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), op.within)
	defer cancel()
	c := caller{&a.o.Services, p}
	if op.stream != nil {
		out := &late{w: w, header: func(h http.Header) { h.Set("Content-Type", streamType) }}
		if err := op.stream(ctx, c, in, out); err != nil {
			out.broken(r, renamed(inTime(ctx, r, err)))
		}
		return
	}
	if op.download != nil {
		out := &late{w: w}
		err := op.download(ctx, c, in, func(name string) io.Writer {
			out.header = func(h http.Header) { httpx.Attachment(h, name) }
			return out
		})
		if err == nil && out.header == nil {
			err = fmt.Errorf("api: %s returned nothing", op.calls)
		}
		if err != nil {
			out.broken(r, renamed(inTime(ctx, r, err)))
			return
		}
		_, _ = out.Write(nil) // an empty file has headers, too
		return
	}
	out, err := op.run(ctx, c, in)
	if err != nil {
		httpx.WriteError(w, r, renamed(inTime(ctx, r, err)))
		return
	}
	if op.out == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if v := reflect.ValueOf(out); v.Kind() == reflect.Pointer && v.IsNil() {
		httpx.WriteError(w, r, fmt.Errorf("api: %s returned nothing", op.calls))
		return
	}
	if op.location != nil {
		w.Header().Set("Location", Prefix+op.location(out))
	}
	httpx.WriteJSON(w, r, op.status, out)
}

// outward are the fields that have another name here than in the service layer.
var outward = map[string]string{"after": "cursor", "life": "life_seconds"}

// renamed lets an error point to what the caller has sent.
func renamed(err error) error {
	e, ok := errors.AsType[*core.Error](err)
	if !ok || outward[e.Field] == "" {
		return err
	}
	out := *e // a service can have one error for everybody
	out.Field, out.Cause = outward[e.Field], err
	return &out
}

// inTime gives the end of our own deadline a name. Everything else stays as it is.
func inTime(ctx context.Context, r *http.Request, err error) error {
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) || r.Context().Err() != nil || core.Public(err).Kind != core.Internal {
		return err
	}
	text := "this took too long"
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		text += "; look whether it was done before you repeat it"
	}
	return core.Errorf(core.Timeout, "%s", text).Because(err)
}

// late is the body of an answer that is written bit by bit. Its header is sent with the first bytes, so that an error before them is an
// ordinary answer.
type late struct {
	w       http.ResponseWriter
	header  func(http.Header)
	started bool
}

func (l *late) Write(b []byte) (int, error) {
	if !l.started {
		l.started = true
		l.header(l.w.Header())
	}
	return l.w.Write(b)
}

func (l *late) broken(r *http.Request, err error) {
	if !l.started {
		httpx.WriteError(l.w, r, err)
		return
	}
	level := slog.LevelError
	if r.Context().Err() != nil {
		level = slog.LevelDebug // the client hung up
	}
	httpx.Logger(r.Context()).Log(r.Context(), level, "a stream ended early", "error", httpx.ErrorText(core.ForLog(err)))
	panic(http.ErrAbortHandler) // the client must see a broken answer and not a short one
}

// refusal is an error of the HTTP request itself, for which there is a more exact status than that of a core.Kind.
type refusal struct {
	status int
	field  string
	text   string
}

func (e *refusal) Error() string { return e.text }

func refuse(w http.ResponseWriter, r *http.Request, err error) {
	e, ok := errors.AsType[*refusal](err)
	if !ok {
		httpx.WriteError(w, r, err)
		return
	}
	b, err := json.Marshal(httpx.Problem{
		Type: "about:blank", Title: http.StatusText(e.status), Status: e.status, Detail: e.text, Kind: core.Invalid, Field: e.field,
		RequestID: requestID(r),
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", problemType)
	w.WriteHeader(e.status)
	_, _ = w.Write(b)
}

func requestID(r *http.Request) string {
	if id := httpx.RequestID(r.Context()); id != noID {
		return id.String()
	}
	return ""
}
