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
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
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
	bodyWait   = 10 * time.Second // to receive a body

	atOnce     = 10 // requests of one caller
	slowAtOnce = 2  // of those, operations that may take minutes
)

// Services are the parts of the service layer. All are required.
type Services struct {
	People    admin.People
	Policy    admin.Policy
	Explainer admin.Explainer
	Tokens    admin.Tokens
	Account   admin.Account
	AuditLog  admin.AuditLog
	Decisions admin.Decisions
	System    admin.System
	Clients   admin.Clients
}

// Options is what the API needs. Everything is required.
type Options struct {
	Services
	// Authenticate finds out who calls, by a bearer token or by a browser session, puts the caller into the context of the request, and
	// refuses everybody else: authn.Sessions.SessionOrToken, with authn.LimitRequests inside of it.
	Authenticate func(http.Handler) http.Handler
}

// API holds the operations.
type API struct {
	o        Options
	ops      []operation
	document []byte
	paths    *http.ServeMux // every path of the table without its methods, to tell "wrong method" from "not there"
	running  slots
}

// New checks the table and writes the document. An operation that does not say which method it calls stops the start.
func New(o Options) (*API, error) { return build(o, operations()) }

func build(o Options, ops []operation) (*API, error) {
	if o.Authenticate == nil {
		return nil, errors.New("api: nobody finds out who calls")
	}
	for f, v := range reflect.ValueOf(o.Services).Fields() {
		if v.IsNil() {
			return nil, fmt.Errorf("api: the service %s is missing", f.Name)
		}
	}
	if err := check(ops); err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	document, err := describe(ops)
	if err != nil {
		return nil, fmt.Errorf("api: the document: %w", err)
	}
	a := &API{o: o, ops: ops, document: document, paths: http.NewServeMux(), running: slots{n: map[string]int{}}}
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
		handle(op.method+" "+Prefix+op.path, a.guard(op.maxBody, func(w http.ResponseWriter, r *http.Request) { a.serve(w, r, op) }))
	}
	handle("GET "+Prefix+documentPath, a.guard(normalBody, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(a.document)
	}))
	handle(Prefix+"/", a.guard(normalBody, func(w http.ResponseWriter, r *http.Request) {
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
func (a *API) guard(maxBody int64, h http.HandlerFunc) http.Handler {
	inner := a.o.Authenticate(known(httpx.LimitBody(maxBody, bodyWait)(httpx.CrossSite(sessionOf, nil)(h))))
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
	if op.stream != nil && r.Method == http.MethodHead { // all the work, for an answer that nobody sees
		notAllowed([]string{http.MethodGet}).ServeHTTP(w, r)
		return
	}
	p := core.PrincipalFrom(r.Context())
	leave, err := a.running.enter(p.Key(), op.within > normalWait)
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
		out := &lines{w: w}
		if err := op.stream(ctx, c, in, out); err != nil {
			out.broken(r, renamed(inTime(ctx, r, err)))
		}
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

// lines is the body of a stream. The header is sent with the first bytes, so that an error before them is an ordinary answer.
type lines struct {
	w       http.ResponseWriter
	started bool
}

func (l *lines) Write(b []byte) (int, error) {
	if !l.started {
		l.started = true
		l.w.Header().Set("Content-Type", streamType)
	}
	return l.w.Write(b)
}

func (l *lines) broken(r *http.Request, err error) {
	if !l.started {
		httpx.WriteError(l.w, r, err)
		return
	}
	level := slog.LevelError
	if r.Context().Err() != nil {
		level = slog.LevelDebug // the client hung up
	}
	httpx.Logger(r.Context()).Log(r.Context(), level, "a stream ended early", "error", httpx.ErrorText(err))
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

// slots count the requests of each caller that run, so that one script cannot take every connection to the database.
type slots struct {
	mu sync.Mutex
	n  map[string]int
}

func (s *slots) enter(key string, slow bool) (leave func(), err error) {
	limits := map[string]int{key: atOnce}
	if slow {
		limits[key+" slow"] = slowAtOnce
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, most := range limits {
		if s.n[k] >= most {
			e := core.Errorf(core.Limited, "you have too many requests running at once: at most %d, and %d of those that take long", atOnce, slowAtOnce)
			e.RetryAfter = time.Second
			return nil, e
		}
	}
	for k := range limits {
		s.n[k]++
	}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for k := range limits {
			if s.n[k]--; s.n[k] == 0 {
				delete(s.n, k)
			}
		}
	}, nil
}

var _ io.Writer = (*lines)(nil)
