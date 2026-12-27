package httpx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
	"uuid"
)

type infoKey struct{}

// info is what Front knows about a request.
type info struct {
	id     uuid.UUID
	client netip.Addr
	log    *slog.Logger
	route  string // set by Routes
}

func infoFrom(ctx context.Context) *info {
	i, _ := ctx.Value(infoKey{}).(*info)
	return i
}

// RequestID returns the id that Front gave to the request. It is in the answer, in every log line and in the audit log.
func RequestID(ctx context.Context) uuid.UUID {
	if i := infoFrom(ctx); i != nil {
		return i.id
	}
	return uuid.UUID{}
}

// ClientAddr returns the address of the client, see TrustedProxies. It is the zero Addr outside a request.
func ClientAddr(ctx context.Context) netip.Addr {
	if i := infoFrom(ctx); i != nil {
		return i.client
	}
	return netip.Addr{}
}

// Logger returns a logger that adds the id of the request.
func Logger(ctx context.Context) *slog.Logger {
	if i := infoFrom(ctx); i != nil {
		return i.log
	}
	return slog.Default()
}

// FrontOptions configure Front.
type FrontOptions struct {
	Log *slog.Logger
	// TrustedProxies are the only peers whose X-Forwarded-For counts.
	TrustedProxies []netip.Prefix
	// Answered hears of every answer, for the metrics: the pattern that matched ("" or "/": none) and the status (0: the connection ended before one).
	// It must not block.
	Answered func(route string, status int)
}

// Front is the outermost handler: it gives the request an id, finds the client's address, turns a panic into an answer, and writes
// the access log. The log has neither query strings nor bodies nor headers.
func Front(o FrontOptions) func(http.Handler) http.Handler {
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			i := &info{id: uuid.NewV7(), client: clientAddr(r, o.TrustedProxies)}
			i.log = log.With("request_id", i.id.String())
			// The id is always ours. One from the client could be made to collide with another request in the audit log.
			w.Header().Set("X-Request-Id", i.id.String())
			sw := &statusWriter{ResponseWriter: w}
			ctx := context.WithValue(r.Context(), infoKey{}, i)
			r = r.WithContext(ctx)
			aborted := true
			defer func() {
				level := slog.LevelInfo
				if sw.status >= 500 {
					level = slog.LevelWarn
				}
				route := i.route
				if route == "" {
					route = r.Pattern
				}
				i.log.Log(ctx, level, "request", "method", shorten(r.Method, 16), "path", logPath(r, route), "route", route,
					"status", sw.status, "bytes", sw.bytes, "ms", time.Since(start).Milliseconds(), "client", i.client.String(), "proto", r.Proto,
					"aborted", aborted)
				if o.Answered != nil {
					o.Answered(route, sw.status)
				}
			}()
			aborted = !serve(next, sw, r, i.log)
			if !aborted && sw.status == 0 {
				sw.status = http.StatusOK // this is what net/http sends for a handler that writes nothing
			}
			if aborted {
				panic(http.ErrAbortHandler) // ends the connection, so that the client sees a broken answer and not a short one
			}
		})
	}
}

// serve reports whether the answer is complete.
func serve(next http.Handler, w *statusWriter, r *http.Request, log *slog.Logger) (complete bool) {
	defer func() {
		v := recover()
		if v == nil || errors.Is(asError(v), http.ErrAbortHandler) {
			return
		}
		// Only the runtime's own texts are known to contain no data of a caller.
		what := fmt.Sprintf("%T", v)
		if e, ok := v.(runtime.Error); ok {
			what = e.Error()
		}
		log.Error("panic in a handler", "panic", what, "stack", string(debug.Stack()))
		if w.status == 0 {
			WriteError(w, r, errors.New("panic"))
			complete = true
		}
	}()
	next.ServeHTTP(w, r)
	return true
}

func asError(v any) error {
	err, _ := v.(error)
	return err
}

// Routes wraps a ServeMux so that the access log knows the pattern that matched, also when a handler in between made a copy of the
// request.
func Routes(mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if i := infoFrom(r.Context()); i != nil {
			defer func() { i.route = r.Pattern }()
		}
		mux.ServeHTTP(w, r)
	})
}

// logPath: a wildcard for the rest of a path stands for names of files, which are arguments and stay out of the log.
func logPath(r *http.Request, route string) string {
	if strings.Contains(route, "...}") {
		return ""
	}
	return shorten(r.URL.Path, 200)
}

func shorten(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

// statusWriter remembers what was answered.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) FlushError() error {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *statusWriter) Flush()                      { _ = w.FlushError() }
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
