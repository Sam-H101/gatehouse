// Package telemetry sets up logs, traces and metrics, and serves the admin listener.
//
// Arguments, results, tokens, credentials and bodies never belong into any of them. The logger removes attributes with
// dangerous names, but that is only a net below code that does not log them in the first place.
package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"unicode"
	"uuid"

	"go.opentelemetry.io/otel/trace"

	"example.com/gatehouse/internal/invoke/scan"
)

// LogOptions describe the process. Empty fields are left out of the lines.
type LogOptions struct {
	Level   string // debug, info, warn or error; empty: info
	Service string // empty: gatehouse
	Role    string
	Replica string
	Version string
}

// NewLogger writes one JSON object per line. Records that are logged with a context (InfoContext and so on) carry its
// request id and trace id.
func NewLogger(w io.Writer, o LogOptions) (*slog.Logger, error) {
	var level slog.Level
	if o.Level != "" {
		if err := level.UnmarshalText([]byte(o.Level)); err != nil {
			return nil, fmt.Errorf("log level: %w", err)
		}
	}
	if o.Service == "" {
		o.Service = "gatehouse"
	}
	var attrs []slog.Attr
	for _, a := range [][2]string{{"service", o.Service}, {"role", o.Role}, {"replica", o.Replica}, {"version", o.Version}} {
		if a[1] != "" {
			attrs = append(attrs, slog.String(a[0], a[1]))
		}
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: redact}).WithAttrs(attrs)
	return slog.New(&handler{root: h, current: h}), nil
}

// handler adds the ids from the context. They stay at the top level of the line, also for a logger with groups.
type handler struct {
	root    slog.Handler                      // as it was before the first WithGroup
	current slog.Handler                      // what records go to
	since   []func(slog.Handler) slog.Handler // leads from root to current; empty while there is no group
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.current.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	ids := idsFrom(ctx)
	if len(ids) == 0 {
		return h.current.Handle(ctx, r)
	}
	if len(h.since) == 0 {
		r = r.Clone()
		r.AddAttrs(ids...)
		return h.current.Handle(ctx, r)
	}
	next := h.root.WithAttrs(ids)
	for _, f := range h.since {
		next = f(next)
	}
	return next.Handle(ctx, r)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	if len(h.since) == 0 {
		n := h.root.WithAttrs(attrs)
		return &handler{root: n, current: n}
	}
	return h.then(func(n slog.Handler) slog.Handler { return n.WithAttrs(attrs) })
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return h.then(func(n slog.Handler) slog.Handler { return n.WithGroup(name) })
}

func (h *handler) then(f func(slog.Handler) slog.Handler) slog.Handler {
	return &handler{root: h.root, current: f(h.current), since: append(slices.Clip(h.since), f)}
}

type requestKey struct{}

// WithRequestID puts the id of the current request into the context, for logs and audit events.
func WithRequestID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, requestKey{}, id)
}

// RequestID returns the id of the current request, or the zero UUID.
func RequestID(ctx context.Context) uuid.UUID {
	id, _ := ctx.Value(requestKey{}).(uuid.UUID)
	return id
}

// TraceID returns the id of the current trace, or zeros.
func TraceID(ctx context.Context) [16]byte { return trace.SpanContextFromContext(ctx).TraceID() }

func idsFrom(ctx context.Context) []slog.Attr {
	var ids []slog.Attr
	if id := RequestID(ctx); id != (uuid.UUID{}) {
		ids = append(ids, slog.String("request_id", id.String()))
	}
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		ids = append(ids, slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return ids
}

const redacted = "[redacted]"

// Parts of names whose values are never logged, compared without separators and case.
var secretParts = []string{
	"password", "passwd", "passphrase", "secret", "token", "credential", "authorization", "cookie", "apikey", "privatekey",
	"masterkey", "sealedkey", "assertion", "bearer", "verifier", "jwt", "dsn",
}

// Last words of names that stand for the content of a request or an answer.
var contentWords = []string{"pwd", "body", "args", "arguments", "result", "results", "payload", "headers", "input", "output"}

// Last words that turn a dangerous name into a harmless one: token_id, secret_name, credential_kind.
var harmlessWords = []string{"id", "ids", "kind", "type", "name", "hint", "status", "error"}

// redact hides texts and structures with dangerous names. Numbers, flags and times pass: "tokens": 3 is a count. In the texts that stay, it masks what looks
// like a credential, such as a token that somebody has put into the path of a request or into the name of something.
func redact(groups []string, a slog.Attr) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString, slog.KindAny:
		if sensitive(a.Key) || slices.ContainsFunc(groups, sensitive) {
			return slog.String(a.Key, redacted)
		}
	}
	text := ""
	switch v := a.Value.Any().(type) {
	case string:
		text = v
	case error:
		text = v.Error()
	}
	if clean, found := scan.Mask(text); found != nil {
		return slog.String(a.Key, clean)
	}
	return a
}

func sensitive(name string) bool {
	words := splitName(name)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	if slices.Contains(harmlessWords, last) {
		return false
	}
	joined := strings.Join(words, "")
	return slices.Contains(contentWords, last) || slices.ContainsFunc(secretParts, func(p string) bool { return strings.Contains(joined, p) })
}

// splitName cuts at separators and at changes of case: "clientSecret", "client-secret" and "CLIENT_SECRET" are the same.
func splitName(name string) []string {
	var words []string
	var word []rune
	flush := func() {
		if len(word) > 0 {
			words = append(words, strings.ToLower(string(word)))
			word = nil
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || i+1 < len(rs) && unicode.IsUpper(rs[i-1]) && unicode.IsLower(rs[i+1])) {
			flush()
		}
		word = append(word, r)
	}
	flush()
	return words
}
