package httpx

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
)

// Problem is the body of an error answer (RFC 9457).
type Problem struct {
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Status    int       `json:"status"`
	Detail    string    `json:"detail"`
	Kind      core.Kind `json:"kind"`
	Field     string    `json:"field,omitempty"`
	Scopes    []string  `json:"scopes,omitempty"`
	Decision  *Decision `json:"decision,omitempty"`
	SignIn    string    `json:"sign_in,omitempty"` // with the kind needs_sign_in: open this address in the browser, it leads back
	RequestID string    `json:"request_id,omitempty"`
}

// Decision tells where a person decides about a call that waits.
type Decision struct {
	ID   string           `json:"id"`
	Mode core.ConfirmMode `json:"mode"`
	URL  string           `json:"url"`
}

// Status returns the HTTP status of a kind of error.
func Status(k core.Kind) int {
	switch k {
	case core.Invalid:
		return http.StatusBadRequest
	case core.Unauthenticated:
		return http.StatusUnauthorized
	case core.Forbidden, core.MissingScope, core.NeedsDecision, core.NeedsSignIn:
		return http.StatusForbidden
	case core.NotFound:
		return http.StatusNotFound
	case core.Conflict:
		return http.StatusConflict
	case core.Limited:
		return http.StatusTooManyRequests
	case core.TooLarge:
		return http.StatusRequestEntityTooLarge
	case core.Timeout:
		return http.StatusGatewayTimeout
	case core.Unavailable:
		return http.StatusServiceUnavailable
	case core.Upstream:
		return http.StatusBadGateway
	}
	return http.StatusInternalServerError
}

// RetryAfter writes a duration for the header Retry-After, in whole seconds and never too short.
func RetryAfter(d time.Duration) string {
	return strconv.FormatInt(max(int64((d+time.Second-1)/time.Second), 1), 10)
}

// WriteError answers with a problem document. Only the text of a *core.Error reaches the client. Errors that are not the caller's fault
// are logged with their cause and the id of the request.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	e := core.Public(err)
	status := Status(e.Kind)
	if status >= http.StatusInternalServerError {
		level := slog.LevelError
		if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
			level = slog.LevelDebug // the client hung up, which is no fault of ours
		}
		Logger(r.Context()).Log(r.Context(), level, "request failed", "kind", string(e.Kind), "error", ErrorText(core.ForLog(err)))
	}
	h := w.Header()
	if e.Kind == core.Limited || e.Kind == core.Unavailable {
		h.Set("Retry-After", RetryAfter(e.RetryAfter))
	}
	if h.Get("WWW-Authenticate") == "" { // the MCP endpoint names its metadata document there
		switch e.Kind {
		case core.Unauthenticated:
			h.Set("WWW-Authenticate", "Bearer")
		case core.MissingScope:
			h.Set("WWW-Authenticate", `Bearer error="insufficient_scope"`+scopeParam(e.Scopes))
		}
	}
	p := Problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Detail: e.Message, Kind: e.Kind, Field: e.Field, Scopes: e.Scopes}
	if e.Decision != nil {
		p.Decision = &Decision{e.Decision.ID, e.Decision.Mode, e.Decision.URL}
	}
	if e.Kind == core.NeedsSignIn {
		p.SignIn = SignInAgain(r)
	}
	if info := infoFrom(r.Context()); info != nil {
		p.RequestID = info.id.String()
	}
	h.Set("Cache-Control", "no-store")
	write(w, status, "application/problem+json", p)
}

// scopeParam names the scopes that a client may ask for. The scope admin is not one of them: an assistant that read it in a challenge
// would ask for it, and only an API token can carry it. The text of the problem still names it for whoever wrote the script.
func scopeParam(scopes []string) string {
	scopes = slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == core.ScopeAdmin })
	if len(scopes) == 0 {
		return ""
	}
	return `, scope="` + strings.Join(scopes, " ") + `"`
}

// WriteJSON answers with v as JSON.
func WriteJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	send(w, status, "application/json", b)
}

func write(w http.ResponseWriter, status int, contentType string, p Problem) {
	b, err := json.Marshal(p, json.WithMarshalers(json.MarshalFunc(func(s string) ([]byte, error) {
		return json.Marshal(strings.ToValidUTF8(s, "\uFFFD")) // an error text can quote broken input, and must still arrive
	})))
	if err != nil {
		w.WriteHeader(status)
		return
	}
	send(w, status, contentType, b)
}

func send(w http.ResponseWriter, status int, contentType string, b []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b) // the client may be gone
}
