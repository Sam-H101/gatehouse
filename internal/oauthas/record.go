package oauthas

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/netip"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ratelimit"
)

// Events in the audit log. The administration writes the others about clients and consents.
const (
	eventShow    = "oauth.consent.show"
	eventGive    = "oauth.consent.give"
	eventDeny    = "oauth.consent.refuse"
	eventBlocked = "oauth.client.blocked" // somebody wanted to use a client that is not approved
	eventRefuse  = "oauth.request.refuse"
	eventCreate  = "oauth.grant.create"
	eventRefresh = "oauth.grant.refresh" // once a day at most for each grant
	eventReuse   = "oauth.grant.reuse"
	eventRevoke  = "oauth.grant.revoke"
)

// detail is what an event says besides who and when. It never has a code, a token or a secret.
type detail struct {
	Client   string   `json:"client_id,omitzero"`
	Name     string   `json:"client_name,omitzero"` // as an administrator knows it, for when the client is gone
	Grant    string   `json:"grant,omitzero"`
	Scopes   []string `json:"scopes,omitzero"`
	New      []string `json:"new_scopes,omitzero"` // with offline_access when the person has not agreed to a lasting connection before
	Stays    bool     `json:"stays,omitzero"`      // the client gets refresh tokens
	Redirect string   `json:"redirect,omitzero"`   // scheme and host
	Endpoint string   `json:"endpoint,omitzero"`
	Revoked  int64    `json:"revoked_grants,omitzero"`
}

// event is about this request. Who is behind it is added by the caller, who knows it.
func (s *Server) event(ctx context.Context, action string) audit.Event {
	return audit.Event{
		OccurredAt: s.o.Now(), RequestID: httpx.RequestID(ctx), SourceIP: httpx.ClientAddr(ctx).Unmap().WithZone(""), Action: action, Resource: "clients",
		Decision: audit.Allow, Status: audit.OK,
	}
}

func (d detail) json() []byte {
	b, _ := json.Marshal(d) // plain texts, which were checked when they came in
	return b
}

// begin writes that something is about to happen. Without it, nothing must.
func (s *Server) begin(ctx context.Context, e *audit.Event, d detail) error {
	e.Status, e.Detail = audit.Started, d.json()
	err := s.o.Audit.LogSync(ctx, *e)
	if err == nil {
		return nil
	}
	if errors.Is(err, audit.ErrUnconfirmed) { // the start may still be stored, and then it needs an end
		s.end(ctx, *e, audit.Refused, "audit_unavailable")
	}
	return unavailable("nothing was allowed, because the audit log cannot be written at the moment", err)
}

// end writes how it went. It is too late to refuse anything.
func (s *Server) end(ctx context.Context, e audit.Event, status audit.Status, reason string) {
	e.OccurredAt, e.Status, e.Reason, e.Concludes = s.o.Now(), status, reason, true
	if err := s.o.Audit.Log(ctx, e); err != nil {
		s.o.Log.ErrorContext(ctx, "the end of an event is missing in the audit log", "event", e.Action, "error", err)
	}
}

// log writes an event about something that has happened already.
func (s *Server) log(ctx context.Context, e audit.Event, d detail) {
	e.Detail = d.json()
	if err := s.o.Audit.Log(ctx, e); err != nil {
		s.o.Log.ErrorContext(ctx, "an event is missing in the audit log", "event", e.Action, "reason", e.Reason, "error", err)
	}
}

// mayNote says whether the logs still take a line about a refusal for somebody who has not proved who they are. The refusal itself is
// the same: many people can share an address, and a client whose grant has ended has to hear so.
func (s *Server) mayNote(ctx context.Context, source netip.Addr) bool {
	n := s.o.Config.Limits.FailuresPerMinute
	if n <= 0 {
		return true
	}
	release, err := s.o.Limits.Admit(ctx, []ratelimit.Rate{{Key: "oauth:refused:" + ratelimit.AddrKey(source), PerMinute: n, Burst: n, Stranger: true}}, nil, nil)
	if err != nil {
		return !core.Is(err, core.Limited) && !core.Is(err, core.Unavailable)
	}
	release()
	return true
}

func unavailable(message string, cause error) *core.Error {
	e := core.Errorf(core.Unavailable, "%s", message).Because(cause)
	e.RetryAfter = retryAfter
	return e
}

// figures are the metrics of this package.
type figures struct {
	answers           *prometheus.CounterVec
	fetched           *prometheus.CounterVec
	seconds           prometheus.Histogram
	reused, unrevoked prometheus.Counter
}

func newFigures(r prometheus.Registerer) *figures {
	f := promauto.With(r)
	opts := func(name, help string) prometheus.CounterOpts {
		return prometheus.CounterOpts{Namespace: "gatehouse", Subsystem: "oauth", Name: name, Help: help}
	}
	return &figures{
		answers: f.NewCounterVec(opts("answers_total", "Answers of the authorization server, by endpoint and outcome: ok, page, blocked, sign_in, limited, "+
			"busy, or the error code of OAuth."), []string{"endpoint", "outcome"}),
		fetched: f.NewCounterVec(opts("documents_fetched_total", "Requests for the metadata documents of approved clients: ok, refused (not status 200) or failed."),
			[]string{"outcome"}),
		seconds: f.NewHistogram(prometheus.HistogramOpts{
			Namespace: "gatehouse", Subsystem: "oauth", Name: "token_seconds", Help: "Time to answer at the token endpoint, the wait for a place included.",
			Buckets: []float64{.002, .005, .01, .02, .05, .1, .25, .5, 1, 2.5, 5, 15},
		}),
		reused:    f.NewCounter(opts("reused_total", "Codes and refresh tokens that were used twice, so that their grant was revoked. A client that lost an answer does this, and so does a thief.")),
		unrevoked: f.NewCounter(opts("revoke_failures_total", "Grants that should have been revoked and were not. Alert above 0, and look for the grant in the log.")),
	}
}

// outcomes are the error codes that may become a label. What a client sends must not make new ones.
var outcomes = map[string]bool{
	"invalid_request": true, "invalid_client": true, "invalid_grant": true, "unauthorized_client": true, "unsupported_grant_type": true,
	"unsupported_response_type": true, "invalid_scope": true, "invalid_target": true, "access_denied": true, "server_error": true,
	"temporarily_unavailable": true, "invalid_redirect_uri": true, "invalid_client_metadata": true, "invalid_state": true,
	"request_not_supported": true, "request_uri_not_supported": true, "unsupported_token_type": true,
}

func (f *figures) answered(endpoint, outcome string) {
	switch outcome {
	case "ok", "page", "blocked", "sign_in", "limited", "busy":
	default:
		if !outcomes[outcome] {
			outcome = "other"
		}
	}
	f.answers.WithLabelValues(endpoint, outcome).Inc()
}
