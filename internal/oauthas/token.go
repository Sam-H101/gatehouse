package oauthas

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"time"
	"uuid"

	"authelia.com/provider/oauth2"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ratelimit"
)

// Requests a minute at the token and revocation endpoints. They are far above what assistants need (one each few minutes for a person), and an
// office with a thousand people can share one address.
const (
	perSource       = 1200
	perSourceBurst  = 300
	perClient       = 600 // from one source
	perClientBurst  = 150
	registerASource = 60

	placeWait     = 3 * time.Second
	waitsForPlace = 50 // for each place
)

// token gives out access tokens, for a code, a refresh token or the credential of an agent on its own.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	begun := time.Now()
	defer func() { s.figures.seconds.Observe(time.Since(begun).Seconds()) }()
	leave, ok := s.admit(w, r, "token")
	if !ok {
		return
	}
	defer leave()
	// The work outlives the connection: a client that hangs up must not stop the revocation that follows a replay.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), tokenWait)
	defer cancel()

	ctx = because(ctx, eventReuse, "a code or refresh token was used twice")
	ar, err := s.provider.NewAccessRequest(ctx, r.WithContext(ctx), newSession(uuid.UUID{}, uuid.UUID{}))
	if err != nil {
		s.refuseToken(ctx, w, r, ar, err)
		return
	}
	// The library has checked the credential, the code or the refresh token. It has not used anything up yet, so whatever fails from here on
	// for a reason of ours leaves the client able to try again.
	var done func(error)
	switch t := ar.GetGrantTypes(); {
	case t.ExactOne(grantMachine):
		done, err = s.forAgent(ctx, ar)
	case t.ExactOne(grantCode), t.ExactOne(grantRefresh):
		done, err = s.forPerson(ctx, ar, t.ExactOne(grantRefresh))
	default:
		err = oauth2.ErrUnsupportedGrantType
	}
	if err != nil {
		s.refuseToken(ctx, w, r, ar, err)
		return
	}
	resp, err := s.provider.NewAccessResponse(ctx, ar)
	done(err)
	if err != nil {
		s.refuseToken(ctx, w, r, ar, err)
		return
	}
	s.figures.answered("token", "ok")
	s.provider.WriteAccessResponse(ctx, w, ar, resp)
}

// forAgent decides what an agent on its own gets. done takes how it went.
func (s *Server) forAgent(ctx context.Context, ar oauth2.AccessRequester) (done func(error), err error) {
	id := ar.GetClient().GetID()
	st, err := s.standing(ctx, id, uuid.UUID{}, "")
	if err != nil {
		return nil, oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	if why := st.client(); why != "" {
		return nil, oauth2.ErrUnauthorizedClient.WithHint(sentence(why))
	}
	if !st.Headless {
		return nil, oauth2.ErrUnauthorizedClient.WithHint("The agent of this client may only act for a person.")
	}
	asked := []string(ar.GetRequestedScopes()) // the library has refused scopes that do not exist
	if len(asked) == 0 {
		asked = st.Scopes
	}
	scopes, err := s.cut(asked, st, uuid.UUID{})
	if err != nil {
		return nil, oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	if len(scopes) == 0 {
		return nil, oauth2.ErrInvalidScope.WithHint("Nothing of what the client asks for is open to it.")
	}
	// The session is changed in place. A new one would lose the expiry that the library has set in it.
	sess, err := sessionOf(ar)
	if err != nil {
		return nil, err
	}
	sess.Agent = st.AgentID
	sess.about(id, ar.GetID())
	for _, scope := range scopes {
		ar.GrantScope(scope)
	}
	ar.GrantResource(s.resource)
	return s.beginGrant(ctx, ar, sess, scopes)
}

// forPerson looks again at everything that a grant rests on, and ends the grant when a part is gone.
func (s *Server) forPerson(ctx context.Context, ar oauth2.AccessRequester, refresh bool) (done func(error), err error) {
	sess, err := sessionOf(ar)
	if err != nil {
		return nil, err
	}
	st, err := s.standing(ctx, ar.GetClient().GetID(), sess.User, ar.GetID())
	if err != nil {
		return nil, oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	if why := st.lost(sess); why != "" {
		if err := s.store.RevokeRefreshToken(because(ctx, eventRevoke, why), ar.GetID()); err != nil {
			return nil, oauth2.ErrTemporarilyUnavailable.WithWrap(err)
		}
		return nil, oauth2.ErrInvalidGrant.WithHint(sentence(why))
	}
	if !refresh {
		return s.beginGrant(ctx, ar, sess, ar.GetGrantedScopes())
	}
	// This token only: the refresh token keeps what the person has agreed to, so that a right that comes back needs no new consent.
	scopes, err := s.cut(ar.GetGrantedScopes(), st, sess.User)
	if err != nil {
		return nil, oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	scopes = slices.DeleteFunc(scopes, func(scope string) bool {
		return scope != core.ScopeOffline && !slices.Contains(st.Consented, scope) // the person has agreed anew, and to less
	})
	if len(rights(scopes)) == 0 {
		return nil, oauth2.ErrInvalidScope.WithHint("Nothing of what the person has allowed is open to this client at the moment.")
	}
	req, ok := ar.(*oauth2.AccessRequest)
	if !ok {
		return nil, oauth2.ErrServerError.WithDebugf("The library has another type of request: %T.", ar)
	}
	req.GrantedScope = scopes
	const day = 24 * time.Hour
	now, used := s.o.Now(), value(st.GrantUsedAt)
	return func(err error) {
		// Once a day shows that a grant is in use. Each time would fill the log with one line per person every few minutes.
		if err != nil || used.Truncate(day).Equal(now.Truncate(day)) {
			return
		}
		e := s.event(ctx, eventRefresh)
		e.User, e.Agent = sess.User, sess.Agent
		s.log(ctx, e, detail{Client: ar.GetClient().GetID(), Grant: ar.GetID(), Scopes: scopes})
	}, nil
}

// beginGrant writes that a client is about to get its first token. Without that line it gets none.
func (s *Server) beginGrant(ctx context.Context, ar oauth2.AccessRequester, sess *session, scopes []string) (done func(error), err error) {
	e := s.event(ctx, eventCreate)
	e.User, e.Agent = sess.User, sess.Agent
	if err := s.begin(ctx, &e, detail{Client: ar.GetClient().GetID(), Grant: ar.GetID(), Scopes: scopes}); err != nil {
		return nil, oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	return func(err error) {
		if err != nil {
			s.end(ctx, e, audit.Failed, code(err))
			return
		}
		s.end(ctx, e, audit.OK, "")
	}, nil
}

// refuseToken answers with an error and notes it. The log gets the error code and the hint and never the debug text, which can quote what was
// sent.
func (s *Server) refuseToken(ctx context.Context, w http.ResponseWriter, r *http.Request, ar oauth2.AccessRequester, err error) {
	rfc := oauth2.ErrorToRFC6749Error(err)
	client := claimedClient(r)
	if rfc.CodeField >= http.StatusInternalServerError {
		s.o.Log.ErrorContext(ctx, "the token endpoint could not answer", "client_id", client, "reason", rfc.ErrorField, "error", causeOf(rfc))
	} else if s.mayNote(ctx, httpx.ClientAddr(ctx)) {
		s.o.Log.InfoContext(ctx, "token request refused", "client_id", client, "reason", rfc.ErrorField, "hint", short(rfc.HintField))
		e := s.event(ctx, eventRefuse)
		e.Decision, e.Status, e.Reason = audit.Deny, audit.Refused, rfc.ErrorField
		if ar != nil {
			if sess, err := sessionOf(ar); err == nil {
				e.User, e.Agent = sess.User, sess.Agent
			}
		}
		s.log(ctx, e, detail{Client: client, Endpoint: "token"})
	}
	s.figures.answered("token", rfc.ErrorField)
	if rfc.CodeField == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", httpx.RetryAfter(retryAfter))
	}
	s.provider.WriteAccessError(ctx, w, ar, err)
}

// causeOf is what went wrong on our side. The errors of the database that end here hold no value of a request.
func causeOf(rfc *oauth2.RFC6749Error) string {
	if cause := rfc.Unwrap(); cause != nil {
		return short(httpx.ErrorText(cause))
	}
	return short(rfc.HintField)
}

// revoke ends the grant of a token (RFC 7009). The whole grant, whichever of its tokens is named.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	leave, ok := s.admit(w, r, "revoke")
	if !ok {
		return
	}
	defer leave()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), tokenWait)
	defer cancel()
	ctx = because(ctx, eventRevoke, "revoked by the client")
	err := s.provider.NewRevocationRequest(ctx, r.WithContext(ctx))
	outcome := "ok"
	if err != nil {
		rfc := oauth2.ErrorToRFC6749Error(err)
		outcome = rfc.ErrorField
		if rfc.CodeField >= http.StatusInternalServerError {
			s.o.Log.ErrorContext(ctx, "the revocation endpoint could not answer", "client_id", claimedClient(r), "error", causeOf(rfc))
		} else if s.mayNote(ctx, httpx.ClientAddr(ctx)) {
			s.o.Log.InfoContext(ctx, "revocation request refused", "client_id", claimedClient(r), "reason", outcome, "hint", short(rfc.HintField))
		}
	}
	s.figures.answered("revoke", outcome)
	s.provider.WriteRevocationResponse(ctx, w, err)
}

// ---- Who may ask, and how many at a time ----

// admit does what both endpoints for clients begin with. It is false when it has answered.
func (s *Server) admit(w http.ResponseWriter, r *http.Request, endpoint string) (leave func(), ok bool) {
	noStore(w)
	source := ratelimit.AddrKey(httpx.ClientAddr(r.Context()))
	refuse := func(err error) (func(), bool) {
		s.refuseEarly(w, r, endpoint, err)
		return nil, false
	}
	if err := s.limit(r.Context(), ratelimit.Rate{Key: "oauth:source:" + source, PerMinute: perSource, Burst: perSourceBurst}); err != nil {
		return refuse(err)
	}
	if err := r.ParseForm(); err != nil {
		if e := core.Public(err); e.Kind != core.Internal {
			return refuse(e)
		}
		return refuse(core.Errorf(core.Invalid, "the form cannot be read"))
	}
	for name, all := range r.PostForm {
		// PostgreSQL would refuse such a text with an error that looks like ours. In a credential it cannot be right anyway.
		if !storable(name) || slices.ContainsFunc(all, func(v string) bool { return !storable(v) }) {
			return refuse(core.Errorf(core.Invalid, "the form holds text that is not UTF-8"))
		}
	}
	// Hashed, because a client id can be longer than a key may be. Nobody has proved it yet: the limit is for this client from this source, so
	// that nobody can use up the one of another.
	h := sha256.Sum256([]byte(claimedClient(r)))
	client := "oauth:client:" + base64.RawURLEncoding.EncodeToString(h[:12]) + ":" + source
	if err := s.limit(r.Context(), ratelimit.Rate{Key: client, PerMinute: perClient, Burst: perClientBurst}); err != nil {
		return refuse(err)
	}
	if leave, ok = s.gate.enter(r.Context()); !ok {
		return refuse(unavailable("too many requests at the same time", nil))
	}
	return leave, true
}

func (s *Server) limit(ctx context.Context, rate ratelimit.Rate) error {
	rate.Stranger = true
	release, err := s.o.Limits.Admit(ctx, []ratelimit.Rate{rate}, nil, nil)
	if err == nil {
		release()
	}
	return err
}

// claimedClient is who the request says it comes from, for limits and the log. It is empty when the request does not say it in a plain way.
func claimedClient(r *http.Request) string {
	id := r.PostForm.Get("client_id")
	if user, _, ok := r.BasicAuth(); id == "" && ok {
		id, _ = url.QueryUnescape(user) // RFC 6749, section 2.3.1
	}
	if !plainID(id) {
		return ""
	}
	return id
}

// refuseEarly answers before the library has seen the request, in the form that it uses.
func (s *Server) refuseEarly(w http.ResponseWriter, r *http.Request, endpoint string, err error) {
	e := core.Public(err)
	outcome, name := "invalid_request", "invalid_request"
	switch e.Kind {
	case core.Limited:
		outcome, name = "limited", "temporarily_unavailable"
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
	case core.Unavailable:
		outcome, name = "busy", "temporarily_unavailable"
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
		s.o.Log.WarnContext(r.Context(), "a client could not be answered", "endpoint", endpoint, "error", short(httpx.ErrorText(err)))
	case core.Internal:
		outcome, name = "server_error", "server_error"
		s.o.Log.ErrorContext(r.Context(), "a client could not be answered", "endpoint", endpoint, "error", short(httpx.ErrorText(err)))
	}
	s.figures.answered(endpoint, outcome)
	answer(w, httpx.Status(e.Kind), name, sentence(e.Message))
}

// answer writes an error as RFC 6749 wants it, for everything that the library does not answer itself.
func answer(w http.ResponseWriter, status int, code, description string) {
	b, err := json.Marshal(struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}{code, description})
	if err != nil {
		w.WriteHeader(status)
		return
	}
	noStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// gate lets a limited number of token requests work at the same time. Each needs a connection to the database for as long as it works, and a
// second one for the revocation after a replay. Without a limit, a crowd of clients that come back after an outage would take all
// connections from the calls of people, and requests that hold one while they wait for the other would block each other.
type gate struct {
	places  chan struct{}
	waiting atomic.Int64
	wait    time.Duration
}

func newGate(connections int32) *gate {
	return &gate{places: make(chan struct{}, max(connections/4, 1)), wait: placeWait}
}

// enter waits a moment for a place. It is false when too many others wait, when it takes too long, and when the client has gone.
func (g *gate) enter(ctx context.Context) (leave func(), ok bool) {
	leave = func() { <-g.places }
	select {
	case g.places <- struct{}{}:
		return leave, true
	default:
	}
	defer g.waiting.Add(-1)
	if g.waiting.Add(1) > int64(cap(g.places))*waitsForPlace {
		return nil, false
	}
	t := time.NewTimer(g.wait)
	defer t.Stop()
	select {
	case g.places <- struct{}{}:
		return leave, true
	case <-t.C:
	case <-ctx.Done():
	}
	return nil, false
}
