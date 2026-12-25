package oauthas

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"authelia.com/provider/oauth2"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/db"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/ratelimit"
)

const (
	maxQuery   = 8000 // no more than a sign-in brings back
	perPerson  = 30   // authorization requests a minute
	mostNoted  = 1000
	mostByEach = 20
	// tooLate is what must be left of a recent sign-in when the consent page is shown, for reading it.
	tooLate = 2 * time.Minute
)

// question is an authorization request that has passed every check but the person's decision.
type question struct {
	ar     oauth2.AuthorizeRequester
	st     *standing
	scopes []string // what the client can get, with offline_access if it has asked for that
	fresh  []string // of these, what the person has not allowed yet; offline_access when they have not agreed to a lasting connection
	before bool     // the person has allowed this client something, with the same redirect addresses
	lasts  bool     // the client gets refresh tokens, see stays
}

// pending is a question that waits for the person. It says what the page has shown, because the answer is about that.
type pending struct {
	Query  string    `json:"query"`
	Agent  uuid.UUID `json:"agent"`
	Scopes []string  `json:"scopes"`
	Lasts  bool      `json:"lasts"`
}

type (
	requestKey  struct{}
	approvedKey struct{}
)

// authorize begins the way of a person who wants to connect an assistant. The person has signed in before (Routes).
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	p := s.person(w, r)
	if p == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), requestKey{}, r), pageWait)
	defer cancel()
	r = r.WithContext(ctx)
	if r.Method != http.MethodGet { // HEAD arrives here too, and an answer can hold a code
		s.fail(w, r, "authorize", http.StatusMethodNotAllowed, "invalid_request", "This address can only be opened.")
		return
	}
	if _, err := s.o.Limits.Admit(ctx, []ratelimit.Rate{{Key: "oauth:authorize:" + p.UserID.String(), PerMinute: perPerson, Burst: perPerson}}, nil, nil); err != nil {
		s.failed(w, r, "authorize", err)
		return
	}
	q, err := readQuery(r.URL.RawQuery)
	if err != nil {
		s.fail(w, r, "authorize", http.StatusBadRequest, "invalid_request", "The assistant sent a request that cannot be read. Start again from the assistant.")
		return
	}
	a := s.examine(w, r, p, q)
	if a == nil {
		return
	}

	// A code makes a right that lasts. So it needs a recent sign-in, like an API token: whoever has a stolen session, or sits at a browser
	// that was left open, must not be able to turn it into one.
	enough := s.o.Config.Auth.FreshSignIn
	if !s.signedIn(p, enough-min(tooLate, enough/2)) {
		s.figures.answered("authorize", "sign_in")
		http.Redirect(w, r, httpx.SignInAgain(r), http.StatusSeeOther) //nolint:gosec // G710: a path of ours, see SignInAgain
		return
	}
	// Nothing proves who listens at a loopback address or behind an app's own scheme: any program on the computer can start this and wait
	// there. For these the person decides each time (RFC 8252, section 8.6), and the page says that nothing in it is new.
	if a.before && len(a.fresh) == 0 && proven(a.ar.GetRedirectURI()) {
		s.answerWithCode(ctx, w, p, a, "authorize")
		return
	}
	s.ask(w, r, p, a, r.URL.RawQuery)
}

// person returns who has signed in. It is nil when nobody has and the answer says so.
func (s *Server) person(w http.ResponseWriter, r *http.Request) *core.Principal {
	noStore(w)
	p := core.PrincipalFrom(r.Context())
	if p == nil || p.Credential != core.Session || !p.HasUser() {
		s.o.Pages.ShowError(w, r, http.StatusUnauthorized, "Sign in first.")
		return nil
	}
	return p
}

func (s *Server) signedIn(p *core.Principal, within time.Duration) bool {
	return s.o.Now().Sub(p.SignedInAt) <= within
}

var errQuery = errors.New("the query is not one of an authorization request")

// readQuery refuses what two readers could understand differently.
func readQuery(raw string) (url.Values, error) {
	if len(raw) > maxQuery {
		return nil, errQuery
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errQuery
	}
	for name, all := range q {
		if !storable(name) || slices.ContainsFunc(all, func(v string) bool { return !storable(v) }) {
			return nil, errQuery
		}
		if len(all) > 1 && name != "resource" { // RFC 6749, section 3.1. RFC 8707 allows several resources, which are refused later
			return nil, errQuery
		}
	}
	return q, nil
}

// examine makes every check that does not need the person, in the order that keeps us from doing something for a client that is not
// approved: first the approval, then the library, which may fetch the client's document. It returns nil when it has answered.
func (s *Server) examine(w http.ResponseWriter, r *http.Request, p *core.Principal, q url.Values) *question {
	ctx := r.Context()
	if q.Has("request") || q.Has("request_uri") {
		// A second way to send the same parameters, with rules of its own.
		s.refuseQuestion(ctx, w, p, q, nil, oauth2.ErrRequestNotSupported)
		return nil
	}
	id := q.Get("client_id")
	st, err := s.standing(ctx, id, p.UserID, "")
	if err != nil {
		s.failed(w, r, "authorize", err)
		return nil
	}
	if !plainID(id) {
		s.fail(w, r, "authorize", http.StatusBadRequest, "invalid_client", "The assistant did not say correctly which one it is. Start again from the assistant.")
		return nil
	}
	if st.client() != "" {
		s.block(w, r, p, id, st)
		return nil
	}
	ctx = context.WithValue(ctx, approvedKey{}, id)
	ask := (&http.Request{Method: http.MethodGet, URL: &url.URL{Path: authorizePath, RawQuery: q.Encode()}, Header: http.Header{}, Host: s.host}).WithContext(ctx)
	ar, err := s.provider.NewAuthorizeRequest(ctx, ask)
	if err != nil {
		s.refuseQuestion(ctx, w, p, q, ar, err)
		return nil
	}
	// The library looks at the scheme of an address and compares it with those of the client. Whatever let an odd one through: nobody is sent to an
	// address that a browser reads in another way than the page that asks.
	if err := s.addresses.Redirect(ar.GetRedirectURI().String()); err != nil {
		s.refuseQuestion(ctx, w, p, q, nil, oauth2.ErrInvalidRequest.WithHintf("The redirect address %s.", err))
		return nil
	}
	// The library takes a request without a resource and gives it the default one. Clients that name none could be talking to somebody else.
	if to := ar.GetRequestedResource(); len(to) != 1 || to[0] != s.resource {
		s.refuseQuestion(ctx, w, p, q, ar, oauth2.ErrInvalidTarget.WithHintf("The parameter 'resource' must be %s.", s.resource))
		return nil
	}
	asked := []string(ar.GetRequestedScopes())
	if len(rights(asked)) == 0 {
		asked = append(asked, core.ScopeMCP)
	}
	a := &question{ar: ar, st: st}
	if a.scopes, err = s.cut(asked, st, p.UserID); err != nil {
		s.failed(w, r, "authorize", err)
		return nil
	}
	if len(rights(a.scopes)) == 0 {
		s.refuseQuestion(ctx, w, p, q, ar, oauth2.ErrInvalidScope.WithHint("Nothing of what the client asks for is open to it."))
		return nil
	}
	a.before = st.Consented != nil && bytes.Equal(st.RedirectsHash, redirectsHash(ar))
	for _, scope := range rights(a.scopes) {
		if !a.before || !slices.Contains(st.Consented, scope) {
			a.fresh = append(a.fresh, scope)
		}
	}
	if a.lasts = s.stays(a) > 0; a.lasts && (!a.before || !st.Lasting) {
		a.fresh = append(a.fresh, core.ScopeOffline)
	}
	return a
}

// redirectsHash tells whether a client has other redirect addresses than when the person allowed it.
func redirectsHash(ar oauth2.AuthorizeRequester) []byte {
	all := slices.Clone(ar.GetClient().GetRedirectURIs())
	slices.Sort(all)
	h := sha256.Sum256([]byte(strings.Join(slices.Compact(all), "\n")))
	return h[:]
}

func clientHost(id string) string {
	if u, err := url.Parse(id); err == nil && u.Scheme == "https" {
		return u.Host
	}
	return ""
}

// block answers for a client that nobody can use. Nothing about the request was looked at, and nothing goes to the client.
func (s *Server) block(w http.ResponseWriter, r *http.Request, p *core.Principal, id string, st *standing) {
	ctx := r.Context()
	b := Blocked{Why: NotApproved, Client: st.Name, ClientID: id, ClientHost: clientHost(id), Person: p.UserName}
	switch {
	case st.known && st.Approved:
		b.Why = AgentDisabled
	case st.known:
		b.Why = Refused
	default:
		if self, ok := grants.SelfRegistered(id); ok {
			b.Client, b.SelfNamed, b.Redirects = self.Name, true, self.RedirectURIs
		}
		n, err := s.store.q(ctx).NoteRequest(ctx, db.NoteRequestParams{ClientID: id, Now: s.o.Now(), UserID: p.UserID, Most: mostNoted, MostEach: mostByEach})
		if err != nil { // the page says that the person has to send the id themselves
			s.o.Log.WarnContext(ctx, "the request for a client could not be noted", "error", err)
		}
		b.Noted = n > 0
	}
	e := s.event(ctx, eventBlocked).By(p)
	e.Decision, e.Status, e.Reason = audit.Deny, audit.Refused, string(b.Why)
	about := detail{Client: id}
	if st.known {
		about.Name = st.Name // and not what a program calls itself
	}
	s.log(ctx, e, about)
	s.figures.answered("authorize", "blocked")
	s.o.Pages.ShowBlocked(w, r, b)
}

// ask shows the consent page.
func (s *Server) ask(w http.ResponseWriter, r *http.Request, p *core.Principal, a *question, query string) {
	ctx := r.Context()
	secret, until := rand.Text(), s.o.Now().Add(transactionLife)
	to := a.ar.GetRedirectURI()
	kept, err := json.Marshal(pending{Query: query, Agent: a.st.AgentID, Scopes: a.scopes, Lasts: a.lasts})
	if err == nil {
		err = s.store.q(ctx).StartTransaction(ctx, db.StartTransactionParams{
			IDHash: transactionHash(secret), SessionID: p.CredentialID, UserID: p.UserID, Query: string(kept), ExpiresAt: until,
		})
	}
	if err != nil {
		s.failed(w, r, "authorize", err)
		return
	}
	id := a.ar.GetClient().GetID()
	c := Consent{
		Client: a.st.Name, ClientID: id, ClientHost: clientHost(id), Agent: a.st.AgentName, Person: p.UserName, Before: a.before,
		Local: !proven(to), Stays: s.stays(a), StaysNew: slices.Contains(a.fresh, core.ScopeOffline), Action: consentPath, Transaction: secret, Expires: until,
	}
	if to.Scheme == "https" || to.Scheme == "http" {
		c.RedirectHost = to.Host
	} else {
		c.RedirectScheme = to.Scheme
	}
	for _, scope := range rights(a.scopes) {
		c.Scopes = append(c.Scopes, Scope{scope, slices.Contains(a.fresh, scope)})
	}
	s.log(ctx, s.event(ctx, eventShow).By(p), detail{Client: id, Name: a.st.Name, Scopes: a.scopes, New: a.fresh, Stays: a.lasts, Redirect: origin(to)})
	s.figures.answered("authorize", "page")
	s.o.Pages.ShowConsent(w, r, c)
}

// stays is how long the client gets refresh tokens. It gets them when it can use them and an administrator lets it stay connected, whether
// or not it asks for offline_access: many clients do not know the scope, and people would have to come back every few minutes.
func (s *Server) stays(a *question) time.Duration {
	if a.ar.GetClient().GetGrantTypes().Has(grantRefresh) && slices.Contains(a.st.Scopes, core.ScopeOffline) {
		return s.o.Config.OAuth.RefreshMax
	}
	return 0
}

func transactionHash(secret string) []byte {
	h := sha256.Sum256([]byte("consent\x00" + secret))
	return h[:]
}

func origin(u *url.URL) string {
	if u.Host == "" {
		return u.Scheme + ":"
	}
	return u.Scheme + "://" + u.Host
}

// consent takes the person's decision. The request comes from what we have stored, and the form says only which one it is.
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	p := s.person(w, r)
	if p == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), requestKey{}, r), pageWait)
	defer cancel()
	r = r.WithContext(ctx)
	if err := r.ParseForm(); err != nil {
		s.failed(w, r, "consent", core.Errorf(core.Invalid, "the form could not be read").Because(err))
		return
	}
	decision, again := r.PostForm.Get(DecisionField), r.PostForm.Has(httpx.AgainField)
	if decision != Allow && decision != Deny && !again {
		s.fail(w, r, "consent", http.StatusBadRequest, "invalid_request", "Choose whether the assistant may connect.")
		return
	}
	if decision == Allow && !s.signedIn(p, s.o.Config.Auth.FreshSignIn) {
		// Not a redirect: it would go on to the provider, and the policy of the consent page lets its form lead to us only. The browser
		// would stop without a word.
		s.fail(w, r, "consent", http.StatusUnauthorized, "sign_in", "You signed in too long ago to allow this.")
		return
	}
	row, err := s.store.q(ctx).TakeTransaction(ctx, db.TakeTransactionParams{
		IDHash: transactionHash(r.PostForm.Get(TransactionField)), SessionID: p.CredentialID, UserID: p.UserID,
	})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !s.o.Now().Before(row.ExpiresAt) {
		s.fail(w, r, "consent", http.StatusForbidden, "access_denied", "This page has expired or was already used. Start again from the assistant.")
		return
	}
	var shown pending
	if err == nil {
		err = json.Unmarshal([]byte(row.Query), &shown)
	}
	var q url.Values
	if err == nil {
		q, err = readQuery(shown.Query)
	}
	if err != nil {
		s.failed(w, r, "consent", err)
		return
	}
	a := s.examine(w, r, p, q) // again: minutes have passed
	if a == nil {
		return
	}
	if again { // from a browser without scripts: the page asks a second time
		s.ask(w, r, p, a, shown.Query)
		return
	}
	about := detail{Client: a.ar.GetClient().GetID(), Name: a.st.Name, Scopes: shown.Scopes, Redirect: origin(a.ar.GetRedirectURI())}
	back := &onward{ResponseWriter: w, show: func(to string) { s.o.Pages.ShowReturn(w, r, Return{Client: a.st.Name, To: to}) }}
	if decision == Deny {
		e := s.event(ctx, eventDeny).By(p)
		e.Agent = a.st.AgentID
		s.log(ctx, e, about)
		s.figures.answered("consent", "access_denied")
		s.provider.WriteAuthorizeError(approved(ctx, a), back, a.ar, oauth2.ErrAccessDenied.WithHint("The person refused."))
		return
	}
	// What the person has read is what counts, and only as much of it as is still possible.
	a.scopes = slices.DeleteFunc(a.scopes, func(scope string) bool { return !slices.Contains(shown.Scopes, scope) })
	a.lasts = a.lasts && shown.Lasts
	if a.st.AgentID != shown.Agent || len(rights(a.scopes)) == 0 {
		s.fail(w, r, "consent", http.StatusConflict, "access_denied", changed)
		return
	}
	about.Scopes, about.Stays = a.scopes, a.lasts
	e := s.event(ctx, eventGive).By(p)
	e.Agent = a.st.AgentID
	if err := s.begin(ctx, &e, about); err != nil {
		s.failed(w, r, "consent", err)
		return
	}
	n, err := s.store.q(ctx).KeepConsent(ctx, db.KeepConsentParams{
		ClientID: about.Client, AgentID: a.st.AgentID, UserID: p.UserID, Resource: s.resource, Scopes: rights(a.scopes), Lasting: a.lasts,
		RedirectsHash: redirectsHash(a.ar), Now: s.o.Now(),
	})
	switch {
	case err != nil:
		s.end(ctx, e, audit.Failed, "internal")
		s.failed(w, r, "consent", err)
		return
	case n == 0:
		s.end(ctx, e, audit.Refused, "client changed")
		s.fail(w, r, "consent", http.StatusConflict, "access_denied", changed)
		return
	}
	s.end(ctx, e, audit.OK, "")
	s.answerWithCode(ctx, back, p, a, "consent")
}

// onward answers a form with a page of ours that goes on to the client, where the library redirects. Browsers apply form-action of a page to every
// redirect after its form, also to one that the client adds, so the policy would have to allow any address.
type onward struct {
	http.ResponseWriter
	show func(to string)
	led  bool
}

func (o *onward) WriteHeader(status int) {
	to := o.Header().Get("Location")
	if status/100 != 3 || to == "" {
		o.ResponseWriter.WriteHeader(status)
		return
	}
	o.led = true
	o.Header().Del("Location")
	o.Header().Set("Refresh", "0; url="+to)
	o.show(to)
}

func (o *onward) Write(b []byte) (int, error) {
	if o.led {
		return len(b), nil
	}
	return o.ResponseWriter.Write(b)
}

const changed = "An administrator has just changed this assistant. Start again from the assistant."

// approved lets the library send an error to the client: examine has seen its approval.
func approved(ctx context.Context, a *question) context.Context {
	return context.WithValue(ctx, approvedKey{}, a.ar.GetClient().GetID())
}

// answerWithCode sends the person back to the client with a code.
func (s *Server) answerWithCode(ctx context.Context, w http.ResponseWriter, p *core.Principal, a *question, endpoint string) {
	ctx = approved(ctx, a)
	for _, scope := range a.scopes {
		a.ar.GrantScope(scope)
	}
	a.ar.GrantResource(s.resource)
	sess := newSession(p.UserID, a.st.AgentID)
	sess.about(p.UserID.String(), a.ar.GetID())
	sess.Stays = a.lasts
	resp, err := s.provider.NewAuthorizeResponse(ctx, a.ar, sess)
	if err != nil {
		err = temporary(err)
		s.o.Log.ErrorContext(ctx, "no code could be made", "client_id", a.ar.GetClient().GetID(), "error", short(err.Error()))
		s.figures.answered(endpoint, code(err))
		s.provider.WriteAuthorizeError(ctx, w, a.ar, err)
		return
	}
	s.figures.answered(endpoint, "ok")
	s.provider.WriteAuthorizeResponse(ctx, w, a.ar, resp)
}

// ---- Refusals ----

// refuseQuestion answers a request that has a mistake. It goes to the client only when an administrator has approved the client and the
// redirect address is one of the client's. Everything else stays on a page of ours.
func (s *Server) refuseQuestion(ctx context.Context, w http.ResponseWriter, p *core.Principal, q url.Values, ar oauth2.AuthorizeRequester, err error) {
	err = temporary(err)
	reason := code(err)
	client := q.Get("client_id")
	if !plainID(client) {
		client = ""
	}
	// There are no credentials in such a request, so the log can have what the library says.
	s.o.Log.InfoContext(ctx, "authorization request refused", "client_id", client, "reason", reason, "detail",
		short(oauth2.ErrorToRFC6749Error(err).WithExposeDebug(true).GetDescription()))
	e := s.event(ctx, eventRefuse).By(p)
	e.Decision, e.Status, e.Reason = audit.Deny, audit.Refused, reason
	s.log(ctx, e, detail{Client: client, Endpoint: "authorize"})
	s.figures.answered("authorize", reason)
	if ar == nil {
		errorPages{s}.WriteErrorFieldResponse(ctx, w, nil, oauth2.ErrorToRFC6749Error(err))
		return
	}
	s.provider.WriteAuthorizeError(ctx, w, ar, err)
}

// approvedOnly lets the library redirect an error to a client that examine has found approved in this very request, and to nobody else.
type approvedOnly struct{ addresses grants.Addresses }

func (a approvedOnly) TrustAuthorizeErrorRedirectURI(ctx context.Context, r oauth2.AuthorizeRequester, _ error) bool {
	id, ok := ctx.Value(approvedKey{}).(string)
	return ok && r.GetClient() != nil && r.GetClient().GetID() == id && r.GetRedirectURI() != nil && a.addresses.Redirect(r.GetRedirectURI().String()) == nil
}

// errorPages shows what cannot go to the client. The library's own text can quote the request, and a link could then put any words on a
// page of ours, so these texts are fixed.
type errorPages struct{ s *Server }

func (e errorPages) WriteErrorFieldResponse(ctx context.Context, w http.ResponseWriter, _ oauth2.AuthorizeRequester, err *oauth2.RFC6749Error) {
	r, ok := ctx.Value(requestKey{}).(*http.Request)
	if !ok {
		answer(w, http.StatusInternalServerError, "server_error", "The request cannot be answered.")
		return
	}
	status, text := http.StatusBadRequest, "The assistant sent a request that Gatehouse does not accept. Start again from the assistant."
	switch err.ErrorField {
	case "invalid_client":
		text = "The description of this assistant cannot be used at the moment. Try again later. If it stays like this, an administrator finds the reason in the log."
	case "temporarily_unavailable":
		status, text = http.StatusServiceUnavailable, "The description of this assistant cannot be read at the moment. Try again in a few minutes."
		w.Header().Set("Retry-After", httpx.RetryAfter(retryAfter))
	case "server_error":
		status, text = http.StatusInternalServerError, "Something went wrong. Try again."
	case "request_not_supported", "request_uri_not_supported":
		text = "The assistant sent its request in a form that Gatehouse does not support."
	case "invalid_request":
		text = "The assistant sent a request that Gatehouse does not accept: a part of it is missing or wrong, or it wants the answer at an address that is not one of its own."
	}
	e.s.o.Pages.ShowError(w, r, status, text)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, endpoint string, status int, outcome, message string) {
	s.figures.answered(endpoint, outcome)
	s.o.Pages.ShowError(w, r, status, message)
}

// failed shows an error of ours.
func (s *Server) failed(w http.ResponseWriter, r *http.Request, endpoint string, err error) {
	e := core.Public(err)
	if e.Kind == core.Internal && outage(err) {
		e = unavailable("Gatehouse cannot reach its database at the moment; try again in a moment", err)
	}
	outcome := "invalid_request"
	switch e.Kind {
	case core.Limited:
		outcome = "limited"
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
	case core.Unavailable:
		outcome = "temporarily_unavailable"
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
	case core.Internal:
		outcome = "server_error"
	}
	if status := httpx.Status(e.Kind); status >= http.StatusInternalServerError {
		s.o.Log.ErrorContext(r.Context(), "a person could not be answered", "endpoint", endpoint, "error", short(err.Error()))
	}
	s.fail(w, r, endpoint, httpx.Status(e.Kind), outcome, sentence(e.Message))
}

// code is the error code of OAuth.
func code(err error) string { return oauth2.ErrorToRFC6749Error(err).ErrorField }

func noStore(w http.ResponseWriter) { w.Header().Set("Cache-Control", "no-store") }

// sentence makes a text for a page out of the text of an error.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.TrimSuffix(s[1:], ".") + "."
}

// short cuts a text from outside before it goes to the log.
func short(s string) string {
	const most = 400
	if len(s) > most {
		return strings.ToValidUTF8(s[:most], "") + "..."
	}
	return s
}
