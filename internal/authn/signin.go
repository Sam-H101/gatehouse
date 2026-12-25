package authn

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"uuid"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/store"
)

const (
	signInCookie = "__Host-gatehouse-signin"
	signInTime   = 10 * time.Minute // from the click to the return from the provider
	signInWait   = 20 * time.Second // for everything that one request does
	maxReturn    = 8 << 10          // an authorization request of a client fits
	// The token is only kept as the hint for sign-out at the provider, where it becomes part of an address. A longer one would
	// be refused there, and without it the provider asks the person.
	maxIDTokenHint = 6 << 10
)

// SignInOptions is what SignIn needs. Everything after Limits may be left out: what is missing comes from httpx.
type SignInOptions struct {
	Config   *config.Config
	Pool     *pgxpool.Pool
	Sessions *Sessions
	Secrets  secrets.Box
	Audit    audit.Recorder
	Limits   ratelimit.Limiter
	Client   NewClient
	Keys     NewKeySource
	// CrossSite refuses a post that carries a session unless it comes from one of our own forms.
	CrossSite func(http.Handler) http.Handler
	// CatchUp waits until the policy of this replica has what a sign-in has just changed (snapshot.Holder.CatchUp). Without it, somebody who
	// signs in for the first time can be told that they have no rights, because the policy does not know them for a moment.
	CatchUp func(ctx context.Context) error
	// Join puts a person into groups of the provider that have roles, within the transaction of the sign-in and under the lock of the policy. It
	// returns those that it leaves out, because a role of theirs would refuse something to the last administrator (access.Join). Without it,
	// people get into every group that the provider names.
	Join      func(ctx context.Context, tx pgx.Tx, user uuid.UUID, groups []uuid.UUID, now time.Time) (left []uuid.UUID, err error)
	SourceIP  func(*http.Request) netip.Addr
	RequestID func(context.Context) uuid.UUID
	ErrorPage ErrorPage
	Now       func() time.Time
	Log       *slog.Logger
}

// SignIn signs people in and out through the configured OIDC providers.
type SignIn struct {
	o         SignInOptions
	base      string
	providers []*provider
	admins    administrators
	recheck   time.Duration // see keepAdministrators
	q         *db.Queries
}

func NewSignIn(o SignInOptions) (*SignIn, error) {
	if o.Config == nil || o.Pool == nil || o.Sessions == nil || o.Secrets == nil || o.Audit == nil || o.Limits == nil {
		return nil, errorf("a part that sign-in needs is missing")
	}
	if o.ErrorPage == nil {
		o.ErrorPage = plainPage
	}
	if o.Client == nil {
		o.Client = guardedClients(o.Config)
	}
	if o.Keys == nil {
		o.Keys = cachedKeys
	}
	if o.CrossSite == nil {
		o.CrossSite = crossSite
	}
	if o.SourceIP == nil {
		o.SourceIP = clientAddr
	}
	if o.RequestID == nil {
		o.RequestID = httpx.RequestID
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	base, err := publicBase(o.Config.PublicURL)
	if err != nil {
		return nil, err
	}
	s := &SignIn{o: o, base: base, q: db.New(o.Pool), recheck: o.Config.ShutdownGrace + 5*time.Minute}
	issuers := o.Config.Auth.Issuers
	if s.admins, err = readAdministrators(o.Config.Auth.Administrators, issuers); err != nil {
		return nil, err
	}
	for i, c := range issuers {
		where := fmt.Sprintf("auth.issuers[%d]", i)
		u, err := url.Parse(c.URL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || c.ClientID == "" {
			return nil, errorf("%s: issuer must be an address, and client_id is required", where)
		}
		if slices.ContainsFunc(s.providers, func(p *provider) bool { return p.cfg.URL == c.URL }) {
			return nil, errorf("%s: issuer %q is configured twice", where, c.URL)
		}
		if c.Algorithms, err = algorithms(c.Algorithms, where); err != nil {
			return nil, err
		}
		if c.Name == "" {
			c.Name = c.URL
		}
		if c.GroupsClaim == "" {
			c.GroupsClaim = "groups"
		}
		if len(c.Scopes) == 0 {
			c.Scopes = []string{"profile", "email", "groups"}
		}
		if !slices.Contains(c.Scopes, oidc.ScopeOpenID) {
			c.Scopes = append([]string{oidc.ScopeOpenID}, c.Scopes...)
		}
		client, err := makeClient(o.Client, c.AllowNetworks, u.Scheme)
		if err != nil {
			return nil, err
		}
		s.providers = append(s.providers, &provider{
			cfg: c, redirect: base + "/auth/callback", client: client, keys: o.Keys, now: o.Now, log: o.Log, pace: discoverPace,
		})
	}
	return s, nil
}

// Run reads the metadata of the providers, again and again, until ctx ends. At the start it takes the role from former administrators.
func (s *SignIn) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	wg.Go(func() { s.keepAdministrators(ctx) })
	for _, p := range s.providers {
		wg.Go(func() { p.run(ctx) })
	}
	wg.Wait()
	return nil
}

// Routes registers the four addresses under /auth/. They go inside Sessions.Middleware: without it nobody can sign in again
// (httpx.SignInAgain), because nobody knows as whom. The one for the provider's sign-out message has no cookie and no form token: the
// signature of the message is what authenticates it.
func (s *SignIn) Routes(handle func(pattern string, h http.Handler)) {
	handle("GET /auth/login", http.HandlerFunc(s.login))
	handle("GET /auth/callback", http.HandlerFunc(s.callback))
	handle("POST /auth/logout", shortForm(s.o.CrossSite(http.HandlerFunc(s.signOut))))
	handle("POST /auth/backchannel", shortForm(http.HandlerFunc(s.backChannel)))
}

// Choice is one provider on the sign-in page.
type Choice struct {
	Name  string
	URL   string // the address that starts the sign-in
	Ready bool   // false: the provider has not answered since the start
}

// Choices are the providers for the sign-in page. returnPath is where the person wants to go; anything but a path of our own
// becomes "/".
func (s *SignIn) Choices(returnPath string) []Choice {
	out := make([]Choice, len(s.providers))
	for i, p := range s.providers {
		q := url.Values{"issuer": {p.cfg.URL}, "return": {LocalPath(returnPath)}}
		out[i] = Choice{Name: p.cfg.Name, URL: "/auth/login?" + q.Encode(), Ready: p.ready.Load() != nil}
	}
	return out
}

// LocalPath returns s when it is a path of our own and "/" otherwise.
//
// Browsers read a backslash as a slash and skip tabs and line ends, and path cleaning can turn "/./\host" into "/\host". So
// the text is refused when it holds any of them, and the path is judged as it looks after cleaning, too.
func LocalPath(s string) string {
	if len(s) > maxReturn || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.Contains(s, `\`) || strings.ContainsFunc(s, unicode.IsControl) {
		return "/"
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || strings.ContainsAny(u.Path, "\\\r\n\t") {
		return "/"
	}
	clean := path.Clean(u.Path)
	if strings.HasPrefix(clean, "//") || clean == "/auth" || strings.HasPrefix(clean, "/auth/") { // signing in must not lead to signing in
		return "/"
	}
	return s
}

func (s *SignIn) provider(issuer string) *provider {
	if issuer == "" && len(s.providers) == 1 {
		return s.providers[0]
	}
	for _, p := range s.providers {
		if p.cfg.URL == issuer {
			return p
		}
	}
	return nil
}

func (s *SignIn) fail(w http.ResponseWriter, r *http.Request, status int, message string) {
	noStore(w)
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "5")
	}
	s.o.ErrorPage(w, r, status, message)
}

const (
	msgFailed      = "Sign-in failed. Please try again."
	msgDisabled    = "Your account is disabled. Ask an administrator."
	msgProvider    = "The sign-in provider does not answer at the moment. Please try again later."
	msgUnavailable = "Gatehouse is not available at the moment. Please try again later."
	msgTooMany     = "Too many sign-ins from your network. Please try again in a moment."
)

// within reports whether this address may do one more step of a sign-in now, and answers the request if not.
func (s *SignIn) within(w http.ResponseWriter, r *http.Request, step string) bool {
	n := s.o.Config.Limits.SignInsPerMinute
	if n <= 0 {
		return true
	}
	key := "auth:" + step + ":" + sourceKey(s.o.SourceIP(r))
	release, err := s.o.Limits.Admit(r.Context(), []ratelimit.Rate{{Key: key, PerMinute: n, Burst: n, Stranger: true}}, nil, nil)
	if err == nil {
		release()
		return true
	}
	if e := core.Public(err); e.Kind == core.Limited {
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
		s.fail(w, r, http.StatusTooManyRequests, msgTooMany)
		return false
	}
	s.o.Log.ErrorContext(r.Context(), "sign-in limit could not be checked", "error", err)
	s.fail(w, r, http.StatusServiceUnavailable, msgUnavailable)
	return false
}

// login sends the browser to the provider. Whoever is signed in already has to prove once more who they are, because otherwise a provider with
// single sign-on would send them straight back. With "again" (httpx.SignInAgain) it also has to be the same person, at the provider that they came
// from, and the proof is checked. If their session has ended in the meantime, it is an ordinary sign-in.
func (s *SignIn) login(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if !s.within(w, r, "login") {
		return
	}
	query := r.URL.Query()
	back := LocalPath(query.Get("return"))
	issuer, who, again := query.Get("issuer"), core.PrincipalFrom(r.Context()), uuid.UUID{}
	if who != nil && query.Has("again") {
		again = who.UserID
		issuer, _ = r.Context().Value(sessionIssuer{}).(string)
	}
	p := s.provider(issuer)
	if p == nil {
		if issuer == "" && len(s.providers) > 1 { // let the person choose
			http.Redirect(w, r, s.o.Sessions.o.SignInPage+"?return="+url.QueryEscape(back), http.StatusSeeOther)
			return
		}
		s.fail(w, r, http.StatusBadRequest, "This sign-in provider is not configured.")
		return
	}
	e := p.ready.Load()
	if e == nil {
		s.fail(w, r, http.StatusServiceUnavailable, msgProvider)
		return
	}
	// The cookie stays the same for all sign-ins that this browser has open, so that several tabs do not disturb each other. Its
	// value and the state together name the attempt: another browser's callback or a changed state finds nothing.
	browser, ok := cookieValue(r, signInCookie)
	if !ok {
		browser = rand.Text()
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	ctx, cancel := context.WithTimeout(r.Context(), signInWait)
	defer cancel()
	err := s.q.StartSignIn(ctx, db.StartSignInParams{
		IDHash: hashOf(browser, state), Issuer: p.cfg.URL, State: state, AgainFor: personOrNil(again), Nonce: nonce, Verifier: verifier, ReturnPath: back,
		ExpiresAt: s.o.Now().Add(signInTime),
	})
	if err != nil {
		s.o.Log.ErrorContext(ctx, "sign-in could not start", "error", err)
		s.fail(w, r, http.StatusServiceUnavailable, msgUnavailable)
		return
	}
	http.SetCookie(w, newCookie(signInCookie, browser, int(signInTime/time.Second)))
	options := append(proofOptions(who != nil), oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, e.oauth.AuthCodeURL(state, options...), http.StatusSeeOther)
}

// errProvider marks failures where trying again later helps.
var errProvider = errors.New("the provider did not answer")

// callback is where the provider sends the browser back to.
func (s *SignIn) callback(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if !s.within(w, r, "callback") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), signInWait)
	defer cancel()
	p, back, err := s.finish(ctx, r)
	if err == nil {
		var cookie string
		if cookie, err = s.start(ctx, r, p); err == nil {
			s.catchUp(ctx)
			http.SetCookie(w, newCookie(SessionCookie, cookie, 0))
			// A whole address: whatever the path is, it stays with us.
			http.Redirect(w, r, s.base+back, http.StatusSeeOther)
			return
		}
	}
	var public *core.Error
	switch {
	case errors.Is(err, errDisabled):
		s.o.Log.WarnContext(ctx, "sign-in refused", "error", err, "issuer", p.issuer)
		s.fail(w, r, http.StatusForbidden, msgDisabled)
	case errors.Is(err, errOtherPerson):
		s.o.Log.WarnContext(ctx, "signing in again refused", "error", err, "issuer", p.issuer)
		s.fail(w, r, http.StatusForbidden, msgOtherPerson)
	case errors.Is(err, errNotAsked):
		s.o.Log.WarnContext(ctx, "signing in again refused: the provider ignores prompt=login and max_age=0", "issuer", p.issuer, "signed_in_there", p.provenAt)
		s.fail(w, r, http.StatusForbidden, msgNotAsked)
	case errors.Is(err, errProvider):
		s.o.Log.ErrorContext(ctx, "sign-in failed", "error", short(err.Error()))
		s.fail(w, r, http.StatusServiceUnavailable, msgProvider)
	case errors.As(err, &public):
		s.o.Log.ErrorContext(ctx, "sign-in failed", "error", short(err.Error()))
		s.fail(w, r, http.StatusServiceUnavailable, msgUnavailable)
	default:
		s.o.Log.WarnContext(ctx, "sign-in refused", "error", short(err.Error()))
		s.fail(w, r, http.StatusBadRequest, msgFailed)
	}
}

// verified is a person whose ID token passed every check.
type verified struct {
	*person
	provider *provider
	idToken  string
	provenAt time.Time // when they proved who they are; zero: the provider does not say
	again    uuid.UUID // the person who had to prove it again, if somebody had to
	begun    time.Time // when this sign-in began
}

// finish checks the answer of the provider and gets the person from it.
func (s *SignIn) finish(ctx context.Context, r *http.Request) (*verified, string, error) {
	query := r.URL.Query()
	one := func(name string) string {
		if v := query[name]; len(v) == 1 { // a repeated parameter is not allowed, and it is not ours to choose one
			return v[0]
		}
		return ""
	}
	browser, ok := cookieValue(r, signInCookie)
	if !ok || one("state") == "" {
		return nil, "", errors.New("no sign-in cookie or no state")
	}
	try, err := s.q.TakeSignIn(ctx, hashOf(browser, one("state")))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", errors.New("unknown or used state")
	}
	if err != nil {
		return nil, "", unavailable(err)
	}
	if s.o.Now().After(try.ExpiresAt) {
		return nil, "", errors.New("the sign-in took too long")
	}
	p := s.provider(try.Issuer)
	if p == nil {
		return nil, "", errors.New("the provider is no longer configured")
	}
	e := p.ready.Load()
	if e == nil {
		return nil, "", errProvider
	}
	// RFC 9207: with several providers, this stops one from passing off its answer as another's.
	if len(query["iss"]) > 0 || e.metadata.IssParam {
		if iss := one("iss"); iss != p.cfg.URL {
			return nil, "", fmt.Errorf("the answer came from %q instead of %s", short(iss), p.cfg.URL)
		}
	}
	if len(query["error"]) > 0 {
		return nil, "", fmt.Errorf("the provider said %q", short(query.Get("error")))
	}
	if one("code") == "" {
		return nil, "", errors.New("no code")
	}
	v, err := p.exchange(ctx, e, one("code"), try)
	if err != nil {
		return nil, "", err
	}
	v.begun = try.ExpiresAt.Add(-signInTime)
	if try.AgainFor != nil {
		v.again = *try.AgainFor
	}
	return v, try.ReturnPath, nil
}

// exchange trades the code for an ID token and checks it.
func (p *provider) exchange(ctx context.Context, e *endpoints, code string, try db.TakeSignInRow) (*verified, error) {
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client), providerWait)
	defer cancel()
	tok, err := e.oauth.Exchange(ctx, code, oauth2.VerifierOption(try.Verifier))
	if err != nil {
		var answer *oauth2.RetrieveError
		if !errors.As(err, &answer) {
			return nil, fmt.Errorf("%w: %w", errProvider, err)
		}
		// Its own text holds the whole body, which does not belong into the log.
		status := 0
		if answer.Response != nil {
			status = answer.Response.StatusCode
		}
		err = fmt.Errorf("the provider refused the code: status %d, %q", status, short(answer.ErrorCode))
		if status >= 500 {
			err = fmt.Errorf("%w: %w", errProvider, err)
		}
		return nil, err
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("no ID token")
	}
	idt, err := e.idToken.Verify(ctx, raw) // signature, algorithm, issuer, audience, expiry
	if err != nil {
		return nil, fmt.Errorf("ID token: %w", err)
	}
	// The library leaves the rest to us.
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(try.Nonce)) != 1 {
		return nil, errors.New("ID token: wrong nonce")
	}
	if idt.AccessTokenHash != "" {
		if err := idt.VerifyAccessToken(tok.AccessToken); err != nil {
			return nil, fmt.Errorf("ID token: %w", err)
		}
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, fmt.Errorf("ID token: %w", err)
	}
	// azp names the client that the token was made for. It has to be there when there are several audiences.
	if azp, ok := claims["azp"]; (ok && azp != p.cfg.ClientID) || (!ok && len(idt.Audience) > 1) {
		return nil, errors.New("ID token: made for another client")
	}
	proven, ok := provenAt(claims["auth_time"], idt.IssuedAt, p.now())
	if !ok {
		if p.cfg.RequireAuthTime {
			return nil, errors.New("ID token: no usable auth_time, which auth.issuers[].require_auth_time demands")
		}
		p.noAuthTime.Do(func() {
			p.log.WarnContext(ctx, "the provider does not say when people proved who they are (auth_time), so auth.fresh_sign_in counts from the sign-in here", "issuer", p.cfg.URL)
		})
	}
	if claims, err = p.complete(ctx, e, tok, idt.Subject, claims); err != nil {
		return nil, err
	}
	who, err := readPerson(p.cfg.URL, idt.Subject, p.cfg.GroupsClaim, claims)
	if err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	return &verified{person: who, provider: p, idToken: raw, provenAt: proven}, nil
}

// start stores the user and a new session and returns the value for its cookie. Its error is errDisabled, errOtherPerson, errNotAsked or a
// *core.Error, and then the session that the browser had goes on.
func (s *SignIn) start(ctx context.Context, r *http.Request, v *verified) (string, error) {
	now, source := s.o.Now(), s.o.SourceIP(r)
	cookie, id := rand.Text(), uuid.NewV7() // always a new one, so that nobody can prepare a session for somebody else
	session := db.CreateSessionParams{
		IDHash: hashOf(cookie), ID: id, Issuer: v.issuer, Subject: v.subject, SignedInAt: now, Now: now,
		ExpiresAt: now.Add(s.o.Config.Auth.SessionMax), SourceIp: addrOrNil(source),
	}
	detail := map[string]string{"issuer": v.issuer, "auth_time": "missing"}
	if !v.provenAt.IsZero() {
		session.SignedInAt = v.provenAt
		detail["auth_time"] = v.provenAt.UTC().Format(time.RFC3339)
	}
	if v.again != (uuid.UUID{}) {
		detail["again"] = v.again.String()
	}
	if v.sid != "" {
		session.ProviderSid = &v.sid
	}
	if ua := printable(r.UserAgent(), 400); ua != "" {
		session.UserAgent = &ua
	}
	if len(v.idToken) <= maxIDTokenHint {
		sealed, err := s.o.Secrets.Seal(ctx, sealLabel(id), []byte(v.idToken))
		if err != nil {
			return "", unavailable(err)
		}
		session.SealedIDToken = sealed
	}
	old, hasOld := cookieValue(r, SessionCookie)
	about, _ := json.Marshal(detail, json.Deterministic(true)) // a map of texts can always be written
	event := audit.Event{Action: "session.start", Resource: "account", Decision: audit.Allow, Status: audit.OK, Token: id, Detail: about}
	var refused error
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		refuse := func(user uuid.UUID, reason string, err error) error {
			refused = err
			e := event
			e.Decision, e.Status, e.Reason, e.Token = audit.Deny, audit.Refused, reason, uuid.UUID{}
			return errors.Join(err, s.record(ctx, now, user, source, e))
		}
		q := db.New(tx)
		if v.again != (uuid.UUID{}) { // before anything is stored about somebody who was not asked for
			user, err := q.FindIdentity(ctx, db.FindIdentityParams{Issuer: v.issuer, Subject: v.subject})
			switch {
			case err != nil && !errors.Is(err, pgx.ErrNoRows):
				return err
			case user != v.again:
				return refuse(user, "another_person", errOtherPerson)
			case !v.provenAt.IsZero() && v.provenAt.Before(v.begun.Add(-sameMoment)):
				return refuse(user, "no_new_proof", errNotAsked)
			}
		}
		user, events, err := s.admit(ctx, tx, v.person, v.provider.cfg.Name)
		if errors.Is(err, errDisabled) {
			return refuse(user, "user_disabled", err)
		}
		if err != nil {
			return err
		}
		if hasOld {
			if _, err := q.TakeSession(ctx, hashOf(old)); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		session.UserID = user
		if err := q.CreateSession(ctx, session); err != nil {
			return err
		}
		if err := q.NoteSignIn(ctx, db.NoteSignInParams{UserID: user, At: now}); err != nil {
			return err
		}
		// Last, so that hardly anything can fail after it. It only puts the events into a queue in memory. When that is full,
		// nobody signs in without a trace.
		return s.record(ctx, now, user, source, append(events, event)...)
	})
	if err != nil {
		if refused != nil {
			return "", refused
		}
		return "", unavailable(err)
	}
	s.o.Log.InfoContext(ctx, "signed in", "user", session.UserID, "session", id, "issuer", v.issuer)
	return cookie, nil
}

func (s *SignIn) catchUp(ctx context.Context) {
	if s.o.CatchUp == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.o.CatchUp(ctx); err != nil { // the person is signed in all the same
		s.o.Log.WarnContext(ctx, "the policy of this replica does not have a sign-in yet", "error", err)
	}
}

func sealLabel(session uuid.UUID) string { return "iam.sessions/" + session.String() }

func (s *SignIn) record(ctx context.Context, at time.Time, user uuid.UUID, source netip.Addr, events ...audit.Event) error {
	for _, e := range events {
		e.OccurredAt, e.RequestID, e.User, e.SourceIP = at, s.o.RequestID(ctx), user, source
		if err := s.o.Audit.Log(ctx, e); err != nil {
			return unavailable(err)
		}
	}
	return nil
}

// inTx runs f in a transaction, and once or twice more when it met another transaction: a group that was deleted a moment ago,
// or a deadlock with an administrator's change.
func (s *SignIn) inTx(ctx context.Context, f func(pgx.Tx) error) error {
	for try := 1; ; try++ {
		err := store.Tx(ctx, s.o.Pool, f)
		var pg *pgconn.PgError
		if try < 3 && errors.As(err, &pg) && slices.Contains([]string{"40001", "40P01", "23503", "23505"}, pg.Code) {
			continue
		}
		return err
	}
}
