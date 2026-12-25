package authn

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
)

// SessionCookie holds the random name of a browser session. The prefix makes browsers insist on Secure, on Path=/ and on no
// Domain, so another host of the same domain cannot plant one.
const SessionCookie = "__Host-gatehouse"

const (
	touchEvery   = time.Minute // how often seen_at is written, at most
	lookupWait   = 5 * time.Second
	cleanUpEvery = 5 * time.Minute
)

// ErrorPage shows an error to a person. The user interface provides one; without it the text is sent as it is.
type ErrorPage func(w http.ResponseWriter, r *http.Request, status int, message string)

func plainPage(w http.ResponseWriter, _ *http.Request, status int, message string) {
	http.Error(w, message, status)
}

// SessionOptions is what Sessions needs. Everything after Pool may be left out.
type SessionOptions struct {
	Auth config.Auth
	Pool *pgxpool.Pool
	// SourceIP is the caller's address, by default the one that httpx.Front found.
	SourceIP func(*http.Request) netip.Addr
	// SignInPage is the page of the user interface that lists the providers, by default "/". Require sends people there.
	SignInPage string
	ErrorPage  ErrorPage
	Now        func() time.Time
	Log        *slog.Logger
}

// Sessions finds the person behind a browser. Every request asks the database, so a session that ended is over at once.
type Sessions struct {
	o       SessionOptions
	q       *db.Queries
	lookups *lookups
}

func NewSessions(o SessionOptions) (*Sessions, error) {
	if o.Pool == nil {
		return nil, errorf("sessions need a database")
	}
	if o.Auth.SessionIdle <= 0 || o.Auth.SessionMax <= 0 {
		return nil, errorf("auth.session_idle and auth.session_max must be positive")
	}
	if o.SourceIP == nil {
		o.SourceIP = clientAddr
	}
	if o.SignInPage == "" {
		o.SignInPage = "/"
	}
	if o.ErrorPage == nil {
		o.ErrorPage = plainPage
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Sessions{o: o, q: db.New(o.Pool), lookups: newLookups(o.Pool.Config().MaxConns)}, nil
}

// Session describes one browser session to the person it belongs to.
type Session struct {
	ID        uuid.UUID
	Issuer    string
	CreatedAt time.Time
	SeenAt    time.Time // up to a minute old
	ExpiresAt time.Time
	SourceIP  netip.Addr
	UserAgent string
}

func hashOf(parts ...string) []byte {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return h[:]
}

// cookieValue returns a cookie that could be one of ours. The database is not asked about anything else.
func cookieValue(r *http.Request, name string) (string, bool) {
	c, err := r.Cookie(name)
	if err != nil || len(c.Value) < 20 || len(c.Value) > 64 {
		return "", false
	}
	return c.Value, true
}

func newCookie(name, value string, maxAge int) *http.Cookie {
	// Lax, because people arrive from the provider and from links in other programs. Everything that changes something is
	// protected on its own.
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// SessionToken returns the value of the session cookie, or "" when Authenticate would not even look for the session. It is what
// httpx.FormToken and httpx.CrossSite bind the token of a form to.
func SessionToken(r *http.Request) string {
	v, _ := cookieValue(r, SessionCookie)
	return v
}

// Authenticate returns the person behind a request. Its error is a *core.Error: Unauthenticated without a live session of an
// active person, Unavailable when the database cannot be asked.
func (s *Sessions) Authenticate(r *http.Request) (*core.Principal, error) {
	p, _, err := s.find(r)
	return p, err
}

// find also returns the provider that the person signed in with.
func (s *Sessions) find(r *http.Request) (*core.Principal, string, error) {
	none := core.Errorf(core.Unauthenticated, "sign in first")
	id := SessionToken(r)
	if id == "" {
		return nil, "", none
	}
	ctx, cancel := context.WithTimeout(r.Context(), lookupWait)
	defer cancel()
	source := s.o.SourceIP(r)
	leave, err := s.lookups.enter(ctx, sourceKey(source))
	if err != nil {
		return nil, "", unavailable(err)
	}
	defer leave()
	now, hash := s.o.Now(), hashOf(id)
	row, err := s.q.FindSession(ctx, db.FindSessionParams{IDHash: hash, Now: now, IdleSince: now.Add(-s.o.Auth.SessionIdle)})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", none
	}
	if err != nil {
		return nil, "", unavailable(err)
	}
	if now.Sub(row.SeenAt) >= min(touchEvery, s.o.Auth.SessionIdle/2) {
		// The person is let in all the same: at worst the session ends a little early.
		if err := s.q.TouchSession(ctx, db.TouchSessionParams{Now: now, IDHash: hash}); err != nil {
			s.o.Log.WarnContext(ctx, "session not marked as used", "session", row.ID, "error", err)
		}
	}
	return &core.Principal{
		UserID: row.UserID, UserName: row.DisplayName, Credential: core.Session, CredentialID: row.ID,
		ExpiresAt: row.ExpiresAt, SourceIP: plainAddr(source),
	}, row.Issuer, nil
}

func unavailable(cause error) *core.Error {
	e := core.Errorf(core.Unavailable, "Gatehouse cannot check who you are at the moment, try again").Because(cause)
	e.RetryAfter = 5 * time.Second
	return e
}

type sessionIssuer struct{}

// Middleware puts the person into the context when there is a session. Without one the request goes on without a principal,
// so that the handler decides what an anonymous visitor may see.
func (s *Sessions) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, issuer, err := s.find(r)
		switch {
		case err == nil:
			r = r.WithContext(context.WithValue(core.WithPrincipal(r.Context(), p), sessionIssuer{}, issuer))
		case !core.Is(err, core.Unauthenticated):
			switch {
			case r.Context().Err() != nil: // the browser went away, which is no failure of ours
			case errors.Is(err, errBusy):
				if n := s.lookups.refused(s.o.Now()); n > 0 {
					s.o.Log.WarnContext(r.Context(), "session look-ups refused, too many at once", "refused", n, "source", sourceKey(s.o.SourceIP(r)))
				}
			default:
				s.o.Log.ErrorContext(r.Context(), "session look-up failed", "error", err)
			}
			noStore(w)
			w.Header().Set("Retry-After", "5")
			s.o.ErrorPage(w, r, http.StatusServiceUnavailable, core.Public(err).Message)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Require lets only signed-in people through. It goes inside Middleware. Somebody who opened a page is sent to the sign-in
// page and comes back afterwards.
func (s *Sessions) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if core.PrincipalFrom(r.Context()) != nil {
			next.ServeHTTP(w, r)
			return
		}
		noStore(w)
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") && r.URL.Path != s.o.SignInPage {
			to := s.o.SignInPage + "?return=" + url.QueryEscape(LocalPath(r.URL.RequestURI()))
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
		s.o.ErrorPage(w, r, http.StatusUnauthorized, "Your session has ended. Sign in again.")
	})
}

// List returns the live sessions of a person, the latest used first. Checking that the caller may see them is up to the caller
// of this and of the methods below, and so is the audit event.
func (s *Sessions) List(ctx context.Context, user uuid.UUID) ([]Session, error) {
	now := s.o.Now()
	rows, err := s.q.ListSessions(ctx, db.ListSessionsParams{UserID: user, Now: now, IdleSince: now.Add(-s.o.Auth.SessionIdle)})
	if err != nil {
		return nil, errorf("list sessions: %w", err)
	}
	out := make([]Session, len(rows))
	for i, r := range rows {
		out[i] = Session{ID: r.ID, Issuer: r.Issuer, CreatedAt: r.CreatedAt, SeenAt: r.SeenAt, ExpiresAt: r.ExpiresAt}
		if r.SourceIp != nil {
			out[i].SourceIP = *r.SourceIp
		}
		if r.UserAgent != nil {
			out[i].UserAgent = *r.UserAgent
		}
	}
	return out, nil
}

// End ends one session of this person. A session of somebody else is answered like one that does not exist.
func (s *Sessions) End(ctx context.Context, user, session uuid.UUID) error {
	n, err := s.q.EndSession(ctx, db.EndSessionParams{UserID: user, ID: session})
	if err != nil {
		return errorf("end session: %w", err)
	}
	if n == 0 {
		return core.Missing("session")
	}
	return nil
}

// EndAll ends every session of a person except one (zero: none is spared). It takes the transaction or pool to use, so that
// disabling a person and ending their sessions can be one step.
func EndAll(ctx context.Context, tx db.DBTX, user, except uuid.UUID) (int64, error) {
	n, err := db.New(tx).EndSessions(ctx, db.EndSessionsParams{UserID: user, Except: except})
	if err != nil {
		return 0, errorf("end sessions: %w", err)
	}
	return n, nil
}

// Run deletes what has expired until ctx ends. One replica at a time does it.
func (s *Sessions) Run(ctx context.Context) error {
	repeat(ctx, s.o.Log, "session clean-up", pace{time.Second, time.Minute, cleanUpEvery}, s.cleanUp)
	return nil
}

func (s *Sessions) cleanUp(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	now := s.o.Now()
	return store.Tx(ctx, s.o.Pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if mine, err := q.TryCleanUp(ctx); err != nil || !mine {
			return err
		}
		if _, err := q.CleanSessions(ctx, db.CleanSessionsParams{Now: now, IdleSince: now.Add(-s.o.Auth.SessionIdle)}); err != nil {
			return err
		}
		if _, err := q.CleanSignIns(ctx, now); err != nil {
			return err
		}
		_, err := q.CleanLogoutTokens(ctx, now)
		return err
	})
}
