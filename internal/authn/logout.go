package authn

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
)

const (
	logoutFresh    = 5 * time.Minute // how old a logout token may be, and how far a clock may be ahead
	maxLogoutToken = 16 << 10
	signedOutPath  = "/"
)

// SignOutTarget is where sign-out leads for the person behind this request, or nil when it stays with us. Browsers apply form-action
// to the redirect after a form, so every page with the sign-out button has to allow it there. ctx comes from Sessions.Middleware.
func (s *SignIn) SignOutTarget(ctx context.Context) *url.URL {
	issuer, _ := ctx.Value(sessionIssuer{}).(string)
	p := s.provider(issuer)
	if issuer == "" || p == nil {
		return nil
	}
	e := p.ready.Load()
	if e == nil || e.endSession == nil {
		return nil
	}
	u := *e.endSession
	return &u
}

// signOut ends our session first and then sends the browser to the provider to end that one, where the provider can do it.
func (s *SignIn) signOut(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	target := s.base + signedOutPath
	p, err := s.o.Sessions.Authenticate(r)
	if err != nil && !core.Is(err, core.Unauthenticated) {
		s.o.Log.ErrorContext(r.Context(), "sign-out failed", "error", err)
		s.fail(w, r, http.StatusServiceUnavailable, msgUnavailable)
		return
	}
	if p != nil {
		ctx, cancel := context.WithTimeout(r.Context(), signInWait)
		defer cancel()
		if target, err = s.end(ctx, r, p); err != nil {
			s.o.Log.ErrorContext(ctx, "sign-out failed", "error", err)
			s.fail(w, r, http.StatusServiceUnavailable, msgUnavailable)
			return
		}
	}
	http.SetCookie(w, newCookie(SessionCookie, "", -1))
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// end deletes the session and returns where the browser goes next.
func (s *SignIn) end(ctx context.Context, r *http.Request, p *core.Principal) (string, error) {
	home := s.base + signedOutPath
	id, _ := cookieValue(r, SessionCookie)
	row, err := s.q.TakeSession(ctx, hashOf(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return home, nil
	}
	if err != nil {
		return "", err
	}
	event := audit.Event{OccurredAt: s.o.Now(), RequestID: s.o.RequestID(ctx), Action: "session.end", Resource: "account", Decision: audit.Allow, Status: audit.OK}
	if err := s.o.Audit.Log(ctx, event.By(p)); err != nil {
		// The session is over, which is what the person asked for. Refusing now would help nobody.
		s.o.Log.ErrorContext(ctx, "sign-out not recorded", "session", row.ID, "error", err)
	}
	s.o.Log.InfoContext(ctx, "signed out", "user", row.UserID, "session", row.ID)
	provider := s.provider(row.Issuer)
	if provider == nil {
		return home, nil
	}
	e := provider.ready.Load()
	if e == nil || e.endSession == nil {
		return home, nil
	}
	to := *e.endSession
	q := to.Query()
	q.Set("client_id", provider.cfg.ClientID)
	q.Set("post_logout_redirect_uri", home)
	if len(row.SealedIDToken) > 0 {
		hint, err := s.o.Secrets.Open(ctx, sealLabel(row.ID), row.SealedIDToken)
		if err == nil {
			q.Set("id_token_hint", string(hint))
		} else { // the provider then asks the person, which is still a sign-out
			s.o.Log.ErrorContext(ctx, "stored ID token cannot be opened", "session", row.ID, "error", err)
		}
	}
	to.RawQuery = q.Encode()
	return to.String(), nil
}

// backChannel is called by a provider that ended somebody's session (OpenID Connect Back-Channel Logout 1.0).
func (s *SignIn) backChannel(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	ctx, cancel := context.WithTimeout(r.Context(), signInWait)
	defer cancel()
	t, err := s.logoutToken(ctx, r.PostFormValue("logout_token"))
	if err != nil {
		s.o.Log.WarnContext(ctx, "provider's sign-out refused", "error", short(err.Error()))
	} else if err = s.endFor(ctx, r, t); err != nil {
		s.o.Log.ErrorContext(ctx, "provider's sign-out failed", "error", err)
	}
	if err != nil { // the specification has one status for a bad token and for a sign-out that did not work
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// logoutToken checks a logout token completely. Everybody can send one, so nothing here may cost the provider a request for
// each token (see KeySource).
func (s *SignIn) logoutToken(ctx context.Context, raw string) (*oidc.LogoutToken, error) {
	if raw == "" || len(raw) > maxLogoutToken {
		return nil, errors.New("no token, or too long")
	}
	jws, err := jose.ParseSignedCompact(raw, joseAlgorithms(signingAlgorithms))
	if err != nil {
		return nil, err
	}
	// The issuer that the token names only selects whose rules it is checked against.
	var claimed struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claimed); err != nil {
		return nil, errors.New("the claims cannot be read")
	}
	if claimed.Issuer == "" {
		return nil, errors.New("no issuer")
	}
	p := s.provider(claimed.Issuer)
	if p == nil {
		return nil, errors.New("unknown issuer")
	}
	e := p.ready.Load()
	if e == nil {
		return nil, errProvider
	}
	t, err := e.logout.VerifyLogout(ctx, raw)
	if err != nil {
		return nil, err
	}
	if age := s.o.Now().Sub(t.IssuedAt); age.Abs() > logoutFresh {
		return nil, fmt.Errorf("not fresh: issued %s ago", age.Round(time.Second))
	}
	if len(t.TokenID) > 1024 || !storable(t.TokenID+t.Subject+t.SessionID) {
		return nil, errors.New("a claim cannot be used")
	}
	return t, nil
}

// endFor ends what the token says. A token that was used before is answered with success and does nothing, so that a provider
// that repeats itself is content, and nobody can sign a person out again with a copy.
func (s *SignIn) endFor(ctx context.Context, r *http.Request, t *oidc.LogoutToken) error {
	now, source := s.o.Now(), s.o.SourceIP(r)
	ended := 0
	err := store.Tx(ctx, s.o.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		// After this time the token is no longer fresh, so its id can be forgotten, whatever expiry it names.
		n, err := q.UseLogoutToken(ctx, db.UseLogoutTokenParams{Issuer: t.Issuer, Jti: t.TokenID, ExpiresAt: t.IssuedAt.Add(2 * logoutFresh)})
		if err != nil || n == 0 {
			return err
		}
		rows, err := q.EndProviderSessions(ctx, db.EndProviderSessionsParams{Issuer: t.Issuer, Sid: textOrNil(t.SessionID), Subject: textOrNil(t.Subject)})
		if err != nil {
			return err
		}
		ended = len(rows)
		detail, _ := json.Marshal(map[string]string{"by": "provider", "issuer": t.Issuer}, json.Deterministic(true))
		for _, row := range rows {
			e := audit.Event{Action: "session.end", Resource: "account", Decision: audit.Allow, Status: audit.OK, Token: row.ID, Detail: detail}
			if err := s.record(ctx, now, row.UserID, source, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.o.Log.InfoContext(ctx, "provider signed somebody out", "issuer", t.Issuer, "sessions", ended)
	}
	return err
}

func textOrNil(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &s
}
