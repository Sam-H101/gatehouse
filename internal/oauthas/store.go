package oauthas

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"
	"uuid"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/pkce"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/oauthas/db"
	"example.com/gatehouse/internal/oauthas/grants"
	database "example.com/gatehouse/internal/store"
)

// store keeps what the library asks for. It keeps the part of a code or token after its dot, by which it is found; the part before the dot,
// which nobody can make up, is never stored.
type store struct{ s *Server }

func newStore(s *Server) *store { return &store{s} }

var (
	_ oauth2.Storage                         = (*store)(nil)
	_ oauth2.ClientIDMetadataDocumentStorage = (*store)(nil)
	_ hoauth2.CoreStorage                    = (*store)(nil)
	_ hoauth2.TokenRevocationStorage         = (*store)(nil)
	_ pkce.Storage                           = (*store)(nil)
	_ storage.Transactional                  = (*store)(nil)
)

// ---- Transactions of the library ----

// The transactions of the library take milliseconds. These limits are for the time when the database or the way to it stands still. They leave a
// request enough of its tokenWait, and the database gives a transaction up before we stop asking what became of it.
const (
	txLife     = 8 * time.Second
	commitWait = 4 * time.Second
	askingWait = 5 * time.Second
)

type txKey struct{}

// q returns the transaction that the library began, if the call belongs to one. For the revocation after a replay the library uses the
// context from before it, so that the revocation stays when the transaction is rolled back.
func (s *store) q(ctx context.Context) *db.Queries { return db.New(s.conn(ctx)) }

func (s *store) conn(ctx context.Context) db.DBTX {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return marking{tx}
	}
	return marking{s.s.o.Pool}
}

var begin = fmt.Sprintf("begin; set local transaction_timeout = %d", txLife.Milliseconds())

func (s *store) BeginTX(ctx context.Context) (context.Context, error) {
	// READ COMMITTED is enough: everything that works once is one conditional UPDATE.
	tx, err := s.s.o.Pool.BeginTx(ctx, pgx.TxOptions{BeginQuery: begin})
	if err != nil {
		return ctx, fmt.Errorf("begin: %w", mark(err))
	}
	return context.WithValue(ctx, txKey{}, tx), nil
}

// Commit finds out what became of the transaction when the answer of the database is lost. A refresh token is used up by then or it is not, and the
// client has to hear which: when it tries again with a used one, that counts as theft and ends the grant.
func (s *store) Commit(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{}).(pgx.Tx)
	if !ok {
		return errors.New("commit without a transaction")
	}
	return mark(database.Commit(ctx, s.s.o.Pool, tx, commitWait, askingWait))
}

func (s *store) Rollback(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{}).(pgx.Tx)
	if !ok {
		return errors.New("rollback without a transaction")
	}
	// The time of the request may be over. The locks must go all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := tx.Rollback(ctx); !errors.Is(err, pgx.ErrTxClosed) { // which it is after a commit that failed
		return mark(err)
	}
	return nil
}

// ---- Sessions and requests ----

// session is what the library keeps with a code and hands on to each token of the grant.
type session struct {
	hoauth2.JWTSession
	User  uuid.UUID `json:"user"`  // zero: an agent on its own
	Agent uuid.UUID `json:"agent"` // whom the person has allowed. Another agent behind the same client needs another consent
	Stays bool      `json:"stays"` // refresh tokens
}

func newSession(user, agent uuid.UUID) *session {
	return &session{User: user, Agent: agent, JWTSession: hoauth2.JWTSession{
		JWTClaims: &jwt.JWTClaims{Extra: map[string]any{}}, JWTHeader: &jwt.Headers{}, ExpiresAt: map[oauth2.TokenType]time.Time{},
	}}
}

// about sets the subject and the grant that a token names. authn reads both.
func (s *session) about(subject, grant string) {
	s.Subject, s.JWTClaims.Subject = subject, subject
	s.JWTClaims.Extra = map[string]any{"gid": grant}
}

// Clone keeps our own fields, which the one that is embedded would lose.
func (s *session) Clone() oauth2.Session {
	if s == nil {
		return nil
	}
	c := *s
	if j, ok := s.JWTSession.Clone().(*hoauth2.JWTSession); ok {
		c.JWTSession = *j
	}
	return &c
}

func sessionOf(r oauth2.Requester) (*session, error) {
	s, ok := r.GetSession().(*session)
	if !ok || s == nil || s.JWTClaims == nil {
		return nil, fmt.Errorf("a request with a session of the type %T", r.GetSession())
	}
	return s, nil
}

// saved is what stays of a request. The library compares the id of the client and reads its grant types from here; everything else about
// a client comes from the one that is asking.
type saved struct {
	ID          string
	Client      string
	GrantTypes  []string
	RequestedAt time.Time
	Scopes      []string
	Granted     []string
	Resource    []string
	Allowed     []string
	Audience    []string
	Form        url.Values
	Session     json.RawMessage
}

func save(r oauth2.Requester) (raw []byte, sess *session, err error) {
	if sess, err = sessionOf(r); err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(sess)
	if err != nil {
		return nil, nil, fmt.Errorf("write a session: %w", err)
	}
	types := slices.Clone([]string(r.GetClient().GetGrantTypes()))
	if !sess.Stays {
		// The library gives a refresh token with a code when the grant types that stand here have it.
		types = slices.DeleteFunc(types, func(t string) bool { return t == grantRefresh })
	}
	raw, err = json.Marshal(saved{
		r.GetID(), r.GetClient().GetID(), types, r.GetRequestedAt(), r.GetRequestedScopes(), r.GetGrantedScopes(), r.GetRequestedResource(),
		r.GetGrantedResource(), r.GetGrantedAudience(), r.GetRequestForm(), b,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("write a request: %w", err)
	}
	return raw, sess, nil
}

func load(raw []byte, into oauth2.Session) (oauth2.Requester, error) {
	var m saved
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("read a request: %w", err)
	}
	r := oauth2.NewRequest()
	r.ID, r.RequestedAt, r.Form = m.ID, m.RequestedAt, m.Form
	r.Client = &oauth2.DefaultClient{ID: m.Client, GrantTypes: m.GrantTypes}
	r.RequestedScope, r.GrantedScope = m.Scopes, m.Granted
	r.RequestedResource, r.GrantedResource, r.GrantedAudience = m.Resource, m.Allowed, m.Audience
	if into != nil {
		if err := json.Unmarshal(m.Session, into); err != nil {
			return nil, fmt.Errorf("read a session: %w", err)
		}
		r.Session = into
	}
	return r, nil
}

// signature refuses what cannot be a part of one of our tokens, before it gets into a query.
func signature(s string) error {
	if s == "" || len(s) > 1024 || !storable(s) {
		return oauth2.ErrNotFound
	}
	return nil
}

// found loads a request. A dead one comes with its request, because the library needs its id to revoke the grant.
func found(raw []byte, dead bool, err error, into oauth2.Session, inactive error) (oauth2.Requester, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read a token: %w", err)
	}
	r, err := load(raw, into)
	if err == nil && dead {
		err = inactive
	}
	return r, err
}

func (s *store) now() time.Time { return s.s.o.Now() }

// ---- Authorization codes ----

func (s *store) CreateAuthorizeCodeSession(ctx context.Context, sig string, r oauth2.Requester) error {
	raw, sess, err := save(r)
	if err != nil {
		return err
	}
	if sess.User == (uuid.UUID{}) {
		return errors.New("a code without a person")
	}
	if err := s.q(ctx).CreateCode(ctx, db.CreateCodeParams{
		GrantID: r.GetID(), ClientID: r.GetClient().GetID(), UserID: sess.User, Scopes: r.GetGrantedScopes(), Now: s.now(),
		Signature: sig, Request: raw, ExpiresAt: sess.GetExpiresAt(oauth2.AuthorizeCode),
	}); err != nil {
		return fmt.Errorf("store a code: %w", err)
	}
	return nil
}

func (s *store) GetAuthorizeCodeSession(ctx context.Context, sig string, into oauth2.Session) (oauth2.Requester, error) {
	if err := signature(sig); err != nil {
		return nil, err
	}
	row, err := s.q(ctx).Code(ctx, sig)
	return found(row.Request, row.Dead, err, into, oauth2.ErrInvalidatedAuthorizeCode)
}

func (s *store) InvalidateAuthorizeCodeSession(ctx context.Context, sig string) error {
	n, err := s.q(ctx).UseCode(ctx, db.UseCodeParams{Now: s.now(), Signature: sig})
	return once(n, err, oauth2.ErrInvalidatedAuthorizeCode)
}

// once turns the number of rows that a conditional UPDATE has changed into an answer.
func once(n int64, err, used error) error {
	if err != nil {
		return fmt.Errorf("use a token: %w", err)
	}
	if n != 1 {
		return used
	}
	return nil
}

// ---- PKCE ----

func (s *store) CreatePKCERequestSession(ctx context.Context, sig string, r oauth2.Requester) error {
	raw, _, err := save(r)
	if err != nil {
		return err
	}
	n, err := s.q(ctx).SetChallenge(ctx, db.SetChallengeParams{Pkce: raw, Signature: sig})
	return once(n, err, oauth2.ErrNotFound)
}

func (s *store) GetPKCERequestSession(ctx context.Context, sig string, into oauth2.Session) (oauth2.Requester, error) {
	if err := signature(sig); err != nil {
		return nil, err
	}
	raw, err := s.q(ctx).Challenge(ctx, sig)
	return found(raw, false, err, into, nil)
}

// DeletePKCERequestSession does nothing: the challenge goes with the row of its code. If it went earlier, the loser of a race for one code
// would find none and stop there, without revoking what the winner got.
func (*store) DeletePKCERequestSession(context.Context, string) error { return nil }

func (s *store) SetPKCEChallengeUsed(ctx context.Context, client, challenge string, until time.Time) error {
	return s.useOnce(ctx, "challenge", client, challenge, until, oauth2.ErrPKCEChallengeReused)
}

func (s *store) useOnce(ctx context.Context, kind, client, what string, until time.Time, used error) error {
	h := sha256.Sum256([]byte(what))
	n, err := s.q(ctx).UseOnce(ctx, db.UseOnceParams{Kind: kind, ClientID: client, ValueHash: h[:], ExpiresAt: until, Now: s.now()})
	return once(n, err, used)
}

// ---- Assertions of clients ----

func (s *store) ClientAssertionJWTValid(ctx context.Context, client, jti string) error {
	h := sha256.Sum256([]byte(jti))
	used, err := s.q(ctx).Used(ctx, db.UsedParams{Kind: "jti", ClientID: client, ValueHash: h[:], Now: s.now()})
	if err != nil {
		return fmt.Errorf("look up an assertion: %w", err)
	}
	if used {
		return oauth2.ErrJTIKnown
	}
	return nil
}

func (s *store) SetClientAssertionJWT(ctx context.Context, client, jti string, until time.Time) error {
	return s.useOnce(ctx, "jti", client, jti, until, oauth2.ErrJTIKnown)
}

// ---- Access tokens ----

// errReplaced: an administrator has changed the client since it proved who it is.
var errReplaced = errors.New("the client is another one now")

// CreateAccessTokenSession stores what the revocation endpoint needs to find the grant. The MCP endpoint does not read it. It is also where
// a grant counts as used, and where a revocation that came a moment earlier wins.
func (s *store) CreateAccessTokenSession(ctx context.Context, sig string, r oauth2.Requester) error {
	raw, sess, err := save(r)
	if err != nil {
		return err
	}
	q := s.q(ctx)
	var n int64
	if sess.User == (uuid.UUID{}) {
		p := db.CreateAgentGrantParams{ID: r.GetID(), ClientID: r.GetClient().GetID(), AgentID: sess.Agent, Scopes: r.GetGrantedScopes(), Now: s.now()}
		if c, ok := r.GetClient().(known); ok { // the credential of any other is in its document
			p.SecretHash, p.JwksUri = c.row.SecretHash, c.row.JwksUri
			if c.row.Jwks != nil {
				p.Jwks = new(string(c.row.Jwks))
			}
		}
		n, err = q.CreateAgentGrant(ctx, p)
		err = once(n, err, errReplaced)
	} else {
		n, err = q.UseGrant(ctx, db.UseGrantParams{Now: s.now(), ID: r.GetID()})
		err = once(n, err, oauth2.ErrInactiveToken)
	}
	if err != nil {
		return err
	}
	if err := q.CreateAccessToken(ctx, db.CreateAccessTokenParams{
		Signature: sig, GrantID: r.GetID(), Request: raw, ExpiresAt: sess.GetExpiresAt(oauth2.AccessToken),
	}); err != nil {
		return fmt.Errorf("store an access token: %w", err)
	}
	return nil
}

func (s *store) GetAccessTokenSession(ctx context.Context, sig string, into oauth2.Session) (oauth2.Requester, error) {
	if err := signature(sig); err != nil {
		return nil, err
	}
	raw, err := s.q(ctx).AccessToken(ctx, sig)
	return found(raw, false, err, into, nil)
}

func (s *store) DeleteAccessTokenSession(ctx context.Context, sig string) error {
	return s.q(ctx).DeleteAccessToken(ctx, sig)
}

// ---- Refresh tokens ----

func (s *store) CreateRefreshTokenSession(ctx context.Context, sig, _ string, r oauth2.Requester) error {
	raw, sess, err := save(r)
	if err != nil {
		return err
	}
	until := sess.GetExpiresAt(oauth2.RefreshToken)
	if until.IsZero() {
		return errors.New("a refresh token without an end")
	}
	if err := s.q(ctx).CreateRefreshToken(ctx, db.CreateRefreshTokenParams{Signature: sig, GrantID: r.GetID(), Request: raw, ExpiresAt: until}); err != nil {
		return fmt.Errorf("store a refresh token: %w", err)
	}
	return nil
}

func (s *store) GetRefreshTokenSession(ctx context.Context, sig string, into oauth2.Session) (oauth2.Requester, error) {
	if err := signature(sig); err != nil {
		return nil, err
	}
	row, err := s.q(ctx).RefreshToken(ctx, sig)
	return found(row.Request, row.Dead, err, into, oauth2.ErrInactiveToken)
}

func (s *store) DeleteRefreshTokenSession(ctx context.Context, sig string) error {
	return s.q(ctx).DeleteRefreshToken(ctx, sig)
}

func (s *store) UpdateRefreshTokenSession(ctx context.Context, sig string, r oauth2.Requester) error {
	raw, _, err := save(r)
	if err != nil {
		return err
	}
	n, err := s.q(ctx).UpdateRefreshToken(ctx, db.UpdateRefreshTokenParams{Request: raw, Signature: sig})
	return once(n, err, oauth2.ErrNotFound)
}

// RotateRefreshToken uses up a refresh token. The access token that came with it lives on until it expires, a few minutes later.
func (s *store) RotateRefreshToken(ctx context.Context, _, sig string) error {
	n, err := s.q(ctx).RotateRefreshToken(ctx, db.RotateRefreshTokenParams{Now: s.now(), Signature: sig})
	return once(n, err, oauth2.ErrInactiveToken)
}

// ---- Revocation ----

type causeKey struct{}

type cause struct{ event, reason string }

// because says why a grant that is revoked under this context is revoked. The library revokes by itself, and does not say why.
func because(ctx context.Context, event, reason string) context.Context {
	return context.WithValue(ctx, causeKey{}, cause{event, reason})
}

// RevokeRefreshToken ends the whole grant: its access tokens as well, because the replicas hear of the grant.
func (s *store) RevokeRefreshToken(ctx context.Context, grant string) error {
	return s.revoke(ctx, grants.Which{Grant: grant})
}

func (s *store) RevokeAccessToken(ctx context.Context, grant string) error {
	return s.revoke(ctx, grants.Which{Grant: grant})
}

// revoke reports a failure loudly, because the library keeps it to itself: it answers "invalid_grant" either way.
func (s *store) revoke(ctx context.Context, w grants.Which) error {
	why, ok := ctx.Value(causeKey{}).(cause)
	if !ok {
		why = cause{eventRevoke, "revoked by the authorization server"}
	}
	var n int64
	end := func(tx pgx.Tx) (err error) {
		n, err = grants.Revoke(ctx, tx, w, why.reason)
		return err
	}
	var err error
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		err = end(tx)
	} else {
		err = database.Tx(ctx, s.s.o.Pool, end)
	}
	if err = mark(err); err != nil {
		s.s.figures.unrevoked.Inc()
		s.s.o.Log.ErrorContext(ctx, "a grant could not be revoked", "grant", w.Grant, "client_id", w.ClientID, "reason", why.reason, "error", err)
		return err
	}
	if n == 0 {
		return nil
	}
	e := s.s.event(ctx, why.event)
	e.Reason, e.Status = why.reason, audit.OK
	about := detail{Client: w.ClientID, Grant: w.Grant, Revoked: n}
	if w.Grant != "" {
		if owner, err := s.q(ctx).GrantOwner(ctx, w.Grant); err == nil { // else the event lacks a name, which is no reason to fail
			about.Client, about.Name, e.User = owner.ClientID, owner.ClientName, value(owner.UserID)
		}
	}
	if why.event == eventReuse {
		s.s.figures.reused.Inc()
		s.s.o.Log.WarnContext(ctx, "a code or refresh token was used twice, the grant is revoked", "grant", w.Grant, "client_id", about.Client)
	}
	s.s.log(ctx, e, about)
	return nil
}
