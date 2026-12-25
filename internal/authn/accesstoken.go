package authn

import (
	"context"
	"crypto/ecdsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/snapshot"
)

const (
	accessTokenType   = "at+jwt"                                                            // RFC 9068: tells an access token from every other token of the same issuer
	tokenCharacters   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_." // of a compact JWS
	maxAccessToken    = 16 << 10                                                            // external tokens can hold many claims
	maxOwnAccessToken = 8 << 10                                                             //
	ownLeeway         = 5 * time.Second
	externalLeeway    = 30 * time.Second // the clock is somebody else's
	// issuedAhead is how far the clock of this replica may be behind that of the replica that signed a token. Between two machines that is more
	// than a few seconds sooner than one thinks, and then every new token would be refused here. It gives nobody anything: the signature is ours,
	// and the end of the token is as strict as ever.
	issuedAhead = time.Minute
)

// AccessClaims are the claims of the access tokens that the built-in authorization server issues. Every one of them except
// nbf is required, with iss = public_url and aud = Resource.Address(). The header has typ at+jwt, alg ES256 and the kid of a
// keys.OAuthSigning key.
//
// sub is the id of the person (iam.users.id). With client credentials there is no person, and sub is the client_id (RFC 9068,
// section 2.2). The agent is not a claim: it is looked up through the client on every request.
type AccessClaims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Grant    string `json:"gid"` // oauth.grants.id
}

func (v *Verifier) accessToken(ctx context.Context, token string, source netip.Addr, now time.Time) (*core.Principal, error) {
	if len(token) > maxAccessToken {
		return nil, refusal("token too long")
	}
	if strings.Trim(token, tokenCharacters) != "" { // the library would skip white space
		return nil, refusal("not a signed token")
	}
	// Refuses "none", every symmetric algorithm and everything that is not a compact JWS with one signature.
	t, err := jwt.ParseSigned(token, joseAlgorithms(signingAlgorithms))
	if err != nil {
		return nil, refusal("not a signed token")
	}
	// The issuer that the token names only selects whose rules it is checked against.
	var claimed struct {
		Issuer string `json:"iss"`
	}
	if err := t.UnsafeClaimsWithoutVerification(&claimed); err != nil {
		return nil, refusal("the claims cannot be read")
	}
	snap, err := v.snapshot()
	if err != nil {
		return nil, err
	}
	if claimed.Issuer == v.issuer && v.o.Config.OAuth.Enabled {
		if len(token) > maxOwnAccessToken {
			return nil, refusal("token too long")
		}
		return v.ownToken(snap, t, source, now)
	}
	if e := v.external[claimed.Issuer]; e != nil {
		return v.externalToken(ctx, snap, e, t, source, now)
	}
	return nil, refusal("unknown issuer")
}

func hasType(h jose.Header, accepted ...string) bool {
	typ, _ := h.ExtraHeaders[jose.HeaderType].(string)
	typ = strings.TrimPrefix(strings.ToLower(typ), "application/")
	return slices.ContainsFunc(accepted, func(a string) bool { return strings.ToLower(a) == typ })
}

func (v *Verifier) ownToken(snap *snapshot.Snapshot, t *jwt.JSONWebToken, source netip.Addr, now time.Time) (p *core.Principal, err error) {
	h := t.Headers[0]
	if h.Algorithm != string(jose.ES256) {
		return nil, refusal("wrong algorithm")
	}
	if !hasType(h, accessTokenType) {
		return nil, refusal("not an access token")
	}
	verifiers := v.o.Keys.Verifiers(keys.OAuthSigning)
	if len(verifiers) == 0 {
		return nil, unavailable(errors.New("no signing keys"))
	}
	key, ok := verifiers[h.KeyID].(*ecdsa.PublicKey)
	if !ok || h.KeyID == "" {
		return nil, refusal("unknown key")
	}
	var c AccessClaims
	if err := t.Claims(key, &c); err != nil {
		return nil, refusal("bad signature or claims")
	}
	// go-jose skips the check of a claim that is missing, so the token must have all that we rely on.
	if c.Issuer == "" || len(c.Audience) == 0 || c.Expiry == nil || c.IssuedAt == nil || c.Subject == "" || c.ClientID == "" ||
		c.Grant == "" || c.ID == "" {
		return nil, refusal("a claim is missing")
	}
	if err := c.ValidateWithLeeway(jwt.Expected{Issuer: v.issuer, AnyAudience: jwt.Audience{v.audience}, Time: now}, issuedAhead); err != nil {
		return nil, err
	}
	if now.Add(-ownLeeway).After(c.Expiry.Time()) {
		return nil, jwt.ErrExpired
	}
	defer func() { // from here on it is known whose token it is
		if why, ok := errors.AsType[refusal](err); ok {
			err = &recognised{refusal: why, client: c.ClientID, grant: c.Grant}
		}
	}()
	if v.o.Snapshot.GrantRevoked(c.Grant) {
		return nil, refusal("the grant was revoked")
	}
	cl, err := client(snap, "", c.ClientID)
	if err != nil {
		return nil, err
	}
	// Compared before anything else, so that a client whose id looks like a person's never becomes that person.
	var user uuid.UUID
	if c.Subject != c.ClientID {
		if user, err = uuid.Parse(c.Subject); err != nil || user == (uuid.UUID{}) {
			return nil, refusal("the subject is not a person")
		}
	}
	if p, err = newPrincipal(snap, user, cl.Agent, source); err != nil {
		return nil, err
	}
	p.Credential, p.GrantID, p.ClientID, p.ExpiresAt = core.AccessToken, c.Grant, c.ClientID, c.Expiry.Time()
	p.Scopes = clientScopes(strings.Fields(c.Scope), cl)
	return p, nil
}

// clientScopes is what a token gives a client: what it holds, cut by what the client may have now, and by what clients can have at all.
// The last of these keeps the scope admin away from every client, whatever our own server signed and whatever somebody wrote into the row of
// the client: a person's grants must not reach the administration through an assistant.
func clientScopes(token []string, c snapshot.Client) []string {
	return common(common(token, c.Scopes), core.Scopes)
}

type externalKeys struct {
	address string
	keys    KeySource
}

// externalServer is an authorization server that is not ours but whose access tokens we accept.
type externalServer struct {
	cfg    config.External
	client *http.Client
	make   NewKeySource
	log    *slog.Logger
	pace   pace
	ready  atomic.Pointer[externalKeys] // nil until its metadata was read
}

func newExternalServer(c config.External, i int, audience string, o VerifierOptions) (*externalServer, error) {
	where := fmt.Sprintf("auth.external[%d]", i)
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errorf("%s: issuer must be an address", where)
	}
	if c.Algorithms, err = algorithms(c.Algorithms, where); err != nil {
		return nil, err
	}
	if c.Audience == "" {
		c.Audience = audience
	}
	if len(c.Types) == 0 {
		c.Types = []string{accessTokenType}
	}
	if c.UserIssuer == "" {
		c.UserIssuer = c.Issuer
	}
	for theirs, ours := range c.ScopeMap {
		if !slices.Contains(core.Scopes, ours) {
			return nil, errorf("%s: scope_map turns %q into %q, which is not a scope", where, theirs, ours)
		}
	}
	client, err := makeClient(o.Client, c.AllowNetworks, u.Scheme)
	if err != nil {
		return nil, err
	}
	e := &externalServer{cfg: c, client: client, make: o.ExternalKeys, log: o.Log.With("issuer", c.Issuer), pace: discoverPace}
	if c.JWKSURL != "" {
		if _, err := endpointURL(c.Issuer, c.JWKSURL); err != nil {
			return nil, errorf("%s: jwks_url: %w", where, err)
		}
		k, err := e.make(client, c.JWKSURL)
		if err != nil {
			return nil, errorf("%s: %w", where, err)
		}
		e.ready.Store(&externalKeys{c.JWKSURL, k})
	}
	return e, nil
}

func (e *externalServer) run(ctx context.Context) {
	if e.cfg.JWKSURL != "" {
		e.ready.Load().keys.Run(ctx)
		return
	}
	followKeys(ctx, e.log, "reading the external authorization server's metadata", e.pace, func(ctx context.Context) (KeySource, error) {
		address, err := e.discover(ctx)
		if err != nil {
			return nil, err
		}
		if old := e.ready.Load(); old != nil && old.address == address {
			return nil, nil
		}
		k, err := e.make(e.client, address)
		if err != nil {
			return nil, err
		}
		e.ready.Store(&externalKeys{address, k})
		e.log.InfoContext(ctx, "external authorization server is ready")
		return k, nil
	})
}

// discover finds the address of the key set, in the OAuth metadata (RFC 8414) or else in the one of OpenID Connect.
func (e *externalServer) discover(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*providerWait)
	defer cancel()
	u, err := url.Parse(e.cfg.Issuer)
	if err != nil {
		return "", err
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	origin := u.Scheme + "://" + u.Host
	var failed error
	for _, address := range []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		origin + path + "/.well-known/openid-configuration",
	} {
		jwks, err := e.readMetadata(ctx, address)
		if err == nil {
			return jwks, nil
		}
		failed = errors.Join(failed, fmt.Errorf("%s: %w", address, err))
	}
	return "", failed
}

func (e *externalServer) readMetadata(ctx context.Context, address string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	var m struct {
		Issuer string `json:"issuer"`
		JWKS   string `json:"jwks_uri"`
	}
	if err := json.UnmarshalRead(resp.Body, &m); err != nil {
		return "", err
	}
	if m.Issuer != e.cfg.Issuer {
		return "", fmt.Errorf("the document is about %q", short(m.Issuer))
	}
	if _, err := endpointURL(e.cfg.Issuer, m.JWKS); err != nil {
		return "", fmt.Errorf("jwks_uri: %w", err)
	}
	return m.JWKS, nil
}

func (v *Verifier) externalToken(ctx context.Context, snap *snapshot.Snapshot, e *externalServer, t *jwt.JSONWebToken, source netip.Addr, now time.Time) (*core.Principal, error) {
	h := t.Headers[0]
	if !slices.Contains(e.cfg.Algorithms, h.Algorithm) {
		return nil, refusal("this issuer does not use the algorithm")
	}
	if !hasType(h, e.cfg.Types...) {
		return nil, refusal("not an access token")
	}
	ready := e.ready.Load()
	if ready == nil {
		return nil, unavailable(errors.New("the external server's metadata has not been read yet"))
	}
	key, err := issuerKey(ctx, ready.keys, h)
	if errors.Is(err, ErrUnknownKey) {
		return nil, err
	}
	if err != nil {
		return nil, unavailable(err)
	}
	var c jwt.Claims
	claims := map[string]any{}
	if err := t.Claims(key, &c, &claims); err != nil {
		return nil, refusal("bad signature or claims")
	}
	if c.Issuer == "" || len(c.Audience) == 0 || c.Expiry == nil || c.IssuedAt == nil || c.Subject == "" {
		return nil, refusal("a claim is missing")
	}
	if err := c.ValidateWithLeeway(jwt.Expected{Issuer: e.cfg.Issuer, AnyAudience: jwt.Audience{e.cfg.Audience}, Time: now}, externalLeeway); err != nil {
		return nil, err
	}
	names := []string{"client_id", "azp"}
	if e.cfg.ClientClaim != "" {
		names = []string{e.cfg.ClientClaim}
	}
	id, _ := first(claims, names).(string)
	if id == "" {
		return nil, refusal("the token names no client")
	}
	cl, err := client(snap, e.cfg.Issuer, id)
	if err != nil {
		return nil, err
	}
	var user uuid.UUID
	if c.Subject != id { // otherwise the client acts for itself
		if user, err = v.people.find(ctx, e.cfg.UserIssuer, c.Subject); err != nil {
			return nil, unavailable(err)
		}
		if user == (uuid.UUID{}) {
			return nil, refusal("the person never signed in here")
		}
	}
	p, err := newPrincipal(snap, user, cl.Agent, source)
	if err != nil {
		return nil, err
	}
	p.Credential, p.ClientID, p.ExpiresAt = core.ExternalToken, id, c.Expiry.Time()
	p.Scopes = clientScopes(e.scopes(claims), cl)
	return p, nil
}

func first(claims map[string]any, names []string) any {
	for _, n := range names {
		if v, ok := claims[n]; ok {
			return v
		}
	}
	return nil
}

// scopes reads the scope claim, which is a text with spaces or a list, and translates what is in the scope map.
func (e *externalServer) scopes(claims map[string]any) []string {
	names := []string{"scope", "scp"}
	if e.cfg.ScopeClaim != "" {
		names = []string{e.cfg.ScopeClaim}
	}
	var theirs []string
	switch v := first(claims, names).(type) {
	case string:
		theirs = strings.Fields(v)
	case []any:
		for _, s := range v {
			if s, ok := s.(string); ok {
				theirs = append(theirs, s)
			}
		}
	}
	out := make([]string, 0, len(theirs))
	for _, s := range theirs {
		if ours, ok := e.cfg.ScopeMap[s]; ok {
			s = ours
		}
		out = append(out, s)
	}
	return out
}
