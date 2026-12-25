package authn

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"example.com/gatehouse/internal/config"
)

// KeySource finds the public keys that an outside issuer signs with. Anybody can send us a token with an invented key id, so
// the implementation must cache, and must limit how often an unknown id leads to a request to the issuer.
type KeySource interface {
	// Key returns the key with this id. An empty id means the only key of an issuer that has just one. The error wraps ErrUnknownKey
	// when the issuer has no such key. Any other error means that the issuer could not be asked.
	Key(ctx context.Context, id string) (jose.JSONWebKey, error)
	// Run keeps the keys fresh until ctx ends.
	Run(ctx context.Context)
}

// NewClient makes the HTTP client for one issuer. It must refuse special addresses except those in allow, and plain HTTP except when
// it is asked for, and it must limit the time and the size of an answer.
type NewClient func(allow []netip.Prefix, plainHTTP bool) (*http.Client, error)

// makeClient notices a client that nobody guards. The OIDC library fetches keys without a deadline of its own, so the client needs one.
func makeClient(f NewClient, allow []netip.Prefix, scheme string) (*http.Client, error) {
	c, err := f(allow, scheme == "http")
	if err != nil {
		return nil, errorf("HTTP client for an issuer: %w", err)
	}
	if c == nil || c.Transport == nil || c.Timeout <= 0 {
		return nil, errorf("requests to an issuer need a guarded HTTP client with a time limit")
	}
	return c, nil
}

// NewKeySource makes a KeySource for the key set at an address.
type NewKeySource func(client *http.Client, jwksURL string) (KeySource, error)

const (
	providerWait  = 10 * time.Second
	discoverEvery = time.Hour
)

var discoverPace = pace{time.Second, 30 * time.Second, discoverEvery}

// signingAlgorithms are the ones an issuer may be configured with: all of them asymmetric. With a symmetric one, anybody who
// knows the client secret or a public key could make tokens.
var signingAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

func algorithms(configured []string, where string) ([]string, error) {
	if len(configured) == 0 {
		return []string{"RS256", "ES256", "PS256", "EdDSA"}, nil
	}
	for _, a := range configured {
		if !slices.Contains(signingAlgorithms, a) {
			return nil, errorf("%s: algorithm %q is not one of %v", where, a, signingAlgorithms)
		}
	}
	return configured, nil
}

// provider is one OIDC provider that people sign in with. It works out its addresses in the background, so that Gatehouse
// starts while a provider is down.
type provider struct {
	cfg      config.Issuer
	redirect string
	client   *http.Client
	keys     NewKeySource
	now      func() time.Time
	log      *slog.Logger
	pace     pace

	ready      atomic.Pointer[endpoints] // nil until the provider answered once
	noGroups   sync.Once
	noAuthTime sync.Once
}

// metadata is what we read from the discovery document besides what the library reads.
type metadata struct {
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	JWKS          string   `json:"jwks_uri"`
	UserInfo      string   `json:"userinfo_endpoint"`
	EndSession    string   `json:"end_session_endpoint"`
	IssParam      bool     `json:"authorization_response_iss_parameter_supported"`
	AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
}

func (m metadata) equal(o metadata) bool {
	return m.Authorization == o.Authorization && m.Token == o.Token && m.JWKS == o.JWKS && m.UserInfo == o.UserInfo &&
		m.EndSession == o.EndSession && m.IssParam == o.IssParam && slices.Equal(m.AuthMethods, o.AuthMethods)
}

type endpoints struct {
	metadata   metadata
	oauth      oauth2.Config
	idToken    *oidc.IDTokenVerifier // for tokens that come straight from the provider: asks it again for an unknown key
	logout     *oidc.IDTokenVerifier // for tokens that anybody can send us
	endSession *url.URL              // nil: the provider has no sign-out
	keys       KeySource
}

// run keeps the provider's addresses up to date until ctx ends.
func (p *provider) run(ctx context.Context) {
	log := p.log.With("issuer", p.cfg.URL)
	followKeys(ctx, log, "reading the sign-in provider's metadata", p.pace, func(ctx context.Context) (KeySource, error) {
		e, err := p.discover(ctx)
		if err != nil {
			return nil, err
		}
		if old := p.ready.Load(); old != nil && old.metadata.equal(e.metadata) {
			return nil, nil
		}
		p.ready.Store(e)
		log.InfoContext(ctx, "sign-in provider is ready")
		return e.keys, nil
	})
}

// followKeys calls find again and again until ctx ends, and runs the key source that it returned last. find returns nil when
// nothing changed.
func followKeys(ctx context.Context, log *slog.Logger, what string, p pace, find func(context.Context) (KeySource, error)) {
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := func() {}
	defer func() { stop() }()
	repeat(ctx, log, what, p, func(ctx context.Context) error {
		keys, err := find(ctx)
		if err != nil || keys == nil {
			return err
		}
		stop()
		var running context.Context
		running, stop = context.WithCancel(ctx)
		wg.Go(func() { keys.Run(running) })
		return nil
	})
}

func (p *provider) discover(ctx context.Context) (*endpoints, error) {
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client), providerWait)
	defer cancel()
	op, err := oidc.NewProvider(ctx, p.cfg.URL) // compares the issuer in the document with ours
	if err != nil {
		return nil, err
	}
	e := &endpoints{}
	if err := op.Claims(&e.metadata); err != nil {
		return nil, err
	}
	m := e.metadata
	for name, address := range map[string]string{"authorization_endpoint": m.Authorization, "token_endpoint": m.Token, "jwks_uri": m.JWKS} {
		if _, err := endpointURL(p.cfg.URL, address); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if m.UserInfo != "" { // it gets the access token
		if _, err := endpointURL(p.cfg.URL, m.UserInfo); err != nil {
			return nil, fmt.Errorf("userinfo_endpoint: %w", err)
		}
	}
	if m.EndSession != "" {
		if e.endSession, err = endpointURL(p.cfg.URL, m.EndSession); err != nil {
			return nil, fmt.Errorf("end_session_endpoint: %w", err)
		}
	}
	// Left to itself, the library tries both ways, and the second try uses up the code again.
	endpoint := op.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if len(m.AuthMethods) > 0 && !slices.Contains(m.AuthMethods, "client_secret_basic") {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	e.oauth = oauth2.Config{
		ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret.Reveal(), Endpoint: endpoint, RedirectURL: p.redirect,
		Scopes: p.cfg.Scopes,
	}
	check := &oidc.Config{ClientID: p.cfg.ClientID, SupportedSigningAlgs: p.cfg.Algorithms, Now: p.now}
	e.idToken = op.Verifier(check)
	if e.keys, err = p.keys(p.client, m.JWKS); err != nil {
		return nil, err
	}
	e.logout = oidc.NewVerifier(p.cfg.URL, publicKeySet{e.keys, p.cfg.Algorithms}, check)
	return e, nil
}

// endpointURL checks an address from a provider's metadata. A provider that is itself reached over https must not send people
// or our client secret to a plain address.
func endpointURL(issuer, address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	i, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	if u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != i.Scheme) {
		return nil, fmt.Errorf("%q is not a usable address", short(address))
	}
	return u, nil
}

// publicKeySet lets the OIDC library check signatures with a KeySource.
type publicKeySet struct {
	keys       KeySource
	algorithms []string
}

func (s publicKeySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(token, joseAlgorithms(s.algorithms))
	if err != nil {
		return nil, err
	}
	key, err := issuerKey(ctx, s.keys, jws.Signatures[0].Header)
	if err != nil {
		return nil, err
	}
	return jws.Verify(key)
}

// issuerKey finds the key for a token of an outside issuer. "alg" is optional in a key set, so it only counts when it is there. So is the
// id of the key, both there and in the token, as long as the issuer has only one key (OpenID Connect Core, section 10.1).
func issuerKey(ctx context.Context, keys KeySource, h jose.Header) (any, error) {
	k, err := keys.Key(ctx, h.KeyID)
	if h.KeyID == "" && errors.Is(err, ErrUnknownKey) {
		return nil, fmt.Errorf("the token names no key, and the issuer does not have exactly one: %w", err)
	}
	if err != nil {
		return nil, err
	}
	if !k.IsPublic() || (k.Algorithm != "" && k.Algorithm != h.Algorithm) {
		return nil, fmt.Errorf("the key is not for %q: %w", h.Algorithm, ErrUnknownKey)
	}
	return k.Key, nil
}

func joseAlgorithms(names []string) []jose.SignatureAlgorithm {
	out := make([]jose.SignatureAlgorithm, len(names))
	for i, n := range names {
		out[i] = jose.SignatureAlgorithm(n)
	}
	return out
}
