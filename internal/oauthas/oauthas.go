// Package oauthas is the built-in authorization server: it lets a person allow an assistant to act for them, and gives the assistant
// short-lived access tokens for the MCP endpoint and nothing else.
//
// It is the only package that imports authelia.com/provider. That library is young, so it stands behind this package alone, its version is
// pinned, the tests speak HTTP and do not know it, and what it issues is checked by another one (authn). It keeps the rules of the
// protocol. What it does not know is decided here: which clients are approved and which agent they are, who the person is, what they
// have agreed to, how many scopes that gives, and that a code or a refresh token works once.
//
// Rules that every change has to keep:
//   - The person signs in before anything about the request is evaluated, errors included.
//   - Nobody is redirected to a client that no administrator has approved, and nothing is fetched for it.
//   - The token endpoint asks the database at each request whether the client, the agent, the person and the consent are still there.
//   - No library call runs inside a transaction of ours, and none of ours stays open during a fetch.
package oauthas

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	fjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/cimd"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/token/jwt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
)

const (
	codeLife        = time.Minute
	transactionLife = 10 * time.Minute // how long a consent page waits for the person

	pageWait   = 20 * time.Second // for everything behind a page, the fetch of a document included
	tokenWait  = 15 * time.Second
	retryAfter = 5 * time.Second

	// keysLife is how long a key still works that a client has taken out of its key set, on each replica.
	keysLife = 5 * time.Minute
)

// Options is what Server needs. Everything after CrossSite may be left out.
type Options struct {
	Config    *config.Config
	Pool      *pgxpool.Pool
	Snapshots snapshot.Source
	Keys      keys.Source
	Limits    ratelimit.Limiter
	Audit     audit.Recorder
	Pages     Pages
	// CrossSite protects the form of the consent page, see httpx.CrossSite.
	CrossSite func(http.Handler) http.Handler

	// Client fetches the documents and keys of clients. The default reaches public https servers and nothing else.
	Client  *http.Client
	Metrics prometheus.Registerer
	Now     func() time.Time
	Log     *slog.Logger

	keysLife time.Duration // for tests, which cannot wait for the real one
}

// Server is the authorization server. Its issuer is public_url.
type Server struct {
	o        Options
	issuer   string
	host     string
	resource string // the MCP endpoint, the only audience that a token can have
	provider *oauth2.Fosite
	store    *store
	figures  *figures
	gate     *gate
	crowd    crowd
	metadata []byte
	origins  httpx.Origins
	// addresses are the rules for where a person is sent with a code.
	addresses grants.Addresses
}

// New builds the server. It makes no request and asks no database.
func New(o Options) (*Server, error) {
	if o.Config == nil || o.Pool == nil || o.Snapshots == nil || o.Keys == nil || o.Limits == nil || o.Audit == nil || o.Pages == nil || o.CrossSite == nil {
		return nil, errors.New("oauthas: a part that the authorization server needs is missing")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.keysLife == 0 {
		o.keysLife = keysLife
	}
	resource, err := authn.NewResource(o.Config)
	if err != nil {
		return nil, fmt.Errorf("oauthas: %w", err)
	}
	public, err := url.Parse(strings.TrimRight(o.Config.PublicURL, "/"))
	if err != nil || public.Scheme != "https" {
		return nil, errors.New("oauthas: the authorization server needs a public_url with https")
	}
	if o.Client == nil {
		if o.Client, err = httpx.NewClient(httpx.ClientOptions{Timeout: fetchWait, MaxResponse: maxKeySet, Proxy: o.Config.Egress.Proxy}); err != nil {
			return nil, fmt.Errorf("oauthas: %w", err)
		}
	} else if o.Client.Transport == nil {
		return nil, errors.New("oauthas: the client for documents has no transport of its own, and the default one reaches every address")
	}
	s := &Server{
		o: o, issuer: public.String(), host: public.Host, resource: resource.Address(), figures: newFigures(o.Metrics),
		gate:      newGate(o.Pool.Config().MaxConns),
		addresses: grants.Addresses{Scheme: public.Scheme, Hosts: append([]string{public.Host}, o.Config.HTTP.AllowedHosts...)},
		origins: httpx.Origins{
			Allow: append([]string{o.Config.PublicURL}, o.Config.HTTP.AllowedOrigins...), Methods: []string{http.MethodPost},
			Headers: []string{"authorization", "content-type", "mcp-protocol-version"}, Expose: []string{"Retry-After", "X-Request-Id"},
		},
	}
	s.store = newStore(s)
	if s.provider, err = s.newProvider(); err != nil {
		return nil, fmt.Errorf("oauthas: %w", err)
	}
	if s.metadata, err = s.describe(); err != nil {
		return nil, fmt.Errorf("oauthas: metadata: %w", err)
	}
	return s, nil
}

var (
	// algorithms for the assertions of clients. Asymmetric only.
	algorithms = []string{string(fjose.ES256), string(fjose.EdDSA), string(fjose.RS256), string(fjose.PS256)}

	allScopes = append(slices.Clone(core.Scopes), core.ScopeOffline)
)

const (
	grantCode    = "authorization_code"
	grantRefresh = "refresh_token"
	grantMachine = "client_credentials"

	authNone  = "none"
	authKey   = "private_key_jwt"
	authBasic = "client_secret_basic"
	authForm  = "client_secret_post"
)

func (s *Server) newProvider() (*oauth2.Fosite, error) {
	c := s.o.Config.OAuth
	cfg := &oauth2.Config{
		Issuer: s.issuer,
		EndpointURLs: oauth2.EndpointURLs{
			Authorization: s.issuer + authorizePath, Token: s.issuer + tokenPath, Revocation: s.issuer + revokePath, JWKS: s.issuer + keysPath,
		},
		Clock:                         clock(s.o.Now),
		AccessTokenLifespan:           c.AccessToken,
		RefreshTokenLifespan:          c.RefreshIdle,
		AuthorizeCodeLifespan:         codeLife,
		EnforceJWTProfileAccessTokens: true,
		JWTScopeClaimKey:              jwt.JWTScopeFieldString, // RFC 9068: one string with spaces
		ScopeStrategy:                 oauth2.ExactScopeStrategy,
		ResourceStrategy:              oauth2.ExactResourceStrategy,
		ScopesSupported:               allScopes,
		ProtectedResources:            []string{s.resource},
		TokenEndpointAuthMethods:      []string{authNone, authKey, authBasic, authForm},

		AuthorizeErrorRedirectPolicy:        approvedOnly{s.addresses},
		AuthorizeErrorFieldResponseStrategy: errorPages{s},

		// The guard of httpx is in the client that both use. A second one would only disagree with it.
		DisableSpecialUseAddressGuard: true,
	}
	// By default the library offers more than we want: request objects with every algorithm and with none, and other answers than a query.
	cfg.ClientAssertionSigningAlgValues = algorithms
	cfg.RevocationEndpointAuthMethods = cfg.TokenEndpointAuthMethods
	cfg.RevocationEndpointAuthSigningAlgValues = algorithms
	cfg.ResponseModeHandlers = oauth2.ResponseModeHandlers{queryOnly{&oauth2.DefaultResponseModeHandler{Config: cfg}}}
	cfg.DiscoveryMetadataHooks = []oauth2.DiscoveryMetadataHook{whatWeServe{s}}
	// Not nil, which would mean two default scopes. Whether a client gets refresh tokens is written into its code, see save.
	cfg.RefreshTokenScopes = []string{}

	signer := &jwt.DefaultStrategy{Config: cfg, Issuer: issuerKeys{s.o.Keys}}
	cfg.JWTStrategy = signer
	compose.ApplyOAuth21Profile(cfg)
	// The profile makes both lifetimes of refresh tokens the same. We have one for a grant that is not used and a longer one for all.
	cfg.RefreshTokenMaximumLifespan = c.RefreshMax

	// These try once. Only their type is needed, what they send goes through our own client with its guard.
	documents, others := oauth2.NewSpecialUseAddressGuardedHTTPClient(), oauth2.NewSpecialUseAddressGuardedHTTPClient()
	documents.HTTPClient = rememberSilence(minimumLife(s.o.Client, s.figures, s.o.Log), nil)
	others.HTTPClient = rememberSilence(s.o.Client, s.o.Log)
	fetcher := patientKeys{oauth2.NewDefaultJWKSFetcherStrategy(oauth2.JWKSFetcherWithHTTPClient(others), oauth2.JKWKSFetcherWithDefaultTTL(s.o.keysLife)), s}
	cfg.HTTPClient, cfg.JWKSFetcherStrategy = others, fetcher
	resolver, err := cimd.NewResolver(cimd.Config{
		Storage: s.store, HTTPClient: documents, ValidatorConfig: cfg, Scopes: allScopes, Filter: documentFilter{s.resource}, Policy: s.mayFetch,
		Validators: []oauth2.ClientRegistrationValidator{localhostToo{rfc7591.NewLocalMetadataDocumentValidator(cfg)}, sameRules{s.addresses}},
	})
	if err != nil {
		return nil, err
	}
	cfg.ClientIDMetadataDocumentResolver = patientResolver{resolver}
	cfg.ClientIDMetadataDocumentHTTPClient = documents
	cfg.ClientIDMetadataDocumentJWKSFetcherStrategy = fetcher
	cfg.ClientIDMetadataDocumentReservedIdentifiers = []string{s.resource}

	provider, ok := compose.Compose(cfg, s.store,
		&compose.CommonStrategy{
			CoreStrategy: compose.NewOAuth2JWTStrategy(signer, compose.NewOAuth2HMACStrategy(secretKeys{cfg, s.o.Keys}), cfg),
			Strategy:     signer,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2ClientCredentialsGrantFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2PKCEFactory,
		compose.OAuth2TokenRevocationFactory,
	).(*oauth2.Fosite)
	if !ok {
		return nil, errors.New("the library has another type of provider")
	}
	return provider, onlyOneExpiry(compose.ValidateOAuth21Profile(context.Background(), cfg))
}

// onlyOneExpiry accepts the one rule of OAuth 2.1 that we break on purpose, and refuses to start on any other. Section 9.3.2 wants no
// refresh token to outlive the first one of its grant. Ours end after refresh_idle without use and after refresh_max in any case.
func onlyOneExpiry(err error) error {
	if err == nil {
		return nil
	}
	all := []error{err}
	if joined, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // the list itself, not something wrapped in it
		all = joined.Unwrap()
	}
	all = slices.DeleteFunc(slices.Clone(all), func(e error) bool { return strings.Contains(e.Error(), "9.3.2") })
	return errors.Join(all...)
}

type clock func() time.Time

func (c clock) Now() time.Time    { return c() }
func (c clock) NowUTC() time.Time { return c().UTC() }

// queryOnly answers in the query of the redirect address and in no other way. The writer for fragments stays, because the library
// needs it to refuse a response_type that uses one.
type queryOnly struct{ oauth2.ResponseModeHandler }

func (queryOnly) ResponseModesSupported(context.Context) oauth2.ResponseModeTypes {
	return oauth2.ResponseModeTypes{oauth2.ResponseModeDefault, oauth2.ResponseModeQuery} // without the first, a request has to name one
}

// whatWeServe takes out of the metadata what authorize refuses, and adds the registration, which the library does not serve for us.
type whatWeServe struct{ s *Server }

func (h whatWeServe) HandleDiscoveryMetadata(_ context.Context, m *oauth2.OpenIDConnectProviderMetadata) error {
	m.RFC9101JWTSecuredAuthorizationRequestMetadata = nil
	if h.s.o.Config.OAuth.Registration {
		m.RegistrationEndpoint = h.s.issuer + registerPath
	}
	return nil
}
