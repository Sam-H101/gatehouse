package authn

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
)

// VerifierOptions is what Verifier needs. Everything after Limits may be left out.
type VerifierOptions struct {
	Config       *config.Config
	Pool         *pgxpool.Pool
	Snapshot     snapshot.Source
	Keys         keys.Source
	Limits       ratelimit.Limiter
	Client       NewClient
	ExternalKeys NewKeySource
	Now          func() time.Time
	Log          *slog.Logger
}

// Verifier checks bearer tokens. Our own need no query: tokens, clients, agents and people come from the snapshot.
type Verifier struct {
	o        VerifierOptions
	issuer   string // of our own access tokens
	audience string
	external map[string]*externalServer // by issuer
	people   *identities
	use      *tokenUse
}

var _ BearerVerifier = (*Verifier)(nil)

func NewVerifier(o VerifierOptions) (*Verifier, error) {
	if o.Config == nil || o.Pool == nil || o.Snapshot == nil || o.Keys == nil || o.Limits == nil {
		return nil, errorf("a part that token checks need is missing")
	}
	if o.Client == nil {
		o.Client = guardedClients(o.Config)
	}
	if o.ExternalKeys == nil {
		o.ExternalKeys = cachedKeys
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	resource, err := NewResource(o.Config)
	if err != nil {
		return nil, err
	}
	base, err := publicBase(o.Config.PublicURL)
	if err != nil {
		return nil, err
	}
	q := db.New(o.Pool)
	v := &Verifier{
		o: o, issuer: base, audience: resource.Address(), external: map[string]*externalServer{},
		people: &identities{q: q, now: o.Now, known: map[[2]string]identity{}},
		use:    &tokenUse{q: q, log: o.Log, pending: map[uuid.UUID]use{}},
	}
	for i, c := range o.Config.Auth.External {
		e, err := newExternalServer(c, i, v.audience, o)
		if err != nil {
			return nil, err
		}
		if c.Issuer == v.issuer || v.external[c.Issuer] != nil {
			return nil, errorf("auth.external[%d]: issuer %q is configured twice", i, c.Issuer)
		}
		v.external[c.Issuer] = e
	}
	return v, nil
}

// Run keeps the keys of external servers fresh and stores when API tokens were used, until ctx ends.
func (v *Verifier) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, e := range v.external {
		wg.Go(func() { e.run(ctx) })
	}
	wg.Go(func() { v.use.run(ctx) })
	wg.Wait()
	return nil
}

// refusal says why a credential is not accepted. Only the log sees it: a caller could learn from it which tokens, people or
// agents exist.
type refusal string

func (r refusal) Error() string { return string(r) }

const badCredential = "The access token is missing, expired or not valid."

// Authenticate implements BearerVerifier. A bad token gets the same answer however many came before it from the same address: many
// people can share one, and a client whose own token has just ended signs in again only when it hears so. The limit on failures
// ends the lines in the log and nothing else. Guessing 32 random bytes is hopeless at any rate.
func (v *Verifier) Authenticate(ctx context.Context, token string, source netip.Addr) (*core.Principal, error) {
	if token == "" {
		return nil, core.Errorf(core.Unauthenticated, badCredential) // the normal first step of a client, no failure to count
	}
	p, err := v.check(ctx, token, plainAddr(source))
	if err == nil {
		return p, nil
	}
	var public *core.Error
	if errors.As(err, &public) {
		return nil, public
	}
	if v.mayLog(ctx, source) {
		v.o.Log.WarnContext(ctx, "bearer token refused", "reason", short(err.Error()), "source", sourceKey(source))
	}
	return nil, core.Errorf(core.Unauthenticated, badCredential)
}

// mayLog counts a bad token of this source and reports whether the log still takes a line about it.
func (v *Verifier) mayLog(ctx context.Context, source netip.Addr) bool {
	n := v.o.Config.Limits.FailuresPerMinute
	if n <= 0 {
		return true
	}
	rate := ratelimit.Rate{Key: "auth:bad-token:" + sourceKey(source), PerMinute: n, Burst: n, Stranger: true}
	release, err := v.o.Limits.Admit(ctx, []ratelimit.Rate{rate}, nil, nil)
	if err != nil {
		return !core.Is(err, core.Limited) && !core.Is(err, core.Unavailable) // unavailable: a flood from more addresses than can be counted
	}
	release()
	return true
}

// check returns a principal, a *core.Error when the check could not be done, or any other error for a bad token.
func (v *Verifier) check(ctx context.Context, token string, source netip.Addr) (*core.Principal, error) {
	now := v.o.Now()
	if strings.HasPrefix(token, tokenPrefix) {
		if !validAPIToken(token) {
			return nil, refusal("malformed API token")
		}
		return v.apiToken(token, source, now)
	}
	return v.accessToken(ctx, token, source, now)
}

func (v *Verifier) apiToken(text string, source netip.Addr, now time.Time) (*core.Principal, error) {
	snap, err := v.snapshot() // first: it refuses when this replica may have missed a revocation
	if err != nil {
		return nil, err
	}
	t, ok := v.o.Snapshot.Token(sha256.Sum256([]byte(text)))
	if !ok {
		return nil, refusal("unknown or revoked API token")
	}
	if !now.Before(t.ExpiresAt) {
		return nil, refusal("API token expired")
	}
	if len(t.Networks) > 0 && !slices.ContainsFunc(t.Networks, func(n netip.Prefix) bool { return n.Contains(source) }) {
		return nil, refusal("API token used from another network")
	}
	p, err := newPrincipal(snap, t.User, t.Agent, source)
	if err != nil {
		return nil, err
	}
	p.Credential, p.CredentialID, p.ExpiresAt = core.APIToken, t.ID, t.ExpiresAt
	p.Scopes = common(t.Scopes, core.TokenScopes) // the only credential that can carry admin
	v.use.note(t.ID, now, source)
	return p, nil
}

func (v *Verifier) snapshot() (*snapshot.Snapshot, error) {
	snap, err := v.o.Snapshot.Get()
	if err != nil {
		var public *core.Error
		if errors.As(err, &public) {
			return nil, public
		}
		return nil, unavailable(err)
	}
	return snap, nil
}

// newPrincipal checks that the agent and the person (zero: nobody) exist and are active, whatever a token says about them.
func newPrincipal(snap *snapshot.Snapshot, user, agent uuid.UUID, source netip.Addr) (*core.Principal, error) {
	a, ok := snap.Agents[agent]
	if !ok || !a.Active {
		return nil, refusal("the agent is disabled or does not exist")
	}
	p := &core.Principal{AgentID: a.ID, AgentName: a.Name, DiscoveryMode: a.Discovery, SourceIP: source}
	if user == (uuid.UUID{}) {
		if !a.Headless {
			return nil, refusal("the agent may not act without a person")
		}
		p.AgentOnly = true
		return p, nil
	}
	u, ok := snap.Users[user]
	if !ok || !u.Active {
		return nil, refusal("the person is disabled or does not exist")
	}
	p.UserID, p.UserName = u.ID, u.Name
	return p, nil
}

// client finds the agent behind a client that is registered for this issuer; an empty one is the built-in server. The approval
// and the link are looked up on each request, so that withdrawing one or changing the other also applies to tokens that are
// already out.
func client(snap *snapshot.Snapshot, issuer, id string) (snapshot.Client, error) {
	c, ok := snap.Clients[snapshot.ClientKey{Issuer: issuer, ClientID: id}]
	if !ok || !c.Approved {
		return c, refusal("the client is not approved")
	}
	return c, nil
}

// common returns what is in both lists, sorted and each once.
func common(a, b []string) []string {
	out := make([]string, 0, len(a))
	for _, s := range a {
		if slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
