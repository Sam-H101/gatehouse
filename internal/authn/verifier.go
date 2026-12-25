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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/telemetry"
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
	// Audit hears of API tokens that exist and were refused. Nil: only the log does.
	Audit     audit.Recorder
	RequestID func(context.Context) uuid.UUID // zero: telemetry.RequestID
}

// Verifier checks bearer tokens. Our own need no query: tokens, clients, agents and people come from the snapshot.
type Verifier struct {
	o        VerifierOptions
	issuer   string // of our own access tokens
	audience string
	external map[string]*externalServer // by issuer
	people   *identities
	use      *tokenUse
	former   formerTokens
}

// formerTokens is the database, which knows tokens that the snapshot has no longer.
type formerTokens interface {
	FormerToken(ctx context.Context, hash []byte) (db.FormerTokenRow, error)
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
	if o.RequestID == nil {
		o.RequestID = telemetry.RequestID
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
		former: q,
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

const (
	agentGone    refusal = "the agent is disabled or does not exist"
	agentAlone   refusal = "the agent may not act without a person"
	personGone   refusal = "the person is disabled or does not exist"
	apiUnknown   refusal = "unknown API token"
	apiExpired   refusal = "API token expired"
	apiRevoked   refusal = "revoked API token"
	apiElsewhere refusal = "API token used from another network"
)

// reasons are the refusals of API tokens in the audit log.
var reasons = map[refusal]string{
	agentGone: string(authz.AgentDisabled), agentAlone: string(authz.AgentNeedsPerson), personGone: string(authz.UserDisabled),
	apiExpired: "token_expired", apiRevoked: "token_revoked", apiElsewhere: "another_network",
}

// recognised is the refusal of a token that is or was a real one. Somebody who should not have it may be using it, so the log names it. The
// caller hears the same as for every other token.
type recognised struct {
	refusal
	apiToken      uuid.UUID // or
	client, grant string    // of an access token
	user, agent   uuid.UUID
}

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
		v.report(ctx, token, source, err)
	}
	return nil, core.Errorf(core.Unauthenticated, badCredential)
}

// lookLimit bounds the question which token was refused. The answer to the caller waits for it.
const lookLimit = time.Second

// report writes a refused token into the log, and an API token that exists or did into the audit log as well.
func (v *Verifier) report(ctx context.Context, token string, source netip.Addr, why error) {
	k, known := errors.AsType[*recognised](why)
	if errors.Is(why, apiUnknown) { // the snapshot has only tokens that work
		if k = v.formerToken(ctx, token); k != nil {
			why, known = k, true
		}
	}
	line := []any{"reason", short(why.Error()), "source", sourceKey(source)}
	if known {
		for _, x := range []struct {
			name string
			id   uuid.UUID
		}{{"token", k.apiToken}, {"agent", k.agent}, {"user", k.user}} {
			if x.id != (uuid.UUID{}) {
				line = append(line, x.name, x.id)
			}
		}
		if k.grant != "" {
			line = append(line, "client", short(k.client), "grant", short(k.grant))
		}
	}
	v.o.Log.WarnContext(ctx, "bearer token refused", line...)
	if !known || k.apiToken == (uuid.UUID{}) || v.o.Audit == nil {
		return
	}
	if err := v.o.Audit.Log(ctx, audit.Event{
		OccurredAt: v.o.Now(), RequestID: v.o.RequestID(ctx), Action: "iam.token.refuse", Resource: "tokens", Decision: audit.Deny, Status: audit.Refused,
		Reason: reasons[k.refusal], Token: k.apiToken, User: k.user, Agent: k.agent, SourceIP: plainAddr(source),
	}); err != nil { // the token stays refused, and the log has the line above
		v.o.Log.ErrorContext(ctx, "the audit log does not have a refused API token", "token", k.apiToken, "error", err)
	}
}

// formerToken finds an API token that has ended. nil: there was none, or nobody can say.
func (v *Verifier) formerToken(ctx context.Context, text string) *recognised {
	ctx, cancel := context.WithTimeout(ctx, lookLimit)
	defer cancel()
	hash := sha256.Sum256([]byte(text))
	t, err := v.former.FormerToken(ctx, hash[:])
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			v.o.Log.WarnContext(ctx, "it is not known which API token was refused", "error", err)
		}
		return nil
	}
	k := &recognised{refusal: apiExpired, apiToken: t.ID, agent: t.AgentID}
	if t.Revoked {
		k.refusal = apiRevoked
	}
	if t.UserID != nil {
		k.user = *t.UserID
	}
	return k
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
		return nil, apiUnknown
	}
	refuse := func(why refusal) error {
		return &recognised{refusal: why, apiToken: t.ID, user: t.User, agent: t.Agent}
	}
	if !now.Before(t.ExpiresAt) {
		return nil, refuse(apiExpired)
	}
	if len(t.Networks) > 0 && !slices.ContainsFunc(t.Networks, func(n netip.Prefix) bool { return n.Contains(source) }) {
		return nil, refuse(apiElsewhere)
	}
	p, err := newPrincipal(snap, t.User, t.Agent, source)
	if why, ok := errors.AsType[refusal](err); ok {
		return nil, refuse(why)
	} else if err != nil {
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
		return nil, agentGone
	}
	p := &core.Principal{AgentID: a.ID, AgentName: a.Name, DiscoveryMode: a.Discovery, SourceIP: source}
	if user == (uuid.UUID{}) {
		if !a.Headless {
			return nil, agentAlone
		}
		p.AgentOnly = true
		return p, nil
	}
	u, ok := snap.Users[user]
	if !ok || !u.Active {
		return nil, personGone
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
