package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

const (
	shortestToken = time.Minute
	mostNetworks  = 100
	// Tokens that work, for one person and for one agent on its own. Every replica keeps them all in memory.
	mostOfPerson = 100
	mostOfAgent  = 500
)

func tokenOf(r *db.TokensRow) admin.Token {
	out := admin.Token{
		ID: r.ID, Name: r.Name, Hint: r.Hint, Agent: admin.Ref{ID: r.AgentID, Slug: r.AgentSlug, Name: r.AgentName}, Scopes: r.Scopes, Networks: r.Networks,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, RevokedAt: timeOf(r.RevokedAt), UsedAt: timeOf(r.UsedAt),
	}
	if r.UserID != nil {
		out.User = &admin.Ref{ID: *r.UserID, Name: r.UserName}
	}
	if r.CreatedBy != nil {
		out.CreatedBy = &admin.Ref{ID: *r.CreatedBy, Name: r.CreatedByName}
	}
	if r.UsedFrom != nil {
		out.UsedFrom = *r.UsedFrom
	}
	if out.Networks == nil {
		out.Networks = []netip.Prefix{}
	}
	return out
}

// tokensOf adds how many tools each token can use at the moment.
func (s *Service) tokensOf() (func(*db.TokensRow) admin.Token, error) {
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	return func(r *db.TokensRow) admin.Token {
		out := tokenOf(r)
		if out.RevokedAt.IsZero() && out.ExpiresAt.After(s.now()) {
			out.Tools = new(s.usable(snap, value(r.UserID), r.AgentID, r.Scopes))
		}
		return out
	}, nil
}

// usable is how many tools an API token with these scopes can use at the moment.
func (s *Service) usable(snap *snapshot.Snapshot, user, agent uuid.UUID, scopes []string) int {
	p := &core.Principal{UserID: user, AgentID: agent, AgentOnly: user == uuid.UUID{}, Credential: core.APIToken, Scopes: scopes}
	return len(snap.Listed(p, s.now()))
}

// Tokens lists the tokens of everybody, the newest first.
func (s *Service) Tokens(ctx context.Context, p *core.Principal, f admin.TokenFilter) (admin.Page[admin.Token], error) {
	if err := s.may(p, "tokens", core.NoProject, core.AdminRead, core.AdminTokens); err != nil {
		return admin.Page[admin.Token]{}, err
	}
	return s.tokens(ctx, f)
}

// Token shows one token, also one that has ended.
func (s *Service) Token(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Token, error) {
	if err := s.may(p, "tokens", core.NoProject, core.AdminRead, core.AdminTokens); err != nil {
		return nil, err
	}
	rows, err := s.q.Tokens(ctx, db.TokensParams{ID: &id, Dead: true, Now: s.now(), Pattern: "%", BeforeID: uuid.Max(), MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a token: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("token")
	}
	full, err := s.tokensOf()
	if err != nil {
		return nil, err
	}
	out := full(&rows[0])
	return &out, nil
}

func (s *Service) tokens(ctx context.Context, f admin.TokenFilter) (admin.Page[admin.Token], error) {
	at, err := listing(f.Listing)
	if err != nil {
		return admin.Page[admin.Token]{}, err
	}
	rows, err := s.q.Tokens(ctx, db.TokensParams{
		AgentID: optional(f.Agent), UserID: optional(f.User), Dead: f.Dead, Now: s.now(), Pattern: at.pattern, BeforeID: at.descending(), MaxRows: at.rows(),
	})
	if err != nil {
		return admin.Page[admin.Token]{}, fmt.Errorf("list tokens: %w", err)
	}
	full, err := s.tokensOf()
	if err != nil {
		return admin.Page[admin.Token]{}, err
	}
	return page(&at, rows, full, func(r *db.TokensRow) string { return place("", r.ID) }), nil
}

// cleanToken checks what was asked for and turns Life into Expires.
func (s *Service) cleanToken(n *admin.NewToken) (err error) {
	if n.Name, err = name("name", n.Name); err != nil {
		return err
	}
	if len(n.Scopes) == 0 {
		return invalid("scopes", "a token without a scope is of no use")
	}
	for _, scope := range n.Scopes {
		if !slices.Contains(core.TokenScopes, scope) {
			return invalid("scopes", "there is no such scope; the scopes are %s", strings.Join(core.TokenScopes, ", "))
		}
	}
	n.Scopes = slices.Compact(slices.Sorted(slices.Values(n.Scopes)))
	if len(n.Networks) > mostNetworks {
		return invalid("networks", "at most %d networks", mostNetworks)
	}
	networks := make([]netip.Prefix, 0, len(n.Networks))
	for _, x := range n.Networks {
		switch {
		case !x.IsValid():
			return invalid("networks", "a network must be written like 192.0.2.0/24 or 2001:db8::/32")
		case x.Addr().Is4In6():
			return invalid("networks", "%s is an IPv4 network in the form of IPv6; write it as IPv4", x)
		case x.Bits() == 0:
			return invalid("networks", "%s is every address; leave the networks out for a token that works from anywhere", x)
		}
		if x = x.Masked(); !slices.Contains(networks, x) {
			networks = append(networks, x)
		}
	}
	n.Networks = networks

	now := s.now()
	field := "expires_at"
	if n.Life != 0 {
		field, n.Expires = "life", now.Add(n.Life)
	}
	switch life := n.Expires.Sub(now); {
	case n.Expires.IsZero():
		return invalid(field, "a token needs an end")
	case life < shortestToken:
		return invalid(field, "a token must live for %s at least", days(shortestToken))
	case life > s.o.TokenMax:
		return invalid(field, "a token can live for %s at most (auth.api_token_max)", days(s.o.TokenMax))
	}
	n.Expires = asStored(n.Expires)
	return nil
}

// days writes a time as people say it.
func days(d time.Duration) string {
	for _, u := range []struct {
		name string
		size time.Duration
	}{{"day", 24 * time.Hour}, {"hour", time.Hour}, {"minute", time.Minute}} {
		if n := d / u.size; n > 0 && d%u.size == 0 {
			if n == 1 {
				return "one " + u.name
			}
			return fmt.Sprintf("%d %ss", n, u.name)
		}
	}
	return d.String()
}

type tokenRequest struct {
	Name     string         `json:"name"`
	Agent    uuid.UUID      `json:"agent"`
	User     *uuid.UUID     `json:"user,omitempty"`
	Scopes   []string       `json:"scopes"`
	Networks []netip.Prefix `json:"networks"`
	Expires  time.Time      `json:"expires_at"`
}

// CreateToken makes a token for a headless agent. Whoever has it can do what the agent can, so the caller has to hold all of that as well, until
// the token ends.
func (s *Service) CreateToken(ctx context.Context, p *core.Principal, n admin.NewToken) (*admin.CreatedToken, error) {
	return s.createToken(ctx, p, admin.Change{Action: core.AdminTokens, Resource: "tokens"}, n, nil)
}

// createToken makes a token for an agent and a person, or for an agent on its own.
func (s *Service) createToken(ctx context.Context, p *core.Principal, c admin.Change, n admin.NewToken, user *uuid.UUID) (*admin.CreatedToken, error) {
	if err := s.cleanToken(&n); err != nil {
		return nil, err
	}
	c.Event = "iam.token.create"
	c.Detail = tokenRequest{n.Name, n.Agent, user, n.Scopes, n.Networks, n.Expires}
	id, secret := uuid.NewV7(), authn.NewAPIToken()
	out := &admin.CreatedToken{}
	err := s.change(ctx, p, c, func(x *change) (any, error) {
		x.names.Token, x.names.Until = &admin.Ref{ID: id, Name: n.Name}, n.Expires
		maker, err := x.within(&n)
		if err != nil {
			return nil, err
		}
		agent, err := x.q.LockAgentByID(ctx, n.Agent)
		if agent, err = found(agent, err, "agent"); core.Is(err, core.NotFound) {
			return nil, invalid("agent", "there is no such agent")
		} else if err != nil {
			return nil, err
		}
		x.names.Agent = &admin.Ref{ID: agent.ID, Slug: agent.Slug, Name: agent.Name}
		switch {
		case !agent.Active:
			return nil, invalid("agent", "the agent is disabled")
		case user == nil && !agent.Headless:
			return nil, invalid("agent", "this agent acts only for a person, and each person makes such a token on their own account page")
		}
		if user == nil { // with a person behind it, the token can do no more than that person
			gifts, err := x.given(agent.ID)
			if err != nil {
				return nil, err
			}
			for i := range gifts {
				if gifts[i].until.IsZero() || gifts[i].until.After(n.Expires) {
					gifts[i].until = n.Expires
				}
			}
			if err := x.covers(gifts...); err != nil {
				return nil, err
			}
		}
		if slices.Contains(n.Scopes, core.ScopeAdmin) {
			if err := x.opensAdministration(n.Expires); err != nil {
				return nil, err
			}
		}
		most, count := mostOfAgent, db.CountTokensParams{AgentID: &agent.ID, Now: x.now}
		if user != nil {
			most, count = mostOfPerson, db.CountTokensParams{UserID: user, Now: x.now}
		}
		if have, err := x.q.CountTokens(ctx, count); err != nil {
			return nil, fmt.Errorf("count tokens: %w", err)
		} else if have >= int64(most) {
			return nil, conflict("there are %d tokens already, which is the most that work at a time; revoke some first", have)
		}
		if err := x.q.InsertToken(ctx, db.InsertTokenParams{
			ID: id, Name: n.Name, SecretHash: secret.Hash[:], Hint: secret.Hint, AgentID: agent.ID, UserID: user, Scopes: n.Scopes, Networks: n.Networks,
			CreatedBy: maker, CreatedAt: x.now, ExpiresAt: n.Expires,
		}); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
		rows, err := x.q.Tokens(ctx, db.TokensParams{ID: &id, Dead: true, Pattern: "%", Now: x.now, BeforeID: uuid.Max(), MaxRows: 1})
		row, err := only(rows, err, "token")
		if err != nil {
			return nil, err
		}
		full, err := s.tokensOf()
		if err != nil {
			return nil, err
		}
		out.Token = full(row)
		if out.User != nil {
			x.names.Kind, x.names.Subject = authz.UserSubject, out.User
		}
		return map[string]any{"id": id, "agent": agent.Slug}, nil
	})
	if err != nil {
		return nil, err
	}
	out.Text = secret.Text // not before the token is there, and nowhere else
	return out, nil
}

// within keeps what an API token makes inside its own limits. Else whoever gets hold of a token that works until tomorrow from one network could make
// one of it that works for a year from everywhere, and it would stay when the first one is revoked.
//
// maker is who counts as having made the new token. For an agent on its own it is whoever made its token: that person can act as the agent, so they can
// have the new token as well, and must not approve what is done with it (internal/approvals).
func (x *change) within(n *admin.NewToken) (maker *uuid.UUID, err error) {
	if x.p.Credential != core.APIToken {
		return person(x.p), nil
	}
	own, err := x.q.LimitsOfToken(x.ctx, db.LimitsOfTokenParams{ID: x.p.CredentialID, Now: x.now})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, core.Errorf(core.Forbidden, "the token that asks for this has ended")
	}
	if err != nil {
		return nil, fmt.Errorf("read the token of the caller: %w", err)
	}
	refuse := func(field, format string, args ...any) (*uuid.UUID, error) {
		e := core.Errorf(core.Forbidden, "a token that is made with another one "+format, args...)
		e.Field = field
		return nil, e
	}
	if maker = person(x.p); maker == nil {
		maker = own.CreatedBy
	}
	if n.Expires.After(own.ExpiresAt) {
		field := "expires_at"
		if n.Life != 0 {
			field = "life"
		}
		return refuse(field, "cannot live longer than that one, which ends at %s", own.ExpiresAt.UTC().Format(time.RFC3339))
	}
	for _, scope := range n.Scopes {
		if !slices.Contains(own.Scopes, scope) {
			return refuse("scopes", "cannot have the scope %s, which that one lacks", scope)
		}
	}
	if len(own.Networks) == 0 {
		return maker, nil
	}
	if len(n.Networks) == 0 {
		return refuse("networks", "needs networks, because that one works from some networks only")
	}
	for _, to := range n.Networks {
		if !slices.ContainsFunc(own.Networks, func(o netip.Prefix) bool { return o.Bits() <= to.Bits() && o.Contains(to.Addr()) }) {
			return refuse("networks", "cannot work from %s, because that one does not", to)
		}
	}
	return maker, nil
}

// opensAdministration is the rule for the scope admin: only an administrator gives it, and not beyond the end of their own role. When an agent acts for
// a person here, both have to be one.
func (x *change) opensAdministration(until time.Time) error {
	ok, err := x.isAdministrator(until)
	if err != nil || ok {
		return err
	}
	e := core.Errorf(core.Forbidden, "only somebody who has the role administrator everywhere, for as long as the token lives, can give it the scope admin")
	e.Field = "scopes"
	return e
}

// RevokeToken ends a token. The replicas hear of it within a second.
func (s *Service) RevokeToken(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	return s.revokeToken(ctx, p, admin.Change{Action: core.AdminTokens, Resource: "tokens"}, id, nil)
}

func (s *Service) revokeToken(ctx context.Context, p *core.Principal, c admin.Change, id uuid.UUID, owner *uuid.UUID) error {
	c.Event, c.Routine, c.Detail, c.Names = "iam.token.revoke", true, about{ID: &id}, &admin.Names{}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		now, err := q.LockToken(ctx, id)
		if now, err = found(now, err, "token"); err != nil {
			return nil, err
		}
		if owner != nil && value(now.UserID) != *owner {
			return nil, core.Missing("token")
		}
		c.Names.Token = &admin.Ref{ID: id, Name: now.Name}
		c.Names.Agent = &admin.Ref{ID: now.AgentID, Slug: now.AgentSlug, Name: now.AgentName}
		if now.UserID != nil {
			c.Names.Kind, c.Names.Subject = authz.UserSubject, &admin.Ref{ID: *now.UserID, Name: now.UserName}
		}
		if now.RevokedAt != nil {
			return "was so already", nil
		}
		if err := q.RevokeToken(ctx, db.RevokeTokenParams{ID: id, Now: new(asStored(s.now()))}); err != nil {
			return nil, fmt.Errorf("revoke a token: %w", err)
		}
		return map[string]any{"name": now.Name, "hint": now.Hint, "agent": now.AgentID, "user": now.UserID}, nil
	})
}

// ---- The caller's own account ----

var mine = admin.Change{Action: core.AccountManage, Resource: "account"}

// whoever is the person that the caller claims to be. The guard decides about them, and refuses a caller that is nobody.
func whoever(p *core.Principal) (user uuid.UUID) {
	if p != nil {
		user = p.UserID
	}
	return user
}

// policyViewer is what authz.Policy can say about one side of a call.
type policyViewer interface {
	Reach(kind authz.SubjectKind, id uuid.UUID, tool string, now time.Time) authz.Reach
	Remembers(kind authz.SubjectKind, id uuid.UUID, tool string, now time.Time) bool
	Actions(kind authz.SubjectKind, id uuid.UUID, now time.Time) []core.Action
}

func viewer(policy authz.Authorizer) (policyViewer, error) {
	v, ok := policy.(policyViewer)
	if !ok {
		return nil, fmt.Errorf("access: a policy of the type %T cannot say what one side may do", policy)
	}
	return v, nil
}

// Me says who the caller is and what they may do.
func (s *Service) Me(ctx context.Context, p *core.Principal) (*admin.Me, error) {
	id, err := s.guard.Account(p)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.Users(ctx, db.UsersParams{ID: &id, Pattern: "%", MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a person: %w", err)
	}
	if len(rows) == 0 {
		return nil, core.Missing("person")
	}
	out := &admin.Me{User: userOf(&rows[0]), May: []string{}}
	if out.Groups, out.Bindings, err = s.belongings(ctx, id); err != nil {
		return nil, err
	}
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	view, err := viewer(snap.Policy)
	if err != nil {
		return nil, err
	}
	if out.Tools = snap.Policy.VisibleTools(p, s.now()); out.Tools == nil {
		out.Tools = []string{}
	}
	for _, a := range view.Actions(authz.UserSubject, id, s.now()) {
		if a != core.ToolCall {
			out.May = append(out.May, string(a))
		}
	}
	return out, nil
}

// MySessions lists the browser sessions of the caller.
func (s *Service) MySessions(ctx context.Context, p *core.Principal) ([]admin.Session, error) {
	id, err := s.guard.Account(p)
	if err != nil {
		return nil, err
	}
	rows, err := s.o.Sessions.List(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]admin.Session, len(rows))
	for i, r := range rows {
		out[i] = admin.Session{
			ID: r.ID, Current: r.ID == p.CredentialID, Issuer: r.Issuer, CreatedAt: r.CreatedAt, SeenAt: r.SeenAt, ExpiresAt: r.ExpiresAt, SourceIP: r.SourceIP,
			UserAgent: r.UserAgent,
		}
	}
	return out, nil
}

// EndMySession signs the caller out in one browser.
func (s *Service) EndMySession(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	c := mine
	c.Event, c.Routine, c.Detail = "session.end", true, about{ID: &id}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		n, err := db.New(tx).EndSession(ctx, db.EndSessionParams{UserID: p.UserID, ID: id})
		if err != nil {
			return nil, fmt.Errorf("end a session: %w", err)
		}
		if n == 0 {
			return nil, core.Missing("session")
		}
		return nil, nil
	})
}

// EndMyOtherSessions signs the caller out everywhere but here.
func (s *Service) EndMyOtherSessions(ctx context.Context, p *core.Principal) (int, error) {
	c := mine
	c.Event, c.Routine = "session.end_others", true
	var n int64
	err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		var err error
		n, err = authn.EndAll(ctx, tx, p.UserID, p.CredentialID)
		return map[string]int64{"ended_sessions": n}, err
	})
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// MyTokens lists the tokens that act for the caller.
func (s *Service) MyTokens(ctx context.Context, p *core.Principal, f admin.TokenFilter) (admin.Page[admin.Token], error) {
	user, err := s.guard.Account(p)
	if err != nil {
		return admin.Page[admin.Token]{}, err
	}
	f.User = user
	return s.tokens(ctx, f)
}

// AgentsForMe lists the agents that the caller can make a token for: with a person behind it, an agent can do no more than that person. Those
// that have no tool in common with the caller come last.
func (s *Service) AgentsForMe(_ context.Context, p *core.Principal) ([]admin.MyAgent, error) {
	user, err := s.guard.Account(p)
	if err != nil {
		return nil, err
	}
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	out := []admin.MyAgent{}
	for _, a := range snap.Agents {
		if a.Active {
			out = append(out, admin.MyAgent{Ref: admin.Ref{ID: a.ID, Slug: a.Slug, Name: a.Name}, Tools: s.usable(snap, user, a.ID, core.TokenScopes)})
		}
	}
	slices.SortFunc(out, func(a, b admin.MyAgent) int {
		return cmp.Or(cmp.Compare(min(b.Tools, 1), min(a.Tools, 1)), strings.Compare(a.Slug, b.Slug))
	})
	return out[:min(len(out), mostShown)], nil
}

// CreateMyToken makes a token with which an agent acts for the caller.
func (s *Service) CreateMyToken(ctx context.Context, p *core.Principal, n admin.NewToken) (*admin.CreatedToken, error) {
	user := whoever(p)
	return s.createToken(ctx, p, mine, n, &user)
}

// RevokeMyToken ends a token that acts for the caller, whoever made it.
func (s *Service) RevokeMyToken(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	user := whoever(p)
	return s.revokeToken(ctx, p, mine, id, &user)
}
