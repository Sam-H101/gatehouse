package clients

import (
	"context"
	"fmt"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/clients/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
)

// MyConsents lists what the caller allowed clients, the latest first.
func (s *Service) MyConsents(ctx context.Context, p *core.Principal) ([]admin.Consent, error) {
	user, err := s.guard.Account(p)
	if err != nil {
		return nil, err
	}
	return s.consents(ctx, user)
}

// UserConsents is the same about somebody else.
func (s *Service) UserConsents(ctx context.Context, p *core.Principal, user uuid.UUID) ([]admin.Consent, error) {
	if err := s.mayRead(p); err != nil {
		return nil, err
	}
	if there, err := s.q.UserExists(ctx, user); err != nil {
		return nil, fmt.Errorf("look for a person: %w", err)
	} else if !there {
		return nil, core.Missing("user")
	}
	return s.consents(ctx, user)
}

func (s *Service) consents(ctx context.Context, user uuid.UUID) ([]admin.Consent, error) {
	q := db.ConsentsParams{UserID: user}
	q.BeganAfter, q.UsedAfter, q.IssuedAfter = s.working()
	rows, err := s.q.Consents(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("read consents: %w", err)
	}
	out := make([]admin.Consent, len(rows))
	for i, r := range rows {
		out[i] = admin.Consent{
			ClientID: r.ClientID, Client: r.ClientID, Resource: r.Resource, Scopes: r.Scopes, GrantedAt: r.GrantedAt, UsedAt: r.UsedAt, Live: int(r.Live),
		}
		if r.ClientName != nil { // the client may be gone; what the person allowed is still there to be withdrawn
			out[i].Client = *r.ClientName
			out[i].Agent = admin.Ref{ID: value(r.AgentID), Slug: value(r.AgentSlug), Name: value(r.AgentName)}
		}
	}
	return out, nil
}

// WithdrawMyConsent takes back what the caller allowed a client. The client's sign-ins for the caller end at once.
func (s *Service) WithdrawMyConsent(ctx context.Context, p *core.Principal, clientID, resource string) error {
	var user uuid.UUID
	if p != nil { // the guard answers nobody
		user = p.UserID
	}
	return s.withdraw(ctx, p, admin.Change{Action: core.AccountManage, Resource: account}, user, clientID, resource)
}

// WithdrawConsent does the same for somebody else.
func (s *Service) WithdrawConsent(ctx context.Context, p *core.Principal, user uuid.UUID, clientID, of string) error {
	return s.withdraw(ctx, p, admin.Change{Action: core.AdminClients, Resource: resource}, user, clientID, of)
}

func (s *Service) withdraw(ctx context.Context, p *core.Principal, c admin.Change, user uuid.UUID, clientID, of string) error {
	c.Event, c.Routine, c.Names = "oauth.consent.withdraw", true, &admin.Names{Kind: authz.UserSubject, Subject: &admin.Ref{ID: user}}
	c.Detail = struct {
		User     uuid.UUID `json:"user"`
		ClientID string    `json:"client_id"`
		Resource string    `json:"resource"`
	}{user, short(clientID), short(of)}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		if user == (uuid.UUID{}) { // grants.Revoke would take it for "everybody"
			return nil, core.Missing("consent")
		}
		if !identifier(clientID) || !identifier(of) {
			return nil, core.Missing("consent")
		}
		q := db.New(tx)
		named, err := q.Named(ctx, db.NamedParams{ClientID: clientID, UserID: user})
		if err != nil {
			return nil, fmt.Errorf("read the names of a client and a person: %w", err)
		}
		if c.Names.Subject.Name = named.UserName; named.ClientName != "" {
			c.Names.Client = &admin.Ref{ID: named.ClientRow, Name: named.ClientName}
		}
		// A grant does not name its resource, so this ends those for all of them. Too much is right here, too little would not be. The grants
		// come first, as when a client is deleted: in another order, the two would wait for each other.
		revoked, err := grants.Revoke(ctx, tx, grants.Which{User: user, ClientID: clientID}, "consent withdrawn")
		if err != nil {
			return nil, err
		}
		// What the person allowed the agent to do without asking ends as well, also when they use another app that acts as the same agent: it asks
		// once more, which does no harm.
		standing, err := approvals.EndStandingOf(ctx, tx, approvals.Whose{User: user, ClientID: clientID}, p.UserID)
		if err != nil {
			return nil, err
		}
		n, err := q.DeleteConsent(ctx, db.DeleteConsentParams{UserID: user, ClientID: clientID, Resource: of})
		if err != nil {
			return nil, fmt.Errorf("withdraw a consent: %w", err)
		}
		if n == 0 {
			return nil, core.Missing("consent")
		}
		return outcome{Revoked: revoked, Forgot: n, Standing: standing}, nil
	})
}
