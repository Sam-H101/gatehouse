package clients

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/clients/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
)

// about is what the audit log keeps of an edit. Keys stand there as thumbprints, which tell whether one was exchanged.
type about struct {
	ID           *uuid.UUID `json:"id,omitempty"`
	Issuer       string     `json:"issuer,omitempty"`
	ClientID     string     `json:"client_id,omitempty"`
	Kind         string     `json:"kind,omitempty"`
	Name         string     `json:"name,omitempty"`
	Agent        *uuid.UUID `json:"agent,omitempty"`
	Approved     *bool      `json:"approved,omitempty"`
	Scopes       []string   `json:"scopes,omitempty"`
	RedirectURIs []string   `json:"redirect_uris,omitempty"`
	GrantTypes   []string   `json:"grant_types,omitempty"`
	AuthMethod   string     `json:"auth_method,omitempty"`
	Keys         []string   `json:"keys,omitempty"`
	JWKSURI      string     `json:"jwks_uri,omitempty"`
}

func describe(id uuid.UUID, e *admin.ClientEdit) (about, error) {
	keys, err := thumbprints(e.JWKS)
	return about{
		ID: &id, Issuer: e.Issuer, ClientID: e.ClientID, Kind: e.Kind, Name: e.Name, Agent: &e.Agent, Approved: &e.Approved, Scopes: e.Scopes,
		RedirectURIs: e.RedirectURIs, GrantTypes: e.GrantTypes, AuthMethod: e.AuthMethod, Keys: keys, JWKSURI: e.JWKSURI,
	}, err
}

// outcome of a change, for the audit log.
type outcome struct {
	Gives   []string       `json:"gives,omitempty"`
	Takes   []string       `json:"takes,omitempty"`
	Before  map[string]any `json:"before,omitempty"` // what the changed values were
	Revoked int64          `json:"revoked_grants"`
	Forgot  int64          `json:"withdrawn_consents,omitempty"`
	// Standing are the standing permissions that people gave to the agent as which they let the client act.
	Standing int64 `json:"ended_standing_permissions,omitempty"`
}

// forget deletes what people allowed a client, and ends their standing permissions for it. After the grants, see withdraw.
//
// The people of a client of another issuer gave their consent there, and nobody here knows who they are. So everybody is asked again who lets the agent go on
// without asking. A consent for the same id is about a client of ours, and stays.
func (o *outcome) forget(ctx context.Context, tx pgx.Tx, p *core.Principal, c *admin.ClientEdit) (err error) {
	if c.Issuer != "" {
		o.Standing, err = approvals.EndStandingOf(ctx, tx, approvals.Whose{Agent: c.Agent}, p.UserID)
		return err
	}
	if o.Standing, err = approvals.EndStandingOf(ctx, tx, approvals.Whose{ClientID: c.ClientID}, p.UserID); err != nil {
		return err
	}
	if o.Forgot, err = db.New(tx).DeleteConsentsOfClient(ctx, c.ClientID); err != nil {
		return fmt.Errorf("forget consents: %w", err)
	}
	return nil
}

// may asks the policy before anything is looked up or checked. A refusal goes through Change, which writes it into the log.
func (s *Service) may(ctx context.Context, p *core.Principal, c admin.Change) error {
	if s.guard.Can(p, c.Action, c.Resource, c.Project) {
		return nil
	}
	return s.guard.Change(ctx, p, c, func(context.Context, pgx.Tx) (any, error) {
		return nil, core.Errorf(core.Conflict, "your rights have just changed; try again")
	})
}

// CreateClient registers a client and links it to an agent. A registered client gets an id, and a secret when it signs in with one.
func (s *Service) CreateClient(ctx context.Context, p *core.Principal, e admin.ClientEdit) (*admin.CreatedClient, error) {
	c := admin.Change{Event: "oauth.client.create", Action: core.AdminClients, Resource: resource, Policy: true}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	e, err := s.rules.clean(e, false)
	if err != nil {
		return nil, err
	}
	if e.ClientID == "" {
		// Never in the form of a UUID, because those are the ids of people, and never like that of a client that registered itself.
		e.ClientID = "client-" + strings.ToLower(rand.Text())
	}
	id := uuid.NewV7()
	if c.Detail, err = describe(id, &e); err != nil {
		return nil, err
	}
	c.Names = &admin.Names{Client: &admin.Ref{ID: id, Name: e.Name}}

	made := &admin.CreatedClient{}
	var secret, stored string
	if hasSecret(e.AuthMethod) {
		secret, stored = grants.NewSecret()
	}
	err = s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		own, err := s.again(ctx, tx, p)
		if err != nil {
			return nil, err
		}
		if err := s.covers(ctx, q, own, p, e.Agent); err != nil {
			return nil, err
		}
		if err := q.Insert(ctx, db.InsertParams{
			ID: id, Issuer: e.Issuer, ClientID: e.ClientID, Kind: e.Kind, Name: e.Name, AgentID: e.Agent, Status: status(e.Approved), Scopes: e.Scopes,
			RedirectUris: e.RedirectURIs, GrantTypes: e.GrantTypes, AuthMethod: e.AuthMethod, SecretHash: optional(stored), Jwks: e.JWKS,
			JwksUri: optional(e.JWKSURI), CreatedBy: person(p),
		}); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" { // unique_violation
				return nil, core.Errorf(core.Conflict, "this client ID is in use already").Because(err)
			}
			return nil, fmt.Errorf("store a client: %w", err)
		}
		if e.Issuer == "" {
			if _, err := q.DeleteRequest(ctx, e.ClientID); err != nil {
				return nil, fmt.Errorf("remove the request of a client: %w", err)
			}
		}
		now, err := s.one(ctx, q, id)
		if err == nil {
			made.Client = *now
		}
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	made.Secret = secret
	return made, nil
}

// UpdateClient replaces what a client may do and how it proves who it is. Its issuer, id and kind stay: leave them empty or as they are.
// After a change to an authentication with a secret, the client can sign in once NewClientSecret has made one.
func (s *Service) UpdateClient(ctx context.Context, p *core.Principal, id uuid.UUID, e admin.ClientEdit) (*admin.Client, error) {
	c := admin.Change{Event: "oauth.client.update", Action: core.AdminClients, Resource: resource, Detail: about{ID: &id}}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	before, err := stored(ctx, s.q, id)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		field string
		to    *string
		is    string
	}{{"issuer", &e.Issuer, before.Issuer}, {"client_id", &e.ClientID, before.ClientID}, {"kind", &e.Kind, before.Kind}} {
		if *f.to != "" && *f.to != f.is {
			return nil, invalid(f.field, "cannot be changed: make a new one")
		}
		*f.to = f.is
	}
	if e, err = s.rules.clean(e, true); err != nil {
		return nil, err
	}
	expected, err := compare(before, &e)
	if err != nil {
		return nil, err
	}
	if c.Detail, err = describe(id, &e); err != nil {
		return nil, err
	}
	c.Names = &admin.Names{Client: &admin.Ref{ID: id, Name: before.Name}}
	// A new name is what people read before they consent, so it needs a fresh sign-in as well.
	c.Routine = len(expected.gives) == 0 && e.Name == before.Name && e.Revision == before.Revision
	c.Policy = !c.Routine

	var after *admin.Client
	err = s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		own, err := s.again(ctx, tx, p)
		if err != nil {
			return nil, err
		}
		now, err := lock(ctx, q, id)
		if err != nil {
			return nil, err
		}
		d, err := compare(now, &e)
		if err != nil {
			return nil, err
		}
		if now.Revision != e.Revision { // so what was compared before the transaction is what is compared here, and Routine is still right
			return nil, core.Errorf(core.Conflict, "somebody has changed this in the meantime; load it again")
		}
		if len(d.gives) > 0 {
			if err := s.covers(ctx, q, own, p, e.Agent); err != nil {
				return nil, err
			}
		}
		if err := q.Update(ctx, db.UpdateParams{
			ID: id, Name: e.Name, AgentID: e.Agent, Status: status(e.Approved), Scopes: e.Scopes, RedirectUris: e.RedirectURIs, GrantTypes: e.GrantTypes,
			AuthMethod: e.AuthMethod, Jwks: e.JWKS, JwksUri: optional(e.JWKSURI), KeepSecret: hasSecret(e.AuthMethod),
			ProvesAnew: d.proof(), By: person(p),
		}); err != nil {
			return nil, fmt.Errorf("store a client: %w", err)
		}
		out := outcome{Gives: d.gives, Takes: d.takes}
		if out.Before, err = changed(now, &e, &d); err != nil {
			return nil, err
		}
		if len(d.takes) > 0 {
			if out.Revoked, err = revoke(ctx, tx, now, "client changed: "+strings.Join(d.takes, ", ")); err != nil {
				return nil, err
			}
		}
		if now.Agent != e.Agent {
			// People allowed the client what it could do as the other agent. This one may be able to do more in their name.
			if err := out.forget(ctx, tx, p, now); err != nil {
				return nil, err
			}
		}
		after, err = s.one(ctx, q, id)
		return out, err
	})
	if err != nil {
		return nil, err
	}
	return after, nil
}

// NewClientSecret replaces the secret of a client. The old one ends at once, with everything that the client got with it.
func (s *Service) NewClientSecret(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.CreatedClient, error) {
	c := admin.Change{Event: "oauth.client.secret", Action: core.AdminClients, Resource: resource, Detail: about{ID: &id}, Names: &admin.Names{}, Policy: true}
	made := &admin.CreatedClient{}
	secret, stored := grants.NewSecret()
	err := s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		own, err := s.again(ctx, tx, p)
		if err != nil {
			return nil, err
		}
		now, err := lock(ctx, q, id)
		if err != nil {
			return nil, err
		}
		c.Names.Client = &admin.Ref{ID: id, Name: now.Name}
		if !hasSecret(now.AuthMethod) {
			return nil, core.Errorf(core.Invalid, "it does not sign in with a secret")
		}
		// Whoever has the secret can act as the client, and the caller is about to see it.
		if err := s.covers(ctx, q, own, p, now.Agent); err != nil {
			return nil, err
		}
		if err := q.SetSecret(ctx, db.SetSecretParams{ID: id, SecretHash: stored, By: person(p)}); err != nil {
			return nil, fmt.Errorf("store a client secret: %w", err)
		}
		var out outcome
		if out.Revoked, err = revoke(ctx, tx, now, "client secret replaced"); err != nil {
			return nil, err
		}
		after, err := s.one(ctx, q, id)
		if err == nil {
			made.Client = *after
		}
		return out, err
	})
	if err != nil {
		return nil, err
	}
	made.Secret = secret
	return made, nil
}

// DeleteClient removes a client with its grants, and what people allowed it: whoever registers the same client again has to ask them anew.
func (s *Service) DeleteClient(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	c := admin.Change{Event: "oauth.client.delete", Action: core.AdminClients, Resource: resource, Detail: about{ID: &id}, Names: &admin.Names{}, Routine: true}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		now, err := lock(ctx, q, id)
		if err != nil {
			return nil, err
		}
		c.Names.Client = &admin.Ref{ID: id, Name: now.Name}
		if err := q.Delete(ctx, id); err != nil {
			return nil, fmt.Errorf("delete a client: %w", err)
		}
		var out struct {
			about // the client as it was: nothing else remembers it
			outcome
		}
		if out.about, err = describe(id, now); err != nil {
			return nil, err
		}
		if now.Issuer == "" {
			if out.Revoked, err = revoke(ctx, tx, now, "client deleted"); err != nil {
				return nil, err
			}
		}
		if err := out.forget(ctx, tx, p, now); err != nil {
			return nil, err
		}
		if now.Issuer != "" {
			return out, nil
		}
		if err := q.DeleteDocument(ctx, now.ClientID); err != nil {
			return nil, fmt.Errorf("forget a client document: %w", err)
		}
		return out, nil
	})
}

// DismissClientRequest takes a client off the list of those that wait. It comes back when somebody tries to use it again.
func (s *Service) DismissClientRequest(ctx context.Context, p *core.Principal, clientID string) error {
	c := admin.Change{
		Event: "oauth.client_request.dismiss", Action: core.AdminClients, Resource: resource, Detail: about{ClientID: short(clientID)}, Routine: true,
	}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		if !identifier(clientID) {
			return nil, core.Missing("client request")
		}
		n, err := db.New(tx).DeleteRequest(ctx, clientID)
		if err != nil {
			return nil, fmt.Errorf("remove the request of a client: %w", err)
		}
		if n == 0 {
			return nil, core.Missing("client request")
		}
		return nil, nil
	})
}

// ---- Rules about what is stored ----

// again asks once more whether the caller manages clients, now that the policy cannot change any more, and returns their rights for covers.
func (s *Service) again(ctx context.Context, tx pgx.Tx, p *core.Principal) (authz.Authorizer, error) {
	own, err := s.own(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	_, err = admin.Ask(own, p, core.AdminClients, resource, core.NoProject, s.now())
	return own, err
}

// covers holds the caller to the rule that nobody gives away more than they have. An agent that needs a person behind it gives a client
// nothing that this person does not have, so it is about headless agents only. Making an agent headless later needs a check of its own.
//
// An API token cannot give such an agent to a client at all: the token has an end and perhaps networks, and a client has neither.
func (s *Service) covers(ctx context.Context, q *db.Queries, own authz.Authorizer, p *core.Principal, agent uuid.UUID) error {
	a, err := q.LockAgent(ctx, agent)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("agent", "there is no such agent")
	}
	if err != nil {
		return fmt.Errorf("read an agent: %w", err)
	}
	if !a.Headless {
		return nil
	}
	if p.Credential == core.APIToken {
		return core.Errorf(core.Forbidden, "%s acts on its own, so an app for it could do more than the token that asks for this: it has no end and works from everywhere. "+
			"Sign in to Gatehouse in a browser to do this", a.Slug)
	}
	roles, err := q.AgentGrants(ctx, db.AgentGrantsParams{AgentID: &agent, Now: s.now()})
	if err != nil {
		return fmt.Errorf("read the roles of an agent: %w", err)
	}
	for _, r := range roles {
		list, err := authz.ParseGrants(r.Grants)
		if err != nil { // it allows nothing now, but would when somebody repairs it
			return core.Errorf(core.Conflict, "the role %s of the agent %s cannot be read, so nobody can say what this would give away", r.Name, a.Slug).Because(err)
		}
		// Somebody whose own role ends must not keep it through a client that goes on.
		until := authz.Forever
		if r.ExpiresAt != nil {
			until = *r.ExpiresAt
		}
		for _, at := range []time.Time{s.now(), until} {
			if err := own.Covers(p, list, value(r.ProjectID), at); err != nil {
				return err
			}
		}
	}
	return nil
}

// difference says what an edit gives to whoever runs the client, and what it takes away. An exchange is both.
type difference struct{ gives, takes []string }

func (d *difference) list(field string, old, to []string) (more, fewer bool) {
	more = slices.ContainsFunc(to, func(s string) bool { return !slices.Contains(old, s) })
	fewer = slices.ContainsFunc(old, func(s string) bool { return !slices.Contains(to, s) })
	if more {
		d.gives = append(d.gives, field)
	}
	if fewer {
		d.takes = append(d.takes, field)
	}
	return more, fewer
}

// proof reports whether the client proves itself with something else than before.
func (d *difference) proof() bool {
	return slices.ContainsFunc(d.gives, func(field string) bool { return field == "auth_method" || field == "jwks" || field == "jwks_uri" })
}

// changed says what the values were that an edit changes. The names are those in about.
func changed(old, to *admin.ClientEdit, d *difference) (map[string]any, error) {
	keys, err := thumbprints(old.JWKS)
	if err != nil {
		return nil, err
	}
	all := map[string]any{
		"approved": old.Approved, "agent": old.Agent, "scopes": old.Scopes, "redirect_uris": old.RedirectURIs, "grant_types": old.GrantTypes,
		"auth_method": old.AuthMethod, "jwks": keys, "jwks_uri": old.JWKSURI,
	}
	out := map[string]any{}
	for _, field := range slices.Concat(d.gives, d.takes) {
		out[field] = all[field]
	}
	if out["jwks"] != nil {
		delete(out, "jwks")
		out["keys"] = keys
	}
	if old.Name != to.Name {
		out["name"] = old.Name
	}
	return out, nil
}

func compare(old, to *admin.ClientEdit) (d difference, err error) {
	exchanged := func(field string, yes bool) {
		if yes {
			d.gives, d.takes = append(d.gives, field), append(d.takes, field)
		}
	}
	switch {
	case to.Approved && !old.Approved:
		d.gives = append(d.gives, "approved")
	case old.Approved && !to.Approved:
		d.takes = append(d.takes, "approved")
	}
	exchanged("agent", old.Agent != to.Agent)
	d.list("scopes", old.Scopes, to.Scopes)
	if more, fewer := d.list("redirect_uris", old.RedirectURIs, to.RedirectURIs); more && !fewer {
		d.takes = append(d.takes, "redirect_uris") // people consented to the addresses that they saw, and those have changed
	}
	d.list("grant_types", old.GrantTypes, to.GrantTypes)
	exchanged("auth_method", old.AuthMethod != to.AuthMethod)
	was, err := thumbprints(old.JWKS)
	if err != nil {
		return d, err
	}
	is, err := thumbprints(to.JWKS)
	if err != nil {
		return d, err
	}
	d.list("jwks", was, is)
	exchanged("jwks_uri", old.JWKSURI != to.JWKSURI)
	return d, nil
}

// revoke ends the grants of a client of the built-in server. A client of another one can have the same id, and its tokens stop working by
// what the snapshot says about it.
func revoke(ctx context.Context, tx pgx.Tx, c *admin.ClientEdit, reason string) (int64, error) {
	if c.Issuer != "" {
		return 0, nil
	}
	return grants.Revoke(ctx, tx, grants.Which{ClientID: c.ClientID}, reason)
}

func lock(ctx context.Context, q *db.Queries, id uuid.UUID) (*admin.ClientEdit, error) {
	if _, err := q.LockClient(ctx, id); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("lock a client: %w", err)
	}
	return stored(ctx, q, id)
}

// stored reads what a client is now, in the form of an edit that changes nothing.
func stored(ctx context.Context, q *db.Queries, id uuid.UUID) (*admin.ClientEdit, error) {
	r, err := q.Stored(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, core.Missing("client")
	}
	if err != nil {
		return nil, fmt.Errorf("read a client: %w", err)
	}
	return &admin.ClientEdit{
		Issuer: r.Issuer, ClientID: r.ClientID, Kind: r.Kind, Name: r.Name, Agent: r.AgentID, Approved: r.Approved, Scopes: r.Scopes,
		RedirectURIs: r.RedirectUris, GrantTypes: r.GrantTypes, AuthMethod: r.AuthMethod, JWKS: r.Jwks, JWKSURI: value(r.JwksUri),
		Revision: int(r.Revision),
	}, nil
}

func status(approved bool) string {
	if approved {
		return "approved"
	}
	return "blocked"
}

func person(p *core.Principal) *uuid.UUID {
	if !p.HasUser() {
		return nil
	}
	return &p.UserID
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// identifier reports whether s can be the name of a client or a resource in the database at all.
func identifier(s string) bool { return s != "" && len(s) <= maxAddress && storable(s) }

func short(s string) string { return s[:min(len(s), maxAddress)] }
