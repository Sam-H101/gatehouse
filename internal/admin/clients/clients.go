// Package clients implements admin.Clients: which OAuth clients exist, which agent each of them acts as, and what people allowed them.
//
// Two rules hold together here. Whoever links a client to an agent that acts on its own hands out the rights of that agent, so they need
// those rights themselves, as the database has them at that moment: the snapshot can be some seconds old, and somebody whose rights have just been
// taken away must not keep them through a client. And whatever takes something away ends the sign-ins that were based on it, in the same transaction.
package clients

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access"
	"example.com/gatehouse/internal/admin/clients/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/grants"
)

const (
	resource = "clients" // see "Names" in docs/architecture.md
	account  = "account"

	kindMetadata   = "metadata"
	kindRegistered = "registered"

	defaultPage = 50
	maxPage     = 200
	maxSearch   = 200
)

// Service implements admin.Clients.
type Service struct {
	guard *admin.Guard
	q     *db.Queries
	oauth config.OAuth
	rules rules
	// own is access.Own: what the caller may do now, as the transaction of a change sees it.
	own func(ctx context.Context, tx pgx.Tx, p *core.Principal) (authz.Authorizer, error)
}

var _ admin.Clients = (*Service)(nil)

// New needs public_url, http.allowed_hosts, auth.external and oauth of the configuration.
func New(g *admin.Guard, c *config.Config) (*Service, error) {
	public, err := httpx.NewGuard(nil)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("clients: public_url is not an address")
	}
	r := rules{public: public, addresses: grants.Addresses{Scheme: u.Scheme, Hosts: append([]string{u.Host}, c.HTTP.AllowedHosts...)}}
	for _, e := range c.Auth.External {
		r.issuers = append(r.issuers, e.Issuer)
	}
	own := func(ctx context.Context, tx pgx.Tx, p *core.Principal) (authz.Authorizer, error) {
		return access.Own(ctx, tx, p)
	}
	return &Service{guard: g, q: db.New(g.Pool), oauth: c.OAuth, rules: r, own: own}, nil
}

// mayRead lets those in who manage clients and those who may see the whole administration.
func (s *Service) mayRead(p *core.Principal) error {
	err := s.guard.May(p, core.AdminClients, resource, core.NoProject)
	if err == nil {
		return nil
	}
	other := s.guard.May(p, core.AdminRead, resource, core.NoProject)
	if other == nil || core.Is(other, core.MissingScope) {
		return other
	}
	return err
}

// ---- Reading ----

// Clients lists the clients by name. Search looks at the name, the client id and the slug of the agent.
func (s *Service) Clients(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Client], error) {
	var page admin.Page[admin.Client]
	if err := s.mayRead(p); err != nil {
		return page, err
	}
	search, limit, err := listing(l)
	if err != nil {
		return page, err
	}
	params := db.ClientsParams{Search: search, MaxRows: limit + 1}
	if l.After != "" {
		at, err := readPlace[clientPlace](l.After)
		if err != nil || !storable(at.Name) {
			return page, badPlace
		}
		params.AfterName, params.AfterID = at.Name, &at.ID
	}
	rows, err := s.read(ctx, s.q, params)
	if err != nil {
		return page, err
	}
	rows, more := cut(rows, limit)
	page.Items = make([]admin.Client, len(rows))
	for i := range rows {
		page.Items[i] = client(&rows[i])
	}
	if more {
		last := rows[len(rows)-1]
		page.Next = place(clientPlace{last.SortName, last.ID})
	}
	return page, nil
}

// Client returns one client. For the kind "metadata", the redirect addresses, grant types and keys are those of the document that the
// authorization server has read last; before the first sign-in there is none.
func (s *Service) Client(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Client, error) {
	if err := s.mayRead(p); err != nil {
		return nil, err
	}
	return s.one(ctx, s.q, id)
}

func (s *Service) one(ctx context.Context, q *db.Queries, id uuid.UUID) (*admin.Client, error) {
	rows, err := s.read(ctx, q, db.ClientsParams{ID: &id, MaxRows: 1})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, core.Missing("client")
	}
	c := client(&rows[0])
	return &c, nil
}

func (s *Service) read(ctx context.Context, q *db.Queries, p db.ClientsParams) ([]db.ClientsRow, error) {
	p.BeganAfter, p.UsedAfter, p.IssuedAfter = s.working()
	rows, err := q.Clients(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("read clients: %w", err)
	}
	return rows, nil
}

// now is the clock of the guard, which can leave it out.
func (s *Service) now() time.Time {
	if s.guard.Now == nil {
		return time.Now()
	}
	return s.guard.Now()
}

// working says since when a grant must have begun and been used, and since when an access token must have been issued, to work now.
func (s *Service) working() (began, used, issued time.Time) {
	now := s.now()
	return now.Add(-s.oauth.RefreshMax), now.Add(-s.oauth.RefreshIdle), now.Add(-s.oauth.AccessToken)
}

func client(r *db.ClientsRow) admin.Client {
	c := admin.Client{
		ID: r.ID, Issuer: r.Issuer, ClientID: r.ClientID, Kind: r.Kind, Name: r.Name, Agent: admin.Ref{ID: r.AgentID, Slug: r.AgentSlug, Name: r.AgentName},
		Approved: r.Approved, Scopes: r.Scopes, HasSecret: r.HasSecret, CreatedAt: r.CreatedAt, Live: int(r.Live), Revision: int(r.Revision), RedirectURIs: []string{}, GrantTypes: []string{},
	}
	switch {
	case r.Issuer != "": // its own server knows the rest
	case r.Kind == kindRegistered:
		c.RedirectURIs, c.GrantTypes, c.AuthMethod, c.JWKS, c.JWKSURI = r.RedirectUris, r.GrantTypes, r.AuthMethod, r.Jwks, value(r.JwksUri)
	case len(r.Document) > 0:
		// What the authorization server stored after it had checked the document. One that cannot be read shows as one that is not there.
		var d document
		if json.Unmarshal(r.Document, &d) == nil {
			c.RedirectURIs, c.GrantTypes = append(c.RedirectURIs, d.RedirectURIs...), append(c.GrantTypes, d.GrantTypes...)
			c.AuthMethod, c.JWKSURI = d.AuthMethod, d.JWKSURI
			if len(d.JWKS) > 0 && d.JWKS.Kind() == '{' {
				c.JWKS = []byte(d.JWKS)
			}
		}
	}
	return c
}

// ClientRequests lists the clients that somebody tried to use and that nobody has decided about, the latest first.
func (s *Service) ClientRequests(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.ClientRequest], error) {
	var page admin.Page[admin.ClientRequest]
	if err := s.mayRead(p); err != nil {
		return page, err
	}
	search, limit, err := listing(l)
	if err != nil {
		return page, err
	}
	params := db.RequestsParams{Search: search, MaxRows: limit + 1}
	if l.After != "" {
		at, err := readPlace[requestPlace](l.After)
		if err != nil || !storable(at.ClientID) || at.Seen.Year() < 1970 || at.Seen.Year() > 9999 {
			return page, badPlace
		}
		params.Before, params.BeforeID = &at.Seen, at.ClientID
	}
	rows, err := s.q.Requests(ctx, params)
	if err != nil {
		return page, fmt.Errorf("read client requests: %w", err)
	}
	rows, more := cut(rows, limit)
	page.Items = make([]admin.ClientRequest, len(rows))
	for i, r := range rows {
		page.Items[i] = admin.ClientRequest{ClientID: r.ClientID, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, Attempts: r.Attempts}
		if r.UserID != nil {
			page.Items[i].RequestedBy = &admin.Ref{ID: *r.UserID, Name: value(r.UserName)}
		}
	}
	if more {
		last := rows[len(rows)-1]
		page.Next = place(requestPlace{last.LastSeen, last.ClientID})
	}
	return page, nil
}

// ---- Pages ----

type clientPlace struct {
	Name string
	ID   uuid.UUID
}

type requestPlace struct {
	Seen     time.Time
	ClientID string
}

var badPlace = &core.Error{Kind: core.Invalid, Field: "after", Message: "this is not the end of a page of this list"}

// place names the last row of a page. It says nothing that the page did not show, and whoever changes it gets another part of the same list.
func place(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // strings, ids and times from the database
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func readPlace[T any](s string) (at T, err error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return at, err
	}
	err = json.Unmarshal(b, &at, json.RejectUnknownMembers(true))
	return at, err
}

func listing(l admin.Listing) (search string, limit int32, err error) {
	search = strings.TrimSpace(l.Search)
	if len(search) > maxSearch || !storable(search) {
		return "", 0, &core.Error{Kind: core.Invalid, Field: "search", Message: fmt.Sprintf("search for a text of at most %d characters", maxSearch)}
	}
	if l.Limit <= 0 {
		return search, defaultPage, nil
	}
	return search, int32(min(l.Limit, maxPage)), nil //nolint:gosec // G115: bounded on this line
}

// cut removes the row that was only read to see whether there are more.
func cut[T any](rows []T, limit int32) (page []T, more bool) {
	if len(rows) > int(limit) {
		return rows[:limit], true
	}
	return rows, false
}

// storable reports whether PostgreSQL takes s as text.
func storable(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}
