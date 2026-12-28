// Package connectors implements admin.Connectors and admin.ConnectorSignIns: internal APIs and MCP servers, the operations of them that are tools, the documents they
// are imported from, and the sign-in of a person at such a server.
//
// Three rules hold together here. A credential goes only to the address that it was entered for, so a new address needs it again, and ends the sign-in of a
// person. What a document says is text of somebody else: it becomes a tool only when a person has chosen it and has switched it on, and a later document
// changes nothing that a person decided. And whoever may not see a connector hears the same as for one that does not exist.
package connectors

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/connectors/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/tools/connector"
)

// Runtime is what sends the calls of the tools. *connector.Runtime fits.
type Runtime interface {
	Probe(ctx context.Context, s *connector.Settings) *connector.Reached
	// ReadTools is for connectors of the kind connector.MCP.
	ReadTools(ctx context.Context, s *connector.Settings) (*connector.Offer, error)
	// Health is false before the first call.
	Health(id uuid.UUID) (connector.Health, bool)

	// For the sign-in of a person. Nothing but FindSignIn may be called before that person has seen the hosts.
	FindSignIn(ctx context.Context, s *connector.Settings) (*connector.Way, error)
	Register(ctx context.Context, s *connector.Settings, w *connector.Way, redirect string, asked []string) (*connector.Client, error)
	Exchange(ctx context.Context, s *connector.Settings, b *connector.Begun, code string) (*connector.Received, error)
	RevokeSoon(ctx context.Context, s *connector.Settings, g *connector.Grant) <-chan error
}

// Options are what a Service needs besides the Guard.
type Options struct {
	Box      secrets.Box
	Runtime  Runtime
	Opened   *httpx.Opened // egress.private_networks: what a connector may name
	Importer Importer      // nil: this installation has no executor, and documents cannot be imported
	// PublicURL is public_url, without a slash at its end: people come back to it from an authorization server. Without it nobody can sign in at a server.
	PublicURL string
}

// Service implements admin.Connectors and admin.ConnectorSignIns.
type Service struct {
	guard *admin.Guard
	q     *db.Queries
	o     Options

	mu      sync.Mutex
	testing map[uuid.UUID]bool          // connectors
	tests   map[uuid.UUID]*rate.Limiter // of a person or an agent
}

var _ admin.Connectors = (*Service)(nil)

// New needs a Box and a Runtime.
func New(g *admin.Guard, o Options) (*Service, error) {
	if o.Box == nil || o.Runtime == nil {
		return nil, errors.New("connectors: a box for the credentials and a runtime are needed")
	}
	return &Service{guard: g, q: db.New(g.Pool), o: o, testing: map[uuid.UUID]bool{}, tests: map[uuid.UUID]*rate.Limiter{}}, nil
}

func (s *Service) now() time.Time {
	if s.guard.Now == nil {
		return time.Now()
	}
	return s.guard.Now()
}

func resource(slug string) string { return "connector/" + slug }

// ConnectorProjects lists the projects for the form for a new connector.
func (s *Service) ConnectorProjects(_ context.Context, p *core.Principal) ([]admin.Ref, error) {
	return s.guard.Projects(p, core.AdminTools, resource("*"))
}

// ---- Who sees what ----

// viewer answers for one caller and one request what they see.
type viewer struct {
	s     *Service
	p     *core.Principal
	tools []string // see usable
	asked bool
}

func (s *Service) viewer(p *core.Principal) *viewer { return &viewer{s: s, p: p} }

// reads reports whether the caller sees a connector with its settings. The error is there when only the scope of a token is in the way.
func (v *viewer) reads(slug string, project uuid.UUID) (bool, error) {
	var scope error
	for _, action := range []core.Action{core.AdminRead, core.AdminTools} {
		err := v.s.guard.May(v.p, action, resource(slug), project)
		switch {
		case err == nil:
			return true, nil
		case core.Is(err, core.MissingScope):
			scope = err
		case !core.Is(err, core.Forbidden):
			return false, err // the policy cannot be read, or nobody has signed in
		}
	}
	return false, scope
}

// usable are the slugs of the operations that the caller can use as tools, sorted.
func (v *viewer) usable(slug string) ([]string, error) {
	if !v.asked {
		snap, err := v.s.guard.Snapshots.Get()
		if err != nil {
			return nil, err
		}
		as := v.p
		if as.Credential == core.Session { // a person at a browser sees what their apps could use
			as = &core.Principal{UserID: v.p.UserID, Credential: core.APIToken, Scopes: core.TokenScopes}
		}
		v.tools, v.asked = snap.Policy.VisibleTools(as, v.s.now()), true
	}
	prefix := connector.ToolName(slug, "")
	from, _ := slices.BinarySearch(v.tools, prefix)
	var out []string
	for _, name := range v.tools[from:] {
		operation, ok := strings.CutPrefix(name, prefix)
		if !ok {
			break
		}
		out = append(out, operation)
	}
	return out, nil
}

// view is a connector as one caller sees it.
type view struct {
	*db.ConnectorsRow
	whole bool     // with settings
	only  []string // otherwise: the operations they can use
}

// see says how the caller sees a connector, or nil when they do not. The error may be about the scope of the token.
func (v *viewer) see(r *db.ConnectorsRow) (*view, error) {
	whole, err := v.reads(r.Slug, r.ProjectID)
	if whole {
		return &view{ConnectorsRow: r, whole: true}, nil
	}
	if err != nil && !core.Is(err, core.MissingScope) {
		return nil, err
	}
	only, usable := v.usable(r.Slug)
	if usable != nil {
		return nil, usable
	}
	if len(only) > 0 {
		return &view{ConnectorsRow: r, only: only}, nil
	}
	return nil, err
}

// find reads a connector for a caller who sees it.
func (s *Service) find(ctx context.Context, p *core.Principal, slug string) (*view, error) {
	r, err := s.row(ctx, s.q, slug)
	if err != nil {
		return nil, err
	}
	v, err := s.viewer(p).see(r)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, missing
	}
	return v, nil
}

var missing = core.Missing("connector")

func (s *Service) row(ctx context.Context, q *db.Queries, slug string) (*db.ConnectorsRow, error) {
	if !connectorSlug.MatchString(slug) {
		return nil, missing
	}
	rows, err := q.Connectors(ctx, db.ConnectorsParams{One: slug, MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read a connector: %w", err)
	}
	if len(rows) == 0 {
		return nil, missing
	}
	return &rows[0], nil
}

// ---- Reading ----

// Connectors lists the connectors that the caller may see by slug. Search looks at the name and the slug.
func (s *Service) Connectors(ctx context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Connector], error) {
	page := admin.Page[admin.Connector]{Items: []admin.Connector{}}
	search, limit, err := listing(f.Listing)
	if err != nil {
		return page, err
	}
	params := db.ConnectorsParams{Search: search, After: f.After, MaxRows: maxPage}
	if f.After != "" && !connectorSlug.MatchString(f.After) {
		return page, badPlace
	}
	if f.Project != core.NoProject {
		params.Project = &f.Project
	}
	viewer := s.viewer(p)
	var scope error
	for {
		rows, err := s.q.Connectors(ctx, params)
		if err != nil {
			return page, fmt.Errorf("read connectors: %w", err)
		}
		for i := range rows {
			v, err := viewer.see(&rows[i])
			if core.Is(err, core.MissingScope) {
				scope = err
				continue
			}
			if err != nil {
				return page, err
			}
			if v == nil {
				continue
			}
			if len(page.Items) == limit {
				page.Next = page.Items[limit-1].Slug
				return page, nil
			}
			c, err := s.connector(v)
			if err != nil {
				return page, err
			}
			page.Items = append(page.Items, *c)
		}
		if len(rows) < maxPage {
			break
		}
		params.After = rows[len(rows)-1].Slug
	}
	if len(page.Items) == 0 && scope != nil && f.After == "" && search == "" {
		return page, scope // an empty list would say that there is nothing
	}
	return page, nil
}

// Connector returns one connector.
func (s *Service) Connector(ctx context.Context, p *core.Principal, slug string) (*admin.Connector, error) {
	v, err := s.find(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	return s.connector(v)
}

// connector makes what the caller gets.
func (s *Service) connector(v *view) (*admin.Connector, error) {
	r := v.ConnectorsRow
	c := &admin.Connector{
		ID: r.ID, Slug: r.Slug, Name: r.Name, Description: r.Description, Kind: admin.ConnectorKind(r.Kind), Project: admin.Ref{ID: r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName},
		Networks: r.AllowNetworks, Active: r.Active, Operations: int(r.Operations), Drafts: int(r.Drafts), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		Revision: int(r.Revision),
	}
	if !v.whole {
		c.Networks, c.Operations, c.Drafts = nil, len(v.only), 0
		return c, nil
	}
	c.BaseURL, c.HasCredential, c.CA = r.BaseUrl, r.SecretID != nil, value(r.CaPem)
	c.TimeoutMS, c.MaxRequest, c.MaxResponse = int(r.TimeoutMs), int(r.MaxRequest), int(r.MaxResponse)
	c.UpdatedBy = ref(r.UpdatedBy, r.UpdatedByName)
	if err := json.Unmarshal(r.Auth, &c.Auth); err != nil {
		return nil, fmt.Errorf("the way to sign in of the connector %s: %w", r.Slug, err)
	}
	if h, ok := s.o.Runtime.Health(r.ID); ok && r.Active {
		c.Health = &admin.ConnectorHealth{State: h.State, Failures: h.Failures, RetryAt: h.RetryAt}
	}
	c.SignIn = signIn(r)
	return c, nil
}

func ref(id *uuid.UUID, name *string) *admin.Ref {
	if id == nil {
		return nil
	}
	return &admin.Ref{ID: *id, Name: value(name)}
}

func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func person(p *core.Principal) *uuid.UUID {
	if !p.HasUser() {
		return nil
	}
	return &p.UserID
}
