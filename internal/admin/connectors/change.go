package connectors

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/time/rate"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/connectors/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector"
)

// Defaults of a new connector.
const (
	defaultTimeout = 15_000 // ms
	defaultSize    = 1 << 20
)

// what describes a change of a connector that exists.
type what struct {
	event   string
	detail  any
	routine bool
}

// change makes a change with the connector locked. Whoever does not see the connector hears that it is not there; the log knows better.
func (s *Service) change(ctx context.Context, p *core.Principal, slug string, w what, do func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error)) error {
	r, c, err := s.aim(ctx, p, slug, w)
	if err != nil {
		return err
	}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		id, err := q.Lock(ctx, slug)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("lock a connector: %w", err)
		}
		now, err := s.row(ctx, q, slug)
		if err != nil {
			return nil, err
		}
		if id != r.ID || now.ProjectID != r.ProjectID { // another one has the name now, and the caller may have no right to it
			return nil, core.Errorf(core.Conflict, "the connector was deleted and made again in the meantime; load it again")
		}
		return do(ctx, q, now)
	})
}

// aim reads the connector and makes sure that the caller may change it.
func (s *Service) aim(ctx context.Context, p *core.Principal, slug string, w what) (*db.ConnectorsRow, admin.Change, error) {
	c := admin.Change{Event: w.event, Action: core.AdminTools, Resource: resource(slug), Detail: w.detail, Routine: w.routine}
	r, err := s.row(ctx, s.q, slug)
	if err != nil {
		return nil, c, err
	}
	c.Project, c.Names = r.ProjectID, &admin.Names{Connector: &admin.Ref{ID: r.ID, Slug: r.Slug, Name: r.Name}}
	if err := s.may(ctx, p, c); err != nil {
		if core.Is(err, core.Forbidden) {
			if v, see := s.viewer(p).see(r); see == nil && v == nil {
				err = missing
			}
		}
		return nil, c, err
	}
	return r, c, nil
}

// may asks the policy, and for a fresh sign-in if the change needs one, before anything expensive or telling happens. A refusal goes through
// Change, which writes it into the log.
func (s *Service) may(ctx context.Context, p *core.Principal, c admin.Change) error {
	fresh := c.Routine || p == nil || p.Credential != core.Session || s.now().Sub(p.SignedInAt).Abs() <= s.guard.Fresh
	if fresh && s.guard.Can(p, c.Action, c.Resource, c.Project) {
		return nil
	}
	return s.guard.Change(ctx, p, c, func(context.Context, pgx.Tx) (any, error) {
		return nil, core.Errorf(core.Conflict, "your rights have just changed; try again")
	})
}

var stale = core.Errorf(core.Conflict, "somebody has changed this in the meantime; load it again")

// about is what the audit log keeps of the settings of a connector.
type about struct {
	Name        string               `json:"name,omitempty"`
	Description string               `json:"description,omitempty"`
	Kind        admin.ConnectorKind  `json:"kind,omitempty"`
	BaseURL     string               `json:"base_url,omitempty"`
	Auth        *admin.ConnectorAuth `json:"auth,omitempty"`
	Credential  string               `json:"credential,omitempty"` // new, kept or forgotten; never the credential
	SignIn      string               `json:"sign_in,omitempty"`    // of a person: kept or forgotten
	CA          string               `json:"ca_sha256,omitempty"`
	Networks    []netip.Prefix       `json:"networks,omitempty"`
	TimeoutMS   int                  `json:"timeout_ms,omitempty"`
	MaxRequest  int                  `json:"max_request,omitempty"`
	MaxResponse int                  `json:"max_response,omitempty"`
}

func describe(e *admin.ConnectorEdit) about {
	a := about{
		Name: e.Name, Description: e.Description, Kind: e.Kind, BaseURL: e.BaseURL, Auth: &e.Auth, Networks: e.Networks, TimeoutMS: e.TimeoutMS,
		MaxRequest: e.MaxRequest, MaxResponse: e.MaxResponse,
	}
	if e.CA != "" {
		sum := sha256.Sum256([]byte(e.CA))
		a.CA = hex.EncodeToString(sum[:])
	}
	return a
}

// before has the old values of what an edit changes. The kind is never among them.
func before(old, to about) *about {
	var out about
	for _, f := range []struct {
		same bool
		keep func()
	}{
		{old.Name == to.Name, func() { out.Name = old.Name }},
		{old.Description == to.Description, func() { out.Description = old.Description }},
		{old.BaseURL == to.BaseURL, func() { out.BaseURL = old.BaseURL }},
		{sameAuth(old.Auth, to.Auth), func() { out.Auth = old.Auth }},
		{old.CA == to.CA, func() { out.CA = old.CA }},
		{slices.Equal(old.Networks, to.Networks), func() { out.Networks = old.Networks }},
		{old.TimeoutMS == to.TimeoutMS, func() { out.TimeoutMS = old.TimeoutMS }},
		{old.MaxRequest == to.MaxRequest, func() { out.MaxRequest = old.MaxRequest }},
		{old.MaxResponse == to.MaxResponse, func() { out.MaxResponse = old.MaxResponse }},
	} {
		if !f.same {
			f.keep()
		}
	}
	return &out
}

func sameAuth(a, b *admin.ConnectorAuth) bool {
	return a.Kind == b.Kind && a.Header == b.Header && a.Prefix == b.Prefix && a.Username == b.Username && a.TokenURL == b.TokenURL && a.ClientID == b.ClientID &&
		slices.Equal(a.Scopes, b.Scopes)
}

// tidy brings an edit into the form in which it is stored. What only the whole can tell is up to connector.Settings.
func tidy(e *admin.ConnectorEdit) (err error) {
	if e.Name, err = line("name", e.Name, true); err != nil {
		return err
	}
	if e.Description, err = lines("description", e.Description); err != nil {
		return err
	}
	e.BaseURL = strings.TrimSpace(e.BaseURL)
	if e.CA = strings.TrimSpace(strings.ReplaceAll(e.CA, "\r\n", "\n")); e.CA != "" {
		e.CA += "\n"
	}
	if e.Auth.Kind == "" {
		e.Auth.Kind = admin.ConnectorPublic
	}
	networks := make([]netip.Prefix, 0, len(e.Networks))
	for _, n := range e.Networks {
		if !n.IsValid() || n != n.Masked() {
			return invalid("networks", "has to be a list of networks such as 192.0.2.0/24, without bits behind the mask")
		}
		if !slices.Contains(networks, n) {
			networks = append(networks, n)
		}
	}
	e.Networks = networks
	return nil
}

// settings are those of an edit, as the runtime will see them.
func settings(e *admin.ConnectorEdit, slug string, credential connector.Credential) *connector.Settings {
	a := e.Auth
	return &connector.Settings{
		Slug: slug, Name: e.Name, Kind: string(e.Kind), BaseURL: e.BaseURL, CA: e.CA, Networks: e.Networks, Credential: credential,
		Auth: connector.Auth{
			Kind: string(a.Kind), Header: a.Header, Prefix: a.Prefix, Username: a.Username, TokenURL: a.TokenURL, ClientID: a.ClientID, Scopes: a.Scopes,
		},
		Timeout: time.Duration(e.TimeoutMS) * time.Millisecond, MaxRequest: e.MaxRequest, MaxResponse: e.MaxResponse,
	}
}

// secret seals a new credential under an id of its own, so that a sealed one never belongs to two states of a connector.
func (s *Service) secret(ctx context.Context, c *admin.Secret) (id *uuid.UUID, sealed []byte, err error) {
	if c == nil {
		return nil, nil, nil
	}
	fresh := uuid.NewV7()
	if sealed, err = s.o.Box.Seal(ctx, connector.SecretLabel(fresh), []byte(c.Reveal())); err != nil {
		return nil, nil, fmt.Errorf("seal a credential: %w", err)
	}
	return &fresh, sealed, nil
}

// CreateConnector makes a connector without operations. It is active, but nothing is a tool until an operation is switched on.
func (s *Service) CreateConnector(ctx context.Context, p *core.Principal, e admin.ConnectorEdit) (*admin.Connector, error) {
	if !connectorSlug.MatchString(e.Slug) {
		return nil, invalid("slug", "has small letters and digits only, begins with a letter and has at most 24 characters, because it is part of the names of the tools")
	}
	c := admin.Change{Event: admin.EventConnectorCreate, Action: core.AdminTools, Resource: resource(e.Slug), Project: e.Project}
	if err := s.may(ctx, p, c); err != nil {
		return nil, err
	}
	if e.Kind = cmp.Or(e.Kind, admin.ConnectorAPI); e.Kind != admin.ConnectorAPI && e.Kind != admin.ConnectorMCP {
		return nil, invalid("kind", "has to be api or mcp")
	}
	if err := tidy(&e); err != nil {
		return nil, err
	}
	for _, d := range []struct{ to, value *int }{{&e.TimeoutMS, new(defaultTimeout)}, {&e.MaxRequest, new(defaultSize)}, {&e.MaxResponse, new(defaultSize)}} {
		if *d.to == 0 {
			*d.to = *d.value
		}
	}
	var credential connector.Credential
	if e.Credential != nil && e.Credential.Reveal() == "" {
		e.Credential = nil
	}
	if e.Credential != nil {
		credential = connector.NewCredential(e.Credential.Reveal())
	}
	if err := settings(&e, e.Slug, credential).Check(s.o.Opened); err != nil {
		return nil, err
	}
	id := uuid.NewV7()
	secretID, sealed, err := s.secret(ctx, e.Credential)
	if err != nil {
		return nil, err
	}
	detail := describe(&e)
	if secretID != nil {
		detail.Credential = "new"
	}
	auth, err := json.Marshal(e.Auth)
	if err != nil {
		return nil, invalid("auth", "cannot be stored")
	}
	c.Detail, c.Names = detail, &admin.Names{Connector: &admin.Ref{ID: id, Slug: e.Slug, Name: e.Name}}

	var made *admin.Connector
	err = s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		q := db.New(tx)
		project, err := q.Project(ctx, e.Project)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, invalid("project", "there is no such project")
		}
		if err != nil {
			return nil, fmt.Errorf("read a project: %w", err)
		}
		c.Names.Project = &admin.Ref{ID: project.ID, Slug: project.Slug, Name: project.Name}
		if secretID != nil {
			if err := q.InsertSecret(ctx, db.InsertSecretParams{ID: *secretID, ProjectID: e.Project, Sealed: sealed, UpdatedBy: person(p)}); err != nil {
				return nil, fmt.Errorf("store a credential: %w", err)
			}
		}
		if err := q.InsertConnector(ctx, db.InsertConnectorParams{
			ID: id, ProjectID: e.Project, Slug: e.Slug, Name: e.Name, Description: e.Description, Kind: string(e.Kind), BaseUrl: e.BaseURL, Auth: auth,
			SecretID: secretID, CaPem: optional(e.CA), AllowNetworks: e.Networks,
			TimeoutMs: int32(e.TimeoutMS), MaxRequest: int32(e.MaxRequest), MaxResponse: int32(e.MaxResponse), //nolint:gosec // G115: Check has seen them
			UpdatedBy: person(p),
		}); err != nil {
			if taken(err) {
				return nil, &core.Error{Kind: core.Conflict, Field: "slug", Message: "a connector with this short name exists already", Cause: err}
			}
			return nil, fmt.Errorf("store a connector: %w", err)
		}
		made, err = s.read(ctx, q, e.Slug)
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return made, nil
}

func taken(err error) bool {
	pg, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pg.Code == "23505" // unique_violation
}

// read is for somebody who has just been allowed to change it.
func (s *Service) read(ctx context.Context, q *db.Queries, slug string) (*admin.Connector, error) {
	r, err := s.row(ctx, q, slug)
	if err != nil {
		return nil, err
	}
	return s.connector(&view{ConnectorsRow: r, whole: true})
}

// editOf is a connector in the form of an edit that changes nothing.
func editOf(r *db.ConnectorsRow) (*admin.ConnectorEdit, error) {
	e := &admin.ConnectorEdit{
		Slug: r.Slug, Name: r.Name, Description: r.Description, Kind: admin.ConnectorKind(r.Kind), Project: r.ProjectID, BaseURL: r.BaseUrl, CA: value(r.CaPem),
		Networks: r.AllowNetworks, TimeoutMS: int(r.TimeoutMs), MaxRequest: int(r.MaxRequest), MaxResponse: int(r.MaxResponse), Revision: int(r.Revision),
	}
	if err := json.Unmarshal(r.Auth, &e.Auth); err != nil {
		return nil, fmt.Errorf("the way to sign in of the connector %s: %w", r.Slug, err)
	}
	return e, nil
}

// UpdateConnector replaces the settings. The slug, the kind and the project stay.
func (s *Service) UpdateConnector(ctx context.Context, p *core.Principal, slug string, e admin.ConnectorEdit) (*admin.Connector, error) {
	w := what{event: admin.EventConnectorUpdate}
	r, _, err := s.aim(ctx, p, slug, w)
	if err != nil {
		return nil, err
	}
	// Its operations fit no other kind. Passing over a wish for one would leave somebody with a connector that is not what they believe.
	if k := admin.ConnectorKind(r.Kind); cmp.Or(e.Kind, k) != k {
		return nil, invalid("kind", "never changes; make another connector for the other kind")
	}
	e.Kind = admin.ConnectorKind(r.Kind)
	if err := tidy(&e); err != nil {
		return nil, err
	}
	old, err := editOf(r)
	if err != nil {
		return nil, err
	}
	if e.Credential != nil && e.Credential.Reveal() == "" {
		e.Credential = nil
	}
	unlock := e.Auth.Kind == admin.ConnectorPublic || e.Auth.Kind == admin.ConnectorBrowser // what is stored has no use any more
	was, detail := describe(old), describe(&e)
	moved := was.BaseURL != detail.BaseURL || !sameAuth(was.Auth, detail.Auth) || was.CA != detail.CA || !slices.Equal(was.Networks, detail.Networks)
	// Somebody who may change the connector could have the access to the account of a colleague sent to a server of their own. So a sign-in counts for the
	// connector as it was, and it is not among the credentials below: nobody can enter it again here.
	if r.SignInID != nil {
		if detail.SignIn = "kept"; moved {
			detail.SignIn = "forgotten"
		}
	}
	var credential connector.Credential
	switch {
	case e.Credential != nil:
		detail.Credential, credential = "new", connector.NewCredential(e.Credential.Reveal())
	case r.SecretID == nil:
	case unlock:
		detail.Credential = "forgotten"
	case moved:
		// The same goes for a credential that they never saw.
		return nil, invalid("credential", "enter the credential again: it was given for the address, the way to sign in, the certificates and the networks as they were")
	default:
		detail.Credential = "kept"
		if credential, err = s.open(ctx, s.q, r); err != nil {
			return nil, err
		}
	}
	checked := settings(&e, slug, credential)
	if err := checked.Check(s.o.Opened); err != nil {
		return nil, err
	}
	secretID, sealed, err := s.secret(ctx, e.Credential)
	if err != nil {
		return nil, err
	}
	auth, err := json.Marshal(e.Auth)
	if err != nil {
		return nil, invalid("auth", "cannot be stored")
	}
	w.detail = detail

	var after *admin.Connector
	var gone *forgotten
	err = s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		if int(now.Revision) != e.Revision || now.Revision != r.Revision { // so what was compared above is what is replaced here
			return nil, stale
		}
		forms, err := q.Forms(ctx, now.ID)
		if err != nil {
			return nil, fmt.Errorf("read the operations of a connector: %w", err)
		}
		for i := range forms {
			if arg := checked.SigningClash(forms[i].Params); arg != "" {
				return nil, invalid("auth.header", "is what the operation %s fills with its argument %s; delete the operation or change it first", forms[i].Slug, arg)
			}
		}
		if moved {
			if gone, err = forget(ctx, q, now); err != nil {
				return nil, err
			}
		}
		keep := now.SecretID
		if secretID != nil {
			if err := q.InsertSecret(ctx, db.InsertSecretParams{ID: *secretID, ProjectID: now.ProjectID, Sealed: sealed, UpdatedBy: person(p)}); err != nil {
				return nil, fmt.Errorf("store a credential: %w", err)
			}
			keep = secretID
		} else if unlock {
			keep = nil
		}
		if err := q.UpdateConnector(ctx, db.UpdateConnectorParams{
			ID: now.ID, Name: e.Name, Description: e.Description, BaseUrl: e.BaseURL, Auth: auth, SecretID: keep, CaPem: optional(e.CA), AllowNetworks: e.Networks,
			TimeoutMs: int32(e.TimeoutMS), MaxRequest: int32(e.MaxRequest), MaxResponse: int32(e.MaxResponse), //nolint:gosec // G115: Check has seen them
			UpdatedBy: person(p),
		}); err != nil {
			return nil, fmt.Errorf("store a connector: %w", err)
		}
		if now.SecretID != nil && (keep == nil || *keep != *now.SecretID) {
			if err := q.DeleteSecret(ctx, *now.SecretID); err != nil {
				return nil, fmt.Errorf("forget a credential: %w", err)
			}
		}
		if after, err = s.read(ctx, q, slug); err != nil {
			return nil, err
		}
		return map[string]any{"before": before(was, detail)}, nil
	})
	if err != nil {
		return nil, err
	}
	s.revoke(ctx, gone) // nobody waits for it: the page has nothing to say about it
	return after, nil
}

// open reads the stored credential.
func (s *Service) open(ctx context.Context, q *db.Queries, r *db.ConnectorsRow) (c connector.Credential, err error) {
	if r.SecretID == nil {
		return c, nil
	}
	sealed, err := q.Secret(ctx, *r.SecretID)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, stale
	}
	if err != nil {
		return c, fmt.Errorf("read a credential: %w", err)
	}
	b, err := s.o.Box.Open(ctx, connector.SecretLabel(*r.SecretID), sealed)
	if err != nil {
		return c, core.Errorf(core.Conflict, "the stored credential cannot be opened with the keys of this installation; enter it again").Because(err)
	}
	return connector.NewCredential(string(b)), nil
}

// SwitchConnector gives the tools of a connector to the catalogue, or takes them away. What is switched already stays as it is.
func (s *Service) SwitchConnector(ctx context.Context, p *core.Principal, slug string, on bool) error {
	w := what{event: admin.EventConnectorDisable, routine: true}
	if on {
		w = what{event: admin.EventConnectorEnable}
	}
	return s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		if _, err := q.SwitchConnector(ctx, db.SwitchConnectorParams{ID: now.ID, Active: on, UpdatedBy: person(p)}); err != nil {
			return nil, fmt.Errorf("switch a connector: %w", err)
		}
		return nil, nil
	})
}

// DeleteConnector removes a connector with its operations, imports, credential and sign-in.
func (s *Service) DeleteConnector(ctx context.Context, p *core.Principal, slug string) error {
	var gone *forgotten
	err := s.change(ctx, p, slug, what{event: admin.EventConnectorDelete}, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		was, err := editOf(now)
		if err != nil {
			was = &admin.ConnectorEdit{Name: now.Name, Kind: admin.ConnectorKind(now.Kind), BaseURL: now.BaseUrl} // it has to be possible to delete a broken one
		}
		about := describe(was)
		if gone, err = forget(ctx, q, now); err != nil { // before it goes with the connector, and nobody could end the access at the server
			return nil, err
		}
		if gone != nil {
			about.SignIn = "forgotten"
		}
		if err := q.DeleteConnector(ctx, now.ID); err != nil {
			return nil, fmt.Errorf("delete a connector: %w", err)
		}
		if now.SecretID != nil {
			if err := q.DeleteSecret(ctx, *now.SecretID); err != nil {
				return nil, fmt.Errorf("forget a credential: %w", err)
			}
		}
		return map[string]any{"was": about, "tools": now.Operations}, nil // nothing else remembers it
	})
	if err == nil {
		s.revoke(ctx, gone)
	}
	return err
}

// ---- Testing the connection ----

// A test sends a request to an address that the caller may have chosen, and so does whoever reads the tools of an MCP server. So that nobody makes a scanner
// of it, there is one at a time for a connector, and a person gets some in a minute.
const (
	testsAtOnce  = 5
	testsEach    = 6 * time.Second
	mostTesters  = 1000
	testsMessage = "you have tested connectors or read their tools many times in a short time; wait a little before the next try"
)

// enterTest takes the places of a test. The tests of a connector are not counted over all replicas: the calls of its tools are not, either.
func (s *Service) enterTest(p *core.Principal, id uuid.UUID) (leave func(), err error) {
	who := p.UserID
	if !p.HasUser() {
		who = p.AgentID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.testing[id] {
		return nil, &core.Error{Kind: core.Limited, RetryAfter: 2 * time.Second, Message: "somebody is testing this connector or reading its tools already; try again in a moment"}
	}
	now := s.now()
	if len(s.tests) >= mostTesters {
		for k, l := range s.tests {
			if l.TokensAt(now) >= testsAtOnce {
				delete(s.tests, k)
			}
		}
	}
	l := s.tests[who]
	if l == nil {
		if len(s.tests) >= mostTesters {
			return nil, &core.Error{Kind: core.Limited, RetryAfter: testsEach, Message: "many people test connectors or read their tools at the moment; try again in a moment"}
		}
		l = rate.NewLimiter(rate.Every(testsEach), testsAtOnce)
		s.tests[who] = l
	}
	if !l.AllowN(now, 1) {
		return nil, &core.Error{Kind: core.Limited, RetryAfter: testsEach, Message: testsMessage}
	}
	s.testing[id] = true
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.testing, id)
	}, nil
}

// TestConnector tries out what is stored, also for a connector that is switched off.
func (s *Service) TestConnector(ctx context.Context, p *core.Principal, slug string) (*admin.Probe, error) {
	r, _, err := s.aim(ctx, p, slug, what{event: admin.EventConnectorTest, routine: true})
	if err != nil {
		return nil, err
	}
	leave, err := s.enterTest(p, r.ID)
	if err != nil {
		return nil, err
	}
	defer leave()
	try, _, err := s.announce(ctx, p, slug, nil, s.asStored)
	if err != nil {
		return nil, err
	}
	got := s.o.Runtime.Probe(ctx, try)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &admin.Probe{
		Reached: got.Reached, Status: got.Status, TookMS: got.Took.Milliseconds(), Problem: got.Problem,
		Server: clean(got.Server, maxName, false), Protocol: clean(got.Protocol, maxProtocol, false), SignIn: got.SignIn,
	}, nil
}

// use reads what a request to the address of a connector is sent with.
type use func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (*connector.Settings, error)

// asStored is the use of a connector as it is, with its credential.
func (s *Service) asStored(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (*connector.Settings, error) {
	e, err := editOf(now)
	if err != nil {
		return nil, err
	}
	credential, err := s.open(ctx, q, now)
	if err != nil {
		return nil, err
	}
	try := settings(e, now.Slug, credential)
	try.ID, try.Project, try.SignIn = now.ID, now.ProjectID, value(now.SignInID)
	return try, nil
}

// announce writes into the audit log that something is sent to the address of a connector, before it is sent, and returns what it is sent with and the
// revision of the connector that this comes from. The request itself is not part of the transaction, because it can take a while.
func (s *Service) announce(ctx context.Context, p *core.Principal, slug string, detail any, with use) (try *connector.Settings, revision int32, err error) {
	w := what{event: admin.EventConnectorTest, detail: detail, routine: true}
	err = s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		revision = now.Revision
		if try, err = with(ctx, q, now); err != nil {
			return nil, err
		}
		return map[string]string{"base_url": now.BaseUrl}, nil
	})
	return try, revision, err
}
