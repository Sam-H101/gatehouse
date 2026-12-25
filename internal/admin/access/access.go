// Package access manages who exists and what they may do: people, groups, agents, projects, roles, bindings and API tokens. It also answers
// questions about the policy.
//
// Each change runs under the lock of admin.Change.Policy and starts by reading the caller's own rights from the database: the snapshot that the
// Guard asks can be some seconds old, and somebody whose rights have just been taken away must not hand them on in that time.
package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

const (
	// administrator is the built-in role that this package looks at by name. Nobody can change it here, and Restore puts it back.
	administrator = "administrator"

	mostShown = 500 // of a list inside a page about one thing, such as the members of a group
)

// SessionLister finds the browser sessions of a person that still work. *authn.Sessions fits.
type SessionLister interface {
	List(ctx context.Context, user uuid.UUID) ([]authn.Session, error)
}

// EventReader finds an event of the audit log for somebody who may read it, and records that they did. admin.AuditLog fits.
type EventReader interface {
	Event(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.AuditEvent, error)
}

// Options of a Service. All are needed.
type Options struct {
	Guard    *admin.Guard
	Sessions SessionLister
	Events   EventReader
	// TokenMax is the longest life of an API token (auth.api_token_max).
	TokenMax time.Duration
}

// Service implements admin.People, admin.Policy, admin.Explainer, admin.Tokens and admin.Account.
type Service struct {
	o     Options
	guard *admin.Guard
	q     *db.Queries // for reading outside of a change
	log   *slog.Logger
}

var (
	_ admin.People    = (*Service)(nil)
	_ admin.Policy    = (*Service)(nil)
	_ admin.Explainer = (*Service)(nil)
	_ admin.Tokens    = (*Service)(nil)
	_ admin.Account   = (*Service)(nil)
)

// New makes the service.
func New(o Options) (*Service, error) {
	if o.Guard == nil || o.Guard.Pool == nil || o.Sessions == nil || o.Events == nil {
		return nil, errors.New("access: a part is missing in the options")
	}
	if o.TokenMax < shortestToken {
		return nil, fmt.Errorf("access: API tokens must be able to live for %s at least", shortestToken)
	}
	s := &Service{o: o, guard: o.Guard, q: db.New(forItsValues{o.Guard.Pool}), log: o.Guard.Log}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	return s, nil
}

// forItsValues has each query planned for the values that it comes with. The lists have conditions that a request may leave out. After five calls
// PostgreSQL would keep one plan for all requests, and that plan cannot use an index for any of these conditions.
type forItsValues struct{ db.DBTX }

func (f forItsValues) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return f.DBTX.Query(ctx, sql, append([]any{pgx.QueryExecModeCacheDescribe}, args...)...)
}

func (f forItsValues) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return f.DBTX.QueryRow(ctx, sql, append([]any{pgx.QueryExecModeCacheDescribe}, args...)...)
}

func (s *Service) now() time.Time {
	if s.guard.Now == nil {
		return time.Now()
	}
	return s.guard.Now()
}

func (s *Service) snapshot() (*snapshot.Snapshot, error) { return s.guard.Snapshots.Get() }

// ---- Reading ----

// may asks for one of several actions. The error is that of the first, which is the narrowest right that would do.
func (s *Service) may(p *core.Principal, resource string, project uuid.UUID, actions ...core.Action) error {
	var first error
	for _, a := range actions {
		err := s.guard.May(p, a, resource, project)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// reads is the rule for people and the policy: whoever may change them may also see them.
func (s *Service) reads(p *core.Principal, resource string, project uuid.UUID) error {
	return s.may(p, resource, project, core.AdminRead, core.AdminAccess)
}

// readable says in which projects somebody may see a kind of thing. When it is nowhere, it returns the refusal.
func (s *Service) readable(p *core.Principal, resource string) (everywhere bool, projects []uuid.UUID, err error) {
	refused := s.reads(p, resource, core.NoProject)
	if refused == nil {
		return true, nil, nil
	}
	snap, err := s.snapshot()
	if err != nil {
		return false, nil, err
	}
	projects = []uuid.UUID{}
	for id := range snap.Projects {
		if s.reads(p, resource, id) == nil {
			projects = append(projects, id)
		}
	}
	if len(projects) == 0 {
		return false, nil, refused
	}
	return false, projects, nil
}

// ---- Changing ----

// change is one change while it runs.
type change struct {
	*Service
	ctx context.Context //nolint:containedctx // it lives as long as the transaction
	tx  pgx.Tx
	q   *db.Queries
	p   *core.Principal
	now time.Time
	own *authz.Policy // what the caller may do now
	c   admin.Change
	// names are for the audit log. They are set as soon as they are known, so that a change that is refused has them as well.
	names *admin.Names
}

// change runs do under the lock of the policy, after asking once more whether the caller may do this.
func (s *Service) change(ctx context.Context, p *core.Principal, c admin.Change, do func(*change) (outcome any, err error)) error {
	c.Policy, c.Names = true, &admin.Names{}
	return s.guard.Change(ctx, p, c, func(ctx context.Context, tx pgx.Tx) (any, error) {
		x := &change{Service: s, ctx: ctx, tx: tx, q: db.New(tx), p: p, now: asStored(s.now()), c: c, names: c.Names}
		var err error
		if x.own, err = x.policyOf([]uuid.UUID{p.UserID}, []uuid.UUID{p.AgentID}); err != nil {
			return nil, err
		}
		if err := x.may(c.Action, c.Resource, c.Project); err != nil {
			return nil, err
		}
		return do(x)
	})
}

func (x *change) may(action core.Action, resource string, project uuid.UUID) error {
	_, err := admin.Ask(x.own, x.p, action, resource, project, x.now)
	return err
}

// ---- Small things ----

func person(p *core.Principal) *uuid.UUID { return optional(p.UserID) }

func optional(id uuid.UUID) *uuid.UUID {
	if id == (uuid.UUID{}) {
		return nil
	}
	return &id
}

func value(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.UUID{}
	}
	return *id
}

func moment(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// asStored cuts a time to what the database keeps, so that what a change returns is what a list shows later.
func asStored(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

func timeOf(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// found makes "not found" of a row that is missing.
func found[T any](row T, err error, what string) (T, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return row, core.Missing(what)
	}
	if err != nil {
		return row, fmt.Errorf("read: %s: %w", what, err)
	}
	return row, nil
}

// only is the row that has to be there, because this transaction has just written it.
func only[T any](rows []T, err error, what string) (*T, error) {
	if err == nil && len(rows) != 1 {
		err = fmt.Errorf("found %d", len(rows))
	}
	if err != nil {
		return nil, fmt.Errorf("read: %s: %w", what, err)
	}
	return &rows[0], nil
}

// The conditions of PostgreSQL that mean something to the caller.
const (
	uniqueViolation     = "23505"
	foreignKeyViolation = "23503"
	restrictViolation   = "23001"
)

func violates(err error, codes ...string) bool {
	pe, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return false
	}
	for _, c := range codes {
		if pe.Code == c {
			return true
		}
	}
	return false
}

// taken makes a Conflict of a name that somebody else has.
func taken(err error, field, format string, args ...any) error {
	if !violates(err, uniqueViolation) {
		return fmt.Errorf("store: %w", err)
	}
	e := core.Errorf(core.Conflict, format, args...).Because(err)
	e.Field = field
	return e
}

func invalid(field, format string, args ...any) error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}

func conflict(format string, args ...any) error { return core.Errorf(core.Conflict, format, args...) }
