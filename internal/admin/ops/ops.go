// Package ops implements admin.AuditLog, admin.Decisions and admin.System: what administrators need to watch an installation.
//
// It never shows an event, a call or its arguments to somebody for whom the policy has no grant, and it never counts the audit log for a
// page: Run does that beside the requests, a little at a time.
package ops

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/ops/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/telemetry"
)

// The resources that the policy is asked about, see "Names" in docs/architecture.md.
const (
	auditLog    = "audit"
	approvalsOf = "approvals"
	maintenance = "maintenance"
	settings    = "settings"
	clients     = "clients"
)

const (
	defaultPage = 50
	maxPage     = 200
	// askLimit is the most that a short question to the database may take. The callers of this package have no limit of their own.
	askLimit = 10 * time.Second
)

// Keys is what the service does with the keys that Gatehouse makes for itself. *keys.Manager fits.
type Keys interface {
	audit.Keys
	List() []keys.Info
	Rotate(ctx context.Context, p keys.Purpose, immediately bool) (id string, from time.Time, err error)
}

// Peer is an executor or a datanode, as this replica sees it.
type Peer struct {
	Role  string
	Up    bool
	Seen  bool      // it has answered at least once since this replica started
	Since time.Time // when Up last changed
}

// Options are the parts that the service works with. Those up to Keys are required.
type Options struct {
	Guard     *admin.Guard
	Config    *config.Config
	Approvals *approvals.DB
	Keys      Keys

	Stream *audit.Streamer // nil: audit.stream is not set
	Peers  func() []Peer   // nil: there are none. It must answer from memory
	Doubt  func() string   // nil: nobody watches the history of the database. Empty: nothing is missing in it. It must answer from memory
}

// Service implements admin.AuditLog, admin.AuditFollower, admin.AuditReach, admin.AuditProgress, admin.Decisions and admin.System.
type Service struct {
	o         Options
	guard     *admin.Guard
	q         *db.Queries
	inspector *audit.Inspector
	gate      *audit.Gate // for everybody who reads the log
	notes     notes
	overview  cached[*overview]
}

var (
	_ admin.AuditLog      = (*Service)(nil)
	_ admin.AuditFollower = (*Service)(nil)
	_ admin.AuditReach    = (*Service)(nil)
	_ admin.AuditProgress = (*Service)(nil)
	_ admin.Decisions     = (*Service)(nil)
	_ admin.System        = (*Service)(nil)
	_ Keys                = (*keys.Manager)(nil)
)

// New checks the options. Whoever makes a Service also has to call Run, or the dashboard has no figures.
func New(o Options) (*Service, error) {
	if o.Guard == nil || o.Guard.Pool == nil || o.Guard.Snapshots == nil || o.Guard.Audit == nil || o.Config == nil || o.Approvals == nil || o.Keys == nil {
		return nil, errors.New("ops: a part is missing")
	}
	return &Service{
		o: o, guard: o.Guard, q: db.New(o.Guard.Pool), inspector: audit.NewInspector(o.Guard.Pool, o.Keys), gate: audit.NewGate(o.Guard.Pool.Config().MaxConns),
	}, nil
}

func (s *Service) now() time.Time {
	if s.guard.Now == nil {
		return time.Now()
	}
	return s.guard.Now()
}

func (s *Service) log() *slog.Logger {
	if s.guard.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.guard.Log
}

// reach is where a caller holds a permission: everywhere but in some projects, or in some projects only.
type reach struct {
	snap     *snapshot.Snapshot
	every    bool
	except   []uuid.UUID
	projects []uuid.UUID
}

func (r *reach) has(project uuid.UUID) bool {
	return (&audit.Scope{Every: r.every, Except: r.except, Projects: r.projects}).Has(project)
}

// reach asks the policy about every project. A caller without the permission anywhere gets the refusal.
func (s *Service) reach(p *core.Principal, action core.Action, resource string) (*reach, error) {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	refused := s.guard.May(p, action, resource, core.NoProject)
	if refused != nil && !core.Is(refused, core.Forbidden) {
		return nil, refused
	}
	r := &reach{snap: snap, every: refused == nil}
	for id := range snap.Projects {
		err := s.guard.May(p, action, resource, id)
		switch {
		case err != nil && !core.Is(err, core.Forbidden):
			return nil, err // a token without the scope, or the policy is too old by now
		case r.every && err != nil:
			r.except = append(r.except, id)
		case !r.every && err == nil:
			r.projects = append(r.projects, id)
		}
	}
	if !r.every && len(r.projects) == 0 {
		return nil, refused
	}
	for _, l := range [][]uuid.UUID{r.except, r.projects} { // so that the same question is the same statement
		slices.SortFunc(l, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	}
	return r, nil
}

// leftOut names the projects that are missing in what looks like everything.
func (r *reach) leftOut() []admin.Ref {
	out := make([]admin.Ref, 0, len(r.except))
	for _, id := range r.except {
		x := r.snap.Projects[id]
		out = append(out, admin.Ref{ID: id, Slug: x.Slug, Name: named(id, x.Name)})
	}
	slices.SortFunc(out, func(a, b admin.Ref) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), bytes.Compare(a.ID[:], b.ID[:]))
	})
	return out
}

// names says what ids mean today. Somebody who was deleted has only the id left.
func names(snap *snapshot.Snapshot) audit.Names {
	return func(user, agent uuid.UUID) (string, string) {
		return named(user, snap.Users[user].Name), named(agent, snap.Agents[agent].Name)
	}
}

func named(id uuid.UUID, name string) string {
	if name == "" && id != (uuid.UUID{}) {
		return id.String()
	}
	return name
}

// about is what the audit log says about something that is not a change in one transaction. Guard.Change is for those.
type about struct {
	event    string
	resource string
	project  uuid.UUID
	tool     string
	detail   any // without secrets
	// refused says that whatever goes wrong is a refusal, and not a failure of something that ran.
	refused bool
}

// logged runs do between two events. The first is stored before do begins, and without it nothing happens. What do returns goes into the
// second one, so it must hold no secret.
func (s *Service) logged(ctx context.Context, p *core.Principal, a about, do func(ctx context.Context) (outcome any, err error)) error {
	e, err := s.event(ctx, p, a)
	if err != nil {
		return err
	}
	e.Status = audit.Started
	if err := s.guard.Audit.LogSync(ctx, e); err != nil {
		if errors.Is(err, audit.ErrUnconfirmed) { // the start may still be stored, and then it needs an end
			e.OccurredAt, e.Status, e.Reason, e.Concludes = s.now(), audit.Refused, "audit_unavailable", true
			s.conclude(ctx, e)
		}
		return core.Errorf(core.Unavailable, "nothing was done, because the audit log cannot be written at the moment").Because(err)
	}
	e.Status, e.Reason, e.Concludes = audit.Failed, "panic", true // unless we get further than that
	defer func() {
		e.OccurredAt = s.now()
		s.conclude(ctx, e)
	}()
	outcome, err := do(ctx)
	if outcome != nil {
		e.Detail = inJSON(a.detail, outcome)
	}
	if err != nil {
		if e.Reason = reason(ctx, err); a.refused && e.Reason != unknownOutcome {
			e.Status, e.Decision = audit.Refused, audit.Deny
		}
		return err
	}
	e.Status, e.Reason = audit.OK, ""
	return nil
}

// unknownOutcome is the reason when nobody can say whether it was done, as for the changes of admin.Guard.
const unknownOutcome = "outcome_unknown"

// reason is the word for the audit log when something did not end well.
func reason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, store.ErrUnknown):
		return unknownOutcome
	case errors.Is(err, errReceiver):
		return "receiver_gone"
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		return "cancelled"
	}
	return string(core.Public(err).Kind)
}

// inJSON puts what was asked and what came of it into one document. Both are made here, of texts, ids and numbers.
func inJSON(asked, outcome any) json.RawMessage {
	b, err := json.Marshal(struct {
		Asked   any `json:"asked,omitempty"`
		Outcome any `json:"outcome,omitempty"`
	}{asked, outcome})
	if err != nil {
		return nil
	}
	return b
}

func (s *Service) event(ctx context.Context, p *core.Principal, a about) (audit.Event, error) {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return audit.Event{}, err
	}
	return audit.Event{
		OccurredAt: s.now(), RequestID: telemetry.RequestID(ctx), Project: a.project, Action: a.event, Tool: a.tool, Resource: a.resource,
		Decision: audit.Allow, PolicyVersion: snap.Version, Detail: inJSON(a.detail, nil),
	}.By(p), nil
}

// conclude records the end of something. It is too late to refuse anything.
func (s *Service) conclude(ctx context.Context, end audit.Event) {
	if err := s.guard.Audit.Log(ctx, end); err != nil {
		s.log().ErrorContext(ctx, "the end of an action is missing in the audit log", "event", end.Action, "resource", end.Resource, "error", err)
	}
}

// refuse records that somebody tried what they may not do, and returns why.
func (s *Service) refuse(ctx context.Context, p *core.Principal, a about, why error) error {
	kind := core.Public(why).Kind
	if p == nil || kind != core.Forbidden && kind != core.MissingScope && kind != core.NeedsSignIn {
		return why // nobody was refused anything: a part of Gatehouse is away
	}
	e, err := s.event(ctx, p, a)
	if err != nil {
		return errors.Join(why, err)
	}
	e.Status, e.Decision, e.Reason = audit.Refused, audit.Deny, string(kind)
	return errors.Join(why, s.guard.Audit.Log(ctx, e))
}

func pageSize(l admin.Listing) int {
	if l.Limit <= 0 {
		return defaultPage
	}
	return min(l.Limit, maxPage)
}

func ref[T any](id uuid.UUID, known map[uuid.UUID]T, f func(T) admin.Ref) *admin.Ref {
	if id == (uuid.UUID{}) {
		return nil
	}
	r := f(known[id])
	r.ID, r.Name = id, named(id, r.Name)
	return &r
}
