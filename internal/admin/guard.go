package admin

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/telemetry"
)

// Snapshots gives the current policy. snapshot.Source fits.
type Snapshots interface {
	Get() (*snapshot.Snapshot, error)
}

// Guard is the only way to read or change anything in this layer. It asks the policy, demands a fresh sign-in for what could hand
// over the installation, and writes the audit log before and after each change.
type Guard struct {
	Pool      *pgxpool.Pool
	Snapshots Snapshots
	Audit     audit.Recorder
	// Fresh is how old a sign-in may be for changes that are not Routine (auth.fresh_sign_in).
	Fresh time.Duration
	Log   *slog.Logger
	Now   func() time.Time
}

const refusal = "you do not have the right to do this"

// May asks the policy. The answer to a refusal is the same whether the resource exists or not, so ask before looking anything up. When the
// project is only known after looking up, answer a refusal with core.Missing, like something that is not there.
func (g *Guard) May(p *core.Principal, action core.Action, resource string, project uuid.UUID) error {
	_, err := g.ask(p, action, resource, project)
	return err
}

// Can is May for a decision about what to show.
func (g *Guard) Can(p *core.Principal, action core.Action, resource string, project uuid.UUID) bool {
	return g.May(p, action, resource, project) == nil
}

func (g *Guard) ask(p *core.Principal, action core.Action, resource string, project uuid.UUID) (authz.Decision, error) {
	if p == nil {
		return authz.Decision{Reason: authz.NoUserGrant}, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	snap, err := g.Snapshots.Get()
	if err != nil {
		return authz.Decision{}, err
	}
	d := snap.Policy.Decide(p, &authz.Query{
		Action: action, Resource: resource, Project: project, Scopes: action.Scopes(), Now: g.Now(),
	})
	switch {
	case len(d.MissingScopes) > 0:
		return d, &core.Error{Kind: core.MissingScope, Scopes: d.MissingScopes, Message: "the token does not have the scope for this"}
	case !d.Allowed:
		return d, core.Errorf(core.Forbidden, refusal)
	case d.Confirm != core.ConfirmNone || len(d.Limits) > 0:
		// Such a grant promises something that only the path of a tool call can keep. Ignoring it would allow more than was written.
		d.Allowed = false
		return d, core.Errorf(core.Forbidden, "the role that allows this demands a confirmation or a limit, which works for tool calls only")
	}
	return d, nil
}

// Coverage says whether a caller holds everything that some grants give. authz.Policy has it.
type Coverage interface {
	// Covers returns nil when p's own grants allow, without conditions that the given ones lack, everything that the allows in grants
	// give in project (core.NoProject: everywhere). When in doubt it refuses. The error names the first grant that is not covered.
	Covers(p *core.Principal, grants []authz.Grant, project uuid.UUID, now time.Time) error
}

// Covers is the rule that nobody gives away more than they have.
func (g *Guard) Covers(p *core.Principal, grants []authz.Grant, project uuid.UUID) error {
	snap, err := g.Snapshots.Get()
	if err != nil {
		return err
	}
	c, ok := snap.Policy.(Coverage)
	if !ok {
		return errors.New("admin: the policy cannot compare grants")
	}
	return c.Covers(p, grants, project, g.Now())
}

// Change describes what somebody wants to change.
type Change struct {
	Event    string // for the audit log: "policy.role.update"
	Action   core.Action
	Resource string // "roles/reader", as in docs/architecture.md
	Project  uuid.UUID
	Detail   any // what was asked for, without secrets; it goes into the audit log

	// Routine changes need no fresh sign-in: those that only take rights away or concern nothing but the caller's comfort.
	Routine bool
	// Policy changes run one after the other in the whole installation, so that a rule about the state of all roles and bindings can be
	// checked inside the transaction.
	Policy bool
}

// Change runs do in a transaction. Before it, the policy is asked and the audit log has the request; after it, the log has the outcome.
// What do returns goes there as well, so it must hold no secret. Rules that depend on what is stored belong into do.
func (g *Guard) Change(ctx context.Context, p *core.Principal, c Change, do func(ctx context.Context, tx pgx.Tx) (outcome any, err error)) error {
	event := audit.Event{
		OccurredAt: g.Now(), RequestID: telemetry.RequestID(ctx), Project: c.Project, Action: c.Event, Resource: c.Resource, Decision: audit.Allow,
		Status: audit.Started, Detail: detail(c.Detail, nil),
	}.By(p)

	d, err := g.ask(p, c.Action, c.Resource, c.Project)
	event.PolicyVersion, event.Reason = d.PolicyVersion, string(d.Reason)
	if err == nil && !c.Routine {
		if err = g.fresh(p); err != nil {
			event.Reason = "sign_in_too_old"
		}
	}
	if err != nil {
		if p == nil || core.Is(err, core.Unavailable) {
			return err
		}
		event.Status, event.Decision = audit.Refused, audit.Deny
		return errors.Join(err, g.Audit.Log(ctx, event))
	}

	if err := g.Audit.LogSync(ctx, event); err != nil {
		if errors.Is(err, audit.ErrUnconfirmed) { // the start may still be stored, and then it needs an end
			event.Status, event.Reason, event.Concludes = audit.Refused, "audit_unavailable", true
			err = errors.Join(err, g.Audit.Log(ctx, event))
		}
		return err
	}
	var outcome any
	err = store.Tx(ctx, g.Pool, func(tx pgx.Tx) (err error) {
		if c.Policy {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.policy', 0))`); err != nil {
				return err
			}
		}
		outcome, err = do(ctx, tx)
		return err
	})
	event.OccurredAt, event.Concludes = g.Now(), true
	event.Status, event.Detail = audit.OK, detail(c.Detail, outcome)
	if err != nil {
		event.Status, event.Reason, event.Detail = audit.Failed, "internal", detail(c.Detail, nil)
		var public *core.Error
		if errors.As(err, &public) {
			event.Reason = string(public.Kind)
		}
	}
	if logged := g.Audit.Log(ctx, event); logged != nil {
		// The change stands, and the log has its start. Telling the caller that it failed would make them do it again.
		g.Log.ErrorContext(ctx, "the end of a change is missing in the audit log", "event", c.Event, "resource", c.Resource, "error", logged)
	}
	return err
}

// fresh demands a recent sign-in from a person at a browser. A token has no sign-in: the scope "admin", which only an administrator can
// give, and its expiry limit it.
func (g *Guard) fresh(p *core.Principal) error {
	if p.Credential != core.Session || g.Now().Sub(p.SignedInAt) <= g.Fresh {
		return nil
	}
	return core.Errorf(core.NeedsSignIn, "sign in again to make this change")
}

func detail(asked, outcome any) json.RawMessage {
	b, err := json.Marshal(struct {
		Asked   any `json:"asked,omitempty"`
		Outcome any `json:"outcome,omitempty"`
	}{asked, outcome})
	if err != nil {
		return json.RawMessage(`{"asked":"could not be written as JSON"}`)
	}
	return b
}
