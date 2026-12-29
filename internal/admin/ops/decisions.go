package ops

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/snapshot"
)

// Queue returns the calls that the caller can decide, the newest first and without their arguments: confirmations of their own calls, and
// calls of others that wait for an approval in the projects for which the caller holds admin:approvals. Their own calls that somebody
// else has to approve are there only when Which of the filter asks for them, because they are nothing to decide. Of f it uses Which, Mode,
// Waiting, Before and Limit.
//
// With the mode "approval" a caller who may approve nothing is refused, unless they ask for their own calls. Without a mode they get their own
// confirmations.
func (s *Service) Queue(ctx context.Context, p *core.Principal, f approvals.Filter) (admin.Page[admin.Waiting], error) {
	var page admin.Page[admin.Waiting]
	if p == nil {
		return page, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	r, snap, err := s.approves(p)
	if err != nil && (f.Mode == core.ConfirmApproval && f.Which == approvals.ToDecide || !without(err)) {
		return page, err
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	found, more, err := s.o.Approvals.Queue(ctx, p, r, f)
	if err != nil {
		return page, unavailable(err)
	}
	page.Items = make([]admin.Waiting, len(found))
	for i := range found {
		page.Items[i] = describe(snap, &found[i])
	}
	if more {
		page.Next = found[len(found)-1].ID.String()
	}
	return page, nil
}

// without reports whether an error only says that the caller lacks a permission.
func without(err error) bool { return core.Is(err, core.Forbidden) || core.Is(err, core.MissingScope) }

// approves returns where the caller may approve calls, and the snapshot also with an error that without accepts.
func (s *Service) approves(p *core.Principal) (approvals.Reach, *snapshot.Snapshot, error) {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return approvals.Reach{}, nil, err
	}
	r, err := s.reach(p, core.AdminApprovals, approvalsOf)
	if err != nil {
		return approvals.Reach{}, snap, err
	}
	return approvals.Reach{Every: r.every, Except: r.except, Projects: r.projects}, snap, nil
}

func describe(snap *snapshot.Snapshot, r *approvals.Record) admin.Waiting {
	w := admin.Waiting{Record: *r, ProjectName: named(r.Project, snap.Projects[r.Project].Name)}
	w.UserName, w.AgentName = names(snap)(r.User, r.Agent)
	w.DeciderName, _ = names(snap)(r.DecidedBy, uuid.UUID{})
	w.ClientName = clientName(snap, r.Client)
	return w
}

// clientName finds the name that an administrator gave a client. Several authorization servers can use the same id. Then it stays the id: the
// name of another program would mislead whoever decides about a call.
func clientName(snap *snapshot.Snapshot, id string) string {
	if id == "" {
		return ""
	}
	name := ""
	for k, c := range snap.Clients {
		if k.ClientID != id {
			continue
		}
		if name != "" {
			return id
		}
		name = c.Name
	}
	return cmp.Or(name, id)
}

func (s *Service) approver(p *core.Principal) approvals.Approver {
	return func(project uuid.UUID) bool { return s.guard.Can(p, core.AdminApprovals, approvalsOf, project) }
}

// Waiting returns one call. People see the calls that are made for them, agents those that they made, and an approver those that wait for an
// approval. For everybody else it does not exist. Somebody who sees the call of another person and cannot decide about it, such as a token,
// gets it without the arguments.
func (s *Service) Waiting(ctx context.Context, p *core.Principal, id uuid.UUID) (*admin.Waiting, error) {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	r, err := s.o.Approvals.Get(ctx, p, id, s.approver(p))
	if err != nil {
		return nil, unavailable(err)
	}
	w := describeOne(snap, &r)
	own := p.UserID == r.User && (!p.HasAgent() || p.AgentID == r.Agent)
	if !own && approvals.MayDecide(p) != nil {
		w.Args, w.Request = nil, ""
	}
	if own && r.Mode == core.ConfirmUser {
		if err := s.addStanding(ctx, p, snap, &w); err != nil {
			return nil, err
		}
	}
	return &w, nil
}

// addStanding adds what the person whom a call is for can do, or has done, so that they are not asked about the next one.
func (s *Service) addStanding(ctx context.Context, p *core.Principal, snap *snapshot.Snapshot, w *admin.Waiting) error {
	if w.Status == approvals.Pending {
		w.Offer, _, _ = s.offer(p, snap, &w.Record) // why there is none is for somebody who asks for it all the same
		return nil
	}
	made, ok, err := s.o.Approvals.StandingFrom(ctx, p, w.ID)
	if err != nil {
		return unavailable(err)
	}
	if ok {
		x := s.describeStanding(snap, &made)
		w.Made = &x
	}
	return nil
}

// describeOne adds to a call with its arguments what its tool would do now.
func describeOne(snap *snapshot.Snapshot, r *approvals.Record) admin.Waiting {
	w := describe(snap, r)
	if snap.Catalog == nil {
		return w
	}
	t := snap.Catalog.Get(r.Tool)
	if t == nil {
		return w
	}
	var args map[string]any
	if err := json.Unmarshal(r.Args, &args); err != nil || !r.Fits(t.Bound(args)) {
		w.Changed = true // and what the tool sends now is not what the call was about
		return w
	}
	w.Request = t.Request
	return w
}

// Decide approves or denies a call that waits and returns it as it is then. The audit log has the decision before it counts, and afterwards
// what became of it. With For it makes a standing permission as well, if the roles of this moment allow that, or decides nothing.
func (s *Service) Decide(ctx context.Context, p *core.Principal, id uuid.UUID, d approvals.Decision) (*admin.Waiting, error) {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	may := s.approver(p)
	r, err := s.o.Approvals.Get(ctx, p, id, may)
	if err != nil {
		return nil, unavailable(err)
	}
	d.Comment = strings.TrimSpace(strings.ReplaceAll(d.Comment, "\r\n", "\n")) // what a browser makes of a new line
	event := "approval.deny"
	if d.Approve {
		event = "approval.approve"
	}
	var standing uuid.UUID
	if d.For != 0 { // it has its name before it is there. So the log has the name whatever happens, and later calls can be traced to this decision
		standing = uuid.NewV7()
	}
	what := about{
		event: event, resource: "approvals/" + id.String(), project: r.Project, tool: r.Tool, refused: true,
		detail: struct {
			Mode     core.ConfirmMode `json:"mode"`
			User     uuid.UUID        `json:"user"`
			Agent    uuid.UUID        `json:"agent"`
			For      int64            `json:"standing_seconds,omitzero"` // for how long the person does not want to be asked again
			Standing uuid.UUID        `json:"standing,omitzero"`         // what the calls that nobody was asked about name in the log
		}{r.Mode, r.User, r.Agent, int64(d.For / time.Second), standing},
	}
	// An assistant that tries to answer for its person is worth a line in the log, but not one that looks like a decision.
	if err := approvals.MayDecide(p); err != nil {
		return nil, s.refuse(ctx, p, what, err)
	}
	if err := s.logged(ctx, p, what, func(ctx context.Context) (any, error) {
		if d.Approve && describeOne(snap, &r).Changed {
			return nil, toolChanged()
		}
		// The call is deleted after some weeks. Whoever looks into a decision later has only this event.
		var out struct {
			Comment  string    `json:"comment,omitempty"`
			Standing uuid.UUID `json:"standing,omitzero"`
			Until    time.Time `json:"standing_until,omitzero"`
			Covered  int64     `json:"covered_calls,omitzero"` // others that waited, and need no decision any more
		}
		if d.For == 0 {
			if r, err = s.o.Approvals.Decide(ctx, p, id, d, may); err != nil {
				return nil, unavailable(err)
			}
		} else {
			var x approvals.Standing
			if r, x, err = s.allow(ctx, p, snap, &r, d, standing); err != nil {
				return nil, unavailable(err)
			}
			out.Standing, out.Until, out.Covered = x.ID, x.ExpiresAt, x.Covered
		}
		out.Comment = r.Comment
		return out, nil
	}); err != nil {
		return nil, err
	}
	w := describeOne(snap, &r)
	if r.Mode == core.ConfirmUser {
		if err := s.addStanding(ctx, p, snap, &w); err != nil {
			s.log().WarnContext(ctx, "a call was decided, but what came of it cannot be read", "call", id, "error", err)
		}
	}
	return &w, nil
}

func (s *Service) allow(
	ctx context.Context, p *core.Principal, snap *snapshot.Snapshot, r *approvals.Record, d approvals.Decision, id uuid.UUID,
) (approvals.Record, approvals.Standing, error) {
	if !d.Approve {
		return *r, approvals.Standing{}, badTime("a call that is denied allows nothing for later")
	}
	_, term, err := s.offer(p, snap, r)
	if err != nil {
		return *r, approvals.Standing{}, err
	}
	if d.For > term.Most {
		days := "one day"
		if n := int(term.Most / approvals.Days(1)); n > 1 {
			days = fmt.Sprintf("%d days", n)
		}
		return *r, approvals.Standing{}, badTime("the time is longer than the roles allow, which is " + days + " at most")
	}
	term.ID = id
	return s.o.Approvals.Allow(ctx, p, r.ID, d, term)
}
