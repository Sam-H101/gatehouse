package ops

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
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
	return &w, nil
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
// what became of it.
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
	what := about{
		event: event, resource: "approvals/" + id.String(), project: r.Project, tool: r.Tool, refused: true,
		detail: struct {
			Mode  core.ConfirmMode `json:"mode"`
			User  uuid.UUID        `json:"user"`
			Agent uuid.UUID        `json:"agent"`
		}{r.Mode, r.User, r.Agent},
	}
	// An assistant that tries to answer for its person is worth a line in the log, but not one that looks like a decision.
	if err := approvals.MayDecide(p); err != nil {
		return nil, s.refuse(ctx, p, what, err)
	}
	if err := s.logged(ctx, p, what, func(ctx context.Context) (any, error) {
		if d.Approve && describeOne(snap, &r).Changed {
			return nil, core.Errorf(core.Conflict, "the tool has changed since this call was made, so the call has to be made again")
		}
		if r, err = s.o.Approvals.Decide(ctx, p, id, d, may); err != nil {
			return nil, unavailable(err)
		}
		// The call is deleted after some weeks. Whoever looks into a decision later has only this event.
		return struct {
			Comment string `json:"comment,omitempty"`
		}{r.Comment}, nil
	}); err != nil {
		return nil, err
	}
	w := describeOne(snap, &r)
	return &w, nil
}
