package ops

import (
	"context"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/ops/db"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
)

const (
	overviewLife  = 15 * time.Second
	overviewLimit = 15 * time.Second
	denialsLimit  = 3 * time.Second
	topTools      = 10
	mostTools     = 200 // from which each caller gets the ten that they may know
	lastDenials   = 10
	countMost     = 1000 // waiting calls and requests; more is as good as this
)

// overview is the part of the dashboard that is the same for everybody.
type overview struct {
	hours    []db.HoursRow
	now      time.Time       // of the database
	tools    []admin.ToolUse // mostTools at most, see known
	replicas []admin.Replica
	notices  []admin.Notice
	leftOut  []string // see health
	asOf     time.Time
}

// Dashboard needs admin:read for the resource "maintenance". What it has beyond that, the policy decides part by part: denied calls need
// audit:read and are those that the caller could find in the log, calls that wait need admin:approvals, and requests of clients need
// admin:clients or admin:read for "clients". A part without the permission is empty. Of the tools it names those that the caller finds in the list of
// tools. The number of calls has all of them.
//
// The figures come from the hourly sums that Run keeps, and one replica makes the shared part once in 15 seconds, however many look at it.
func (s *Service) Dashboard(ctx context.Context, p *core.Principal) (*admin.Dashboard, error) {
	if err := s.guard.May(p, core.AdminRead, maintenance, core.NoProject); err != nil {
		return nil, err
	}
	o, err := s.overview.get(ctx, overviewLife, overviewLimit, s.look)
	if err != nil {
		return nil, unavailable(err)
	}
	tools, err := s.known(p, o.tools)
	if err != nil {
		return nil, err
	}
	d := &admin.Dashboard{
		Hours: hoursOf(o.hours, o.now), Tools: tools, Denials: []admin.AuditEvent{}, Replicas: o.replicas, Notices: append([]admin.Notice{}, o.notices...), AsOf: o.asOf,
	}
	if err := s.denials(ctx, p, d); err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		s.log().WarnContext(ctx, "the denied calls are missing on a dashboard", "error", err)
		d.Notices = append(d.Notices, admin.Notice{Level: "warning", Code: "denials_unread", Text: "The latest denied calls could not be read. The other figures are right."})
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	if approvals.MayDecide(p) == nil {
		if r, _, err := s.approves(p); err == nil {
			if d.Waiting, err = s.o.Approvals.CountToApprove(ctx, p, r, countMost); err != nil {
				return nil, unavailable(err)
			}
		}
	}
	if s.guard.Can(p, core.AdminClients, clients, core.NoProject) || s.guard.Can(p, core.AdminRead, clients, core.NoProject) {
		n, err := s.q.CountRequests(ctx, countMost)
		if err != nil {
			return nil, unavailable(err)
		}
		d.Requests = int(n)
	}
	return d, nil
}

// known picks the tools that were used most among those that the caller may see. The name of a tool can tell what others work on. Nobody knows any more in
// which project a tool was that is gone, so only somebody who reads the tools of all projects hears of it.
func (s *Service) known(p *core.Principal, used []admin.ToolUse) ([]admin.ToolUse, error) {
	snap, sees, err := s.sees(p)
	if err != nil {
		return nil, unavailable(err)
	}
	out := []admin.ToolUse{}
	for _, u := range used {
		if t := snap.Catalog.Get(u.Tool); t != nil && !sees(t) || t == nil && !s.guard.Can(p, core.AdminRead, "tool/"+u.Tool, core.NoProject) {
			continue
		}
		if out = append(out, u); len(out) == topTools {
			break
		}
	}
	return out, nil
}

// denials adds the latest calls that did not run: the same ones that Hour counts as denied or refused. What else the log has as denied, such
// as a token from the wrong network, is no call. Showing them is reading the log, and is recorded as such.
func (s *Service) denials(ctx context.Context, p *core.Principal, d *admin.Dashboard) error {
	f := audit.Filter{From: s.now().Add(-24 * time.Hour), Action: "tool:call", Status: audit.Refused}
	r, snap, err := s.reader(p, &f)
	if err != nil {
		if without(err) {
			return nil
		}
		return err
	}
	hidden, err := s.LeftOut(ctx, p)
	if err != nil {
		return err
	}
	if len(hidden) > 0 {
		names := make([]string, len(hidden))
		for i, x := range hidden {
			names[i] = x.Name
		}
		d.Notices = append(d.Notices, admin.Notice{Level: "warning", Code: "log_left_out", Text: "A role forbids you to read the audit log of projects, so their events are missing in the log, in exports and in the denied calls here: " + some(names) + "."})
	}
	if err := s.note(ctx, p, f, false); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, denialsLimit)
	defer cancel()
	page, err := r.List(ctx, f, "", lastDenials)
	if err != nil {
		return err
	}
	d.Denials = withNames(snap, page.Events)
	return nil
}

// look makes the shared part. When the state of the log cannot be found out, that is a notice and not the end of the dashboard.
func (s *Service) look(ctx context.Context) (o *overview, err error) {
	o = &overview{}
	if o.now, err = s.q.Now(ctx); err != nil {
		return nil, err
	}
	since := o.now.UTC().Truncate(time.Hour).Add(-23 * time.Hour)
	if o.hours, err = s.q.Hours(ctx, since); err != nil {
		return nil, err
	}
	top, err := s.q.TopTools(ctx, db.TopToolsParams{Since: since, Most: mostTools})
	if err != nil {
		return nil, err
	}
	o.tools = toolsOf(top)
	if o.asOf, err = s.q.AsOf(ctx); err != nil {
		return nil, err
	}
	rows, err := s.q.Replicas(ctx)
	if err != nil {
		return nil, err
	}
	o.replicas = []admin.Replica{}
	for _, r := range rows {
		o.replicas = append(o.replicas, admin.Replica{Name: r.Name, Version: r.Version, StartedAt: r.StartedAt, SeenAt: r.SeenAt})
	}
	missing, err := s.q.LeftOut(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range missing {
		o.leftOut = append(o.leftOut, m.Person+" ("+m.GroupName+")")
	}
	o.notices = s.notices(ctx, o)
	return o, nil
}
