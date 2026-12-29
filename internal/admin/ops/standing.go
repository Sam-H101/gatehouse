package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/snapshot"
)

// durations are what a page offers, up to what the roles allow.
var durations = []time.Duration{time.Hour, approvals.Days(1), approvals.Days(7), approvals.Days(30), approvals.Days(90), approvals.Days(365)}

func choices(most time.Duration) []time.Duration {
	out := slices.DeleteFunc(slices.Clone(durations), func(d time.Duration) bool { return d > most })
	if out[len(out)-1] != most {
		out = append(out, most)
	}
	return out
}

// offer says how somebody may let the agent of a call go on without asking, and is nil when they may not: not for this tool, not with these roles, or
// because the page does not know the call as a person at a browser would. The second result is what the decision has to name.
//
// The page is opened from another address than that of the app, and perhaps at another hour. So a grant with networks or hours is not compared with the
// caller: the least counts that the roles allow from anywhere at any time, and each call is decided on its own later.
func (s *Service) offer(p *core.Principal, snap *snapshot.Snapshot, r *approvals.Record) (*admin.StandingOffer, approvals.Term, error) {
	var term approvals.Term
	if r.Mode != core.ConfirmUser || r.Agent == (uuid.UUID{}) {
		return nil, term, badTime("only calls of an agent that wait for your own confirmation can be allowed for a while")
	}
	if approvals.MayDecide(p) != nil || p.UserID != r.User {
		return nil, term, core.Errorf(core.Forbidden, "only the person whom the call is for can allow this")
	}
	t, args := calledTool(snap, r)
	if t == nil {
		return nil, term, toolChanged()
	}
	term.Version = t.Bound(args)
	if term.Object = objectOf(t, args); t.Object != nil && term.Object == "" {
		return nil, term, badTime("nobody can say what this tool would be allowed for: you can allow this one call")
	}
	x := s.standing(snap, t, r.User, r.Agent, r.Project, args, false)
	switch {
	case !x.Allowed:
		return nil, term, badTime("the roles no longer allow this tool with your confirmation alone")
	case x.Least == authz.Unasked:
		return nil, term, badTime("the roles do not ask you about this tool any more: you can allow this one call, and the next ones run without a question")
	case x.Least == 0:
		return nil, term, badTime("the roles want you to be asked about each call of this tool: you can allow this one call")
	}
	term.Most = approvals.Days(x.Least)
	term.Lets = func(raw json.RawMessage) bool { // the roles can want to be asked about other arguments all the same
		other, err := argsOf(raw)
		return err == nil && s.standing(snap, t, r.User, r.Agent, r.Project, other, false).Least > 0
	}
	out := &admin.StandingOffer{Choices: choices(term.Most), PerDay: x.PerDay, Object: term.Object, Destructive: t.Destructive}
	if read := snap.Catalog.Get(t.Quotes); read != nil {
		// Files for which the roles are stricter than for this tool are left out of its results anyway, see toolkit.Reach.
		if y := s.standing(snap, read, r.User, r.Agent, r.Project, whatArgs(term.Object), true); y.Allowed && y.Least != authz.Unasked && y.Most >= x.Least {
			out.Quotes = t.Quotes
		}
	}
	return out, term, nil
}

func badTime(text string) error {
	e := core.Errorf(core.Invalid, "%s", text)
	e.Field = "for"
	return e
}

func toolChanged() error {
	return core.Errorf(core.Conflict, "the tool has changed since this call was made, so the call has to be made again").Because(approvals.ErrChanged)
}

// calledTool returns the tool of a call and its arguments, or nil when there is no such tool or when it is not what it was.
func calledTool(snap *snapshot.Snapshot, r *approvals.Record) (*catalog.Tool, map[string]any) {
	if snap.Catalog == nil {
		return nil, nil
	}
	t := snap.Catalog.Get(r.Tool)
	if t == nil {
		return nil, nil
	}
	args, err := argsOf(r.Args)
	if err != nil || !r.Fits(t.Bound(args)) {
		return nil, nil
	}
	return t, args
}

func argsOf(raw json.RawMessage) (args map[string]any, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber() // a condition of a role can name a number that a float does not hold
	err = d.Decode(&args)
	return args, err
}

// things are the arguments that name what catalog.Tool.Object is about.
var things = []string{"workspace", "repo"}

// objectOf names it for people, as "workspace/drafts". whatArgs is the way back.
func objectOf(t *catalog.Tool, args map[string]any) string {
	if t.Object == nil {
		return ""
	}
	for _, name := range things {
		if slug, ok := args[name].(string); ok {
			if id := t.Object(map[string]any{name: slug}); id != "" && id == t.Object(args) {
				return name + "/" + slug
			}
		}
	}
	return ""
}

func whatArgs(object string) map[string]any {
	name, slug, ok := strings.Cut(object, "/")
	if !ok {
		return map[string]any{}
	}
	return map[string]any{name: slug}
}

// standing asks the policy as the path of a call does, for a person and an agent that are not here now. An agent that searches for its tools calls most of them
// with tool_invoke, and then the grant for that one counts as well. Nobody can see from a call that waits which way it came, so it is taken to be so for every
// tool of such an agent.
func (s *Service) standing(snap *snapshot.Snapshot, t *catalog.Tool, user, agent, project uuid.UUID, args map[string]any, partial bool) authz.Standing {
	p := &core.Principal{UserID: user, AgentID: agent, Credential: core.AccessToken}
	ask := func(t *catalog.Tool, project uuid.UUID, args map[string]any) authz.Standing {
		return snap.Policy.Standing(p, &authz.Query{
			Action: core.ToolCall, Resource: "tool/" + t.Name, Project: project, Args: args, Now: s.now(), Anywhere: t.Anywhere, Partial: partial,
		})
	}
	x := ask(t, project, args)
	through := snap.Catalog.Get(catalog.InvokeTool)
	if through == nil || !snap.Agents[agent].Discovery {
		return x
	}
	y := ask(through, through.Project, map[string]any{invoke.InvokeName: t.Name, invoke.InvokeArgs: args})
	if !y.Allowed { // then it was not the way of this call
		return x
	}
	x.Least, x.Most = min(x.Least, y.Least), min(x.Most, y.Most)
	if x.PerDay == 0 || y.PerDay > 0 && y.PerDay < x.PerDay {
		x.PerDay = y.PerDay
	}
	return x
}

// Standing implements admin.Decisions.
func (s *Service) Standing(ctx context.Context, p *core.Principal) ([]admin.Standing, error) {
	if p == nil {
		return nil, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	found, err := s.o.Approvals.StandingFor(ctx, p)
	if err != nil {
		return nil, unavailable(err)
	}
	out := make([]admin.Standing, len(found))
	for i := range found {
		out[i] = s.describeStanding(snap, &found[i])
	}
	return out, nil
}

// describeStanding says what a standing permission is worth now.
func (s *Service) describeStanding(snap *snapshot.Snapshot, x *approvals.Standing) admin.Standing {
	out := admin.Standing{
		ID: x.ID, Tool: x.Tool, Object: x.Object, CreatedAt: x.CreatedAt, ExpiresAt: x.ExpiresAt, Uses: x.Uses, LastUsedAt: x.LastUsedAt,
		Agent:   *ref(x.Agent, snap.Agents, func(a snapshot.Agent) admin.Ref { return admin.Ref{Slug: a.Slug, Name: a.Name} }),
		Project: ref(x.Project, snap.Projects, func(p snapshot.Project) admin.Ref { return admin.Ref{Slug: p.Slug, Name: p.Name} }),
	}
	now := s.now()
	switch {
	case !x.EndedAt.IsZero():
		out.State = admin.StandingEnded
		return out
	case !x.ExpiresAt.After(now):
		out.State = admin.StandingExpired
		return out
	}
	out.State = admin.StandingTool
	if snap.Catalog == nil {
		return out
	}
	args := whatArgs(x.Object)
	t := snap.Catalog.Get(x.Tool)
	if t == nil || !x.Fits(t.Bound(args)) {
		return out
	}
	out.State = admin.StandingRoles
	may := s.standing(snap, t, x.User, x.Agent, x.Project, args, true)
	switch {
	case !may.Allowed:
		return out
	case may.Least == authz.Unasked:
		out.State = admin.StandingUnasked
		return out
	}
	out.Until = x.ExpiresAt
	if may.Most != authz.Unasked { // or some calls run without it
		if end := x.CreatedAt.Add(approvals.Days(may.Most)); end.Before(out.Until) {
			out.Until = end
		}
	}
	if out.Until.After(now) {
		out.State = admin.StandingActive
	} else {
		out.Until = time.Time{}
	}
	return out
}

// EndStanding implements admin.Decisions. It asks no policy: with one less, an agent can do less.
func (s *Service) EndStanding(ctx context.Context, p *core.Principal, id uuid.UUID) error {
	if p == nil {
		return core.Errorf(core.Unauthenticated, "authentication is required")
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	x, err := s.o.Approvals.StandingByID(ctx, p, id)
	if err != nil {
		return unavailable(err)
	}
	if !x.EndedAt.IsZero() {
		return nil
	}
	return s.logged(ctx, p, about{
		event: "approval.standing.end", resource: "approvals/standing/" + id.String(), project: x.Project, tool: x.Tool,
		detail: struct {
			User   uuid.UUID `json:"user"`
			Agent  uuid.UUID `json:"agent"`
			Object string    `json:"object,omitempty"`
		}{x.User, x.Agent, x.Object},
	}, func(ctx context.Context) (any, error) {
		x, withdrawn, err := s.o.Approvals.EndStanding(ctx, p, id)
		if err != nil {
			return nil, unavailable(err)
		}
		out := struct {
			Uses int64     `json:"uses"`
			Call uuid.UUID `json:"withdrawn_call,omitzero"` // it was allowed on the same page, and the app had not made it yet
		}{Uses: x.Uses}
		if withdrawn {
			out.Call = x.Call
		}
		return out, nil
	})
}
