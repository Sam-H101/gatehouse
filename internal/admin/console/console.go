// Package console implements admin.Console: a person tries a tool as one of their agents would use it.
//
// It has no way of its own to a tool. A call goes through invoke.Invoker like one from /mcp, with the person of the session and the agent that they have
// chosen. So the policy, the limits, the decisions of people and the audit log treat it alike, and the console can do nothing that the agent could not
// do for this person.
package console

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/snapshot"
)

const (
	defaultPage = 50
	maxPage     = 200
	// eventWait is how long an answer waits for the event of its call. The log stores the end of a call some 50 ms after it.
	eventWait = time.Second
)

// Agents lists the agents of somebody. admin.Account fits.
type Agents interface {
	AgentsForMe(ctx context.Context, p *core.Principal) ([]admin.MyAgent, error)
}

// Explainer explains a decision, and hides from the caller what is not theirs to know. admin.Explainer fits.
type Explainer interface {
	Simulate(ctx context.Context, p *core.Principal, q admin.Question) (*admin.Answer, error)
}

// Options are the parts that the service works with. All are required.
type Options struct {
	Guard     *admin.Guard
	Invoker   invoke.Invoker
	Agents    Agents
	Explainer Explainer
}

// Service implements admin.Console.
type Service struct {
	o     Options
	guard *admin.Guard
}

var _ admin.Console = (*Service)(nil)

// New checks the options.
func New(o Options) (*Service, error) {
	if o.Guard == nil || o.Guard.Pool == nil || o.Guard.Snapshots == nil || o.Invoker == nil || o.Agents == nil || o.Explainer == nil {
		return nil, errors.New("console: a part is missing")
	}
	return &Service{o: o, guard: o.Guard}, nil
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

// as is the caller together with one of their agents. Only somebody at a browser gets one, see Guard.Account.
func (s *Service) as(ctx context.Context, p *core.Principal, agent string) (*core.Principal, error) {
	if _, err := s.guard.Account(p); err != nil {
		return nil, err
	}
	mine, err := s.o.Agents.AgentsForMe(ctx, p)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(mine, func(a admin.MyAgent) bool { return a.Slug == agent })
	if i < 0 {
		return nil, core.Missing("agent")
	}
	both := *p
	both.AgentID, both.AgentName = mine[i].ID, mine[i].Name
	return &both, nil
}

// ConsoleTools returns a page of the tools by name. Search looks for a part of a name or title.
func (s *Service) ConsoleTools(ctx context.Context, p *core.Principal, agent string, l admin.Listing) (out admin.Page[admin.ConsoleTool], err error) {
	both, err := s.as(ctx, p, agent)
	if err != nil {
		return out, err
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return out, err
	}
	limit := l.Limit
	if limit <= 0 {
		limit = defaultPage
	}
	limit = min(limit, maxPage)
	now, search := s.now(), strings.ToLower(strings.TrimSpace(l.Search))
	out.Items = []admin.ConsoleTool{}
	for _, name := range snap.Policy.VisibleTools(both, now) { // sorted
		t := snap.Catalog.Get(name)
		if t == nil || name <= l.After || search != "" && !strings.Contains(strings.ToLower(t.Name+"\n"+t.Title), search) {
			continue
		}
		if len(out.Items) == limit {
			out.Next = out.Items[limit-1].Name
			break
		}
		x := admin.ConsoleTool{Tool: toolOf(snap, t)}
		x.Confirm, x.Sometimes = confirms(snap.Policy, both, t, now)
		out.Items = append(out.Items, x)
	}
	return out, nil
}

func toolOf(snap *snapshot.Snapshot, t *catalog.Tool) admin.Tool {
	out := admin.Tool{
		Name: t.Name, Title: t.Title, Description: t.Description, Family: string(t.Family), Scopes: append([]string{}, t.Scopes...), ReadOnly: !t.Mutates,
		Destructive: t.Destructive, OpenWorld: t.OpenWorld, Input: t.InputSchema, Output: t.OutputSchema,
	}
	if t.Project != core.NoProject {
		x := snap.Projects[t.Project]
		out.Project = &admin.Ref{ID: t.Project, Slug: x.Slug, Name: x.Name}
	}
	return out
}

// modes from the mildest to the strictest.
var modes = []core.ConfirmMode{core.ConfirmNone, core.ConfirmUser, core.ConfirmApproval}

// confirms says who has to decide about a call before it runs. On each side the mildest grant that fits a call counts, and of the two sides the stricter one.
// Which grants fit can depend on the arguments. So there is a mildest and a strictest answer, and only when they agree is it a promise.
func confirms(policy authz.Authorizer, p *core.Principal, t *catalog.Tool, now time.Time) (mode core.ConfirmMode, sometimes bool) {
	q := authz.Query{Action: core.ToolCall, Resource: "tool/" + t.Name, Project: t.Project, Scopes: t.Scopes, Now: now, Anywhere: t.Anywhere}
	always := policy.Explain(p, &q).Steps // what fits without any argument fits with all of them
	q.Partial = true
	could := policy.Explain(p, &q).Steps // the same grants in the same order
	mildest, strictest := 0, 0
	for _, side := range []authz.SubjectKind{authz.UserSubject, authz.AgentSubject} {
		low, high, sure := len(modes), 0, len(modes)
		for i, step := range could {
			// The arguments of some tools name a thing of another project, where the caller may have another role.
			fits := step.Matched || step.Elsewhere && t.Target != nil
			if step.Side != side || step.Grant.Effect == "deny" || !fits {
				continue
			}
			m := max(slices.Index(modes, step.Grant.Confirm), 0)
			low, high = min(low, m), max(high, m)
			if i < len(always) && always[i].Matched {
				sure = min(sure, m)
			}
		}
		if low < len(modes) {
			mildest, strictest = max(mildest, low), max(strictest, min(high, sure))
		}
	}
	return modes[strictest], mildest != strictest
}

// RunTool makes a call. What the tool did is done, so everything after the call that fails is left out of the outcome.
func (s *Service) RunTool(ctx context.Context, p *core.Principal, r admin.ToolRun) (*admin.ToolOutcome, error) {
	both, err := s.as(ctx, p, r.Agent)
	if err != nil {
		return nil, err
	}
	args := jsontext.Value(r.Args)
	if len(args) == 0 {
		args = jsontext.Value("{}")
	}
	if !args.IsValid() || args.Kind() != '{' {
		return nil, &core.Error{Kind: core.Invalid, Field: "args", Message: `the arguments must be a JSON object, such as {"path": "notes.md"}, without a name that is there twice`}
	}
	out := &admin.ToolOutcome{Request: uuid.NewV7()}
	began, clock := s.now(), time.Now()
	res, err := s.o.Invoker.Call(ctx, invoke.Request{
		Principal: both, Tool: r.Tool, Args: json.RawMessage(args), ID: out.Request, Via: "console", IdempotencyKey: r.Key,
	})
	out.TookMS = time.Since(clock).Milliseconds()
	switch {
	case err != nil:
		e := core.Public(err)
		out.Problem = &admin.ToolProblem{Kind: e.Kind, Message: e.Told(), Field: e.Field}
		if e.Decision != nil {
			out.Problem.Decision = e.Decision.URL
		}
	case res.IsError:
		out.Problem = &admin.ToolProblem{Kind: core.Upstream, Message: "the tool ran and says that it failed"}
	}
	if err == nil {
		out.Text, out.Structured = textOf(res), res.Structured
	}
	out.Answer = s.explain(ctx, p, both, r.Tool, args)
	out.Event = s.event(ctx, p, r.Tool, out.Request, began)
	return out, nil
}

// textOf is the text of a result, with a line for each file that comes beside it and that a page cannot show.
func textOf(res *catalog.Result) string {
	var b strings.Builder
	b.WriteString(res.Text)
	for _, x := range res.Blobs {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "[a file of the type %s with %d bytes, which is not shown here]", x.MIMEType, len(x.Data))
	}
	return b.String()
}

// explain asks the simulator as the person, who may not learn more here than there.
func (s *Service) explain(ctx context.Context, p, both *core.Principal, tool string, args jsontext.Value) *admin.Answer {
	q := admin.Question{User: both.UserID, Agent: both.AgentID, Action: core.ToolCall, Resource: "tool/" + tool, From: p.SourceIP}
	if json.Unmarshal(args, &q.Args) != nil {
		return nil
	}
	a, err := s.o.Explainer.Simulate(ctx, p, q)
	if err != nil {
		s.log().DebugContext(ctx, "a decision has no explanation", "tool", tool, "error", err) // arguments that do not fit, or a name that is none
		return nil
	}
	return a
}

// event finds the end of a call in the audit log. The caller gets its id and nothing else of the log: whoever opens it reads the log, and that is recorded
// there.
func (s *Service) event(ctx context.Context, p *core.Principal, tool string, request uuid.UUID, began time.Time) *uuid.UUID {
	scope := s.reads(p, tool)
	if scope == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, eventWait)
	defer cancel()
	reader := &audit.Reader{DB: s.guard.Pool, Scope: scope}
	for pause := 25 * time.Millisecond; ; pause *= 2 {
		page, err := reader.List(ctx, audit.Filter{Request: request, Action: string(core.ToolCall), From: began.Add(-time.Minute)}, "", 10)
		if err != nil {
			if ctx.Err() == nil {
				s.log().WarnContext(ctx, "the event of a call could not be looked up", "request", request, "error", err)
			}
			return nil
		}
		for i := range page.Events {
			if page.Events[i].Status != audit.Started {
				return &page.Events[i].ID
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}
	}
}

// reads is the part of the audit log that somebody may read, or nil when no call of the tool can be in it.
func (s *Service) reads(p *core.Principal, tool string) *audit.Scope {
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil
	}
	scope := &audit.Scope{Every: s.guard.Can(p, core.AuditRead, "audit", core.NoProject)}
	for id := range snap.Projects {
		switch can := s.guard.Can(p, core.AuditRead, "audit", id); {
		case scope.Every && !can:
			scope.Except = append(scope.Except, id)
		case !scope.Every && can:
			scope.Projects = append(scope.Projects, id)
		}
	}
	if !scope.Every && len(scope.Projects) == 0 {
		return nil
	}
	if t := snap.Catalog.Get(tool); t != nil && t.Target == nil && !scope.Has(t.Project) {
		return nil
	}
	return scope
}
