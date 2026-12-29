package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/access/db"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	"example.com/gatehouse/internal/snapshot"
)

const (
	mostColumns = 100 // tools in one matrix
	mostSteps   = 500 // grants in one explanation
)

// reasons are the answers of the policy as sentences.
var reasons = map[authz.Reason]string{
	authz.Allowed:          "It is allowed.",
	authz.NoUserGrant:      "None of the person's roles allows it.",
	authz.NoAgentGrant:     "None of the agent's roles allows it.",
	authz.UserCondition:    "A role of the person allows it, but not with these arguments, from this network or at this time.",
	authz.AgentCondition:   "A role of the agent allows it, but not with these arguments, from this network or at this time.",
	authz.DeniedToUser:     "A role of the person forbids it. That counts more than any role that allows it.",
	authz.DeniedToAgent:    "A role of the agent forbids it. That counts more than any role that allows it.",
	authz.ScopeMissing:     "The roles allow it, but the token does not have the scope for it.",
	authz.UserDisabled:     "The person is disabled or does not exist.",
	authz.AgentDisabled:    "The agent is disabled or does not exist.",
	authz.AgentNeedsPerson: "The agent acts only for a person, and there is none behind it.",
	authz.NotDeclared:      "The stored tool used something that its manifest does not name.",
	authz.InvalidResource:  "This is not the name of anything that a role can allow.",
	authz.BrokenRole:       "A role cannot be read, and whoever has it is refused everything until somebody repairs it.",
}

// agentMayNot is all that somebody without admin:read hears when the agent is what stands in the way: whether it lacks a role, has one that
// forbids it, or is disabled, is for administrators to know.
const agentMayNot authz.Reason = "agent_may_not"

// Simulate says what would happen to a call. Everybody may ask about themselves; what the agent may do is then left out, because it
// is not theirs to know. Neither is a tool that none of their roles gives them: it is answered like one that does not exist.
func (s *Service) Simulate(ctx context.Context, p *core.Principal, q admin.Question) (*admin.Answer, error) {
	reader := s.guard.May(p, core.AdminRead, "bindings", core.NoProject)
	if reader != nil {
		// Asking about oneself needs a credential that opens the administration at all, but no role.
		if p == nil || !p.HasUser() || q.User != p.UserID || p.HasAgent() && q.Agent != p.AgentID || len(p.MissingScopes([]string{core.ScopeAdmin})) > 0 {
			return nil, reader
		}
	}
	if q.User == (uuid.UUID{}) && q.Agent == (uuid.UUID{}) {
		return nil, invalid("user", "name a person, an agent or both")
	}
	if q.Action == "" {
		q.Action = core.ToolCall
	}
	if !slices.Contains(core.Actions, q.Action) {
		return nil, invalid("action", "there is no such action")
	}
	if !pathspec.ValidName(q.Resource) {
		return nil, invalid("resource", "must be a name such as tool/files_read, without wildcards")
	}
	for _, scope := range q.Scopes {
		if !slices.Contains(core.TokenScopes, scope) {
			return nil, invalid("scopes", "there is no such scope; the scopes are %s", strings.Join(core.TokenScopes, ", "))
		}
	}
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	question := authz.Query{Action: q.Action, Resource: q.Resource, Project: q.Project, Args: q.Args, Scopes: q.Action.Scopes(), Now: q.At}
	aimed := someObject
	if tool, ok := strings.CutPrefix(q.Resource, "tool/"); ok && q.Action == core.ToolCall {
		if t := snap.Catalog.Get(tool); t != nil && (reader == nil || s.shows(snap, q.User, tool)) {
			if aimed, err = aim(ctx, t, &question); err != nil {
				return nil, err
			}
		}
	}
	if reader == nil {
		return s.answer(snap, &q, &question), nil
	}
	// Their own side alone comes first: what it refuses is explained without a word about the agent.
	own := q
	own.Agent = uuid.UUID{}
	out := s.answer(snap, &own, &question)
	if aimed == noObject || aimed == oneObject && !out.Allowed && out.Reason != authz.ScopeMissing {
		// One answer for a thing that does not exist and for one of others, as in the path of a call. The steps would tell the two apart.
		return &admin.Answer{
			Reason: admin.NotThere, Text: "What the arguments name does not exist, or the roles of the person do not allow this for it.",
			PolicyVersion: out.PolicyVersion, Steps: []admin.Step{}, AgentHidden: q.Agent != uuid.UUID{},
		}, nil
	}
	out.AgentHidden = q.Agent != uuid.UUID{}
	if !out.Allowed || !out.AgentHidden {
		return out, nil
	}
	both := s.answer(snap, &q, &question)
	both.Steps, both.AgentHidden = out.Steps, true
	if !both.Allowed {
		both.Reason, both.Text, both.MissingScopes = agentMayNot, "The agent may not do this.", nil
	}
	return both, nil
}

// shows reports whether the roles of a person give them a tool, at least with some arguments.
func (s *Service) shows(snap *snapshot.Snapshot, user uuid.UUID, tool string) bool {
	p := &core.Principal{UserID: user, Credential: core.APIToken, Scopes: core.TokenScopes}
	return slices.Contains(snap.Policy.VisibleTools(p, s.now()), tool)
}

// object says what became of the thing that the arguments of a question name.
type object int

const (
	someObject object = iota // the question names none
	noObject                 // there is no such thing
	oneObject
)

// aim fills in what the path of a call finds out from the tool: scopes, project and arguments in the form that the policy compares.
func aim(ctx context.Context, t *catalog.Tool, q *authz.Query) (object, error) {
	q.Scopes = t.Scopes
	if t.Project != core.NoProject {
		q.Project = t.Project
	}
	if q.Args == nil {
		return someObject, nil // then conditions on arguments are not met, and the steps say so
	}
	if t.Input != nil {
		raw, err := json.Marshal(q.Args)
		if err != nil {
			return someObject, invalid("args", "cannot be written as JSON")
		}
		args, err := t.Input.Decode(raw)
		if err != nil {
			e := *core.Public(err)
			if e.Kind == core.Invalid {
				e.Field = strings.TrimSuffix("args/"+strings.TrimPrefix(e.Field, "/"), "/")
			}
			return someObject, &e
		}
		q.Args = args
	}
	if t.Target == nil {
		return someObject, nil
	}
	project, args, err := t.Target(ctx, q.Args)
	if core.Is(err, core.NotFound) || core.Is(err, core.Forbidden) {
		return noObject, nil // the project of the question counts
	}
	if err != nil {
		return someObject, err
	}
	q.Project = project
	if args != nil {
		q.Args = args
	}
	return oneObject, nil
}

// answer asks the policy for somebody else.
func (s *Service) answer(snap *snapshot.Snapshot, q *admin.Question, x *authz.Query) *admin.Answer {
	if x.Now.IsZero() {
		x.Now = s.now()
	}
	p := &core.Principal{
		UserID: q.User, AgentID: q.Agent, AgentOnly: q.User == uuid.UUID{}, Credential: core.APIToken, Scopes: q.Scopes, SourceIP: q.From,
	}
	if q.Scopes == nil {
		p.Scopes = slices.Sorted(slices.Values(core.TokenScopes))
	}
	e := snap.Policy.Explain(p, x)
	out := &admin.Answer{
		Allowed: e.Decision.Allowed, Reason: e.Decision.Reason, Text: reasons[e.Decision.Reason], MissingScopes: e.Decision.MissingScopes,
		Confirm: e.Decision.Confirm, RememberDays: e.Decision.RememberDays, PolicyVersion: e.Decision.PolicyVersion,
		Steps: make([]admin.Step, 0, min(len(e.Steps), mostSteps)),
	}
	switch {
	case !out.Allowed:
	case out.RememberDays > 0:
		out.Text = "It is allowed once the person has confirmed the call. They can switch that question off for up to " + days(time.Duration(out.RememberDays)*24*time.Hour) + "."
	case out.Confirm == core.ConfirmUser:
		out.Text = "It is allowed once the person has confirmed the call."
	case out.Confirm == core.ConfirmApproval:
		out.Text = "It is allowed once somebody has approved the call."
	}
	for _, step := range e.Steps[:min(len(e.Steps), mostSteps)] {
		out.Steps = append(out.Steps, admin.Step{Side: step.Side, Via: step.Via, Role: step.Role, Grant: step.Grant, Matched: step.Matched, Why: step.Why})
	}
	return out
}

// WhyDenied asks the policy of now about an event of the audit log, as of the time of that event. The second result says whether the policy has
// changed since. Of the arguments it knows what the log has. It reads the log like everybody else, so that is recorded.
func (s *Service) WhyDenied(ctx context.Context, p *core.Principal, event uuid.UUID) (*admin.Answer, bool, error) {
	if err := s.guard.May(p, core.AdminRead, "bindings", core.NoProject); err != nil {
		return nil, false, err
	}
	found, err := s.o.Events.Event(ctx, p, event)
	if err != nil {
		return nil, false, err
	}
	e := &found.Entry
	var detail struct {
		Args   json.RawMessage `json:"args"`   // of a tool call
		Needed core.Action     `json:"needed"` // of a change by an administrator
	}
	_ = json.Unmarshal(e.Detail, &detail) // what cannot be read is as if it were not there
	q := admin.Question{User: e.User, Agent: e.Agent, From: e.SourceIP, At: e.OccurredAt}
	x := authz.Query{Action: core.Action(e.Action), Resource: e.Resource, Project: e.Project, Now: e.OccurredAt}
	if detail.Needed != "" {
		x.Action = detail.Needed
	}
	if !slices.Contains(core.Actions, x.Action) || !pathspec.ValidName(x.Resource) || q.User == (uuid.UUID{}) && q.Agent == (uuid.UUID{}) {
		return nil, false, core.Errorf(core.Invalid, "the policy did not decide about this event")
	}
	snap, err := s.snapshot()
	if err != nil {
		return nil, false, err
	}
	x.Scopes = x.Action.Scopes()
	if tool, ok := strings.CutPrefix(x.Resource, "tool/"); ok && x.Action == core.ToolCall {
		if t := snap.Catalog.Get(tool); t != nil {
			x.Scopes = t.Scopes
		}
	}
	if json.Unmarshal(detail.Args, &x.Args) != nil {
		x.Args = nil
	}
	if q.Scopes, err = s.scopesOf(ctx, e); err != nil {
		return nil, false, err
	}
	out := s.answer(snap, &q, &x)
	if out.Allowed && e.Decision != audit.Allow {
		switch {
		case e.PolicyVersion != out.PolicyVersion:
			out.Text = "It would be allowed now: the policy has changed since."
		default:
			out.Text = "The policy allows it. Something else refused the call; the reason in the log is " + quoted(e.Reason) + "."
		}
	}
	return out, e.PolicyVersion != out.PolicyVersion, nil
}

func quoted(reason string) string {
	if reason == "" {
		return "missing"
	}
	return reason
}

// scopesOf finds what the credential of an event could do. The log does not say it. nil: everything.
func (s *Service) scopesOf(ctx context.Context, e *audit.Entry) ([]string, error) {
	if e.Token != (uuid.UUID{}) {
		scopes, err := s.q.TokenScopes(ctx, e.Token)
		if err == nil {
			return scopes, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) { // a session, or a token that is gone with its agent
			return nil, fmt.Errorf("read a token: %w", err)
		}
	}
	if e.Reason == string(authz.ScopeMissing) {
		return []string{}, nil // the token of a client, which nobody keeps. It lacked something, so this shows what the call needs
	}
	return nil, nil
}

// Matrix shows a page of people, groups or agents, and for each what their own side allows for the tools whose names contain a text. The second
// result is the place of the next page.
func (s *Service) Matrix(ctx context.Context, p *core.Principal, kind authz.SubjectKind, l admin.Listing, tools string) (*admin.Matrix, string, error) {
	if err := s.guard.May(p, core.AdminRead, "bindings", core.NoProject); err != nil {
		return nil, "", err
	}
	tools = strings.ToLower(strings.TrimSpace(tools))
	if !utf8.ValidString(tools) || strings.ContainsFunc(tools, unicode.IsControl) || len(tools) > longestSearch {
		return nil, "", invalid("tools", "is not a part of the name of a tool")
	}
	at, err := listing(l)
	if err != nil {
		return nil, "", err
	}
	snap, err := s.snapshot()
	if err != nil {
		return nil, "", err
	}
	view, err := viewer(snap.Policy)
	if err != nil {
		return nil, "", err
	}
	subjects, err := s.subjects(ctx, kind, &at)
	if err != nil {
		return nil, "", err
	}
	out := &admin.Matrix{Tools: []string{}, Rows: make([]admin.MatrixRow, len(subjects.Items))}
	for _, t := range snap.Catalog.All() {
		switch {
		case !strings.Contains(strings.ToLower(t.Name), tools):
		case len(out.Tools) == mostColumns:
			out.More++
		default:
			out.Tools = append(out.Tools, t.Name)
		}
	}
	now := s.now()
	for i, subject := range subjects.Items {
		cells := make([]admin.MatrixCell, len(out.Tools))
		for j, tool := range out.Tools {
			cells[j] = admin.MatrixCell(view.Reach(kind, subject.ID, tool, now))
		}
		out.Rows[i] = admin.MatrixRow{Subject: subject, Kind: kind, Cells: cells}
	}
	return out, subjects.Next, nil
}

func (s *Service) subjects(ctx context.Context, kind authz.SubjectKind, at *list) (out admin.Page[admin.Ref], err error) {
	switch kind {
	case authz.UserSubject:
		rows, err := s.q.Users(ctx, db.UsersParams{Pattern: at.pattern, AfterName: at.name, AfterID: at.id, MaxRows: at.rows()})
		if err == nil {
			out = page(at, rows, func(r *db.UsersRow) admin.Ref { return admin.Ref{ID: r.ID, Name: r.DisplayName} },
				func(r *db.UsersRow) string { return place(r.SortName, r.ID) })
		}
		return out, wrapped(err, "list people")
	case authz.GroupSubject:
		rows, err := s.q.Groups(ctx, db.GroupsParams{Pattern: at.pattern, AfterName: at.name, AfterID: at.id, MaxRows: at.rows()})
		if err == nil {
			out = page(at, rows, func(r *db.GroupsRow) admin.Ref { return admin.Ref{ID: r.ID, Name: r.Name} },
				func(r *db.GroupsRow) string { return place(r.SortName, r.ID) })
		}
		return out, wrapped(err, "list groups")
	case authz.AgentSubject:
		rows, err := s.q.Agents(ctx, db.AgentsParams{Pattern: at.pattern, After: at.name, MaxRows: at.rows()})
		if err == nil {
			out = page(at, rows, func(r *db.AgentsRow) admin.Ref { return admin.Ref{ID: r.ID, Slug: r.Slug, Name: r.Name} },
				func(r *db.AgentsRow) string { return place(r.Slug, r.ID) })
		}
		return out, wrapped(err, "list agents")
	}
	return out, invalid("kind", "must be user, group or agent")
}

func wrapped(err error, what string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

// ---- Warnings ----

// longLived is how long a token that works from everywhere may live before somebody should look at it.
const longLived = 90 * 24 * time.Hour

// Warnings names what is risky about an agent.
func (s *Service) Warnings(ctx context.Context, p *core.Principal, agent uuid.UUID) ([]admin.Warning, error) {
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	a, ok := snap.Agents[agent]
	resource := "agents"
	if ok {
		resource += "/" + a.Slug
	}
	if err := s.reads(p, resource, core.NoProject); err != nil {
		return nil, err
	}
	if !ok {
		return nil, core.Missing("agent")
	}
	return s.warnings(ctx, agent, a.Headless)
}

// warnings looks at what the agent's own side allows without asking a person. For an agent that acts for people that is the most that can happen. A
// question that the person can switch off is none here: they will have done it when an instruction comes that they would have said no to.
//
// The first profile is the one that makes a hidden instruction in a document dangerous: something private to take, somewhere to read the instruction,
// and a way out. A server cannot tell such an instruction from a request, so the three should not come together.
func (s *Service) warnings(ctx context.Context, agent uuid.UUID, headless bool) ([]admin.Warning, error) {
	snap, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	view, err := viewer(snap.Policy)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var private, foreign, out, changes, switched []string
	for _, t := range snap.Catalog.All() {
		// These find a tool and call it. The policy is asked about that one, which this list has as well when the agent may use it.
		if t.Name == catalog.SearchTool || t.Name == catalog.DescribeTool || t.Name == catalog.InvokeTool {
			continue
		}
		reach := view.Reach(authz.AgentSubject, agent, t.Name, now)
		free := reach == authz.ReachYes || reach == authz.ReachConditional
		if !free && !view.Remembers(authz.AgentSubject, agent, t.Name, now) {
			continue
		}
		code := t.Family == catalog.Stored // it may do several things in one call
		data := slices.Contains([]catalog.Family{catalog.Files, catalog.Repo, catalog.API}, t.Family)
		if data && !t.Mutates || code {
			private = append(private, t.Name)
		}
		// What others wrote: files and repositories have many authors, and everything outside has unknown ones.
		if data && !t.Mutates || t.OpenWorld {
			foreign = append(foreign, t.Name)
		}
		if t.OpenWorld && (t.Mutates || code) {
			out = append(out, t.Name)
		}
		// Without a person behind the agent there is nobody who could have switched the question off, and the call is refused.
		if t.Mutates && free {
			changes = append(changes, t.Name)
		}
		if !free && (data && !t.Mutates || code || t.OpenWorld) {
			switched = append(switched, t.Name)
		}
	}
	list := []admin.Warning{}
	add := func(code, format string, args ...any) {
		list = append(list, admin.Warning{Code: code, Text: fmt.Sprintf(format, args...)})
	}
	if len(private) > 0 && len(foreign) > 0 && len(out) > 0 {
		advice := "demand a confirmation for the last"
		if len(switched) > 0 {
			advice += " without remember_days: a person can switch off that they are asked about " + some(switched)
		}
		add("exfiltration", "This agent can read private data (%s), reads text that others wrote (%s) and can send data out (%s), without asking a person. "+
			"An instruction hidden in such a text could make it send private data away. Take one of the three away, or %s.",
			some(private), some(foreign), some(out), advice)
	}
	if headless && len(changes) > 0 {
		add("unattended_changes", "This agent acts without a person and can change things without a confirmation: %s.", some(changes))
	}
	var rights []string
	for _, a := range view.Actions(authz.AgentSubject, agent, now) {
		if strings.HasPrefix(string(a), "admin:") {
			rights = append(rights, string(a))
		}
	}
	if len(rights) > 0 {
		add("administration", "This agent holds rights of administrators: %s. Whoever gets hold of a token of it with the scope admin can use them.", some(rights))
	}
	n, err := s.q.OpenTokens(ctx, db.OpenTokensParams{AgentID: agent, Long: now.Add(longLived)})
	if err != nil {
		return nil, fmt.Errorf("count the tokens of an agent: %w", err)
	}
	if n > 0 {
		add("open_tokens", "API tokens of this agent that work from every network and for more than %s: %d. "+
			"Limit them to the networks where they are used, or let them end sooner.", days(longLived), n)
	}
	return list, nil
}

// some names a few and counts the others.
func some(names []string) string {
	const few = 3
	if len(names) <= few {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:few], ", "), len(names)-few)
}
