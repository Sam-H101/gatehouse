package authz

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// The reference decides straight from the rows of a Source, without any index, bitset or early exit. It follows the text of
// types.go and shares no code with the policy except the parser of grants.
type evaluator struct {
	src    *Source
	grants map[uuid.UUID][]Grant // nil: the role is broken
}

func newEvaluator(src *Source) *evaluator {
	r := &evaluator{src: src, grants: map[uuid.UUID][]Grant{}}
	for _, role := range src.Roles {
		if g, err := ParseGrants(role.Grants); err == nil {
			r.grants[role.ID] = append([]Grant{}, g...)
		}
	}
	return r
}

type answer struct {
	reason  Reason
	visible bool
	confirm core.ConfirmMode
	days    int
	limits  []Limits
}

func (r *evaluator) decide(p *core.Principal, q *Query) answer {
	var user, agent *Subject
	for i := range r.src.Users {
		if r.src.Users[i].ID == p.UserID {
			user = &r.src.Users[i]
		}
	}
	for i := range r.src.Agents {
		if r.src.Agents[i].ID == p.AgentID {
			agent = &r.src.Agents[i]
		}
	}
	hasUser, hasAgent := p.UserID != uuid.UUID{}, p.AgentID != uuid.UUID{}
	switch {
	case !hasUser && (!hasAgent || !p.AgentOnly):
		return answer{reason: NoUserGrant}
	case hasUser && (user == nil || user.Disabled):
		return answer{reason: UserDisabled}
	case hasAgent && (agent == nil || agent.Disabled):
		return answer{reason: AgentDisabled}
	case !hasUser && !agent.Headless:
		return answer{reason: AgentNeedsPerson}
	}
	var userRows, agentRows []Binding
	for _, b := range r.src.Bindings {
		if !b.ExpiresAt.IsZero() && !b.ExpiresAt.After(q.Now) {
			continue
		}
		if hasUser && (b.Kind == UserSubject && b.Subject == p.UserID ||
			b.Kind == GroupSubject && slices.Contains(r.src.Members, Member{Group: b.Subject, User: p.UserID})) {
			userRows = append(userRows, b)
		}
		if hasAgent && b.Kind == AgentSubject && b.Subject == p.AgentID {
			agentRows = append(agentRows, b)
		}
	}
	for _, b := range append(slices.Clone(userRows), agentRows...) {
		if r.grants[b.Role] == nil {
			return answer{reason: BrokenRole}
		}
	}
	if !refValid(q.Resource) {
		return answer{reason: InvalidResource}
	}
	out := answer{reason: Allowed, visible: true}
	if hasUser {
		out = r.join(out, r.side(userRows, p, q), DeniedToUser, UserCondition, NoUserGrant)
	}
	if hasAgent {
		out = r.join(out, r.side(agentRows, p, q), DeniedToAgent, AgentCondition, NoAgentGrant)
	}
	if out.reason == Allowed && p.Credential != core.Session {
		for _, s := range q.Scopes {
			if !slices.Contains(p.Scopes, s) {
				out.reason = ScopeMissing
			}
		}
	}
	if out.reason != Allowed {
		return answer{reason: out.reason, visible: out.visible}
	}
	return out
}

type sideAnswer struct {
	denied, hidden, named bool
	fits                  []Grant
}

func (r *evaluator) join(out answer, s sideAnswer, denied, condition, none Reason) answer {
	out.visible = out.visible && s.named && !s.hidden
	if out.reason != Allowed {
		return out
	}
	switch {
	case s.denied:
		out.reason = denied
	case len(s.fits) > 0:
		best := slices.MinFunc(s.fits, func(a, b Grant) int { return slices.Compare(refDemand(a), refDemand(b)) })
		switch asked := slices.Index(refModes, best.Confirm) - slices.Index(refModes, out.confirm); {
		case asked > 0:
			out.confirm, out.days = best.Confirm, best.RememberDays
		case asked == 0 && best.RememberDays < out.days:
			out.days = best.RememberDays
		}
		if best.Limits != nil {
			out.limits = append(out.limits, *best.Limits)
		}
	case s.named:
		out.reason = condition
	default:
		out.reason = none
	}
	return out
}

var refModes = []core.ConfirmMode{core.ConfirmNone, core.ConfirmUser, core.ConfirmApproval}

// refDemand orders grants: what demands less comes first.
func refDemand(g Grant) []int {
	d := []int{slices.Index(refModes, g.Confirm), -g.RememberDays, 0, 0, 0, 0}
	if g.Limits != nil {
		d[2] = 1
		for i, n := range []int{g.Limits.PerMinute, g.Limits.PerDay, g.Limits.Concurrent} {
			if d[3+i] = -n; n == 0 {
				d[3+i] = -1 << 60
			}
		}
	}
	return d
}

func (r *evaluator) side(rows []Binding, p *core.Principal, q *Query) (s sideAnswer) {
	for _, b := range rows {
		if b.Project != core.NoProject && b.Project != q.Project {
			continue
		}
		for _, g := range r.grants[b.Role] {
			if !refAction(g.Action, q.Action) || !reference(g.Resource, q.Resource) {
				continue
			}
			deny := g.Effect == "deny"
			fits := true
			for arg, pats := range g.Where {
				fits = fits && refArg(pats, q.Args, arg, deny)
			}
			if g.Networks != nil {
				in := deny && !p.SourceIP.IsValid()
				for _, n := range g.Networks {
					in = in || p.SourceIP.IsValid() && n.Contains(p.SourceIP.Unmap())
				}
				fits = fits && in
			}
			if g.Hours != nil {
				fits = fits && refHours(g.Hours, q.Now)
			}
			switch {
			case deny:
				s.denied = s.denied || fits
				s.hidden = s.hidden || g.Where == nil && g.Networks == nil && g.Hours == nil
			default:
				s.named = true
				if fits {
					s.fits = append(s.fits, g)
				}
			}
		}
	}
	return s
}

func refAction(pattern string, a core.Action) bool {
	if !slices.Contains(core.Actions, a) {
		return false
	}
	if family, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(string(a), family)
	}
	return pattern == string(a)
}

func refValid(name string) bool {
	for s := range strings.SplitSeq(name, "/") {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "*\x00\n") {
			return false
		}
	}
	return true
}

func refArg(pats []string, args map[string]any, arg string, deny bool) bool {
	v, ok := args[arg]
	list, isList := v.([]any)
	if !isList && ok && v != nil {
		list = []any{v}
	}
	if len(list) == 0 {
		return deny
	}
	some, every := false, true
	for _, e := range list {
		hit := deny // for what cannot be compared
		switch e.(type) {
		case string, float64, bool:
			if text := fmt.Sprint(e); refValid(text) {
				hit = slices.ContainsFunc(pats, func(p string) bool { return reference(p, text) })
			}
		}
		some, every = some || hit, every && hit
	}
	return deny && some || !deny && every
}

// refHours lays the window on the calendar: one that began today or yesterday must contain now.
func refHours(h *Hours, now time.Time) bool {
	loc := time.UTC
	if h.Zone != "" {
		loc, _ = time.LoadLocation(h.Zone)
	}
	var fh, fm, th, tm int
	fmt.Sscanf(h.From, "%d:%d", &fh, &fm)
	fmt.Sscanf(h.To, "%d:%d", &th, &tm)
	local := now.In(loc)
	for back := range 2 {
		start := time.Date(local.Year(), local.Month(), local.Day()-back, fh, fm, 0, 0, loc)
		end := time.Date(local.Year(), local.Month(), local.Day()-back, th, tm, 0, 0, loc)
		if h.To < h.From {
			end = time.Date(local.Year(), local.Month(), local.Day()-back+1, th, tm, 0, 0, loc)
		}
		day := strings.ToLower(start.Weekday().String()[:3])
		if (len(h.Days) == 0 || slices.Contains(h.Days, day)) && !now.Before(start) && now.Before(end) {
			return true
		}
	}
	return false
}

// visible lists the tools for which there is a project in which a call gets past the names of the grants.
func (r *evaluator) visible(p *core.Principal, now time.Time) []string {
	var names []string
	for _, t := range r.src.Tools {
		places := []uuid.UUID{t.Project}
		if t.Project == core.NoProject && !t.Global {
			places = append(places, uuid.New()) // one that no binding names
			for _, b := range r.src.Bindings {
				if !slices.Contains(places, b.Project) {
					places = append(places, b.Project)
				}
			}
		}
		can := slices.ContainsFunc(places, func(project uuid.UUID) bool {
			return r.decide(p, &Query{Action: core.ToolCall, Resource: "tool/" + t.Name, Project: project, Now: now}).visible
		})
		for _, s := range t.Scopes {
			if p.Credential == core.APIToken && !slices.Contains(p.Scopes, s) {
				can = false
			}
		}
		if can {
			names = append(names, t.Name)
		}
	}
	slices.Sort(names)
	return names
}

// ---- A small, dense world, so that grants, denies and conditions meet often ----

var (
	worldNow   = time.Date(2026, 3, 6, 12, 0, 0, 0, time.UTC) // a Friday
	worldAddrs = []netip.Addr{
		netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("::ffff:192.0.2.7"), netip.MustParseAddr("203.0.113.9"),
		netip.MustParseAddr("2001:db8::1"),
		{},
	}
	worldNets    = []string{"192.0.2.0/24", "203.0.113.0/25", "2001:db8::/32"}
	worldScopes  = []string{"files:read", "files:write", "repo:read"}
	worldValues  = []any{"drafts/a", "drafts", "drafts-secret/x", "docs/a/b", "../drafts/a", "", 5.0, 0.5, true, nil, map[string]any{"a": "drafts/a"}}
	worldPaths   = []string{"drafts/**", "docs/*/b", "**", "5", "true", "0.5", "d*/a"}
	worldTools   = []string{"files_read", "files_write", "files_delete", "repo_read", "repo_search", "whoami", "api_crm_get", "ops_greet", "ops_drop"}
	worldActions = []core.Action{core.ToolCall, core.ToolCall, core.ToolCall, core.WorkspaceRead, core.CodeRead, core.CodeReview, core.AdminAccess, "no:such"}
)

func pick[T any](r *rand.Rand, s []T) T { return s[r.IntN(len(s))] }

func smallWorld(r *rand.Rand) *Source {
	s := &Source{Version: r.Int64N(1000)}
	ids := func(n int) (out []uuid.UUID) {
		for range n {
			out = append(out, uuid.New())
		}
		return out
	}
	projects := append(ids(3), core.NoProject, core.NoProject)
	for i, name := range worldTools {
		t := Tool{Name: name}
		switch {
		case name == "whoami":
			t.Global = true
		case i > 5:
			t.Project = projects[r.IntN(3)]
		}
		if r.IntN(2) == 0 {
			t.Scopes = append(t.Scopes, pick(r, worldScopes))
		}
		s.Tools = append(s.Tools, t)
	}
	for i := range 5 {
		s.Users = append(s.Users, Subject{ID: uuid.New(), Name: fmt.Sprintf("user%d", i), Disabled: r.IntN(12) == 0})
		s.Agents = append(s.Agents, Subject{ID: uuid.New(), Name: fmt.Sprintf("agent%d", i), Disabled: r.IntN(12) == 0, Headless: r.IntN(2) == 0})
	}
	for i := range 3 {
		s.Groups = append(s.Groups, Subject{ID: uuid.New(), Name: fmt.Sprintf("group%d", i)})
		for _, u := range s.Users {
			if r.IntN(3) == 0 {
				s.Members = append(s.Members, Member{Group: s.Groups[i].ID, User: u.ID})
			}
		}
	}
	for i := range 10 {
		var grants []Grant
		for range 1 + r.IntN(4) {
			grants = append(grants, randomGrant(r))
		}
		b, err := FormatGrants(grants)
		if err != nil {
			panic(err)
		}
		if r.IntN(25) == 0 {
			b = []byte(pick(r, []string{`[{"action": "tool:call", "resource": "tool/**", "were": {}}]`, `nonsense`, `[{"action": "a", "resource": "b"}]`}))
		}
		s.Roles = append(s.Roles, Role{ID: uuid.New(), Name: fmt.Sprintf("role%d", i), Grants: b})
	}
	for range 30 {
		b := Binding{ID: uuid.New(), Role: pick(r, s.Roles).ID, Project: pick(r, projects)}
		switch r.IntN(4) {
		case 0:
			b.Kind, b.Subject = UserSubject, pick(r, s.Users).ID
		case 1:
			b.Kind, b.Subject = GroupSubject, pick(r, s.Groups).ID
		default:
			b.Kind, b.Subject = AgentSubject, pick(r, s.Agents).ID
		}
		if r.IntN(3) == 0 {
			b.ExpiresAt = worldNow.Add(time.Duration(r.IntN(9)-4) * time.Hour)
		}
		s.Bindings = append(s.Bindings, b)
	}
	return s
}

func randomGrant(r *rand.Rand) Grant {
	g := Grant{Action: "tool:call"}
	switch r.IntN(8) {
	case 0:
		g.Action = pick(r, []string{"workspace:read", "workspace:*"})
		g.Resource = pick(r, []string{"workspace/**", "workspace/drafts/**", "workspace/*/a"})
	case 1:
		g.Action = pick(r, []string{"code:read", "code:*", "code:review"})
		g.Resource = pick(r, []string{"code/**", "code/ops/*"})
	case 2:
		g.Action = "*"
		g.Resource = pick(r, []string{"**", "tool/**", "users/*"})
	default:
		g.Resource = pick(r, []string{"tool/files_*", "tool/files_read", "tool/*_read", "tool/**", "**", "tool/ops_*", "tool/whoami", "tool/unknown", "**/repo_*", "tool/files_read/**", "**/files_*/**"})
	}
	if r.IntN(3) == 0 {
		g.Where = map[string]OneOrMany{pick(r, []string{"path", "repo"}): {pick(r, worldPaths), pick(r, worldPaths)}}
		if r.IntN(4) == 0 {
			g.Where["repo"] = OneOrMany{pick(r, worldPaths)}
		}
	}
	if r.IntN(5) == 0 {
		g.Networks = []netip.Prefix{netip.MustParsePrefix(pick(r, worldNets))}
	}
	if r.IntN(5) == 0 {
		g.Hours = &Hours{From: pick(r, []string{"00:00", "08:30", "11:00", "22:00"}), To: pick(r, []string{"06:00", "12:00", "18:00", "23:59"})}
		g.Hours.Zone = pick(r, []string{"", "Europe/Berlin", "America/New_York", "Asia/Kolkata", "Pacific/Auckland"})
		if r.IntN(2) == 0 {
			g.Hours.Days = []string{pick(r, []string{"thu", "fri", "sat"}), "sun"}
		}
	}
	if r.IntN(5) == 0 {
		g.Effect = "deny"
		return g
	}
	if g.Action != "tool:call" {
		return g
	}
	g.Confirm = pick(r, []core.ConfirmMode{"", "", core.ConfirmUser, core.ConfirmUser, core.ConfirmApproval})
	g.RememberDays = randomDays(r, g.Confirm)
	if r.IntN(3) == 0 {
		g.Limits = &Limits{PerMinute: 1 + r.IntN(3), PerDay: r.IntN(2) * 100, Concurrent: r.IntN(3)}
	}
	return g
}

func randomDays(r *rand.Rand, c core.ConfirmMode) int {
	if c != core.ConfirmUser {
		return 0
	}
	return pick(r, []int{0, 0, 1, 7, 30, 365})
}

func randomCaller(r *rand.Rand, s *Source) *core.Principal {
	p := &core.Principal{SourceIP: pick(r, worldAddrs), Credential: pick(r, []core.Credential{core.Session, core.AccessToken, core.APIToken})}
	for _, sc := range worldScopes {
		if r.IntN(3) > 0 {
			p.Scopes = append(p.Scopes, sc)
		}
	}
	k := r.IntN(6)
	p.AgentOnly = k == 0 && r.IntN(4) > 0
	if k != 0 {
		p.UserID = pick(r, s.Users).ID
	}
	if k != 1 {
		p.AgentID = pick(r, s.Agents).ID
	}
	if r.IntN(40) == 0 {
		p.UserID = uuid.New() // somebody who was deleted
	}
	return p
}

func randomQuery(r *rand.Rand, s *Source) *Query {
	q := &Query{Action: pick(r, worldActions), Now: worldNow.Add(time.Duration(r.IntN(72)-36) * 30 * time.Minute)}
	switch q.Action {
	case core.ToolCall:
		t := pick(r, s.Tools)
		q.Resource, q.Project, q.Scopes = "tool/"+t.Name, t.Project, t.Scopes
		if t.Project == core.NoProject && !t.Global {
			q.Project = pick(r, s.Bindings).Project
		}
		if r.IntN(12) == 0 {
			q.Resource = pick(r, []string{"tool/unknown", "tool/files_other", "tool/../x", "tool//x", ""})
		}
	case core.WorkspaceRead:
		q.Resource, q.Project = pick(r, []string{"workspace/drafts/a", "workspace/docs/a", "workspace/drafts/../x"}), pick(r, s.Bindings).Project
	case core.CodeRead, core.CodeReview:
		q.Resource, q.Project = pick(r, []string{"code/ops/greet", "code/ops", "code/other/x"}), pick(r, s.Bindings).Project
	default:
		q.Resource = "users/" + s.Users[0].ID.String()
	}
	if r.IntN(5) > 0 {
		q.Args = map[string]any{}
		for _, arg := range []string{"path", "repo"} {
			switch r.IntN(4) {
			case 0:
			case 1:
				list := []any{}
				for range r.IntN(4) {
					list = append(list, pick(r, worldValues))
				}
				q.Args[arg] = list
			default:
				q.Args[arg] = pick(r, worldValues)
			}
		}
	}
	return q
}

// Every decision and every list must be what the plain reading of the rows says.
func TestAgainstReference(t *testing.T) {
	worlds := 400
	if testing.Short() {
		worlds = 40
	}
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 1))
	seen, shown, standing := map[Reason]int{}, 0, 0
	for range worlds {
		src := smallWorld(r)
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		ref := newEvaluator(src)
		for range 100 {
			who, q := randomCaller(r, src), randomQuery(r, src)
			want, got := ref.decide(who, q), p.Decide(who, q)
			var limits []Limits
			for _, l := range got.Limits {
				limits = append(limits, l.Limits)
			}
			if len(want.limits) == 2 && len(limits) == 1 && want.limits[0] == want.limits[1] {
				want.limits = want.limits[:1] // person and agent hold the same role
			}
			have := answer{reason: got.Reason, visible: got.Visible, confirm: got.Confirm, days: got.RememberDays, limits: limits}
			if got.RememberDays > 0 {
				standing++
			}
			if fmt.Sprint(have) != fmt.Sprint(want) || got.Allowed != (want.reason == Allowed) || got.PolicyVersion != src.Version {
				t.Fatalf("seed %d\ncaller %+v\nquery %+v\n got %+v\nwant %+v\n%s", seed, who, q, got, want, dump(p.Explain(who, q)))
			}
			if e := p.Explain(who, q); fmt.Sprint(e.Decision) != fmt.Sprint(got) {
				t.Fatalf("seed %d: Explain says %+v, Decide %+v", seed, e.Decision, got)
			}
			seen[got.Reason]++
		}
		for range 10 {
			who, now := randomCaller(r, src), worldNow.Add(time.Duration(r.IntN(72)-36)*30*time.Minute)
			want, got := ref.visible(who, now), p.VisibleTools(who, now)
			if !slices.Equal(got, want) {
				t.Fatalf("seed %d\ncaller %+v at %v\n got %v\nwant %v", seed, who, now, got, want)
			}
			shown += len(got)
		}
	}
	for _, reason := range []Reason{
		Allowed, NoUserGrant, NoAgentGrant, UserCondition, AgentCondition, DeniedToUser, DeniedToAgent, ScopeMissing, UserDisabled,
		AgentDisabled, AgentNeedsPerson, InvalidResource, BrokenRole,
	} {
		if seen[reason] < worlds/40 {
			t.Errorf("the random queries met %q only %d times", reason, seen[reason])
		}
	}
	if shown == 0 || standing < worlds/10 {
		t.Errorf("%d tools were visible, and %d calls could do with a standing permission", shown, standing)
	}
	t.Logf("%v, %d tools shown, %d calls with days", seen, shown, standing)
}

func dump(e Explanation) string {
	b, _ := json.MarshalIndent(e, "", " ")
	return string(b)
}

// refMatch is the obvious recursive definition of a pattern. It stands here a second time, next to the one in pathspec, so that this file stays a complete definition of a decision.
func refMatch(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		return refMatch(pat[1:], name) || len(name) > 0 && refMatch(pat, name[1:])
	}
	return len(name) > 0 && refSegment(pat[0], name[0]) && refMatch(pat[1:], name[1:])
}

func refSegment(p, v string) bool {
	if p == "" {
		return v == ""
	}
	if p[0] == '*' {
		return refSegment(p[1:], v) || v != "" && refSegment(p, v[1:])
	}
	return v != "" && p[0] == v[0] && refSegment(p[1:], v[1:])
}

func reference(pat, name string) bool {
	return refMatch(strings.Split(pat, "/"), strings.Split(name, "/"))
}
