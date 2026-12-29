package authz

import (
	"cmp"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// bitset is a set of positions in the sorted list of tools.
type bitset []uint64

func (b bitset) has(i int) bool { return b[i>>6]&(1<<(i&63)) != 0 }
func (b bitset) add(i int)      { b[i>>6] |= 1 << (i & 63) }
func (b bitset) or(o bitset) {
	o = o[:len(b)] // one bounds check instead of one per word
	for w := range b {
		b[w] |= o[w]
	}
}

// Policy is a compiled Source. It never changes, so any number of goroutines may use it at once.
type Policy struct {
	version   int64
	tools     []Tool   // sorted by name
	resources []string // "tool/" and the name, in the same order
	toolIdx   map[string]int
	words     int            // of a bitset over tools
	open      bitset         // tools whose project depends on the arguments
	inProj    map[int]bitset // tools that belong to one project
	needs     map[string]bitset
	projects  map[uuid.UUID]int
	roles     []role
	users     map[uuid.UUID]*subject
	agents    map[uuid.UUID]*subject
	groups    []groupInfo
	groupIdx  map[uuid.UUID]int
	broken    []RoleError
}

// RoleError is a role whose grants cannot be read.
type RoleError struct {
	ID   uuid.UUID
	Name string
	Err  error
}

type role struct {
	name    string
	err     error // set: the role is broken
	actions actionSet
	grants  []*grant
	// Which tools the grants for tool:call cover: allow by any allow, deny by an unconditional deny, any by any grant at all.
	allow, deny, any bitset
	denies           bool // deny is not empty
}

type groupInfo struct {
	name   string
	bounds []bound
}

// subject is a person or an agent.
type subject struct {
	name     string
	disabled bool
	headless bool
	brokenTo int64   // until then a broken role is bound to it
	bounds   []bound // its own and those of its groups, without duplicates, sorted by project and role
	direct   []bound // its own, for Explain
	groups   []int
}

// bound is a binding seen from its subject.
type bound struct {
	expires int64 // microseconds since 1970
	project int
	role    int
}

const (
	everywhere int = -1 // sorts before every project
	noSuch     int = -2 // a project without any binding or tool
	never          = math.MaxInt64
)

// Compile prepares src for fast decisions. A role that cannot be read is no error: it stops only the people and agents that it
// is bound to, see Broken. An error means that src contradicts itself, a binding to a role that does not exist for example.
func Compile(src *Source) (*Policy, error) {
	p := &Policy{
		version: src.Version, tools: slices.Clone(src.Tools), words: (len(src.Tools) + 63) / 64,
		toolIdx: make(map[string]int, len(src.Tools)), inProj: map[int]bitset{}, needs: map[string]bitset{},
		projects: map[uuid.UUID]int{},
		users:    make(map[uuid.UUID]*subject, len(src.Users)), agents: make(map[uuid.UUID]*subject, len(src.Agents)),
		groupIdx: make(map[uuid.UUID]int, len(src.Groups)),
	}
	if err := p.addTools(); err != nil {
		return nil, err
	}
	roleIdx, err := p.addRoles(src.Roles)
	if err != nil {
		return nil, err
	}
	for i, g := range src.Groups {
		if _, ok := p.groupIdx[g.ID]; ok {
			return nil, fmt.Errorf("two groups have the id %s", g.ID)
		}
		p.groupIdx[g.ID] = i
		p.groups = append(p.groups, groupInfo{name: g.Name})
	}
	for _, list := range []struct {
		from []Subject
		to   map[uuid.UUID]*subject
	}{{src.Users, p.users}, {src.Agents, p.agents}} {
		for _, s := range list.from {
			if s.ID == uuid.Nil() || list.to[s.ID] != nil {
				return nil, fmt.Errorf("two users or two agents have the id %s, or it is zero", s.ID)
			}
			list.to[s.ID] = &subject{name: s.Name, disabled: s.Disabled, headless: s.Headless}
		}
	}
	for _, b := range src.Bindings {
		ri, ok := roleIdx[b.Role]
		if !ok {
			return nil, fmt.Errorf("binding %s names the role %s, which does not exist", b.ID, b.Role)
		}
		x := bound{expires: expiry(b.ExpiresAt), project: p.project(b.Project), role: ri}
		var s *subject
		switch b.Kind {
		case UserSubject:
			s = p.users[b.Subject]
		case AgentSubject:
			s = p.agents[b.Subject]
		case GroupSubject:
			if gi, ok := p.groupIdx[b.Subject]; ok {
				p.groups[gi].bounds = append(p.groups[gi].bounds, x)
				continue
			}
		}
		if s == nil {
			return nil, fmt.Errorf("binding %s names the %s %s, which does not exist", b.ID, b.Kind, b.Subject)
		}
		s.direct = append(s.direct, x)
	}
	for _, m := range src.Members {
		gi, ok := p.groupIdx[m.Group]
		u := p.users[m.User]
		if !ok || u == nil {
			return nil, fmt.Errorf("the membership of user %s in group %s names somebody who does not exist", m.User, m.Group)
		}
		u.groups = append(u.groups, gi)
	}
	for _, m := range []map[uuid.UUID]*subject{p.users, p.agents} {
		for _, s := range m {
			p.finish(s)
		}
	}
	return p, nil
}

func (p *Policy) addTools() error {
	slices.SortFunc(p.tools, func(a, b Tool) int { return cmp.Compare(a.Name, b.Name) })
	p.open = make(bitset, p.words)
	for i := range p.tools {
		t := &p.tools[i]
		if _, ok := p.toolIdx["tool/"+t.Name]; ok || !pathspec.ValidName("tool/"+t.Name) {
			return fmt.Errorf("the tool name %q is not valid or appears twice", t.Name)
		}
		p.toolIdx["tool/"+t.Name] = i
		p.resources = append(p.resources, "tool/"+t.Name)
		switch {
		case t.Project != core.NoProject:
			at := p.project(t.Project)
			if p.inProj[at] == nil {
				p.inProj[at] = make(bitset, p.words)
			}
			p.inProj[at].add(i)
		case !t.Global:
			p.open.add(i)
		}
		for _, s := range t.Scopes {
			if p.needs[s] == nil {
				p.needs[s] = make(bitset, p.words)
			}
			p.needs[s].add(i)
		}
	}
	return nil
}

func (p *Policy) addRoles(roles []Role) (map[uuid.UUID]int, error) {
	// By id, not in the order of the database, so that every replica picks the same grant when several fit equally well.
	roles = slices.SortedFunc(slices.Values(roles), func(a, b Role) int { return slices.Compare(a.ID[:], b.ID[:]) })
	idx := make(map[uuid.UUID]int, len(roles))
	covers := map[string]bitset{} // the same patterns come back in many roles
	p.roles = make([]role, len(roles))
	for i, src := range roles {
		if _, ok := idx[src.ID]; ok {
			return nil, fmt.Errorf("two roles have the id %s", src.ID)
		}
		idx[src.ID] = i
		r := &p.roles[i]
		r.name = src.Name
		grants, err := ParseGrants(src.Grants)
		if err == nil {
			err = p.addGrants(r, src.ID, grants, covers)
		}
		if err != nil {
			*r = role{name: src.Name, err: err}
			p.broken = append(p.broken, RoleError{ID: src.ID, Name: src.Name, Err: err})
		}
	}
	return idx, nil
}

func (p *Policy) addGrants(r *role, id uuid.UUID, grants []Grant, covers map[string]bitset) error {
	r.allow, r.deny, r.any = make(bitset, p.words), make(bitset, p.words), make(bitset, p.words)
	for i := range grants {
		g, err := compileGrant(&grants[i])
		if err != nil {
			return err
		}
		if g.src.Limits != nil {
			if g.key, err = g.counterKey(id[:]); err != nil {
				return err
			}
		}
		r.actions |= g.actions
		r.grants = append(r.grants, g)
		if g.actions&actionBits[core.ToolCall] == 0 {
			continue
		}
		if g.tools = covers[g.res.String()]; g.tools == nil {
			g.tools = p.cover(g.res)
			covers[g.res.String()] = g.tools
		}
		r.any.or(g.tools)
		switch {
		case !g.deny:
			r.allow.or(g.tools)
		case !g.conditional:
			r.deny.or(g.tools)
			r.denies = true
		}
	}
	return nil
}

func (p *Policy) cover(res *pathspec.Pattern) bitset {
	b := make(bitset, p.words)
	// Everything that matches begins with the text before the first star, and equal beginnings are neighbours in a sorted list. For
	// "tool/x/**" that text is "tool/x", because ** also stands for nothing.
	prefix, wild, _ := strings.Cut(res.String(), "*")
	if strings.HasPrefix(wild, "*") {
		prefix = strings.TrimSuffix(prefix, "/")
	}
	first, _ := slices.BinarySearch(p.resources, prefix)
	for i := first; i < len(p.resources) && strings.HasPrefix(p.resources[i], prefix); i++ {
		if res.MatchValid(p.resources[i]) {
			b.add(i)
		}
	}
	return b
}

func (p *Policy) project(id uuid.UUID) int {
	if id == core.NoProject {
		return everywhere
	}
	i, ok := p.projects[id]
	if !ok {
		i = len(p.projects)
		p.projects[id] = i
	}
	return i
}

// finish merges the bindings of a subject with those of its groups. Of two equal ones the later expiry counts.
func (p *Policy) finish(s *subject) {
	slices.SortFunc(s.groups, func(a, b int) int { return cmp.Compare(p.groups[a].name, p.groups[b].name) })
	all := slices.Clone(s.direct)
	for _, g := range s.groups {
		all = append(all, p.groups[g].bounds...)
	}
	slices.SortFunc(all, func(a, b bound) int {
		return cmp.Or(cmp.Compare(a.project, b.project), cmp.Compare(a.role, b.role), cmp.Compare(b.expires, a.expires))
	})
	all = slices.CompactFunc(all, func(a, b bound) bool { return a.project == b.project && a.role == b.role })
	s.brokenTo = math.MinInt64
	for _, b := range all {
		if p.roles[b.role].err != nil {
			s.brokenTo = max(s.brokenTo, b.expires)
		}
	}
	s.bounds = slices.Clip(all)
}

func expiry(t time.Time) int64 {
	if t.IsZero() || t.Year() > 9999 {
		return never
	}
	return t.UnixMicro()
}

// Version returns the version of the source.
func (p *Policy) Version() int64 { return p.version }

// Broken returns the roles whose grants cannot be read, for the log and the UI.
func (p *Policy) Broken() []RoleError { return p.broken }

// question is a Query with everything looked up once for both sides.
type question struct {
	q       *Query
	action  actionSet
	tool    int // -1: not a tool of the catalogue
	project int
	now     int64
	at      time.Time
	ip      netip.Addr
	open    string // an argument that no condition is asked about, see Values
}

func (p *Policy) question(pr *core.Principal, q *Query) question {
	x := question{q: q, action: actionBits[q.Action], tool: -1, project: everywhere, at: q.Now}
	if x.at.IsZero() {
		x.at = time.Now()
	}
	x.now = x.at.UnixMicro()
	if q.Action == core.ToolCall {
		if i, ok := p.toolIdx[q.Resource]; ok {
			x.tool = i
		}
	}
	if q.Project != core.NoProject {
		var ok bool
		if x.project, ok = p.projects[q.Project]; !ok {
			x.project = noSuch
		}
	}
	if pr != nil {
		x.ip = pr.SourceIP.Unmap().WithZone("")
	}
	return x
}

// sides finds the person and the agent of a caller. Either may be nil, but not both when the reason is Allowed.
func (p *Policy) sides(pr *core.Principal, now int64) (user, agent *subject, why Reason) {
	// An empty person counts only for a credential that was made for an agent on its own. Otherwise a look-up that went wrong would
	// take the person's limits away.
	if pr == nil || !pr.HasUser() && (!pr.AgentOnly || !pr.HasAgent()) {
		return nil, nil, NoUserGrant
	}
	if pr.HasUser() {
		if user = p.users[pr.UserID]; user == nil || user.disabled {
			return nil, nil, UserDisabled
		}
	}
	if pr.HasAgent() {
		if agent = p.agents[pr.AgentID]; agent == nil || agent.disabled {
			return nil, nil, AgentDisabled
		}
		if user == nil && !agent.headless {
			return nil, nil, AgentNeedsPerson
		}
	}
	if user != nil && now < user.brokenTo || agent != nil && now < agent.brokenTo {
		return nil, nil, BrokenRole
	}
	return user, agent, Allowed
}

// verdict is what one side says.
type verdict struct {
	denied, visible bool
	best            *grant // nil: no allow holds
}

// ask evaluates one side. Any deny that holds wins. Among the allows that hold, the one that demands least is used.
func (p *Policy) ask(s *subject, x *question) (v verdict) {
	for i := range s.bounds {
		b := &s.bounds[i]
		if b.project != everywhere && b.project != x.project || x.now >= b.expires {
			continue
		}
		r := &p.roles[b.role]
		if r.actions&x.action == 0 {
			continue
		}
		if x.tool >= 0 {
			if r.deny.has(x.tool) {
				return verdict{denied: true}
			}
			if !r.any.has(x.tool) {
				continue
			}
		}
		for _, g := range r.grants {
			if !g.names(x) {
				continue
			}
			if g.deny {
				if !g.conditional {
					return verdict{denied: true}
				}
				if !v.denied {
					f, _ := g.check(x)
					v.denied = f == holds
				}
				continue
			}
			v.visible = true
			if v.denied || v.best != nil && !g.milder(v.best) {
				continue
			}
			if f, _ := g.check(x); f == holds {
				v.best = g
			}
		}
	}
	return v
}

// names reports whether g is about the action and the resource of the question.
func (c *grant) names(x *question) bool {
	if c.actions&x.action == 0 {
		return false
	}
	if x.tool >= 0 {
		return c.tools.has(x.tool)
	}
	return c.res.MatchValid(x.q.Resource)
}

func (c *grant) demand() Demand {
	return Demand{Confirm: c.src.Confirm, RememberDays: c.src.RememberDays}
}

// milder reports whether c demands less of the caller than o: first the confirmation counts and how long it can be switched off, then the limits.
func (c *grant) milder(o *grant) bool {
	if n := c.demand().Compare(o.demand()); n != 0 {
		return n < 0
	}
	a, b := c.src.Limits, o.src.Limits
	if a == nil || b == nil {
		return a == nil && b != nil
	}
	unlimited := func(n int) int { return cmp.Or(n, math.MaxInt) }
	return cmp.Or(cmp.Compare(unlimited(a.PerMinute), unlimited(b.PerMinute)), cmp.Compare(unlimited(a.PerDay), unlimited(b.PerDay)),
		cmp.Compare(unlimited(a.Concurrent), unlimited(b.Concurrent))) > 0
}

func strictness(m core.ConfirmMode) int {
	switch m {
	case core.ConfirmNone:
		return 0
	case core.ConfirmUser:
		return 1
	}
	return 2
}

// Decide answers q for pr. It takes no lock, and it allocates only for limits and missing scopes.
func (p *Policy) Decide(pr *core.Principal, q *Query) Decision {
	x := p.question(pr, q)
	if !q.Anywhere {
		return p.decide(pr, &x)
	}
	x.project = everywhere
	best := p.decide(pr, &x)
	user, agent, why := p.sides(pr, x.now)
	if why != Allowed || best.Allowed && best.Confirm == core.ConfirmNone {
		return best
	}
	// Only a project that a binding of the caller names can change the answer. The bindings are sorted by project.
	for _, s := range [...]*subject{user, agent} {
		if s == nil {
			continue
		}
		for i, b := range s.bounds {
			if b.project == everywhere || i > 0 && b.project == s.bounds[i-1].project {
				continue
			}
			x.project = b.project
			if d := p.decide(pr, &x); d.closer(&best) {
				best = d
			}
		}
	}
	return best
}

// closer reports whether d is nearer to a call that runs than o. For the answer to a question about any project.
func (d *Decision) closer(o *Decision) bool {
	rank := func(d *Decision) int {
		switch {
		case d.Allowed:
			return 6 - strictness(d.Confirm)
		case len(d.MissingScopes) > 0:
			return 2
		case d.Visible:
			return 1
		}
		return 0
	}
	return rank(d) > rank(o) || rank(d) == rank(o) && d.RememberDays > o.RememberDays
}

func (p *Policy) decide(pr *core.Principal, x *question) Decision {
	d := Decision{PolicyVersion: p.version}
	q := x.q
	user, agent, why := p.sides(pr, x.now)
	if why != Allowed {
		d.Reason = why
		return d
	}
	if !pathspec.ValidName(q.Resource) {
		d.Reason = InvalidResource
		return d
	}
	d.Visible, d.Reason = true, Allowed
	var used [2]*grant
	for i, side := range [...]struct {
		s                     *subject
		denied, condition, no Reason
	}{{user, DeniedToUser, UserCondition, NoUserGrant}, {agent, DeniedToAgent, AgentCondition, NoAgentGrant}} {
		if side.s == nil {
			continue
		}
		v := p.ask(side.s, x)
		d.Visible = d.Visible && v.visible
		if d.Reason != Allowed { // the person's reason comes first; the agent only counts for Visible
			continue
		}
		switch {
		case v.denied:
			d.Reason = side.denied
		case v.best != nil:
			used[i] = v.best
		case v.visible:
			d.Reason = side.condition
		default:
			d.Reason = side.no
		}
	}
	if d.Reason != Allowed {
		return d
	}
	if missing := pr.MissingScopes(q.Scopes); len(missing) > 0 {
		d.Reason, d.MissingScopes = ScopeMissing, missing
		return d
	}
	d.Allowed = true
	for _, g := range used {
		if g == nil {
			continue
		}
		both := d.Demand().And(g.demand())
		d.Confirm, d.RememberDays = both.Confirm, both.RememberDays
		// Person and agent can hold the same role. Its limit must then count a call once, not twice.
		if g.key != "" && (len(d.Limits) == 0 || !strings.HasPrefix(d.Limits[0].Key, g.key)) {
			d.Limits = append(d.Limits, AppliedLimit{Key: g.key + "/" + pr.Key(), Limits: *g.src.Limits})
		}
	}
	return d
}

// Values implements Authorizer.
func (p *Policy) Values(pr *core.Principal, q *Query, arg string, most Demand) pathspec.Rules {
	x := p.question(pr, q)
	x.open = arg
	user, agent, why := p.sides(pr, x.now)
	if why != Allowed || !pathspec.ValidName(q.Resource) || len(pr.MissingScopes(q.Scopes)) > 0 {
		return pathspec.Nothing()
	}
	var out pathspec.Rules
	for _, s := range [...]*subject{user, agent} {
		if s == nil {
			continue
		}
		r, ok := p.rule(s, &x, most)
		if !ok {
			return pathspec.Nothing()
		}
		if !r.Any || len(r.Deny) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// rule is ask for every value of the open argument at once. ok is false when a deny holds whatever the value is.
func (p *Policy) rule(s *subject, x *question, most Demand) (out pathspec.Rule, ok bool) {
	for i := range s.bounds {
		b := &s.bounds[i]
		if b.project != everywhere && b.project != x.project || x.now >= b.expires {
			continue
		}
		for _, g := range p.roles[b.role].grants {
			if !g.names(x) || !g.deny && g.demand().Compare(most) > 0 {
				continue
			}
			if f, _ := g.check(x); f != holds {
				continue
			}
			i := slices.IndexFunc(g.where, func(c cond) bool { return c.arg == x.open })
			switch {
			case g.deny && i < 0:
				return pathspec.Rule{}, false
			case g.deny:
				out.Deny = append(out.Deny, g.where[i].pats...)
			case i < 0:
				out.Any = true
			default:
				out.Allow = append(out.Allow, g.where[i].pats...)
			}
		}
	}
	if out.Any {
		out.Allow = nil
	}
	return out, true
}

// VisibleTools returns the tools for which some call could be allowed, sorted by name: for a tool whose project depends on the
// arguments, in some project. Conditions on arguments, networks and hours do not hide a tool, they act at the call; an
// unconditional deny does hide it.
func (p *Policy) VisibleTools(pr *core.Principal, now time.Time) []string {
	if now.IsZero() {
		now = time.Now()
	}
	at := now.UnixMicro()
	user, agent, why := p.sides(pr, at)
	if why != Allowed || p.words == 0 {
		return nil
	}
	n := p.words
	buf := make([]uint64, 10*n)
	cut := func(i int) bitset { return bitset(buf[i*n : (i+1)*n]) }
	out, seen := cut(0), cut(1)
	var both [2]sideTools
	sides := both[:0]
	for i, s := range [...]*subject{user, agent} {
		if s != nil {
			t := sideTools{allow: cut(2 + 4*i), deny: cut(3 + 4*i), hereAllow: cut(4 + 4*i), hereDeny: cut(5 + 4*i)}
			t.rest = p.union(s.bounds, everywhere, at, t.allow, t.deny)
			sides = append(sides, t)
		}
	}
	// Each project that a binding names by itself: a grant of the person in one and a grant of the agent in another allow
	// nothing.
	for {
		next := math.MaxInt
		for i := range sides {
			if len(sides[i].rest) > 0 {
				next = min(next, sides[i].rest[0].project)
			}
		}
		if next == math.MaxInt {
			break
		}
		for i := range sides {
			s := &sides[i]
			copy(s.hereAllow, s.allow)
			copy(s.hereDeny, s.deny)
			s.rest = p.union(s.rest, next, at, s.hereAllow, s.hereDeny)
		}
		own := p.inProj[next]
		for w := range out {
			m := p.open[w]
			if own != nil {
				m |= own[w]
				seen[w] |= own[w]
			}
			if m == 0 {
				continue
			}
			for i := range sides {
				m &= sides[i].hereAllow[w] &^ sides[i].hereDeny[w]
			}
			out[w] |= m
		}
	}
	// All other projects, and what belongs to no project: only the bindings that apply everywhere.
	for w := range out {
		m := ^seen[w]
		for i := range sides {
			m &= sides[i].allow[w] &^ sides[i].deny[w]
		}
		out[w] |= m
	}
	if pr.Limited() && !pr.CanStepUp() {
		for scope, tools := range p.needs {
			if !slices.Contains(pr.Scopes, scope) {
				for w := range out {
					out[w] &^= tools[w]
				}
			}
		}
	}
	count := 0
	for _, w := range out {
		count += bits.OnesCount64(w)
	}
	if count == 0 {
		return nil
	}
	names := make([]string, 0, count)
	for w, m := range out {
		for ; m != 0; m &= m - 1 {
			names = append(names, p.tools[w<<6+bits.TrailingZeros64(m)].Name)
		}
	}
	return names
}

// sideTools is what the bindings of one side cover.
type sideTools struct {
	rest                []bound // bindings of projects that were not looked at yet
	allow, deny         bitset  // by the bindings that apply everywhere
	hereAllow, hereDeny bitset  // the same plus those of the current project
}

// union adds what the bindings for project cover. They are at the front of bs, because it is sorted; the others are returned.
func (p *Policy) union(bs []bound, project int, now int64, allow, deny bitset) []bound {
	for len(bs) > 0 && bs[0].project == project {
		if r := &p.roles[bs[0].role]; now < bs[0].expires && r.actions&actionBits[core.ToolCall] != 0 {
			allow.or(r.allow)
			if r.denies {
				deny.or(r.deny)
			}
		}
		bs = bs[1:]
	}
	return bs
}
