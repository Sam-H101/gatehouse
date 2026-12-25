package authz

import (
	"net/netip"
	"slices"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
)

// Forever is the moment to ask Covers about when a right is to be given without an end: only bindings without one count then.
var Forever = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

// maxComparisons bounds the time of Covers to a fraction of a second. Only roles with thousands of patterns on both sides reach it, and then the
// answer is no.
const maxComparisons = 3_000_000

// Covers returns nil when the caller's own grants allow everything that the allows in grants give in project (core.NoProject: everywhere), so
// that nobody gives away more than they have. Both the person and the agent behind pr have to hold it. The scopes of the token are not looked at.
//
// It compares rules and not calls, because there is no end of calls. Each allow has to lie within one allow of the caller for each of its
// actions: its resource within the resource, its conditions at least as narrow, its confirmation and limits at least as strict. A deny of the
// caller counts unless it cannot meet the allow or grants repeats it. In doubt the answer is no: two halves of a network do not make the whole.
//
// now says which bindings of the caller count. A right that lasts longer than those is covered only if it is covered at its end as well (at
// Forever, when it has none): in between, allows only end, and denies are those of now at most.
func (p *Policy) Covers(pr *core.Principal, grants []Grant, project uuid.UUID, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	at := now.UnixMicro()
	user, agent, why := p.sides(pr, at)
	switch why {
	case Allowed:
	case BrokenRole:
		return core.Errorf(core.Forbidden, "one of your own roles cannot be read, so you cannot give any right to others")
	default:
		return core.Errorf(core.Forbidden, "you cannot give rights to others")
	}
	if err := checkCount(len(grants)); err != nil {
		return err
	}
	given := make([]*grant, len(grants))
	c := comparison{left: maxComparisons, project: p.place(project), now: at}
	for i := range grants {
		g, err := compileGrant(&grants[i])
		if err != nil {
			at, who := place(i)
			e := core.Public(err)
			return invalid(at+"/"+e.Field, "%s%s", who, e.Message)
		}
		if given[i] = g; g.deny {
			c.kept = append(c.kept, g)
		}
	}
	for i, g := range given {
		if g.deny {
			continue
		}
		for _, s := range [...]*subject{user, agent} {
			if s == nil || p.holds(s, g, &c) {
				continue
			}
			at, who := place(i)
			e := core.Errorf(core.Forbidden, "%s%s on %s is more than you may do yourself, so you cannot give it to others", who, g.src.Action, g.src.Resource)
			e.Field = at
			return e
		}
	}
	return nil
}

func (p *Policy) place(project uuid.UUID) int {
	if project == core.NoProject {
		return everywhere
	}
	if i, ok := p.projects[project]; ok {
		return i
	}
	return noSuch
}

// comparison is one run of Covers.
type comparison struct {
	left    int // comparisons of patterns that may still be made
	project int
	now     int64
	kept    []*grant // the denies that are given together with the allows
}

// holds reports whether one side of the caller covers the allow g.
func (p *Policy) holds(s *subject, g *grant, c *comparison) bool {
	open := g.actions // not covered yet
	for i := range s.bounds {
		b := &s.bounds[i]
		r := &p.roles[b.role]
		if c.now >= b.expires || r.actions&g.actions == 0 {
			continue
		}
		here := b.project == everywhere || b.project == c.project
		for _, own := range r.grants {
			switch shared := own.actions & g.actions; {
			case shared == 0:
			case own.deny:
				// What is given everywhere also counts in the project in which the caller is denied it.
				if (here || c.project == everywhere) && c.meets(own, g) && !slices.ContainsFunc(c.kept, func(k *grant) bool {
					return shared&^k.actions == 0 && (c.includes(k.res, own.res) || c.includes(k.res, g.res)) && c.narrower(own, k)
				}) {
					return false
				}
			case here && open&shared != 0 && c.includes(own.res, g.res) && c.narrower(g, own) && g.demands(own):
				open &^= shared
			}
		}
	}
	return open == 0 && c.left > 0
}

func (c *comparison) includes(wide, narrow *Pattern) bool {
	c.left--
	return c.left > 0 && wide.includes(narrow)
}

// overlaps says yes when there is no time left to find out, because it is asked about denies.
func (c *comparison) overlaps(a, b *Pattern) bool {
	c.left--
	return c.left <= 0 || a.overlaps(b)
}

// narrower reports whether the conditions of wide hold for every call for which those of narrow hold. Both are allows or both are denies.
func (c *comparison) narrower(narrow, wide *grant) bool {
	for i := range wide.where {
		w := &wide.where[i]
		n := narrow.argument(w.arg)
		if n == nil || !every(n.pats, func(x *Pattern) bool {
			return slices.ContainsFunc(w.pats, func(y *Pattern) bool { return c.includes(y, x) })
		}) {
			return false
		}
	}
	if nets := wide.src.Networks; len(nets) > 0 {
		mine := narrow.src.Networks
		if len(mine) == 0 || !every(mine, func(x netip.Prefix) bool {
			return slices.ContainsFunc(nets, func(y netip.Prefix) bool { return y.Bits() <= x.Bits() && y.Contains(x.Addr()) })
		}) {
			return false
		}
	}
	return wide.hours == nil || narrow.hours != nil && wide.hours.sameZone(narrow.hours) &&
		!narrow.hours.any(wide.hours, func(narrow, wide bool) bool { return narrow && !wide })
}

// meets reports whether some call fits both the deny and the allow. It may say yes when there is none.
func (c *comparison) meets(deny, allow *grant) bool {
	if !c.overlaps(deny.res, allow.res) {
		return false
	}
	// An allow with a condition holds only for a call with a value that fits it, so the ways in which a deny takes what is missing or cannot be
	// compared do not matter here.
	for i := range deny.where {
		d := &deny.where[i]
		if a := allow.argument(d.arg); a != nil && !slices.ContainsFunc(d.pats, func(x *Pattern) bool {
			return slices.ContainsFunc(a.pats, func(y *Pattern) bool { return c.overlaps(x, y) })
		}) {
			return false
		}
	}
	if a, d := allow.src.Networks, deny.src.Networks; len(a) > 0 && len(d) > 0 && !slices.ContainsFunc(a, func(x netip.Prefix) bool {
		return slices.ContainsFunc(d, x.Overlaps)
	}) {
		return false
	}
	return deny.hours == nil || allow.hours == nil || !deny.hours.sameZone(allow.hours) ||
		deny.hours.any(allow.hours, func(a, b bool) bool { return a && b })
}

func every[T any](s []T, f func(T) bool) bool {
	return !slices.ContainsFunc(s, func(v T) bool { return !f(v) })
}

func (c *grant) argument(name string) *cond {
	for i := range c.where {
		if c.where[i].arg == name {
			return &c.where[i]
		}
	}
	return nil
}

// demands reports whether c asks at least as much of its holder as o does.
func (c *grant) demands(o *grant) bool {
	if strictness(c.src.Confirm) < strictness(o.src.Confirm) {
		return false
	}
	most := o.src.Limits
	if most == nil {
		return true
	}
	mine := c.src.Limits
	within := func(n, limit int) bool { return limit == 0 || n > 0 && n <= limit }
	return mine != nil && within(mine.PerMinute, most.PerMinute) && within(mine.PerDay, most.PerDay) && within(mine.Concurrent, most.Concurrent)
}

// includes reports whether p covers every name that o covers. A star of o stands for any text, so only a star of p can take it; two stars can
// only be taken by two. The answer is exact, but for patterns that differ only in names that do not exist: "**/*" does not include "**".
func (p *Pattern) includes(o *Pattern) bool {
	return p.raw == o.raw || p.segs != nil && p.match(o.raw)
}

// overlaps reports whether some name is covered by both.
func (p *Pattern) overlaps(o *Pattern) bool {
	if o.segs == nil {
		return p.match(o.raw)
	}
	if p.segs == nil {
		return o.match(p.raw)
	}
	a, b := p.segs, o.segs
	// rest[i][j]: what is left of a after i segments and of b after j has a name in common.
	var rest [maxSegments + 1][maxSegments + 1]bool
	for i := len(a); i >= 0; i-- {
		for j := len(b); j >= 0; j-- {
			switch {
			case i == len(a) && j == len(b):
				rest[i][j] = true
			case i < len(a) && a[i].any:
				rest[i][j] = rest[i+1][j] || j < len(b) && rest[i][j+1]
			case j < len(b) && b[j].any:
				rest[i][j] = rest[i][j+1] || i < len(a) && rest[i+1][j]
			case i < len(a) && j < len(b):
				rest[i][j] = rest[i+1][j+1] && a[i].overlaps(&b[j])
			}
		}
	}
	return rest[0][0]
}

// overlaps: when both have a star, whatever stands between the ends can follow one after the other.
func (s *segment) overlaps(o *segment) bool {
	if len(o.parts) == 1 {
		return s.match(o.parts[0])
	}
	if len(s.parts) == 1 {
		return o.match(s.parts[0])
	}
	a, b := s.parts[0], o.parts[0]
	y, z := s.parts[len(s.parts)-1], o.parts[len(o.parts)-1]
	return (strings.HasPrefix(a, b) || strings.HasPrefix(b, a)) && (strings.HasSuffix(y, z) || strings.HasSuffix(z, y))
}

func (w *window) sameZone(o *window) bool { return w.zone.String() == o.zone.String() }

// any reports whether f holds at some moment of the week. A window changes only at its ends and at midnight, so these are the moments to look at.
func (w *window) any(o *window, f func(w, o bool) bool) bool {
	for day := range 7 {
		for _, minute := range [...]int{0, w.from, w.to, o.from, o.to} {
			if f(w.open(day, minute), o.open(day, minute)) {
				return true
			}
		}
	}
	return false
}

// Lifted returns what a change of a role gives to those who have it, on top of the allows in now: for each deny in old that now does not repeat,
// an allow of all that it could refuse. Taking a deny away gives a right as much as adding an allow does, so Covers has to be asked about both.
// Both lists have to be valid.
func Lifted(old, now []Grant) []Grant {
	var kept []*grant
	for i := range now {
		if g, err := compileGrant(&now[i]); err == nil && g.deny {
			kept = append(kept, g)
		}
	}
	c := comparison{left: maxComparisons}
	var out []Grant
	for i := range old {
		if d, err := compileGrant(&old[i]); err != nil || d.deny && !slices.ContainsFunc(kept, func(k *grant) bool {
			return d.actions&^k.actions == 0 && c.includes(k.res, d.res) && c.narrower(d, k)
		}) {
			if err != nil { // it could have been any deny
				return []Grant{{Action: "*", Resource: "**"}}
			}
			out = append(out, Grant{Action: old[i].Action, Resource: old[i].Resource})
		}
	}
	return out
}

// Refuses reports whether grants can refuse somebody an action on a resource, under whatever condition. A grant that is not valid can refuse
// everything.
func Refuses(grants []Grant, action core.Action, resource string) bool {
	return slices.ContainsFunc(grants, func(x Grant) bool {
		g, err := compileGrant(&x)
		return err != nil || g.deny && g.actions&actionBits[action] != 0 && g.res.match(resource)
	})
}

// ---- What one subject may do, for people who look at the policy ----

// Reach says what the grants of one side allow for a tool, before anybody makes a call.
type Reach string

const (
	ReachNo          Reach = "no"
	ReachYes         Reach = "yes"
	ReachConditional Reach = "conditional" // only with some arguments, networks, hours or in some projects
	ReachConfirm     Reach = "confirm"     // a person has to decide on each call
)

// Reach looks at one person (with their groups), group or agent alone. What an agent does for a person needs both sides.
func (p *Policy) Reach(kind SubjectKind, id uuid.UUID, tool string, now time.Time) Reach {
	i, ok := p.toolIdx["tool/"+tool]
	bounds := p.boundsOf(kind, id, now.UnixMicro())
	if !ok || bounds == nil {
		return ReachNo
	}
	places := []int{everywhere} // which stands for all projects without a binding of their own
	switch t := &p.tools[i]; {
	case t.Project != core.NoProject:
		places[0] = p.projects[t.Project]
	case !t.Global:
		for _, b := range bounds {
			if !slices.Contains(places, b.project) {
				places = append(places, b.project)
			}
		}
	}
	all := ReachNo
	for n, project := range places {
		here := p.reachIn(bounds, i, project, now.UnixMicro())
		switch {
		case n == 0 || here == all:
			all = here
		case (here == ReachConfirm || here == ReachNo) && (all == ReachConfirm || all == ReachNo):
			all = ReachConfirm
		default:
			all = ReachConditional
		}
	}
	return all
}

func (p *Policy) reachIn(bounds []bound, tool, project int, now int64) Reach {
	free, asks, always, narrowed := false, false, false, false
	for _, b := range bounds {
		if now >= b.expires || b.project != everywhere && b.project != project {
			continue
		}
		for _, g := range p.roles[b.role].grants {
			switch {
			case g.actions&actionBits[core.ToolCall] == 0 || !g.tools.has(tool):
			case g.deny && !g.conditional:
				return ReachNo
			case g.deny:
				narrowed = true
			case g.src.Confirm != core.ConfirmNone:
				asks = true
			default:
				free, always = true, always || !g.conditional
			}
		}
	}
	switch {
	case free && always && !narrowed:
		return ReachYes
	case free:
		return ReachConditional
	case asks:
		return ReachConfirm
	}
	return ReachNo
}

// boundsOf returns nothing for a subject that is allowed nothing at all.
func (p *Policy) boundsOf(kind SubjectKind, id uuid.UUID, now int64) []bound {
	var s *subject
	switch kind {
	case UserSubject:
		s = p.users[id]
	case AgentSubject:
		s = p.agents[id]
	case GroupSubject:
		i, ok := p.groupIdx[id]
		if !ok || slices.ContainsFunc(p.groups[i].bounds, func(b bound) bool { return p.roles[b.role].err != nil && now < b.expires }) {
			return nil
		}
		return p.groups[i].bounds
	}
	if s == nil || s.disabled || now < s.brokenTo {
		return nil
	}
	return s.bounds
}

// Actions returns the actions for which a person (with their groups), group or agent has some allow in some project, in the order of core.Actions.
// It says what to offer, not what is allowed.
func (p *Policy) Actions(kind SubjectKind, id uuid.UUID, now time.Time) []core.Action {
	var set actionSet
	for _, b := range p.boundsOf(kind, id, now.UnixMicro()) {
		if now.UnixMicro() >= b.expires {
			continue
		}
		for _, g := range p.roles[b.role].grants {
			if !g.deny {
				set |= g.actions
			}
		}
	}
	var out []core.Action
	for _, a := range core.Actions {
		if set&actionBits[a] != 0 {
			out = append(out, a)
		}
	}
	return out
}
