package authz

import (
	"slices"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// Standing implements Authorizer.
//
// A grant with networks or hours may hold for one call and not for the next, and then the next best grant is used. So the answer has two ends. The
// scopes of a token are not looked at, because the calls will come with a token of their own.
func (p *Policy) Standing(pr *core.Principal, q *Query) Standing {
	x := p.question(pr, q)
	user, agent, why := p.sides(pr, x.now)
	if why != Allowed || user == nil || agent == nil || !pathspec.ValidName(q.Resource) {
		return Standing{} // without a person nobody is asked, and without an agent there is nobody to trust
	}
	places := []int{x.project}
	if q.Anywhere {
		places[0] = everywhere
		for _, b := range slices.Concat(user.bounds, agent.bounds) {
			if !slices.Contains(places, b.project) {
				places = append(places, b.project)
			}
		}
	}
	var out Standing
	least, fixed := Unasked, -1
	for _, place := range places {
		x.project = place
		u, a := p.stretch(user, &x), p.stretch(agent, &x)
		if !u.some || !a.some {
			continue
		}
		here := min(u.least, a.least)
		out.Allowed, out.Most = true, max(out.Most, min(u.most, a.most))
		if u.always && a.always { // Decide takes the best place, so no call gets less than this one gives
			fixed = max(fixed, here)
		}
		least = min(least, here)
	}
	switch {
	case fixed >= 0:
		out.Least = fixed
	case out.Most > 0:
		out.Least = least
	}
	u, a := p.perDay(user, &x), p.perDay(agent, &x)
	if out.PerDay = min(u, a); out.PerDay == 0 {
		out.PerDay = max(u, a)
	}
	return out
}

// stretch is what one side says in one place about switching the question off.
type stretch struct {
	some        bool // it allows some call for which a standing permission could count
	always      bool // and that call from every network and at every time
	least, most int
}

func (p *Policy) stretch(s *subject, x *question) stretch {
	out := stretch{always: true}
	var usable []Demand
	var best *Demand // of the grants that always hold
	for i := range s.bounds {
		b := &s.bounds[i]
		if b.project != everywhere && b.project != x.project || x.now >= b.expires {
			continue
		}
		for _, g := range p.roles[b.role].grants {
			if !g.names(x) || !g.fits(x) {
				continue
			}
			varies := len(g.src.Networks) > 0 || g.hours != nil
			if g.deny {
				if !varies {
					return stretch{}
				}
				out.always = false
				continue
			}
			d := g.demand()
			if strictness(d.Confirm) > strictness(core.ConfirmUser) {
				continue // it is used only when no other holds, and then a standing permission does not count
			}
			// With partial arguments it is not known either whether a condition on one of the others holds.
			varies = varies || slices.ContainsFunc(g.where, func(w cond) bool { _, ok := x.q.Args[w.arg]; return !ok })
			if usable = append(usable, d); !varies && (best == nil || d.Compare(*best) < 0) {
				best = &d
			}
		}
	}
	out.some, out.always, out.least = len(usable) > 0, out.always && best != nil, Unasked
	for _, d := range usable {
		switch {
		case best != nil && d.Compare(*best) > 0: // never used
		case d.Confirm == core.ConfirmNone:
			out.most = Unasked
		default:
			out.least, out.most = min(out.least, d.RememberDays), max(out.most, d.RememberDays)
		}
	}
	return out
}

// fits reports whether the conditions of g on the arguments hold.
func (c *grant) fits(x *question) bool {
	f, _ := c.check(x) // which looks at the arguments first
	return f != argMissing && f != argDiffers
}

// perDay is the sum of what the grants of one side let through that can be used. Which of them a call will use is not known.
func (p *Policy) perDay(s *subject, x *question) int {
	counters := map[string]int{}
	for i := range s.bounds {
		b := &s.bounds[i]
		if b.project != everywhere && b.project != x.project && !x.q.Anywhere || x.now >= b.expires {
			continue
		}
		for _, g := range p.roles[b.role].grants {
			switch {
			case !g.names(x) || g.deny || g.src.Confirm == core.ConfirmApproval:
			case g.src.Limits == nil || g.src.Limits.PerDay == 0:
				return 0
			default:
				counters[g.key] = max(counters[g.key], g.src.Limits.PerDay)
			}
		}
	}
	sum := 0
	for _, n := range counters {
		sum += n
	}
	return sum
}
