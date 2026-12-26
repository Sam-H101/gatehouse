package authz

import (
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

var _ Authorizer = (*Policy)(nil)

// Explain gives the decision and every grant that names the action and the resource, also those whose binding expired or
// belongs to another project, because these are what people look for when something is refused. It is slow compared to Decide
// and meant for people. The result tells a lot about the policy: show it only to those who may read it.
func (p *Policy) Explain(pr *core.Principal, q *Query) Explanation {
	x := p.question(pr, q)
	at := *q
	at.Now = x.at // both parts look at the same moment
	e := Explanation{Decision: p.Decide(pr, &at)}
	if pr == nil || !pathspec.ValidName(q.Resource) {
		return e
	}
	if u := p.users[pr.UserID]; pr.HasUser() && u != nil {
		e.Steps = p.steps(e.Steps, UserSubject, "user "+u.name, u.direct, &x)
		for _, g := range u.groups {
			e.Steps = p.steps(e.Steps, UserSubject, "group "+p.groups[g].name, p.groups[g].bounds, &x)
		}
	}
	if a := p.agents[pr.AgentID]; pr.HasAgent() && a != nil {
		e.Steps = p.steps(e.Steps, AgentSubject, "agent "+a.name, a.direct, &x)
	}
	return e
}

func (p *Policy) steps(out []Step, side SubjectKind, via string, bs []bound, x *question) []Step {
	for _, b := range bs {
		r := &p.roles[b.role]
		outside := ""
		switch {
		case x.now >= b.expires:
			outside = "the binding has expired"
		case b.project != everywhere && b.project != x.project && r.err == nil:
			outside = "the role is given in another project"
		}
		if r.err != nil {
			why := outside
			if why == "" {
				why = "the role cannot be read, so nothing is allowed: " + core.Public(r.err).Message
			}
			out = append(out, Step{Side: side, Via: via, Role: r.name, Why: why})
			continue
		}
		for _, g := range r.grants {
			if !g.names(x) {
				continue
			}
			s := Step{Side: side, Via: via, Role: r.name, Grant: *g.src, Why: outside}
			f, arg := g.check(x)
			if outside == "" {
				s.Matched, s.Why = f == holds, f.text(arg)
			} else {
				s.Elsewhere = f == holds && x.now < b.expires
			}
			out = append(out, s)
		}
	}
	return out
}

func (f failure) text(arg string) string {
	switch f {
	case argMissing:
		return "the argument " + pathspec.Quoted(arg) + " is missing"
	case argDiffers:
		return "the argument " + pathspec.Quoted(arg) + " does not match"
	case wrongNetwork:
		return "the caller's address is not in one of the networks"
	case wrongTime:
		return "it is outside the hours"
	}
	return ""
}
