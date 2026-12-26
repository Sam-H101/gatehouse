package pathspec

import (
	"slices"
	"strings"
)

// Rule says for which paths one party allows something: the grants of a person, or those of an agent. A rule that says nothing allows nothing.
type Rule struct {
	Any   bool       // every path
	Allow []*Pattern // these, when Any is false
	Deny  []*Pattern // but never these
}

// Rules are those of all parties. A path is covered when each of them allows it. Without a rule every path is covered.
type Rules []Rule

// Nothing covers no path.
func Nothing() Rules { return Rules{{}} }

// Reaches reports whether the rules can cover something below a folder; the empty one is the top. It is for offering an action whose path is not known yet.
func (r Rules) Reaches(folder string) bool {
	below, err := Compile(strings.TrimPrefix(folder+"/*/**", "/")) // at least one part more
	for i := range r {
		rule := &r[i]
		if err != nil && (!rule.Any || len(rule.Deny) > 0) { // no pattern fits the name
			return false
		}
		if slices.ContainsFunc(rule.Deny, func(p *Pattern) bool { return p.Includes(below) }) {
			return false
		}
		if !rule.Any && !slices.ContainsFunc(rule.Allow, func(p *Pattern) bool { return p.Overlaps(below) }) {
			return false
		}
	}
	return true
}

// Covers reports whether every rule allows the path. The patterns compare byte for byte, like those of grants. One that is not a valid name fits no pattern, so
// it passes only where no pattern is asked.
func (r Rules) Covers(path string) bool {
	if len(r) == 0 {
		return true
	}
	valid := ValidName(path)
	fits := func(p *Pattern) bool { return p.MatchValid(path) }
	for i := range r {
		rule := &r[i]
		if len(rule.Deny) > 0 && (!valid || slices.ContainsFunc(rule.Deny, fits)) {
			return false
		}
		if !rule.Any && (!valid || !slices.ContainsFunc(rule.Allow, fits)) {
			return false
		}
	}
	return true
}
