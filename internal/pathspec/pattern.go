// Package pathspec is the one place that knows what a path may look like and which paths a pattern covers. The grants of roles, the deny
// patterns of workspaces and the filters of search use it, so a pattern means the same wherever somebody writes it.
//
//   - Pattern compares byte for byte. Grants use it, for paths and for all other resources.
//   - Clean gives a path from outside its one accepted spelling, or refuses it.
//   - Set is a list of patterns for paths that ignores case and covers what lies below a match, for deny lists and filters.
package pathspec

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits of patterns and names. They bound the time of a comparison to a few microseconds.
const (
	MaxBytes = 1024
	MaxParts = 32

	maxStars = 4 // "*" in one part
	maxAny   = 4 // "**" in one pattern
)

// Pattern describes a set of names. A name is 1 to 32 segments joined by "/".
//
//   - "*" matches any run of characters inside one segment, also an empty one. It never crosses "/".
//   - "**" stands alone between slashes and matches zero or more segments, so "drafts/**" matches "drafts" too.
//   - Everything else matches itself, byte for byte. There are no escapes and no regular expressions.
//   - A pattern covers the whole name, never a part of it.
type Pattern struct {
	raw  string
	segs []Segment // nil when there is no wildcard
}

// Segment is what stands between two slashes of a pattern.
type Segment struct {
	Any      bool     // "**"
	Literals []string // what stands between the stars: "a*b*" is "a", "b", ""
}

// ValidName reports whether s can be compared with a pattern at all. No segment is empty, "." or "..", and none holds "*", a
// control character or invalid UTF-8. A name that is not valid matches no pattern, so code that uses patterns to forbid
// something must refuse such a name first.
func ValidName(s string) bool {
	if len(s) > MaxBytes || strings.IndexByte(s, '*') >= 0 || !utf8.ValidString(s) {
		return false
	}
	n := 0
	for more := true; more; n++ {
		var seg string
		seg, s, more = strings.Cut(s, "/")
		if segmentProblem(seg) != "" {
			return false
		}
	}
	return n <= MaxParts
}

func segmentProblem(s string) string {
	switch s {
	case "":
		return "has an empty part: a slash at the beginning or the end, or two in a row"
	case ".", "..":
		return `must not contain "." or ".." between slashes`
	}
	for i := range len(s) {
		// The second case is U+0080 to U+009F, the control characters outside ASCII.
		if c := s[i]; c < 0x20 || c == 0x7f || c == 0xc2 && i+1 < len(s) && s[i+1] < 0xa0 {
			return "contains a control character"
		}
	}
	return ""
}

// Quoted shows a text as somebody has entered it. Only one with characters that nobody could see is escaped.
func Quoted(s string) string {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return `"` + s + `"`
}

// Compile checks s and prepares it. The error is written for the person who typed the pattern.
func Compile(s string) (*Pattern, error) {
	if s == "" {
		return nil, errors.New("the pattern is empty")
	}
	if len(s) > MaxBytes {
		return nil, fmt.Errorf("the pattern %s is longer than %d bytes", Quoted(strings.ToValidUTF8(s[:32], "")+"..."), MaxBytes)
	}
	if !utf8.ValidString(s) {
		return nil, fmt.Errorf("the pattern %s is not valid UTF-8", Quoted(s))
	}
	parts := strings.Split(s, "/")
	if len(parts) > MaxParts {
		return nil, fmt.Errorf("the pattern %s has more than %d parts", Quoted(s), MaxParts)
	}
	p := &Pattern{raw: s}
	anys := 0
	for i, seg := range parts {
		if problem := segmentProblem(seg); problem != "" {
			return nil, fmt.Errorf("the pattern %s %s", Quoted(s), problem)
		}
		switch {
		case seg == "**":
			if i > 0 && parts[i-1] == "**" {
				return nil, fmt.Errorf("the pattern %s repeats **: one is enough", Quoted(s))
			}
			if anys++; anys > maxAny {
				return nil, fmt.Errorf("the pattern %s has more than %d times **", Quoted(s), maxAny)
			}
			p.segs = append(p.segs, Segment{Any: true})
		case strings.Contains(seg, "**"):
			return nil, fmt.Errorf("in the pattern %s ** must stand alone between slashes; use * inside a name", Quoted(s))
		default:
			lits := strings.Split(seg, "*")
			if len(lits)-1 > maxStars {
				return nil, fmt.Errorf("the pattern %s has more than %d * in one part", Quoted(s), maxStars)
			}
			p.segs = append(p.segs, Segment{Literals: lits})
		}
	}
	if strings.IndexByte(s, '*') < 0 {
		p.segs = nil
	}
	return p, nil
}

func (p *Pattern) String() string { return p.raw }

// Segments returns the parts of the pattern. The caller must not change them.
func (p *Pattern) Segments() []Segment {
	if p.segs != nil {
		return p.segs
	}
	var out []Segment
	for s := range strings.SplitSeq(p.raw, "/") {
		out = append(out, Segment{Literals: []string{s}})
	}
	return out
}

// Match reports whether p covers name. An invalid name is never covered.
func (p *Pattern) Match(name string) bool { return ValidName(name) && p.MatchValid(name) }

// MatchValid compares a name for which ValidName is known to hold. It does not allocate, and its work is bounded by the length of the name
// times the number of segments: going back only to the last "**" is enough, because a later one can take over whatever an
// earlier one could.
//
// The name can also be the text of another pattern, see Includes. That is why a segment "**" of it, which no name has, only fits a "**".
func (p *Pattern) MatchValid(name string) bool {
	if p.segs == nil {
		return name == p.raw
	}
	pi, rest, more := 0, name, true
	backP, backRest := -1, ""
	for more {
		if pi < len(p.segs) && p.segs[pi].Any {
			pi++
			if pi == len(p.segs) {
				return true
			}
			backP, backRest = pi, rest
			continue
		}
		seg, tail, has := strings.Cut(rest, "/")
		if pi < len(p.segs) && seg != "**" && p.segs[pi].Match(seg) {
			pi++
			rest, more = tail, has
			continue
		}
		if backP < 0 {
			return false
		}
		_, backRest, has = strings.Cut(backRest, "/") // the last ** takes one segment more
		pi, rest, more = backP, backRest, has
	}
	for pi < len(p.segs) && p.segs[pi].Any {
		pi++
	}
	return pi == len(p.segs)
}

// Match compares one part of a name with a segment that is not "**".
func (s *Segment) Match(v string) bool {
	last := len(s.Literals) - 1
	if last == 0 {
		return v == s.Literals[0]
	}
	if len(v) < len(s.Literals[0])+len(s.Literals[last]) || !strings.HasPrefix(v, s.Literals[0]) || !strings.HasSuffix(v, s.Literals[last]) {
		return false
	}
	v = v[len(s.Literals[0]) : len(v)-len(s.Literals[last])]
	for _, lit := range s.Literals[1:last] {
		i := strings.Index(v, lit)
		if i < 0 {
			return false
		}
		v = v[i+len(lit):]
	}
	return true
}

// Includes reports whether p covers every name that o covers. A star of o stands for any text, so only a star of p can take it; two stars can
// only be taken by two. The answer is exact, but for patterns that differ only in names that do not exist: "**/*" does not include "**".
func (p *Pattern) Includes(o *Pattern) bool {
	return p.raw == o.raw || p.segs != nil && p.MatchValid(o.raw)
}

// Overlaps reports whether some name is covered by both.
func (p *Pattern) Overlaps(o *Pattern) bool {
	if o.segs == nil {
		return p.MatchValid(o.raw)
	}
	if p.segs == nil {
		return o.MatchValid(p.raw)
	}
	a, b := p.segs, o.segs
	// rest[i][j]: what is left of a after i segments and of b after j has a name in common.
	var rest [MaxParts + 1][MaxParts + 1]bool
	for i := len(a); i >= 0; i-- {
		for j := len(b); j >= 0; j-- {
			switch {
			case i == len(a) && j == len(b):
				rest[i][j] = true
			case i < len(a) && a[i].Any:
				rest[i][j] = rest[i+1][j] || j < len(b) && rest[i][j+1]
			case j < len(b) && b[j].Any:
				rest[i][j] = rest[i][j+1] || i < len(a) && rest[i+1][j]
			case i < len(a) && j < len(b):
				rest[i][j] = rest[i+1][j+1] && a[i].overlaps(&b[j])
			}
		}
	}
	return rest[0][0]
}

// overlaps: when both have a star, whatever stands between the ends can follow one after the other.
func (s *Segment) overlaps(o *Segment) bool {
	if len(o.Literals) == 1 {
		return s.Match(o.Literals[0])
	}
	if len(s.Literals) == 1 {
		return o.Match(s.Literals[0])
	}
	a, b := s.Literals[0], o.Literals[0]
	y, z := s.Literals[len(s.Literals)-1], o.Literals[len(o.Literals)-1]
	return (strings.HasPrefix(a, b) || strings.HasPrefix(b, a)) && (strings.HasSuffix(y, z) || strings.HasSuffix(z, y))
}
