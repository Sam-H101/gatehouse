package authz

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits of patterns and names. They bound the time of a comparison to a few microseconds.
const (
	maxNameBytes = 1024
	maxSegments  = 32
	maxStars     = 4 // "*" in one segment
	maxAny       = 4 // "**" in one pattern
)

// Pattern describes a set of names. A name is 1 to 32 segments joined by "/".
//
//   - "*" matches any run of characters inside one segment, also an empty one. It never crosses "/".
//   - "**" stands alone between slashes and matches zero or more segments, so "drafts/**" matches "drafts" too.
//   - Everything else matches itself, byte for byte. There are no escapes and no regular expressions.
//   - A pattern covers the whole name, never a part of it.
type Pattern struct {
	raw  string
	segs []segment // nil when there is no wildcard
}

type segment struct {
	any   bool     // "**"
	parts []string // the literals between the stars: "a*b*" is "a", "b", ""
}

// ValidName reports whether s can be compared with a pattern at all. No segment is empty, "." or "..", and none holds "*", a
// control character or invalid UTF-8. A name that is not valid matches no pattern, so code that uses patterns to forbid
// something must refuse such a name first.
func ValidName(s string) bool {
	if len(s) > maxNameBytes || strings.IndexByte(s, '*') >= 0 || !utf8.ValidString(s) {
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
	return n <= maxSegments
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

// quoted shows a text as somebody has entered it. Only one with characters that nobody could see is escaped.
func quoted(s string) string {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return `"` + s + `"`
}

// CompilePattern checks s and prepares it. The error is written for the person who typed the pattern.
func CompilePattern(s string) (*Pattern, error) {
	if s == "" {
		return nil, errors.New("the pattern is empty")
	}
	if len(s) > maxNameBytes {
		return nil, fmt.Errorf("the pattern %s is longer than %d bytes", quoted(strings.ToValidUTF8(s[:32], "")+"..."), maxNameBytes)
	}
	if !utf8.ValidString(s) {
		return nil, fmt.Errorf("the pattern %s is not valid UTF-8", quoted(s))
	}
	parts := strings.Split(s, "/")
	if len(parts) > maxSegments {
		return nil, fmt.Errorf("the pattern %s has more than %d parts", quoted(s), maxSegments)
	}
	p := &Pattern{raw: s}
	anys := 0
	for i, seg := range parts {
		if problem := segmentProblem(seg); problem != "" {
			return nil, fmt.Errorf("the pattern %s %s", quoted(s), problem)
		}
		switch {
		case seg == "**":
			if i > 0 && parts[i-1] == "**" {
				return nil, fmt.Errorf("the pattern %s repeats **: one is enough", quoted(s))
			}
			if anys++; anys > maxAny {
				return nil, fmt.Errorf("the pattern %s has more than %d times **", quoted(s), maxAny)
			}
			p.segs = append(p.segs, segment{any: true})
		case strings.Contains(seg, "**"):
			return nil, fmt.Errorf("in the pattern %s ** must stand alone between slashes; use * inside a name", quoted(s))
		default:
			lits := strings.Split(seg, "*")
			if len(lits)-1 > maxStars {
				return nil, fmt.Errorf("the pattern %s has more than %d * in one part", quoted(s), maxStars)
			}
			p.segs = append(p.segs, segment{parts: lits})
		}
	}
	if strings.IndexByte(s, '*') < 0 {
		p.segs = nil
	}
	return p, nil
}

func (p *Pattern) String() string { return p.raw }

func (p *Pattern) segments() []segment {
	if p.segs != nil {
		return p.segs
	}
	var out []segment
	for s := range strings.SplitSeq(p.raw, "/") {
		out = append(out, segment{parts: []string{s}})
	}
	return out
}

// Match reports whether p covers name. An invalid name is never covered.
func (p *Pattern) Match(name string) bool { return ValidName(name) && p.match(name) }

// match compares a name that is known to be valid. It does not allocate, and its work is bounded by the length of the name
// times the number of segments: going back only to the last "**" is enough, because a later one can take over whatever an
// earlier one could.
//
// The name can also be the text of another pattern, see includes. That is why a segment "**" of it, which no name has, only fits a "**".
func (p *Pattern) match(name string) bool {
	if p.segs == nil {
		return name == p.raw
	}
	pi, rest, more := 0, name, true
	backP, backRest := -1, ""
	for more {
		if pi < len(p.segs) && p.segs[pi].any {
			pi++
			if pi == len(p.segs) {
				return true
			}
			backP, backRest = pi, rest
			continue
		}
		seg, tail, has := strings.Cut(rest, "/")
		if pi < len(p.segs) && seg != "**" && p.segs[pi].match(seg) {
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
	for pi < len(p.segs) && p.segs[pi].any {
		pi++
	}
	return pi == len(p.segs)
}

func (s *segment) match(v string) bool {
	last := len(s.parts) - 1
	if last == 0 {
		return v == s.parts[0]
	}
	if len(v) < len(s.parts[0])+len(s.parts[last]) || !strings.HasPrefix(v, s.parts[0]) || !strings.HasSuffix(v, s.parts[last]) {
		return false
	}
	v = v[len(s.parts[0]) : len(v)-len(s.parts[last])]
	for _, lit := range s.parts[1:last] {
		i := strings.Index(v, lit)
		if i < 0 {
			return false
		}
		v = v[i+len(lit):]
	}
	return true
}
