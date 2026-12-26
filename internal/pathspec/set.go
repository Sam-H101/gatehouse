package pathspec

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
)

// MaxSet is the most patterns that one Set can have.
const MaxSet = 200

// Set is a list of patterns for the paths of a workspace or a repository. It is made for two uses: the paths that nobody may touch, and the
// filter of a search. It differs from the patterns of grants in three ways, all of which make a deny list cover more:
//
//   - A pattern without a slash is a name at any depth: "*.pem" covers "keys/web.pem".
//   - What it covers is covered with everything below it: "secrets/*" covers "secrets/a/b.txt".
//   - Case, width and composition of characters do not matter: "*.pem" covers "WEB.PEM".
//
// The zero Set covers nothing. A Set does not change, so any number of goroutines may use it.
type Set struct {
	pats []*Pattern
	text []string
}

// CompileSet checks the patterns. One that cannot cover any path is an error: a deny pattern that protects nothing would look as if it did. The
// error is a *core.Error of kind Invalid for the person who typed the pattern, and its Field is field with the position, such as "deny/2".
func CompileSet(field string, patterns []string) (*Set, error) {
	if len(patterns) > MaxSet {
		e := core.Errorf(core.Invalid, "there are more than %d patterns", MaxSet)
		e.Field = field
		return nil, e
	}
	s := &Set{text: slices.Clone(patterns)}
	for i, text := range patterns {
		p, err := compileFolded(text)
		if err != nil {
			e := core.Errorf(core.Invalid, "%v", err)
			e.Field = fmt.Sprintf("%s/%d", field, i)
			return nil, e
		}
		s.pats = append(s.pats, p)
	}
	return s, nil
}

// compileFolded prepares one pattern of a Set. The rules of Compile apply, so that the two kinds of patterns look the same to the people who
// write them.
func compileFolded(text string) (*Pattern, error) {
	p, err := Compile(text)
	if err != nil {
		return nil, err
	}
	if err := possible(p); err != nil {
		return nil, err
	}
	// It is folded in pieces: what a wide star becomes must not turn into a wildcard.
	folded := &Pattern{raw: text}
	segs := p.Segments()
	if len(segs) == 1 && !segs[0].Any {
		folded.segs = append(folded.segs, Segment{Any: true})
	}
	for _, s := range segs {
		if !s.Any {
			lits := make([]string, len(s.Literals))
			for i, lit := range s.Literals {
				lits[i] = Fold(lit)
			}
			s.Literals = lits
		}
		folded.segs = append(folded.segs, s)
	}
	if !segs[len(segs)-1].Any {
		folded.segs = append(folded.segs, Segment{Any: true})
	}
	return folded, nil
}

// possible refuses a pattern that no path can fit, and one that is written in the syntax of other tools, where it would mean more than here.
func possible(p *Pattern) error {
	text := p.raw
	if i := strings.IndexAny(text, "?[]{}"); i >= 0 {
		return fmt.Errorf("the pattern %s contains %q: there are only * for any part of a name and ** for any number of names", Quoted(text), text[i])
	}
	if text[0] == '!' {
		return fmt.Errorf("the pattern %s begins with an exclamation mark: exceptions are not possible", Quoted(text))
	}
	if r, why := strange(text); why != "" {
		return fmt.Errorf("the pattern %s contains %s (%U), which no path can have", Quoted(text), why, r)
	}
	for _, s := range p.Segments() {
		if s.Any {
			continue
		}
		size := 0
		for _, lit := range s.Literals {
			size += len(lit)
		}
		last := s.Literals[len(s.Literals)-1]
		switch {
		case size > MaxPartBytes:
			return fmt.Errorf("the pattern %s has a name longer than %d bytes, which no path can have", Quoted(text), MaxPartBytes)
		case strings.HasPrefix(s.Literals[0], " ") || strings.HasSuffix(last, " ") || strings.HasSuffix(last, "."):
			return fmt.Errorf("the pattern %s has a name that begins with a space or ends with a space or a dot, which no path can have", Quoted(text))
		}
	}
	return nil
}

// Covers reports whether a pattern fits path or a directory above it. The path has to come from Clean. The top, "", is never covered.
func (s *Set) Covers(path string) bool {
	if s == nil || len(s.pats) == 0 || path == "" {
		return false
	}
	folded := foldPath(path)
	return slices.ContainsFunc(s.pats, func(p *Pattern) bool { return p.MatchValid(folded) })
}

// Empty reports whether there is no pattern at all. For a filter that usually means that everything is wanted.
func (s *Set) Empty() bool { return s == nil || len(s.pats) == 0 }

// Patterns returns the patterns as they were written.
func (s *Set) Patterns() []string {
	if s == nil {
		return nil
	}
	return slices.Clone(s.text)
}

// foldPath folds each name for itself. Most paths are plain, and those need no look at the tables of Unicode.
func foldPath(path string) string {
	plain := true
	for i := range len(path) {
		if path[i] >= utf8.RuneSelf {
			plain = false
			break
		}
	}
	if plain {
		return strings.ToLower(path)
	}
	parts := strings.Split(path, "/")
	for i := range parts {
		parts[i] = Fold(parts[i])
	}
	return strings.Join(parts, "/")
}
