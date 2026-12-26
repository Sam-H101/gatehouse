package pathspec

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"example.com/gatehouse/internal/core"
)

// MaxPartBytes is the longest name of one file or directory. File systems take 255 bytes; the rest is for the endings of temporary files.
const MaxPartBytes = 200

// Clean checks a path from outside, relative to the top of a workspace or a repository, and returns its only accepted spelling. The top itself
// is "", also when the caller wrote ".".
//
// It never repairs a path: a second spelling of the same file would be a way around a grant. What it returns is what grants and deny patterns are
// compared with, and what goes to the datanode, which checks it again. Everything it accepts but the top is a ValidName.
//
// The error is a *core.Error of kind Invalid and tells the caller what to write instead. Its Field is empty.
func Clean(p string) (string, error) {
	if p == "" || p == "." {
		return "", nil
	}
	bad := func(format string, args ...any) (string, error) {
		return "", core.Errorf(core.Invalid, "the path "+format, args...)
	}
	switch {
	case len(p) > MaxBytes:
		return bad("is longer than %d bytes", MaxBytes)
	case !utf8.ValidString(p):
		return bad("%s is not valid UTF-8", Quoted(p))
	case p[0] == '/':
		return bad(`%s begins with a slash: write it relative to the top, such as "docs/plan.md"`, Quoted(p))
	case !norm.NFC.IsNormalString(p):
		return bad("%s has characters that are put together from several: use their composed form (Unicode NFC)", Quoted(p))
	}
	if r, why := strange(p); why != "" {
		return bad("%s contains %s (%U)", Quoted(p), why, r)
	}
	if strings.Contains(p, "*") {
		return bad("%s contains a star: name one file or directory, patterns are only for searching", Quoted(p))
	}
	parts := strings.Split(p, "/")
	if len(parts) > MaxParts {
		return bad("%s has more than %d parts", Quoted(p), MaxParts)
	}
	for _, s := range parts {
		switch {
		case s == "":
			return bad("%s has an empty part: leave out slashes at the end and double ones", Quoted(p))
		case s == "." || s == "..":
			return bad(`%s contains "." or "..": write the path from the top without them`, Quoted(p))
		case len(s) > MaxPartBytes:
			return bad("has a name longer than %d bytes: %s", MaxPartBytes, Quoted(strings.ToValidUTF8(s[:32], "")+"..."))
		case s[0] == ' ' || s[len(s)-1] == ' ' || s[len(s)-1] == '.':
			return bad("%s has a name that begins with a space or ends with a space or a dot", Quoted(p))
		}
	}
	return p, nil
}

// strange finds a character that no path may have: one that nobody sees, that makes a name read as another, or that separates names elsewhere.
func strange(s string) (rune, string) {
	for _, r := range s {
		switch {
		case r == '\\':
			return r, "a backslash: separate names with /"
		case r == ':':
			return r, "a colon"
		case r == utf8.RuneError, unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs),
			// Invisible although they are letters, marks or a symbol: Hangul fillers, variation selectors, the empty Braille pattern.
			unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector), r == '\u2800',
			r != ' ' && unicode.Is(unicode.Zs, r):
			return r, "a control character, an invisible one or an unusual space"
		}
	}
	return 0, ""
}

// Fold returns the form in which two names are compared when case and width must not matter: README.md and readme.MD give the same. It is for one
// name, not for a path, and its result is for comparing only: it can hold control characters where a name has a wide slash or star.
func Fold(name string) string {
	s := norm.NFC.String(cases.Fold().String(norm.NFKC.String(name)))
	// A wide slash (U+FF0F) or the sign for "care of" (U+2105) becomes a real slash. Left in place it would move all parts that follow, and a
	// pattern for the second part would miss them. No name has these two characters.
	return foldedSigns.Replace(s)
}

var foldedSigns = strings.NewReplacer("/", "\x01", "*", "\x02")
