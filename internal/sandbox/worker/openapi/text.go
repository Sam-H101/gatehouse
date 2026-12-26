package openapi

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/sandbox/wire"
)

// Error is why a document or one of its operations cannot be used, in words for the person who brought it.
type Error string

func (e Error) Error() string { return string(e) }

func refuse(format string, args ...any) error {
	return Error(clean(fmt.Sprintf(format, args...), wire.MaxReason))
}

func quote(s string) string { return strconv.Quote(clean(s, 120)) }

// hidden reports characters that a person does not see on the page where they read what a model will read. Somebody could hide instructions
// in them.
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs, unicode.Other_Default_Ignorable_Code_Point,
		unicode.Variation_Selector) || r == '\u2800' || r == utf8.RuneError
}

// plain reports whether a text shows everything that is in it.
func plain(s string) bool { return utf8.ValidString(s) && !strings.ContainsFunc(s, hidden) }

// clean makes one line of a text, without what is hidden, of at most n bytes.
func clean(s string, n int) string { return tidy(s, n, false) }

// paragraphs is clean for a longer text: it keeps the ends of lines, and at most one empty line between two others.
func paragraphs(s string, n int) string { return tidy(s, n, true) }

func tidy(s string, n int, lines bool) string {
	var b strings.Builder
	space, ends := false, 0
	for _, r := range s {
		switch {
		case r == '\n' && lines:
			ends++
			continue
		case unicode.IsSpace(r):
			space = true
			continue
		case hidden(r):
			continue
		}
		if b.Len() > 0 {
			switch {
			case ends > 0:
				b.WriteString("\n\n"[:min(ends, 2)])
			case space:
				b.WriteByte(' ')
			}
		}
		space, ends = false, 0
		b.WriteRune(r)
		if b.Len() > n {
			break
		}
	}
	return cut(b.String(), n)
}

// cut shortens a text to n bytes, at the end of a word if there is one near.
func cut(s string, n int) string {
	const dots = "..."
	if len(s) <= n {
		return s
	}
	n -= len(dots)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	s = s[:n]
	if i := strings.LastIndexAny(s, " \n"); i > n*3/4 {
		s = s[:i]
	}
	return strings.TrimRight(s, " \n.,;:") + dots
}
