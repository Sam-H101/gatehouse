package ui

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Pretty indents JSON for a person, such as the arguments of a call that they decide about. Characters without a shape of their own are written as escapes:
// one that turns the direction of the text, or a word that is hidden between invisible ones, could make somebody allow
// something else than what the page seems to say.
func Pretty(raw json.RawMessage) string {
	v := jsontext.Value(raw).Clone()
	if err := v.Indent(jsontext.WithIndent("  ")); err != nil {
		v = jsontext.Value(raw) // not JSON. The person still sees every byte
	}
	return escapeHidden(string(v), true)
}

// Visible is one line of text from outside for a page where somebody decides: the name of a client, an address. As in the arguments of a call,
// characters without a shape of their own are written as escapes. Put it into a <bdi>, so that its direction ends where it ends.
func Visible(s string) string { return escapeHidden(s, false) }

// seen reports whether a character shows itself.
func seen(r rune) bool {
	return unicode.IsPrint(r) && !unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) && r != '\u2800'
}

func escapeHidden(s string, lines bool) string {
	var b strings.Builder
	for s != "" {
		r, n := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r == '\n' && lines || seen(r):
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		s = s[n:]
	}
	return b.String()
}

// sentence makes a text for a page out of an error text, which begins small and has no full stop.
func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	s = string(unicode.ToUpper(r)) + s[n:]
	if last, _ := utf8.DecodeLastRuneInString(s); unicode.IsLetter(last) || unicode.IsDigit(last) || last == ')' {
		s += "."
	}
	return s
}
