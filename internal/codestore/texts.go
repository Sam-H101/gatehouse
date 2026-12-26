package codestore

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/invoke/scan"
)

// What a person reviews has to be what a model and the executor read. So a text must not have characters that nobody sees, and it must not have a
// credential either: whoever may read the code would have it, for ever, because a published version never changes.

// mostTold bounds the problems of one kind in one text.
const mostTold = 5

// Suspicions finds hidden characters and credentials in a text. Its lines are counted from 1. Nothing here quotes the text.
func Suspicions(text string) []Problem {
	out := hidden(text)
	for _, line := range credentialLines(text) {
		out = append(out, Problem{Line: line, Message: "This looks like a credential. Code never holds one: a connector signs in at an API and keeps its credential sealed."})
	}
	for _, line := range assignedSecrets(text) {
		out = append(out, Problem{Line: line, Message: "This may be a password or a key that somebody has typed in. Everybody who can read the version would have it.", Warning: true})
	}
	return out
}

// SuspicionsInJSON does the same for the names and strings of a JSON value, where an escape could hide what stands there. It names no lines.
func SuspicionsInJSON(raw json.RawMessage) (out []Problem) {
	seen := map[string]bool{}
	d := jsontext.NewDecoder(strings.NewReader(string(raw)))
	for {
		t, err := d.ReadToken()
		if err != nil {
			return out // its end, or no JSON, which others have to say
		}
		if t.Kind() != '"' {
			continue
		}
		for _, p := range Suspicions(t.String()) {
			if p.Line, p.Column = 0, 0; !seen[p.Message] {
				seen[p.Message] = true
				out = append(out, p)
			}
		}
	}
}

// texts looks through everything that somebody has written in a version.
func (m *Manifest) texts(l *problems, code string) {
	in := func(field string, list []Problem) {
		for _, p := range list {
			p.Field, p.Line, p.Column = field, 0, 0
			*l = append(*l, p)
		}
	}
	in("title", Suspicions(m.Title))
	in("description", Suspicions(m.Description))
	in("input_schema", SuspicionsInJSON(m.Input))
	in("output_schema", SuspicionsInJSON(m.Output))
	if m.Call != nil {
		for _, name := range slices.Sorted(maps.Keys(m.Call.Args)) {
			in("call.args."+name, append(Suspicions(name), SuspicionsInJSON(m.Call.Args[name].Value)...))
		}
	}
	for _, a := range m.Arguments {
		in("arguments", append(Suspicions(a.Title), Suspicions(a.Description)...))
	}
	*l = append(*l, Suspicions(code)...)
}

// Hides reports characters that a person does not see on the page where they read what a model will read. Somebody could hide instructions in them, or
// turn the order of a line around. The two joiners are needed to write some languages.
func Hides(r rune) bool {
	return unicode.IsControl(r) && r != '\n' && r != '\t' ||
		r != '\u200c' && r != '\u200d' && (unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs, unicode.Other_Default_Ignorable_Code_Point) || r == '\u2800') ||
		r >= 0xe0100 && r <= 0xe01ef // selectors for old forms of a character; a row of them can carry a text
}

func hidden(text string) (out []Problem) {
	line, column, told, mixed := 1, 0, 0, 0
	selectors := 0
	add := func(p Problem) {
		p.Line, p.Column = line, column
		out = append(out, p)
	}
	from := 0 // of the word that we are in
	word := func(end int) {
		if mixed < mostTold && mixes(text[from:end]) {
			mixed++
			add(Problem{Warning: true, Message: "A word has letters of two alphabets that look alike, so it may not be the word that one reads."})
		}
	}
	for i, r := range text {
		column++
		if r >= 0xfe00 && r <= 0xfe0f { // one after a character chooses its form
			selectors++
		} else {
			selectors = 0
		}
		if (Hides(r) || selectors == 2) && told < mostTold {
			told++
			add(Problem{Message: fmt.Sprintf("Here is a character that nobody sees, U+%04X. Remove it.", r)})
		}
		if !inWord(r) {
			word(i)
			_, size := utf8.DecodeRuneInString(text[i:])
			from = i + size
		}
		if r == '\n' {
			line, column = line+1, 0
		}
	}
	word(len(text))
	return out
}

// mixes reports a word with Latin and with Cyrillic or Greek letters. The Greek letters of formulas, such as in Δt, are no word that looks like another.
func mixes(word string) bool {
	var latin, other int
	for _, r := range word {
		switch {
		case r < utf8.RuneSelf:
			if r >= 'A' {
				latin++
			}
		case unicode.Is(unicode.Latin, r):
			latin++
		case unicode.Is(unicode.Cyrillic, r):
			other++
		case unicode.Is(unicode.Greek, r) && strings.ContainsRune("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧανορυ", r):
			other++
		}
	}
	return latin > 0 && other > 0
}

// credentialLines are the lines with a credential in one of the forms that the filter of results knows. Few texts have one, so the lines are looked at
// one by one only then.
func credentialLines(text string) (lines []int) {
	_, found := scan.Mask(text)
	if len(found) == 0 {
		return nil
	}
	n := 0
	for line := range strings.Lines(text) {
		n++
		if len(lines) == mostTold {
			return lines
		}
		_, here := scan.Mask(line)
		// A private key goes over several lines, and only all of them together are one.
		if len(here) > 0 || found["private key"] > 0 && strings.Contains(line, "PRIVATE KEY") && strings.Contains(line, "-----BEGIN ") {
			lines = append(lines, n)
		}
	}
	if len(lines) == 0 { // it goes over a line end in some other way
		lines = []int{1}
	}
	return lines
}

// assignment is a name that says what its value is, and a text as that value.
var assignment = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api_?key|private_?key|access_?key|credential)[a-z0-9_]*)["']?\s{0,5}[:=]\s{0,5}["']([^"'\s]{8,200})["']`)

// assignedSecrets are the lines where a secret seems to be typed in. A wrong alarm costs the trust in the next one, so the value has to look like one that
// nobody has thought of as a word: letters and digits, and no place, name or gap to fill in.
func assignedSecrets(text string) (lines []int) {
	n := 0
	for line := range strings.Lines(text) {
		n++
		if len(lines) == mostTold {
			break
		}
		for _, m := range assignment.FindAllStringSubmatch(line, 4) {
			name, value := strings.ToLower(m[1]), m[2]
			if slices.ContainsFunc([]string{"_url", "_uri", "_name", "_id", "_type", "_path", "_field", "_header", "_file"}, func(end string) bool { return strings.HasSuffix(name, end) }) {
				continue
			}
			if random(value) {
				lines = append(lines, n)
				break
			}
		}
	}
	return lines
}

// random reports whether a value looks made by a machine, or like a password that follows the rules for one.
func random(s string) bool {
	if strings.ContainsAny(s, "{}<>$/\\ ") || strings.Contains(strings.ToLower(s), "example") {
		return false
	}
	var digits, letters int
	different := map[rune]bool{}
	for _, r := range s {
		different[r] = true
		switch {
		case unicode.IsDigit(r):
			digits++
		case unicode.IsLetter(r):
			letters++
		}
	}
	return digits >= 2 && letters >= 3 && len(different) >= 7
}
