package ui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/codestore"
)

// This file prepares texts of authors for somebody who has to judge them: code and its changes. What cannot be seen, or looks like something else, gets a
// sign, so that a reviewer never approves another text than the one on the screen.

// piece is a part of a line.
type piece struct {
	Text  string
	Sign  string // instead of a text: which character is here, such as "U+202E"
	About string
	New   bool // different from the other version of the line
}

// lookalikes has the alphabets with letters that look like Latin ones.
var lookalikes = []*unicode.RangeTable{unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee, unicode.Coptic, unicode.Lisu, unicode.Deseret, {
	R16: []unicode.Range16{{Lo: 0x2100, Hi: 0x214f, Stride: 1}, {Lo: 0xff21, Hi: 0xff3a, Stride: 1}, {Lo: 0xff41, Hi: 0xff5a, Stride: 1}}, // letters as symbols, and wide ones
	R32: []unicode.Range32{{Lo: 0x1d400, Hi: 0x1d7ff, Stride: 1}},                                                                         // those of mathematics
}}

func disguised(r rune) bool { return r > 0x7f && unicode.IsLetter(r) && unicode.In(r, lookalikes...) }

func inWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// mostMarks is how many accents one letter can carry. No language needs more, and a pile of them covers the lines around it.
const mostMarks = 3

// marks takes a line apart. Characters without a shape get a sign in their place, and a letter of another alphabet in the middle of a Latin word gets
// one behind it.
func marks(line string) []piece {
	var out []piece
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			out = append(out, piece{Text: b.String()})
			b.Reset()
		}
	}
	sign := func(text, about string) {
		flush()
		out = append(out, piece{Sign: text, About: about})
	}
	accents, latin := 0, false
	for i, before := 0, false; i < len(line); {
		r, n := utf8.DecodeRuneInString(line[i:])
		if word := inWord(r); word && !before {
			latin = latinWord(line[i:])
			before = true
		} else if !word {
			before = false
		}
		if unicode.In(r, unicode.Mn, unicode.Me) {
			accents++
		} else {
			accents = 0
		}
		switch {
		case r == utf8.RuneError && n == 1:
			sign(fmt.Sprintf(`\x%02X`, line[i]), "A byte that is no text")
		case r == '\t':
			b.WriteRune(r)
		case !seen(r):
			sign(fmt.Sprintf("U+%04X", r), unseenName(r))
		case accents > mostMarks:
			sign(fmt.Sprintf("U+%04X", r), "One more accent on the same letter")
		default:
			b.WriteRune(r)
			if latin && disguised(r) {
				sign(fmt.Sprintf("U+%04X", r), "This letter is not a Latin one")
			}
		}
		i += n
	}
	flush()
	return out
}

func latinWord(s string) bool {
	for _, r := range s {
		if !inWord(r) {
			return false
		}
		if r < utf8.RuneSelf && unicode.IsLetter(r) {
			return true
		}
	}
	return false
}

func unseenName(r rune) string {
	switch {
	case r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c:
		return "An invisible character that changes the direction of the text"
	case unicode.IsSpace(r):
		return "An unusual space"
	case unicode.IsControl(r):
		return "A control character"
	}
	return "An invisible character"
}

// Oddity is something that a reviewer should look at, and the lines in which it is.
type Oddity struct {
	What  string
	Lines []int // the first ones
	More  int
}

// Oddities finds what a text hides, or could be meant to hide. mostLines bounds the lines that each names.
func Oddities(text string) []Oddity {
	const mostLines = 20
	kinds := []Oddity{
		{What: "Characters that cannot be seen, or that change the direction of the text"},
		{What: "Letters of another alphabet that can look like Latin ones"},
		{What: "Code far to the right, behind many spaces"},
	}
	for i, line := range splitLines(text) {
		found := [3]bool{
			strings.ContainsFunc(line, func(r rune) bool { return r != '\t' && !seen(r) }) || !utf8.ValidString(line),
			strings.ContainsFunc(line, disguised),
			strings.Contains(strings.TrimLeft(strings.TrimRight(line, " \t"), " \t"), strings.Repeat(" ", 40)) || len(line)-len(strings.TrimLeft(line, " \t")) >= 100 && strings.TrimSpace(line) != "",
		}
		for k, yes := range found {
			switch {
			case !yes:
			case len(kinds[k].Lines) == mostLines:
				kinds[k].More++
			default:
				kinds[k].Lines = append(kinds[k].Lines, i+1)
			}
		}
	}
	return slices.DeleteFunc(kinds, func(o Oddity) bool { return len(o.Lines) == 0 })
}

func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// LinesAtOnce is how many lines of a text or of its changes one page shows. A text of 256 KiB can have a quarter of a million.
const LinesAtOnce = 2000

// Piece is a part of a text that is too long for one page.
type Piece struct {
	Part, Parts int // from 1
	From        int // the number of its first line
	Text        string
	Lines       int // of the whole text
}

// PieceOf cuts the part out of a text. A number that does not exist gives the first or the last one.
func PieceOf(text string, part int) Piece {
	lines := splitLines(text)
	p := Piece{Parts: max(1, (len(lines)+LinesAtOnce-1)/LinesAtOnce), Lines: len(lines)}
	p.Part = min(max(part, 1), p.Parts)
	from := (p.Part - 1) * LinesAtOnce
	p.From = from + 1
	p.Text = strings.Join(lines[from:min(from+LinesAtOnce, len(lines))], "\n")
	return p
}

// PartOf is the part that has a line.
func PartOf(line int) int { return max(line-1, 0)/LinesAtOnce + 1 }

// sourceLine is a line of a text or of its changes.
type sourceLine struct {
	Number string // for the eye, with the sign of a changed line
	ID     string
	Pieces []piece
	Faults []LineFault
}

func sourceLines(text string, from int, faults []LineFault) []sourceLine {
	var out []sourceLine
	for i, line := range splitLines(text) {
		n := from + i
		x := sourceLine{Number: strconv.Itoa(n), ID: "L" + strconv.Itoa(n), Pieces: marks(line)}
		for _, f := range faults {
			if f.Line == n {
				x.Faults = append(x.Faults, f)
			}
		}
		out = append(out, x)
	}
	return out
}

// swap is a place in a text: lines that are in both versions, or what stood there before and what stands there now.
type swap struct {
	Same     bool
	Gone     int // lines that are the same and not shown, before this place
	Was, Now []sourceLine
}

// swaps prepares the hunks of a comparison. numbers is false for a text without lines worth counting, such as a title.
func swaps(hunks []codestore.Hunk, numbers bool) []swap {
	var out []swap
	reached := 1 // the next line of the new text that was not shown
	for _, h := range hunks {
		was, now := h.FromLine, h.ToLine
		skipped := max(0, now-reached)
		for i := 0; i < len(h.Lines); {
			s := swap{Gone: skipped, Same: h.Lines[i].Op == codestore.LineSame}
			skipped = 0
			var before, after []string
			for ; i < len(h.Lines) && (h.Lines[i].Op == codestore.LineSame) == s.Same; i++ {
				if h.Lines[i].Op != codestore.LineNew {
					before = append(before, h.Lines[i].Text)
				}
				if h.Lines[i].Op != codestore.LineGone {
					after = append(after, h.Lines[i].Text)
				}
			}
			for k, text := range before {
				s.Was = append(s.Was, sourceLine{Number: numbered(numbers, was+k, s.Same, "−"), Pieces: marks(text)})
			}
			for k, text := range after {
				s.Now = append(s.Now, sourceLine{Number: numbered(numbers, now+k, s.Same, "+"), Pieces: marks(text)})
			}
			if !s.Same && len(before) == len(after) {
				for k := range before {
					s.Was[k].Pieces, s.Now[k].Pieces = different(before[k], after[k])
				}
			}
			was, now = was+len(before), now+len(after)
			out = append(out, s)
		}
		reached = now
	}
	return out
}

func numbered(numbers bool, n int, same bool, sign string) string {
	switch {
	case same && numbers:
		return strconv.Itoa(n) + "  "
	case same:
		return "  "
	case numbers:
		return strconv.Itoa(n) + " " + sign
	}
	return sign
}

// different marks what is not the same in two versions of a line: everything between the words at the beginning and at the end that are.
func different(a, b string) (was, now []piece) {
	x, y := words(a), words(b)
	head := 0
	for head < len(x) && head < len(y) && x[head] == y[head] {
		head++
	}
	tail := 0
	for tail < len(x)-head && tail < len(y)-head && x[len(x)-1-tail] == y[len(y)-1-tail] {
		tail++
	}
	if head == 0 && tail == 0 { // another line altogether
		return marks(a), marks(b)
	}
	cut := func(w []string) []piece {
		out := marks(strings.Join(w[:head], ""))
		for _, p := range marks(strings.Join(w[head:len(w)-tail], "")) {
			p.New = true
			out = append(out, p)
		}
		return append(out, marks(strings.Join(w[len(w)-tail:], ""))...)
	}
	return cut(x), cut(y)
}

// words cuts a line between words and everything else, without losing a byte.
func words(s string) []string {
	var out []string
	start, before := 0, false
	for i, r := range s {
		word := inWord(r)
		if i > start && (!word || !before) {
			out = append(out, s[start:i])
			start = i
		}
		before = word
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// onlyNew reports whether nothing of an older text is there: then one column is enough.
func onlyNew(hunks []codestore.Hunk) bool {
	for _, h := range hunks {
		if slices.ContainsFunc(h.Lines, func(l codestore.DiffLine) bool { return l.Op != codestore.LineNew }) {
			return false
		}
	}
	return true
}

// Replaced makes a comparison out of two short texts. Either can be empty.
func Replaced(before, after string) []codestore.Hunk {
	h := codestore.Hunk{FromLine: 1, ToLine: 1}
	for _, line := range splitLines(before) {
		h.Lines = append(h.Lines, codestore.DiffLine{Op: codestore.LineGone, Text: line})
	}
	for _, line := range splitLines(after) {
		h.Lines = append(h.Lines, codestore.DiffLine{Op: codestore.LineNew, Text: line})
	}
	if len(h.Lines) == 0 {
		return nil
	}
	return []codestore.Hunk{h}
}

// HunksOf cuts the part out of the changes of a long text, by whole lines, and says how many parts there are.
func HunksOf(hunks []codestore.Hunk, part int) (out []codestore.Hunk, at, parts int) {
	total := 0
	for _, h := range hunks {
		total += len(h.Lines)
	}
	parts = max(1, (total+LinesAtOnce-1)/LinesAtOnce)
	at = min(max(part, 1), parts)
	from, to := (at-1)*LinesAtOnce, at*LinesAtOnce
	n := 0
	for _, h := range hunks {
		first, last := max(from-n, 0), min(to-n, len(h.Lines))
		if first < last {
			x := codestore.Hunk{FromLine: h.FromLine, ToLine: h.ToLine, Lines: h.Lines[first:last]}
			for _, l := range h.Lines[:first] { // the numbers go on
				if l.Op != codestore.LineNew {
					x.FromLine++
				}
				if l.Op != codestore.LineGone {
					x.ToLine++
				}
			}
			out = append(out, x)
		}
		n += len(h.Lines)
	}
	return out, at, parts
}
