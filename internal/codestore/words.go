package codestore

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The search has two indexes. One has the words of names, texts and code, and is made here, so that the text and the question are split by the same
// rules. The other has every three characters of the code, and PostgreSQL makes it. So a piece of code that is no word is found as well.

// WordsVersion counts the changes of the rules below. The job Reindex makes the words of older versions anew.
const WordsVersion = 1

const (
	maxWord   = 64        // characters of a word. A longer one is cut, in the text and in the question alike
	maxParts  = 16        // of one identifier. What has more is data
	maxPlaces = 16        // of one word in a text: enough to know whether it is there often
	maxIndex  = 400 << 10 // bytes of an entry. PostgreSQL takes 1 MiB, and a version with more different words than that is no text
	lastPlace = 16383     // PostgreSQL knows no later one
	maxAsked  = 12        // words of a question that count
)

// words calls yield with every word of a text and where it begins. An identifier is one word, with its underscores.
func words(text string, yield func(at int, word string) bool) {
	from := -1 // of the word that we are in
	for i, r := range text {
		if inWord(r) || r == '_' && from >= 0 {
			if from < 0 {
				from = i
			}
			continue
		}
		if from >= 0 && !yield(from, text[from:i]) {
			return
		}
		from = -1
	}
	if from >= 0 {
		yield(from, text[from:])
	}
}

// identifiers calls yield with the parts of every word in a text, in small letters: parseHTTPRequest and parse_http_request are both parse, http, request.
func identifiers(text string, yield func(parts []string) bool) {
	words(text, func(_ int, word string) bool { return yield(split(word)) })
}

func inWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }

// split cuts a word at underscores, where small letters end and capital ones begin, before the last capital letter of several, and between letters and
// digits.
func split(word string) []string {
	var out []string
	start := 0
	cut := func(at, next int) {
		if at > start {
			out = append(out, strings.ToLower(strings.ReplaceAll(word[start:at], "_", "")))
		}
		start = next
	}
	var last rune
	for i, r := range word {
		switch {
		case len(out) == maxParts-1:
			cut(len(word), len(word))
			return out
		case r == '_':
			cut(i, i+1)
			last = 0
			continue
		case unicode.IsMark(r): // belongs to the letter before it
			continue
		case last == 0:
		case unicode.IsDigit(r) != unicode.IsDigit(last), unicode.IsUpper(r) && !unicode.IsUpper(last):
			cut(i, i)
		case unicode.IsUpper(r):
			if next, _ := utf8.DecodeRuneInString(word[i+utf8.RuneLen(r):]); unicode.IsLower(next) {
				cut(i, i)
			}
		}
		last = r
	}
	cut(len(word), len(word))
	return out
}

// joined writes parts as one word, cut to the length of a word.
func joined(parts []string) string {
	var b strings.Builder
	n := 0
	for _, p := range parts {
		for _, r := range p {
			if n == maxWord {
				return b.String()
			}
			b.WriteRune(r)
			n++
		}
	}
	return b.String()
}

// Searchable is what the index has of a version.
type Searchable struct{ Collection, Item, Title, Description, Code string }

// Vector makes the entry of a version for the column words, in the text form of a tsvector. cut says that the code has more words than fit.
//
// Every part of an identifier is a word, and so is everything from each part to the end: parse, http, request, httprequest and parsehttprequest. A
// question that begins one of those finds it, however it was spelled.
func (s *Searchable) Vector() (vector string, cut bool) {
	type entry struct {
		word   string
		places []byte
		n      int
	}
	var entries []*entry
	byWord := map[string]*entry{}
	size, place := 0, 0
	add := func(word, weight string) bool {
		e := byWord[word]
		if e == nil {
			if size += len(word) + 8; size > maxIndex {
				return false
			}
			e = &entry{word: word}
			byWord[word] = e
			entries = append(entries, e)
		}
		if e.n == maxPlaces {
			return true
		}
		if e.n++; e.n > 1 {
			e.places = append(e.places, ',')
		}
		size += 2
		e.places = append(strconv.AppendInt(e.places, int64(min(place, lastPlace)), 10), weight...)
		return true
	}
	for _, field := range []struct{ text, weight string }{{s.Item, "A"}, {s.Collection, "B"}, {s.Title, "B"}, {s.Description, "B"}, {s.Code, ""}} {
		identifiers(field.text, func(parts []string) bool {
			place++
			for i := range parts {
				if !add(joined(parts[i:i+1]), field.weight) || i < len(parts)-1 && !add(joined(parts[i:]), field.weight) {
					cut = true
					return false
				}
			}
			return true
		})
	}
	var b strings.Builder
	b.Grow(2 * size)
	for _, e := range entries {
		b.WriteByte('\'')
		b.WriteString(e.word) // letters, digits and marks only: there is nothing to escape
		b.WriteString("':")
		b.Write(e.places)
		b.WriteByte(' ')
	}
	return b.String(), cut
}

// term is a word of a question, as Vector would write it.
type term struct {
	word   string
	begins bool // the word in the text can go on
}

func (t term) String() string {
	if t.begins {
		return "'" + t.word + "':*"
	}
	return "'" + t.word + "'"
}

func (t term) fits(word string) bool {
	return word == t.word || t.begins && strings.HasPrefix(word, t.word)
}

// asked is a question as the search takes it.
type asked struct {
	words []term
	text  string // of a tsquery. Empty: the question has no word
	piece string // the question as a piece of code. Empty: it is too short to be looked for
	exact bool   // the question has signs that no word has, so somebody looks for this very piece
	name  string // the question as a name of an item, or a part of one. Empty: it cannot be one
}

// ask reads a question. The tsquery has words of letters, digits and marks between quotes, so whatever somebody types is looked for and never means
// anything. All words have to be there. The last one can be the beginning of a word, because somebody may still be typing it.
func ask(text string) asked {
	text = strings.TrimSpace(text)
	var a asked
	identifiers(text, func(parts []string) bool {
		a.words = append(a.words, term{joined(parts), len(parts) > 1}) // it can go on in the code: parse_http finds parseHTTPRequest
		return len(a.words) < maxAsked
	})
	if n := len(a.words); n > 0 {
		a.words[n-1].begins = true
	}
	for i, t := range a.words {
		if i > 0 {
			a.text += " & "
		}
		a.text += t.String()
	}
	if utf8.RuneCountInString(text) >= 3 {
		a.piece = text
		a.exact = strings.ContainsFunc(text, func(r rune) bool { return !inWord(r) && r != '_' && r != ' ' })
	}
	name := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(text))
	if name != "" && len(name) <= maxNameAsked && strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_/") == "" && strings.Count(name, "/") <= 1 {
		a.name = name
	}
	return a
}

const maxNameAsked = 64

// like makes the pattern for LIKE that finds s anywhere.
func like(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}
