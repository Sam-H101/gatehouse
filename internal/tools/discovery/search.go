package discovery

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/catalog"
)

// Where a word stands says how much it is about the tool.
const (
	inName  = 4
	inTitle = 2.5
	inText  = 1

	maxTerms = 16   // of a query
	maxWords = 1000 // of a description
	longest  = 240  // characters of a description in a list
)

// index has the words of all tools of one catalogue. It is the same for every caller, so what it says about a search is computed from the tools
// of the caller alone.
type index struct {
	of    *catalog.Catalog
	words []string            // sorted
	tools map[string][]weight // by name
}

type weight struct {
	word int32 // in words
	is   float32
}

func (f *finder) indexOf(c *catalog.Catalog) *index {
	x := f.index.Load()
	if x == nil || x.of != c {
		x = newIndex(c) // two calls can both do this after a change, and nobody has to wait for the other
		f.index.Store(x)
	}
	return x
}

func newIndex(c *catalog.Catalog) *index {
	of := make(map[string]map[string]float32, len(c.All()))
	all := map[string]bool{}
	for _, t := range c.All() {
		words := map[string]float32{}
		add := func(text string, is float32) {
			for _, w := range split(text, maxWords) {
				words[w], all[w] = max(words[w], is), true
			}
		}
		add(t.Name, inName)
		add(t.Title, inTitle)
		add(t.Description, inText)
		of[t.Name] = words
	}
	x := &index{of: c, words: slices.Sorted(maps.Keys(all)), tools: make(map[string][]weight, len(of))}
	for name, words := range of {
		list := make([]weight, 0, len(words))
		for w, is := range words {
			i, _ := slices.BinarySearch(x.words, w)
			list = append(list, weight{int32(i), is}) //nolint:gosec // there are not that many words
		}
		x.tools[name] = list
	}
	return x
}

// split makes comparable words of a text: small letters, without the s of a plural.
func split(text string, most int) []string {
	var out []string
	for w := range strings.FieldsFuncSeq(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(w) > 3 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
			w = w[:len(w)-1]
		}
		if out = append(out, w); len(out) == most {
			break
		}
	}
	return out
}

// common words say nothing about what somebody looks for.
var common = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range split("a an and are as at be by can do does for from how i in is it me my of on or please some that the there this to tool use want what which with you", 100) {
		m[w] = true
	}
	return m
}()

// search returns those of names that have a word of the query, the best first.
func (x *index) search(query string, names []string) []string {
	terms := split(query, maxTerms)
	slices.Sort(terms)
	terms = slices.Compact(terms)
	if rest := slices.DeleteFunc(slices.Clone(terms), func(w string) bool { return common[w] }); len(rest) > 0 {
		terms = rest
	}
	type hit struct {
		name  string
		terms int
		score float64
	}
	hits := map[string]*hit{}
	for _, term := range terms {
		fits := x.fits(term)
		best := map[string]float32{}
		for _, name := range names {
			var most float32
			for _, w := range x.tools[name] {
				most = max(most, w.is*fits[w.word])
			}
			if most > 0 {
				best[name] = most
			}
		}
		// A word that most of the caller's tools have says little about any of them.
		n, have := float64(len(names)), float64(len(best))
		rare := math.Log(1 + (n-have+.5)/(have+.5))
		for name, is := range best {
			h := hits[name]
			if h == nil {
				h = &hit{name: name}
				hits[name] = h
			}
			h.terms++
			h.score += float64(is) * rare
		}
	}
	list := slices.SortedFunc(maps.Values(hits), func(a, b *hit) int {
		return cmp.Or(cmp.Compare(b.score*float64(b.terms), a.score*float64(a.terms)), cmp.Compare(a.name, b.name))
	})
	out := make([]string, len(list))
	for i, h := range list {
		out[i] = h.name
	}
	return out
}

// fits says how well each word of the index fits a term: the whole word best, its beginning less, and its middle least.
func (x *index) fits(term string) []float32 {
	out := make([]float32, len(x.words))
	n := utf8.RuneCountInString(term)
	for i, w := range x.words {
		switch {
		case w == term:
			out[i] = 1
		case n >= 3 && strings.HasPrefix(w, term):
			out[i] = .6
		case n >= 4 && strings.Contains(w, term):
			out[i] = .3
		}
	}
	return out
}

// beginning is the start of a description, as whole sentences if there is one that is short enough.
func beginning(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= longest {
		return text
	}
	at := 0
	for range longest {
		_, n := utf8.DecodeRuneInString(text[at:])
		at += n
	}
	cut := text[:at]
	if i := strings.LastIndex(cut, ". "); i > longest/3 {
		return cut[:i+1]
	}
	if i := strings.LastIndexByte(cut, ' '); i > 0 {
		cut = cut[:i]
	}
	return cut + " ..."
}

// groups are the first parts of the names, those with the most tools first, for whoever has found nothing.
func groups(names []string) []string {
	n := map[string]int{}
	for _, name := range names {
		parts := strings.SplitN(name, "_", 3)
		if parts[0] == string(catalog.API) && len(parts) == 3 {
			parts = []string{parts[0] + "_" + parts[1]}
		}
		n[parts[0]]++
	}
	list := slices.SortedFunc(maps.Keys(n), func(a, b string) int { return cmp.Or(cmp.Compare(n[b], n[a]), cmp.Compare(a, b)) })
	list = list[:min(len(list), 20)]
	for i, g := range list {
		list[i] = g + " (" + strconv.Itoa(n[g]) + ")"
	}
	return list
}
