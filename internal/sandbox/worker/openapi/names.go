package openapi

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxSlug     = 35 // tools.operations.slug, so that api_<connector>_<operation> has 64 characters at most
	maxArgument = 64 // several models take no longer names of arguments
)

// words splits a name of any style into words of small letters and digits: "getUserByID", "get-user-by-id" and "Users.get_by_id".
func words(s string) []string {
	var out []string
	var word []rune
	end := func() {
		if len(word) > 0 {
			out, word = append(out, string(word)), nil
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			word = append(word, r)
		case r >= 'A' && r <= 'Z':
			// A new word begins after a small letter, and at the last capital of "HTTPServer".
			after := i > 0 && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]))
			before := i > 0 && i+1 < len(rs) && unicode.IsUpper(rs[i-1]) && unicode.IsLower(rs[i+1])
			// "IDs" and "URLs" are one word.
			if before && rs[i+1] == 's' && (i+2 == len(rs) || !unicode.IsLower(rs[i+2])) {
				before = false
			}
			if after || before {
				end()
			}
			word = append(word, unicode.ToLower(r))
		default:
			end()
		}
	}
	end()
	for i := 0; i+1 < len(out); i++ { // "OAuth"
		if out[i] == "o" && strings.HasPrefix(out[i+1], "auth") {
			out = slices.Replace(out, i, i+2, "o"+out[i+1])
		}
	}
	return out
}

// fillers are left out of a name that is too long, before anything else is.
var fillers = []string{"a", "an", "and", "the", "for", "of", "to", "in", "on", "by", "with", "from", "using", "via", "api", "controller", "endpoint", "handler", "v1", "v2", "v3"}

// verbs say what an operation does, so they stay as long as anything does.
var verbs = []string{
	"get", "list", "find", "search", "read", "fetch", "create", "add", "post", "put", "patch", "set", "update", "replace", "delete", "remove", "cancel", "start",
	"stop", "send", "upload", "download", "enable", "disable",
}

// slugs gives each operation a name of its own.
type slugs map[string]bool

func (taken slugs) name(id, method, path string) string {
	w := words(id)
	if len(w) == 0 || len(strings.Join(w, "")) < 3 {
		w = append([]string{strings.ToLower(method)}, words(path)...)
	}
	s := shorten(w, maxSlug)
	if s[0] < 'a' || s[0] > 'z' {
		s = shorten(append([]string{strings.ToLower(method)}, w...), maxSlug)
	}
	return unique(taken, s, maxSlug)
}

// shorten makes a name of at most n bytes. The beginning says what is done and the end to what, so words go from the middle.
func shorten(w []string, n int) string {
	long := func() bool { return len(strings.Join(w, "_")) > n }
	if long() {
		if short := slices.DeleteFunc(slices.Clone(w), func(s string) bool { return slices.Contains(fillers, s) }); len(short) > 0 {
			w = short
		}
	}
	for i := len(w) - 2; i >= 0 && long(); i-- { // "customers_customer" and "brand_get_brand"
		if w[i] == w[i+1]+"s" || w[i] == w[i+1] {
			w = slices.Delete(slices.Clone(w), i, i+1)
		}
	}
	for len(w) > 3 && long() {
		i := 1 + slices.IndexFunc(w[1:len(w)-2], func(s string) bool { return !slices.Contains(verbs, s) })
		w = slices.Delete(slices.Clone(w), max(i, 1), max(i, 1)+1)
	}
	s := strings.Join(w, "_")
	return strings.TrimRight(s[:min(len(s), n)], "_")
}

// unique adds a number to a name that is taken.
func unique(taken map[string]bool, s string, n int) string {
	name := s
	for i := 2; taken[name]; i++ {
		end := "_" + strconv.Itoa(i)
		name = strings.TrimRight(s[:min(len(s), n-len(end))], "_") + end
	}
	taken[name] = true
	return name
}

// argument makes the name of an argument: letters, digits and underscores, which every model and every generator of code can write.
// Capitals inside of a name stay, because the texts of the document use them too.
func argument(name, where string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
	}
	s := strings.TrimRight(b.String(), "_")
	if where == "header" {
		s = strings.ToLower(s)
	}
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		s = strings.TrimRight(where+"_"+s, "_")
	}
	return strings.TrimRight(s[:min(len(s), maxArgument)], "_")
}
