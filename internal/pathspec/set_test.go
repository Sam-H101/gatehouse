package pathspec

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/core"
)

func TestSetCovers(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{"*.pem", "web.pem", true},
		{"*.pem", "keys/deep/web.pem", true},
		{"*.pem", "keys/WEB.PEM", true},
		{"*.pem", "keys/web.\uff50\uff45\uff4d", true},
		{"*.pem", "web.pem/inside.txt", true},
		{"*.pem", "web.pem.txt", false},
		{"**/*.pem", "web.pem", true},
		{"**/*.pem", "a/b/web.pem", true},
		{".env", "app/.ENV", true},
		{".env", "app/.env.example", false},
		{"secrets/*", "secrets/a", true},
		{"secrets/*", "secrets/a/b/c", true},
		{"secrets/*", "secrets", false},
		{"secrets/*", "x/secrets/a", false},
		{"secrets/**", "secrets", true},
		{"secrets/**", "Secrets/a", true},
		{"secrets", "x/secrets/a", true},
		{"secrets", "secrets-old", false},
		{"a/**/key", "a/key", true},
		{"a/**/key", "a/b/c/key/d", true},
		{"a/b", "a", false},
		{"**", "a", true},
		{"stra\u00dfe", "STRASSE/x", true},
		{"cafe\u0301", "caf\u00e9", true},
		// A character that folds to a slash must neither make two names of one, nor push the names after it out of the pattern.
		{"*/secret", "a\uff0fb/secret", true},
		{"a/b", "a\uff0fb", false},
		{"c/o", "\u2105", false},
		{"\u2105", "\u2105/x", true},
		{"\uff0a", "anything", false},
		{"\uff0a", "x/\uff0a", true},
	} {
		s, err := CompileSet("deny", []string{"never/there", c.pattern})
		if err != nil {
			t.Fatal(err)
		}
		if p, err := Clean(c.path); err != nil || p != c.path {
			t.Fatalf("%q is no path: %v", c.path, err)
		}
		if got := s.Covers(c.path); got != c.want {
			t.Errorf("%q covers %q: %v", c.pattern, c.path, got)
		}
	}
	var none *Set
	if none.Covers("a") || !none.Empty() || (&Set{}).Covers("a") || none.Patterns() != nil {
		t.Error("no patterns cover something")
	}
	all, err := CompileSet("deny", []string{"**"})
	if err != nil || all.Covers("") || all.Empty() || !slices.Equal(all.Patterns(), []string{"**"}) {
		t.Errorf("the top is covered, or the patterns are lost: %v", err)
	}
}

// A pattern that can protect nothing is an error for the person who writes it, and never silence.
func TestSetRefuses(t *testing.T) {
	for bad, says := range map[string]string{
		"": "empty", "/etc": "empty part", "secrets/": "empty part", "a//b": "empty part", "../x": "..", "a/***": "alone", "a/**b": "alone",
		"*.p?m": "'?'", "*.{pem,key}": "'{'", "[a-z]": "'['", "!keep": "exclamation", `a\b`: "backslash", "c:/x": "colon",
		"a\u200b": "invisible", "a\nb": "control", " a": "space", "a ": "space", "a.": "dot", "*.": "dot", "a\xff": "UTF-8",
		strings.Repeat("a", MaxPartBytes) + "*b": "longer",
	} {
		_, err := CompileSet("deny", []string{"fine", bad})
		if e := core.Public(err); err == nil || e.Kind != core.Invalid || e.Field != "deny/1" || !strings.Contains(e.Message, says) {
			t.Errorf("%.30q: %v, want something about %q", bad, err, says)
		}
	}
	if _, err := CompileSet("deny", make([]string, MaxSet+1)); core.Public(err).Field != "deny" {
		t.Errorf("too many: %v", err)
	}
}

// covers is the plain definition: the pattern or one with ** before it fits the path or a directory above it, each name folded.
func covers(pattern, path string) bool {
	pat, names := strings.Split(pattern, "/"), strings.Split(path, "/")
	for i := range names {
		names[i] = Fold(names[i])
	}
	for i, s := range pat {
		lits := strings.Split(s, "*")
		for j := range lits {
			lits[j] = Fold(lits[j])
		}
		pat[i] = strings.Join(lits, "*")
	}
	if len(pat) == 1 {
		pat = []string{"**", pat[0]}
	}
	for n := 1; n <= len(names); n++ {
		if refMatch(pat, names[:n]) {
			return true
		}
	}
	return false
}

func FuzzSet(f *testing.F) {
	f.Add("a/**/B*", "a/x/bz/q")
	f.Add("*b", "a\uff0fb/c")
	f.Add("\uff0a", "\u2105/a")
	f.Fuzz(func(t *testing.T, pattern, path string) {
		check(t, pattern, path)
		check(t, foldTo(pattern, "aB/*\uff0f\u2105\u212a"), foldTo(path, "Ab/\uff0f\uff0a\u2105\u212aK"))
	})
}

func check(t *testing.T, pattern, path string) {
	t.Helper()
	s, err := CompileSet("deny", []string{pattern})
	if p, bad := Clean(path); err != nil || bad != nil || p == "" || len(pattern)+len(path) > 80 {
		return
	}
	got := s.Covers(path)
	if want := covers(pattern, path); got != want {
		t.Fatalf("%q covers %q: %v, want %v", pattern, path, got, want)
	}
	if got && !s.Covers(path+"/x") {
		t.Fatalf("%q covers %q, but not what lies below it", pattern, path)
	}
	if up := strings.ToUpper(path); isASCII(path) && s.Covers(up) != got {
		t.Fatalf("%q covers %q: %v, but not so %q", pattern, path, got, up)
	}
}

func isASCII(s string) bool { return !strings.ContainsFunc(s, func(r rune) bool { return r > 127 }) }

// foldTo maps a text to a small alphabet, so that matches are frequent.
func foldTo(s, alphabet string) string {
	letters := []rune(alphabet)
	var out []rune
	for i := range len(s) {
		if i == 16 {
			break
		}
		out = append(out, letters[int(s[i])%len(letters)])
	}
	return string(out)
}

func BenchmarkSet(b *testing.B) {
	var pats []string
	for i := range MaxSet {
		pats = append(pats, fmt.Sprintf("**/dir%d/**/*.key%d", i, i))
	}
	s, err := CompileSet("deny", pats)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		s.Covers("a/b/c/d/e/file.txt")
	}
}
