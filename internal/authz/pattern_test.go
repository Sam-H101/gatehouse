package authz

import (
	"strings"
	"testing"
	"time"
)

// refMatch is the obvious recursive definition of a pattern. The real matcher must agree with it.
func refMatch(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		return refMatch(pat[1:], name) || len(name) > 0 && refMatch(pat, name[1:])
	}
	return len(name) > 0 && refSegment(pat[0], name[0]) && refMatch(pat[1:], name[1:])
}

func refSegment(p, v string) bool {
	if p == "" {
		return v == ""
	}
	if p[0] == '*' {
		return refSegment(p[1:], v) || v != "" && refSegment(p, v[1:])
	}
	return v != "" && p[0] == v[0] && refSegment(p[1:], v[1:])
}

func reference(pat, name string) bool {
	return refMatch(strings.Split(pat, "/"), strings.Split(name, "/"))
}

func TestPatternMatches(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"tool/repo_read", "tool/repo_read", true},
		{"tool/repo_read", "tool/repo_read2", false},
		{"tool/repo_read", "Tool/repo_read", false},
		{"tool/repo_*", "tool/repo_read", true},
		{"tool/repo_*", "tool/repo_", true},
		{"tool/repo_*", "tool/repo_a/b", false},
		{"tool/*", "tool", false},
		{"tool/*", "tool/a/b", false},
		{"tool/**", "tool", true},
		{"tool/**", "tool/a/b/c", true},
		{"tool/**", "tools/a", false},
		{"**", "a/b", true},
		{"**/x", "x", true},
		{"**/x", "a/b/x", true},
		{"**/x", "a/x/b", false},
		{"a/**/z", "a/z", true},
		{"a/**/z", "a/b/c/z", true},
		{"a/**/b/**/c", "a/b/b/x/c", true},
		{"a/**/b/**/c", "a/x/c", false},
		{"*a*b*", "xxaxxbxx", true},
		{"*a*b*", "ba", false},
		{"ab*ba", "aba", false},
		{"drafts/**", "drafts-secret/x", false},
		{"**", "", false},
		{"**", "a//b", false},
		{"**", "a/../b", false},
		{"**", "/etc/passwd", false},
		{"**", "a\nb", false},
		{"**", "a\u0085b", false},
		{"**", "a\xffb", false},
		{"**", "caf\u00e9/\u65e5\u672c", true},
		{"secrets/**", "secrets/../secrets/x", false},
	} {
		p, err := CompilePattern(c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Match(c.name); got != c.want {
			t.Errorf("%q covers %q: %v", c.pattern, c.name, got)
		}
	}
}

func TestInvalidPatternsAndNames(t *testing.T) {
	for bad, says := range map[string]string{
		"": "empty", "/": "empty part", "a//b": "empty part", "/a": "empty part", "a/": "empty part",
		"a/**b": "alone", "a/***": "alone", "a/../b": "..", "./a": `"."`, "a/**/**": "repeats",
		"**/a/**/a/**/a/**/a/**": "more than 4", "a\x00": "control", "a\u0085": "control", "*a*b*c*d*e": "more than 4 *", "a\xff": "UTF-8",
		strings.Repeat("a", 1025): "longer", strings.Repeat("a/", 32) + "a": "more than 32",
	} {
		if _, err := CompilePattern(bad); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("pattern %.40q: %v, want something about %q", bad, err, says)
		}
	}
	for _, bad := range []string{
		"", "a//b", "a/../b", "a/*", "a/.", "a\nb", "a\x7f", "a\u0085", "/a", "a/", "\xff",
		strings.Repeat("a", 1025), strings.Repeat("a/", 32) + "a",
	} {
		if ValidName(bad) {
			t.Errorf("name %.40q is accepted", bad)
		}
	}
	for _, good := range []string{"a", "...", "a b", "\u00a0", "\u00c5", strings.Repeat("a", 1024), strings.Repeat("a/", 31) + "a"} {
		if !ValidName(good) {
			t.Errorf("name %.40q is refused", good)
		}
	}
}

// The slowest patterns that are allowed must stay harmless.
func TestWorstPatternIsFast(t *testing.T) {
	name := strings.TrimSuffix(strings.Repeat(strings.Repeat("a", 31)+"/", 32), "/")
	for _, s := range []string{
		"**/a/**/a/**/a/**/b", "**/" + strings.Repeat("*a*a*a*/", 15) + "*b", "**/*" + strings.Repeat("a", 14) + "b*" + strings.Repeat("a", 14) + "b*",
	} {
		p, err := CompilePattern(s)
		if err != nil {
			t.Fatal(err)
		}
		const rounds = 2000
		start := time.Now()
		for range rounds {
			p.Match(name)
		}
		if each := time.Since(start) / rounds; each > 2*time.Millisecond { // microseconds in truth; far away because of -race
			t.Errorf("%.40q took %v", s, each)
		}
	}
}

func FuzzPattern(f *testing.F) {
	f.Add("a/**/b*c/**", "a/x/bzc/q")
	f.Add("**/a/**/a", "a/a/a")
	f.Add("*aa*a", "aaaa")
	f.Fuzz(func(t *testing.T, pat, name string) {
		// As it comes: nothing may panic, and what is refused must match nothing.
		if p, err := CompilePattern(pat); err == nil {
			if got := p.Match(name); got && !ValidName(name) || ValidName(name) && len(pat)+len(name) < 40 && got != reference(pat, name) {
				t.Fatalf("%q covers %q: %v", pat, name, got)
			}
		}
		// Folded into a tiny alphabet, so that matches are frequent.
		pat, name = fold(pat, "ab/**"), fold(name, "ab/ab")
		p, err := CompilePattern(pat)
		if err != nil || !ValidName(name) {
			return
		}
		if got, want := p.Match(name), reference(pat, name); got != want {
			t.Fatalf("%q covers %q: %v, want %v", pat, name, got, want)
		}
	})
}

func fold(s, alphabet string) string {
	b := []byte(s[:min(len(s), 24)])
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// Whoever reads a message about a pattern finds it there as they entered it.
func TestPatternIsQuotedAsEntered(t *testing.T) {
	for entered, want := range map[string]string{
		`tool\files/`:                     `the pattern "tool\files/" has an empty part`,
		`/"Übersicht"`:                    `the pattern "/"Übersicht"" has an empty part`,
		"a\u202e/":                        `the pattern "a\u202e/" has an empty part`,
		"a\x00":                           `the pattern "a\x00" contains a control character`,
		"a\xff":                           `the pattern "a\xff" is not valid UTF-8`,
		strings.Repeat("ü", maxNameBytes): `the pattern "` + strings.Repeat("ü", 16) + `..." is longer than`,
	} {
		if _, err := CompilePattern(entered); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", entered, err)
		}
	}
}
