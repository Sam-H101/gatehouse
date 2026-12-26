package pathspec

import (
	"path"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"

	"example.com/gatehouse/internal/core"
)

func TestCleanAccepts(t *testing.T) {
	for in, want := range map[string]string{
		"": "", ".": "", "a": "a", "docs/plan.md": "docs/plan.md", "a b/c": "a b/c", ".hidden/x": ".hidden/x", "...a": "...a", "a..b": "a..b",
		"caf\u00e9/\u65e5\u672c\u8a9e.txt": "caf\u00e9/\u65e5\u672c\u8a9e.txt", "[id].tsx": "[id].tsx",
		strings.Repeat("a", MaxPartBytes):      strings.Repeat("a", MaxPartBytes),
		strings.Repeat("a/", MaxParts-1) + "a": strings.Repeat("a/", MaxParts-1) + "a",
	} {
		if got, err := Clean(in); err != nil || got != want {
			t.Errorf("%.40q: %q, %v", in, got, err)
		}
	}
}

// Every second way to write a path, and every name that a person would read as another one, is refused with a word on what is wrong.
func TestCleanRefuses(t *testing.T) {
	for in, says := range map[string]string{
		"/etc/passwd": "begins with a slash", "/": "begins with a slash", "a//b": "empty part", "a/": "empty part",
		"./a": "without them", "a/./b": "without them", "..": "without them", "a/../b": "without them", "../a": "without them",
		`a\b`: "backslash", `..\a`: "backslash", "a:b": "colon", "C:/a": "colon", "a.txt:stream": "colon",
		"a.": "dot", "a /b": "space", " a": "space", "a/ b": "space", "a*": "star",
		"a\x00b": "control", "a\nb": "control", "a\x7f": "control", "a\u0085b": "control",
		"a\u200bb": "invisible", "a\u202egpj.exe": "invisible", "a\ufeff": "invisible", "a\u00adb": "invisible", "a\u2028b": "invisible",
		"a\ufe0f": "invisible", "a\u3164": "invisible", "a\u2800": "invisible", "a\u00a0b": "unusual space", "a\u3000b": "unusual space",
		"a\ue000": "invisible", "a\U000e0041": "invisible", "a\ufffd": "invisible",
		"cafe\u0301": "composed", "a\xff": "UTF-8",
		strings.Repeat("a", MaxPartBytes+1): "longer than 200", strings.Repeat("a/", MaxParts) + "a": "more than 32",
		strings.Repeat("a/", MaxBytes): "longer than 1024",
	} {
		got, err := Clean(in)
		if !core.Is(err, core.Invalid) || got != "" || !strings.Contains(err.Error(), says) {
			t.Errorf("%.40q: %q, %v, want something about %q", in, got, err, says)
		}
	}
}

// Whatever comes out has no second spelling, and the policy can compare it.
func FuzzClean(f *testing.F) {
	for _, s := range []string{"a/b", "../a", "a\u0301", "a/.", "\u2105", "a\uff0fb", "\u202ea", "a:b", " a", "a*"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := Clean(in)
		if err != nil {
			if !core.Is(err, core.Invalid) || out != "" {
				t.Fatalf("%q: %q, %v", in, out, err)
			}
			return
		}
		if out == "" {
			if in != "" && in != "." {
				t.Fatalf("%q means the top", in)
			}
			return
		}
		again, err := Clean(out)
		if out != in || again != out || err != nil {
			t.Fatalf("%q became %q and then %q, %v", in, out, again, err)
		}
		if !ValidName(out) || path.Clean("/"+out) != "/"+out || norm.NFC.String(out) != out || strings.ContainsAny(out, "\\:*\x00\n") {
			t.Fatalf("%q was accepted", in)
		}
	})
}

func TestFold(t *testing.T) {
	for _, same := range [][2]string{
		{"README.md", "readme.MD"}, {"\uff50\uff45\uff4d", "PEM"}, {"stra\u00dfe", "STRASSE"}, {"\u00c9", "\u00e9"}, {"\u212a", "k"}, {"\ufb01le", "FILE"},
	} {
		if a, b := Fold(same[0]), Fold(same[1]); a != b {
			t.Errorf("%q and %q: %q and %q", same[0], same[1], a, b)
		}
	}
	for _, name := range []string{"a\uff0fb", "\u2105", "\uff0a", "\ufe61"} {
		if got := Fold(name); strings.ContainsAny(got, "/*") {
			t.Errorf("%q became %q", name, got)
		}
	}
}
