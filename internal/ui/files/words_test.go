package files_test

import (
	"fmt"
	"strings"
	"testing"

	"example.com/gatehouse/internal/ui/files"
)

func TestSizes(t *testing.T) {
	for n, want := range map[int64][2]string{
		0: {"0 bytes", "0 bytes"}, 1: {"1 byte", "1 bytes"}, 1023: {"1\u202f023 bytes", "1023 bytes"}, 1024: {"1 KiB", "1 KiB"}, 1536: {"1.5 KiB", "1536 bytes"},
		10 << 20: {"10 MiB", "10 MiB"}, 5<<30 + 1: {"5 GiB", "5368709121 bytes"}, 1 << 40: {"1 TiB", "1 TiB"},
	} {
		if got := files.Size(n); strings.ReplaceAll(got, "\u00a0", "\u202f") != want[0] {
			t.Errorf("size(%d) is %q", n, got)
		}
		if got := files.ExactSize(n); got != want[1] {
			t.Errorf("exactSize(%d) is %q", n, got)
		}
	}
	for s, want := range map[string]int64{
		"500 MiB": 500 << 20, "2 GiB": 2 << 30, "2GB": 2 << 30, "2 g": 2 << 30, " 1.5 gib ": 3 << 29, "1,5 GB": 3 << 29, "10m": 10 << 20, "12 bytes": 12, "1 byte": 1, "0 KiB": 0,
		"4194304 TiB": 1 << 62, "1125899906842625 bytes": 1<<50 + 1, "4611686018427387904 bytes": 1 << 62,
		"4611686018427387905 bytes": -1, "4194304.5 TiB": -1, "9999999999999999999 bytes": -1, "": -1, "500": -1, "GiB": -1, "-1 GiB": -1, "1.5 bytes": -1, "1 PiB": -1, "4194305 TiB": -1, "1e3 KiB": -1, "1 GiB 2": -1, "999999999999999 TiB": -1, "1.2.3 GiB": -1,
	} {
		n, err := files.ReadSize("max_bytes", s)
		if want < 0 && err == nil || want >= 0 && (err != nil || n != want) {
			t.Errorf("readSize(%q) is %d, %v", s, n, err)
		}
	}
}

func FuzzReadSize(f *testing.F) {
	for _, s := range []string{"1.5 GiB", "10MB", "7 bytes", "1,999 t", "1000,1t", "4194303.999 TiB"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := files.ReadSize("max_bytes", s)
		if err != nil {
			return
		}
		if n < 0 {
			t.Fatalf("%q is %d", s, n)
		}
		if again, err := files.ReadSize("max_bytes", files.ExactSize(n)); err != nil || again != n {
			t.Fatalf("%q is %d, and then %d, %v", s, n, again, err)
		}
	})
}

func TestBeginnings(t *testing.T) {
	for patterns, want := range map[string]string{
		"open/**":               "[open]",
		"notes/*.md":            "[]",
		"notes/*.md notes/**":   "[notes]",
		"a/b/** a/b/c/** z/**":  "[a/b a/b/c z]",
		"**/*.md":               "[]",
		"**":                    "[]",
		"teams/*/open/**":       "[]",
		"plan.md":               "[]",
		"open/** open/**":       "[open]",
		"docs docs/** docs/*/x": "[docs]",
	} {
		if got := fmt.Sprint(files.Beginnings(strings.Fields(patterns))); got != want {
			t.Errorf("%q begins at %s, want %s", patterns, got, want)
		}
	}
}

func TestLineEnds(t *testing.T) {
	for text, want := range map[string][2]bool{
		"": {false, true}, "a": {false, true}, "a\nb\n": {false, true}, "a\r\nb\r\n": {true, true}, "a\r\nb": {true, true}, "a\r\nb\n": {true, false}, "a\rb": {false, false}, "a\r\r\n": {true, false},
	} {
		if crlf, fits := files.LineEnds(text); crlf != want[0] || fits != want[1] {
			t.Errorf("%q: %v %v", text, crlf, fits)
		}
	}
}

func TestLines(t *testing.T) {
	for text, want := range map[string]string{
		"a\n\tb\r\nc": "a\n\tb\nc", "x\u202ey\x00\n": "x\\u202ey\\u0000\n", "": "", "\n\n": "\n\n", "a\rb": "a\\u000db",
	} {
		if got := files.Lines(text); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
	}
}

func TestEvery(t *testing.T) {
	for n, want := range map[int]string{1: "every minute", 15: "every 15 minutes", 60: "every hour", 120: "every 2 hours", 90: "every 90 minutes", 1440: "every day", 10080: "every 7 days"} {
		if got := files.Every(n); got != want {
			t.Errorf("%d is %q", n, got)
		}
	}
}

func TestWithoutPassword(t *testing.T) {
	for s, want := range map[string]string{
		"https://me:secret@git.example.com/a.git": "https://git.example.com/a.git", "https://me:se/c@ret@git.example.com/a.git": "https://git.example.com/a.git", "https://git.example.com/a.git": "https://git.example.com/a.git", "https://me:123@git.example.com/a.git": "https://git.example.com/a.git",
		"ssh://git@git.example.com/a.git": "ssh://git@git.example.com/a.git", "https://git.example.com:8443/a@b.git": "https://git.example.com:8443/a@b.git", "git@git.example.com:a/b.git": "git@git.example.com:a/b.git",
	} {
		if got := files.WithoutPassword(s); got != want {
			t.Errorf("%q becomes %q", s, got)
		}
	}
}
