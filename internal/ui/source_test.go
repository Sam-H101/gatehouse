package ui

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/codestore"
)

// flat is what a reader sees of a line: signs in angle brackets, and what has changed in square ones.
func flat(list []piece) string {
	var b strings.Builder
	for _, p := range list {
		s := p.Text
		if p.Sign != "" {
			s = "<" + p.Sign + ">"
		}
		if p.New {
			s = "[" + s + "]"
		}
		b.WriteString(s)
	}
	return b.String()
}

// What a reviewer cannot see could be another program than the one that they approve.
func TestHiddenCharactersShowThemselves(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"\tplain = \"text\" # ok":    "\tplain = \"text\" # ok",
		"Grüße an Zoë, 日本語, שלום":    "Grüße an Zoë, 日本語, שלום",
		"привет мир":                 "привет мир",
		"access\u202e = \u2066x":     "access<U+202E> = <U+2066>x",
		"a\u200bb\ufeffc\u00add":     "a<U+200B>b<U+FEFF>c<U+00AD>d",
		"a\u00a0b\u3000c":            "a<U+00A0>b<U+3000>c",
		"\U000e0041\U000e0042":       "<U+E0041><U+E0042>",
		"x\ufe0f\u115f\u3164\u2800":  "x<U+FE0F><U+115F><U+3164><U+2800>",
		"a\rb\x00\x1b[31m":           "a<U+000D>b<U+0000><U+001B>[31m",
		"a\xffb\xc3":                 `a<\xFF>b<\xC3>`,
		"аdmin":                      "а<U+0430>dmin",
		"fіles.read":                 "fі<U+0456>les.read",
		"x = ｄelete(1)":              "x = ｄ<U+FF44>elete(1)",
		"z\u0301\u0302\u0303\u0304!": "z\u0301\u0302\u0303<U+0304>!",
	} {
		if got := flat(marks(in)); got != want {
			t.Errorf("%q: %q instead of %q", in, got, want)
		}
	}
	for name, page := range map[string]string{
		"source":      html(t, Source("Program", "a\u202eb", 1, nil)),
		"differences": html(t, Differences("Program", Replaced("x a\u202eb", "x a\u202ec"), true)),
		"description": html(t, Marked("a\u202eb")),
	} {
		if !strings.Contains(page, ">U+202E</span>") || strings.Count(page, "\u202e") > strings.Count(page, "data-copy=") {
			t.Errorf("%s: %q", name, page)
		}
	}
}

func FuzzMarks(f *testing.F) {
	for _, s := range []string{"a\u202eb", "fіles", "z\u0301\u0302\u0303\u0304", "a\xff", "\t x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		if strings.Join(words(line), "") != line {
			t.Errorf("words of %q", line)
		}
		var back strings.Builder // without what stands behind a letter, a line can be put together again: nothing is lost
		for _, p := range marks(line) {
			for _, r := range p.Text {
				if r != '\t' && !seen(r) {
					t.Fatalf("%q shows %U as it is", line, r)
				}
			}
			switch {
			case p.Sign == "":
				back.WriteString(p.Text)
			case strings.HasPrefix(p.Sign, `\x`):
				n, err := strconv.ParseUint(p.Sign[2:], 16, 8)
				if err != nil {
					t.Fatal(err)
				}
				back.WriteByte(byte(n))
			case p.About != "This letter is not a Latin one":
				n, err := strconv.ParseInt(p.Sign[2:], 16, 32)
				if err != nil {
					t.Fatal(err)
				}
				back.WriteRune(rune(n))
			}
		}
		if back.String() != line {
			t.Errorf("%q became %q", line, back.String())
		}
	})
}

func TestOddities(t *testing.T) {
	text := "def main(input):\n    x = 1\n    y = 2" + strings.Repeat(" ", 60) + "; delete()\n\u200b\nаdmin = 1\n" + strings.Repeat(" ", 120) + "return 1\n"
	want := []Oddity{
		{What: "Characters that cannot be seen, or that change the direction of the text", Lines: []int{4}},
		{What: "Letters of another alphabet that can look like Latin ones", Lines: []int{5}},
		{What: "Code far to the right, behind many spaces", Lines: []int{3, 6}},
	}
	if got := Oddities(text); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if got := Oddities("def main(input):\n\treturn 1   \n" + strings.Repeat(" ", 200) + "\n"); len(got) > 0 {
		t.Errorf("an ordinary program: %+v", got)
	}
	many := Oddities(strings.Repeat("\u200b\n", 50))
	if len(many) != 1 || len(many[0].Lines) != 20 || many[0].More != 30 {
		t.Errorf("%+v", many)
	}
	has(t, html(t, OddityList(many, func(n int) string { return "#L" + strconv.Itoa(n) })), `href="#L20"`, "and 30 more")
	if got := html(t, OddityList(nil, nil)); got != "" {
		t.Errorf("nothing to say: %q", got)
	}
}

func TestPiecesOfALongText(t *testing.T) {
	var b strings.Builder
	for i := range 2*LinesAtOnce + 1 {
		fmt.Fprintf(&b, "line %d\n", i+1)
	}
	text := b.String()
	for _, c := range []struct{ part, at, from int }{{-1, 1, 1}, {0, 1, 1}, {1, 1, 1}, {2, 2, LinesAtOnce + 1}, {3, 3, 2*LinesAtOnce + 1}, {99, 3, 2*LinesAtOnce + 1}} {
		p := PieceOf(text, c.part)
		if p.Part != c.at || p.Parts != 3 || p.From != c.from || p.Lines != 2*LinesAtOnce+1 || !strings.HasPrefix(p.Text, fmt.Sprintf("line %d", c.from)) {
			t.Errorf("part %d: %d of %d from %d", c.part, p.Part, p.Parts, p.From)
		}
		if PartOf(p.From) != p.Part || p.From > 1 && PartOf(p.From-1) != p.Part-1 {
			t.Errorf("line %d is somewhere else", p.From)
		}
	}
	if p := PieceOf("", 5); p.Part != 1 || p.Parts != 1 || p.Text != "" {
		t.Errorf("%+v", p)
	}
	if PartOf(-3) != 1 {
		t.Error("a line before the first")
	}
	has(t, html(t, Parts(2, 3, "code", func(n int) string { return "?part=" + strconv.Itoa(n) })), "part 2 of 3", `href="?part=1"`, `href="?part=3"`)
}

// The parts of a comparison are the whole of it, and the numbers of the lines go on from one to the next.
func TestPartsOfChanges(t *testing.T) {
	var hunks []codestore.Hunk
	from, to := 1, 1
	for range 5 {
		h := codestore.Hunk{FromLine: from, ToLine: to}
		for i := range 900 {
			op := []codestore.LineOp{codestore.LineSame, codestore.LineGone, codestore.LineNew, codestore.LineNew}[i%4]
			h.Lines = append(h.Lines, codestore.DiffLine{Op: op, Text: strconv.Itoa(i)})
			if op != codestore.LineNew {
				from++
			}
			if op != codestore.LineGone {
				to++
			}
		}
		hunks = append(hunks, h)
		from, to = from+10, to+10
	}
	number := func(hs []codestore.Hunk) (out []string) {
		for _, h := range hs {
			a, b := h.FromLine, h.ToLine
			for _, l := range h.Lines {
				out = append(out, fmt.Sprint(l.Op, a, b, l.Text))
				if l.Op != codestore.LineNew {
					a++
				}
				if l.Op != codestore.LineGone {
					b++
				}
			}
		}
		return out
	}
	var all []string
	for part := 1; part <= 3; part++ {
		piece, at, parts := HunksOf(hunks, part)
		if at != part || parts != 3 {
			t.Errorf("part %d: %d of %d", part, at, parts)
		}
		all = append(all, number(piece)...)
	}
	if !slices.Equal(all, number(hunks)) {
		t.Error("lines are lost, or have other numbers")
	}
	if _, at, parts := HunksOf(nil, 4); at != 1 || parts != 1 {
		t.Errorf("%d of %d", at, parts)
	}
}

func TestDifferentParts(t *testing.T) {
	for _, c := range [][4]string{
		{"return a + b", "return a - b", "return a [+] b", "return a [-] b"},
		{"return a", "return a, b", "return a", "return a[,][ ][b]"},
		{"x = files.read(p)", "x = files.delete(p)", "x = files.[read](p)", "x = files.[delete](p)"},
		{"x = admin", "x = аdmin", "x = [admin]", "x = [а][<U+0430>][dmin]"}, // the same to the eye
		{"x = 1", "x = 1\u200b", "x = 1", "x = 1[<U+200B>]"},
		{"abc", "xyz", "abc", "xyz"},
	} {
		was, now := different(c[0], c[1])
		if got := flat(was); !same(got, c[2]) {
			t.Errorf("%q: %q instead of %q", c[0], got, c[2])
		}
		if got := flat(now); !same(got, c[3]) {
			t.Errorf("%q: %q instead of %q", c[1], got, c[3])
		}
	}
}

// same compares without the borders between two changed pieces that touch.
func same(a, b string) bool {
	return strings.ReplaceAll(a, "][", "") == strings.ReplaceAll(b, "][", "")
}

func FuzzDifferent(f *testing.F) {
	f.Add("return a + b", "return a - b")
	f.Add("x = admin", "x = аdmin")
	f.Add("a\xff", "a\u200b")
	f.Fuzz(func(t *testing.T, a, b string) {
		if strings.ContainsAny(a+b, "\n") {
			return
		}
		was, now := different(a, b)
		plain := func(list []piece) string {
			out := slices.Clone(list)
			for i := range out {
				out[i].New = false
			}
			return flat(out)
		}
		if plain(was) != flat(marks(a)) || plain(now) != flat(marks(b)) {
			t.Fatalf("%q, %q: %q, %q", a, b, flat(was), flat(now))
		}
		old := func(list []piece) (s string, marked bool) {
			for _, p := range list {
				if p.New {
					marked = true
				} else {
					s += p.Text + p.Sign
				}
			}
			return s, marked
		}
		x, m := old(was)
		y, n := old(now)
		if a != b && (m || n) && x != y {
			t.Errorf("%q, %q: what is not marked is not the same: %q, %q", a, b, x, y)
		}
	})
}

func TestDifferencesInTwoColumns(t *testing.T) {
	hunks := []codestore.Hunk{{FromLine: 5, ToLine: 5, Lines: []codestore.DiffLine{
		{Op: codestore.LineSame, Text: "def main(input):"}, {Op: codestore.LineGone, Text: "  return 1"}, {Op: codestore.LineNew, Text: "  x = 2"}, {Op: codestore.LineNew, Text: "  return x"},
	}}, {FromLine: 20, ToLine: 21, Lines: []codestore.DiffLine{{Op: codestore.LineSame, Text: "last"}}}}
	list := swaps(hunks, true)
	if len(list) != 3 || list[0].Gone != 4 || !list[0].Same || list[1].Gone != 0 || len(list[1].Was) != 1 || len(list[1].Now) != 2 || list[2].Gone != 13 {
		t.Fatalf("%+v", list)
	}
	if list[1].Was[0].Number != "6 −" || list[1].Now[1].Number != "7 +" || list[2].Was[0].Number != "20  " || list[2].Now[0].Number != "21  " {
		t.Errorf("%+v", list)
	}
	page := html(t, Differences("Changes of the code", hunks, true))
	has(t, page, "4 lines are the same", "13 lines are the same", "Before:", "Now:", `aria-label="Changes of the code"`)
	if strings.Contains(page, "one-column") {
		t.Error("there is an older text")
	}
	has(t, html(t, Differences("Code", Replaced("", "a\nb\n"), true)), "one-column")
	if Replaced("", "") != nil {
		t.Error("nothing is different")
	}
}

func TestSourceHasItsFaults(t *testing.T) {
	page := html(t, Source("Program", "a\n<b>\nc", 11, []LineFault{{Line: 12, Text: "<i>bad</i>"}, {Line: 13, Text: "hm", Warning: true}, {Line: 99, Text: "nowhere"}}))
	has(t, page, `id="L11"`, `data-n="13"`, "&lt;b&gt;", "&lt;i&gt;bad&lt;/i&gt;", "hm")
	if strings.Contains(page, "nowhere") || strings.Index(page, "&lt;i&gt;bad") < strings.Index(page, `id="L12"`) || strings.Index(page, "&lt;i&gt;bad") > strings.Index(page, `id="L13"`) {
		t.Error("the fault is not behind its line")
	}
}

func TestSeen(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if utf8.ValidRune(r) && seen(r) && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Bidi_Control, r) || unicode.Is(unicode.Zs, r) && r != ' ') {
			t.Errorf("%U cannot be seen", r)
		}
	}
}
