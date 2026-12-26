package codestore

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSplit(t *testing.T) {
	for text, want := range map[string]string{
		"parseHTTPRequest":                    "parse http request",
		"parse_http_request":                  "parse http request",
		"__init__":                            "init",
		"HTTP2Server":                         "http 2 server",
		"sha256sum":                           "sha 256 sum",
		"x":                                   "x",
		"UTF8":                                "utf 8",
		"getURL":                              "get url",
		"ÄrgerGroß":                           "ärger groß",
		"e\u0301te\u0301Haut":                 "e\u0301te\u0301 haut",
		"日本語":                                 "日本語",
		"MAX_VALUE":                           "max value",
		"a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r": "a b c d e f g h i j k l m n o pqr",
	} {
		if got := strings.Join(split(text), " "); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	var got []string
	identifiers("foo.bar(baz_1, 'x y') # _z", func(parts []string) bool {
		got = append(got, strings.Join(parts, "+"))
		return true
	})
	if want := []string{"foo", "bar", "baz+1", "x", "y", "z"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestAsk(t *testing.T) {
	for text, want := range map[string]asked{
		"parse http": {text: "'parse' & 'http':*", piece: "parse http", name: "parse_http"},
		"parseHTTP":  {text: "'parsehttp':*", piece: "parseHTTP", name: "parsehttp"},
		"a_b c":      {text: "'ab':* & 'c':*", piece: "a_b c", name: "a_b_c"},
		"http.get(":  {text: "'http' & 'get':*", piece: "http.get(", exact: true},
		"ops/greet":  {text: "'ops' & 'greet':*", piece: "ops/greet", exact: true, name: "ops/greet"},
		"  x ":       {text: "'x':*", name: "x"},
		"a' | 'b":    {text: "'a' & 'b':*", piece: "a' | 'b", exact: true},
		"->":         {},
		":*!&|\\'":   {piece: ":*!&|\\'", exact: true},
		"a/b/c":      {text: "'a' & 'b' & 'c':*", piece: "a/b/c", exact: true},
	} {
		got := ask(text)
		got.words = nil
		if got.text != want.text || got.piece != want.piece || got.exact != want.exact || got.name != want.name {
			t.Errorf("%q: %+v, want %+v", text, got, want)
		}
	}
	if got := ask(strings.Repeat("a b ", 50)); len(got.words) != maxAsked {
		t.Errorf("%d words of the question count", len(got.words))
	}
	if got := like(`50%_\`); got != `%50\%\_\\%` {
		t.Errorf("the pattern is %s", got)
	}
}

func TestVectorIsBounded(t *testing.T) {
	var b strings.Builder
	for b.Len() < MaxSource-20 {
		b.WriteString("w")
		b.WriteString(strings.Map(func(r rune) rune { return 'a' + r - '0' }, itoa(b.Len())))
		b.WriteByte(' ')
	}
	v, cut := (&Searchable{Item: "x", Code: b.String()}).Vector()
	if !cut && len(v) > maxIndex*2 {
		t.Errorf("%d bytes and not cut", len(v))
	}
	// The same words again and again make a short entry.
	v, cut = (&Searchable{Item: "x", Code: strings.Repeat("again and again\n", 16000)}).Vector()
	if cut || len(v) > 400 {
		t.Errorf("%d bytes, cut %t", len(v), cut)
	}
	// Every sign alone is a word of its own here, and each costs more in the entry than in the code.
	b.Reset()
	for r := rune(0x4e00); r < 0x9fff; r++ {
		b.WriteRune(r)
		b.WriteByte(' ')
	}
	for r := rune(0xac00); r < 0xd7a3; r++ {
		b.WriteRune(r)
		b.WriteByte(' ')
	}
	if v, cut = (&Searchable{Item: "x", Code: b.String()}).Vector(); !cut || len(v) > 2*maxIndex {
		t.Errorf("%d bytes, cut %t", len(v), cut)
	}
}

func itoa(n int) string {
	out := ""
	for ; n > 0; n /= 10 {
		out = string(rune('0'+n%10)) + out
	}
	return out
}

func TestLines(t *testing.T) {
	code := "def main(input):\n    data = files.read(path=\"a\")\n    return parseHTTPRequest(data)\n\n# parse the request\nrequest = 1\r\n"
	for text, want := range map[string][]Line{
		"files.read":    {{2, `    data = files.read(path="a")`}},
		"parse request": {{3, "    return parseHTTPRequest(data)"}, {5, "# parse the request"}, {6, "request = 1"}},
		"httprequest":   {{3, "    return parseHTTPRequest(data)"}},
		"nothing":       {},
	} {
		a := ask(text)
		if got := a.lines(code); !slices.Equal(got, want) {
			t.Errorf("%q: %+v", text, got)
		}
	}
	a := ask("needle")
	long := strings.Repeat("ä", 5000) + "needle" + strings.Repeat("ö", 5000)
	got := a.lines(strings.Repeat("needle\n", 20) + long)
	if len(got) != maxLines || got[maxLines-1].Number != maxLines {
		t.Errorf("%d lines: %+v", len(got), got)
	}
	if got = a.lines(long); len(got) != 1 || !strings.Contains(got[0].Text, "needle") || utf8.RuneCountInString(got[0].Text) != maxLine {
		t.Errorf("the long line: %+v", got)
	}
}

// Whatever somebody types becomes words between quotes, and whatever stands in a file becomes an entry that PostgreSQL can read.
func FuzzWords(f *testing.F) {
	for _, s := range []string{"parseHTTPRequest", "a'b\\c", "__x__", "İstanbul", "\u0301", "ǅ1ǅ", "a\x00b", "\xff\xfe", "ﬁ٣x", "']:*"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 2000 {
			return
		}
		a := ask(s)
		if len(a.words) > maxAsked {
			t.Fatalf("%d words", len(a.words))
		}
		check := func(word string) {
			if word == "" || strings.ContainsFunc(word, func(r rune) bool { return !inWord(r) && r != utf8.RuneError }) || utf8.RuneCountInString(word) > maxWord {
				t.Fatalf("%q is the word %q", s, word)
			}
		}
		for _, w := range a.words {
			check(w.word)
		}
		v, _ := (&Searchable{Item: "x", Code: s}).Vector()
		for entry := range strings.FieldsSeq(v) {
			word, places, ok := strings.Cut(strings.TrimPrefix(entry, "'"), "':")
			if check(word); !ok || strings.Trim(places, "0123456789AB,") != "" {
				t.Fatalf("%q makes the entry %q", s, entry)
			}
		}
		if len(a.words) > 0 && len(a.words) < maxAsked { // what is asked is found in the same text
			if n, _ := a.count(s); n != len(a.words) {
				t.Fatalf("%q: %d of %d words are in it", s, n, len(a.words))
			}
		}
		a.lines(s)
	})
}
