package gitrun

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
)

const (
	id1 = "1111111111111111111111111111111111111111"
	id2 = "2222222222222222222222222222222222222222"
)

func reader(s string) *bufio.Reader { return bufio.NewReaderSize(strings.NewReader(s), 64<<10) }

func TestVersion(t *testing.T) {
	for s, want := range map[string][3]int{
		"git version 2.56.1": {2, 56, 1}, "git version 2.56": {2, 56, 0}, "git version 3.0.0-rc1": {3, 0, 0}, "git version 2.98.0.vendor.1": {2, 98, 0}, "git version 2.50.1 (Vendor Git-155)": {2, 50, 1},
		"": {}, "git": {}, "git version x.56.1": {}, "git version 2.x.9": {2, 0, 0}, "git version 99999999999999999999.1": {},
	} {
		if got := parseVersion(s); got != want {
			t.Errorf("%q is %v, want %v", s, got, want)
		}
	}
	if slices.Compare([]int{2, 56, 0}, oldest[:]) >= 0 || slices.Compare([]int{2, 100, 0}, oldest[:]) <= 0 {
		t.Error("versions do not compare as numbers")
	}
}

func grepped(out string) (all []Match, err error) {
	err = parseGrep(reader(out), id1, func(m Match) error { all = append(all, m); return nil })
	return all, err
}

func TestParseGrep(t *testing.T) {
	long := strings.Repeat("x", 3*maxText)
	for name, c := range map[string]struct {
		out  string
		want []Match
	}{
		"nothing":                        {"", nil},
		"a match":                        {id1 + ":a.go\x003\x005\x00abc needle\n", []Match{{Path: "a.go", Line: 3, Text: "abc needle"}}},
		"with lines around it":           {id1 + ":a.go\x002\x00before\n" + id1 + ":a.go\x003\x001\x00needle\n--\n" + id1 + ":b.go\x009\x001\x00needle\r\n", []Match{{Path: "a.go", Line: 2, Text: "before", Context: true}, {Path: "a.go", Line: 3, Text: "needle"}, {Path: "b.go", Line: 9, Text: "needle"}}},
		"a line feed in a path":          {id1 + ":x\n" + id1 + ":y\x001\x001\x00needle\n", []Match{{Path: "x\n" + id1 + ":y", Line: 1, Text: "needle"}}},
		"a colon and a dash in a path":   {id1 + ":a:1-b\x001\x001\x00t\n", []Match{{Path: "a:1-b", Line: 1, Text: "t"}}},
		"bytes that are no text":         {id1 + ":a\x001\x001\x00\xff\xfe\n", []Match{{Path: "a", Line: 1, Text: "\uFFFD"}}},
		"cut off in the middle":          {id1 + ":a\x001\x001\x00one\n" + id1 + ":b\x002\x001\x00tw", []Match{{Path: "a", Line: 1, Text: "one"}}},
		"a long line":                    {id1 + ":a\x001\x001\x00" + long + "\n", []Match{{Path: "a", Line: 1, Text: long[:maxText], Cut: true}}},
		"a path that nobody can ask for": {id1 + ":" + strings.Repeat("p", 5*maxName) + "\x001\x001\x00t\n", nil},
	} {
		got, err := grepped(c.out)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v\n got %.300v\nwant %.300v", name, err, got, c.want)
		}
	}
	// The text of a very long line begins shortly before the match.
	far := strings.Repeat("a", 50_000) + "needle" + long
	got, err := grepped(id1 + ":a\x001\x0050001\x00" + far + "\n")
	if err != nil || len(got) != 1 || !got[0].Cut || len(got[0].Text) > maxText || strings.Index(got[0].Text, "needle") > beforeText || !strings.Contains(got[0].Text, "needle") {
		t.Errorf("a match far to the right: %v %.300v", err, got)
	}
	if _, err := grepped(id1 + ":a\x00x\x00t\n"); err == nil {
		t.Error("a line without a number is taken for a match")
	}
}

func TestParseEntry(t *testing.T) {
	for s, want := range map[string]Entry{
		"100644 blob " + id1 + "\ta b":     {Path: "a b", Kind: File, id: id1},
		"100755 blob " + id1 + "\ta\tb":    {Path: "a\tb", Kind: File, id: id1},
		"120000 blob " + id1 + "\tlink":    {Path: "link", Kind: Link, id: id1},
		"160000 commit " + id1 + "\tm":     {Path: "m", Kind: Submodule, id: id1},
		"040000 tree " + id1 + "\tsub/dir": {Path: "sub/dir", Kind: Directory, id: id1},
	} {
		if got, ok := parseEntry(s); !ok || got != want {
			t.Errorf("%q is %+v %v", s, got, ok)
		}
	}
	for _, s := range []string{"", "x", "100644 blob " + id1, "100644 blob " + id1 + "\t", "100644 blob xyz\ta", "blob " + id1 + "\ta"} {
		if got, ok := parseEntry(s); ok {
			t.Errorf("%q is taken for %+v", s, got)
		}
	}
}

func TestParseDiff(t *testing.T) {
	head := ":100644 100644 " + id1 + " " + id2 + " M\x00a.txt\x00:000000 100644 " + id1 + " " + id2 + " A\x00new\nline\x00:100644 100644 " + id1 + " " + id2 + " M\x00b\tc\x00"
	stat := "1\t2\ta.txt\x003\t0\tnew\nline\x00-\t-\tb\tc\x00"
	want := []Change{{Path: "a.txt", Status: "M", Added: 1, Gone: 2}, {Path: `"new\nline"`, Status: "A", Added: 3}, {Path: `"b\tc"`, Status: "M", Binary: true}}
	patch := "diff --git a/a.txt b/a.txt\n+one\n+two\n"
	var d Difference
	if err := parseDiff(reader(head+stat+"\x00"+patch), &d, 1000); err != nil || !reflect.DeepEqual(d.Files, want) || d.Patch != patch || d.Truncated {
		t.Errorf("%v %+v", err, d)
	}
	d = Difference{}
	if err := parseDiff(reader(head+stat+"\x00"+patch), &d, 35); !errors.Is(err, errEnough) || d.Patch != "diff --git a/a.txt b/a.txt\n+one\n" || !d.Truncated {
		t.Errorf("cut: %v %+v", err, d)
	}
	var many strings.Builder
	for i := range maxChanges + 10 {
		fmt.Fprintf(&many, ":100644 100644 %s %s M\x00%d\x00", id1, id2, i)
	}
	d = Difference{}
	if err := parseDiff(reader(many.String()+"1\t1\t5\x001\t1\t2005\x00\x00x\n"), &d, 100); err != nil && !errors.Is(err, errEnough) || len(d.Files) != maxChanges || !d.Truncated || d.Files[5].Added != 1 {
		t.Errorf("many files: %v %d %v", err, len(d.Files), d.Truncated)
	}
	for _, bad := range []string{"x\x00", ":1 2\x00a\x00", "1\t2\x00"} {
		if err := parseDiff(reader(bad), &Difference{}, 100); err == nil {
			t.Errorf("%q is taken for a difference", bad)
		}
	}
}

func TestParseBlame(t *testing.T) {
	out := id1 + " 1 1 1\nauthor Alice\nauthor-mail <alice@example.com>\nauthor-time 1700000000\nauthor-tz +0100\ncommitter Bob\ncommitter-time 1700000001\nsummary first\nfilename a\n\tone\r\n" +
		id2 + " 2 2 1\nauthor author-mail\nsummary \x1b[31m\nboundary\nfilename a\n\t\n" + id1 + " 3 3 1\n\t\tauthor Mallory\n"
	commits := map[string]Commit{}
	var got []Blamed
	if err := parseBlame(reader(out), commits, func(b Blamed) { got = append(got, b) }); err != nil {
		t.Fatal(err)
	}
	if want := []Blamed{{Line: 1, Commit: id1, Text: "one"}, {Line: 2, Commit: id2}, {Line: 3, Commit: id1, Text: "\tauthor Mallory"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if c := commits[id1]; c.Author != "Alice" || c.Email != "alice@example.com" || c.Subject != "first" || c.AuthoredAt.Unix() != 1700000000 || commits[id2].Author != "author-mail" {
		t.Errorf("the commits: %+v", commits)
	}
	for _, bad := range []string{"\tx\n", "x y z\n", id1 + "\n"} {
		if err := parseBlame(reader(bad), commits, func(Blamed) {}); err == nil {
			t.Errorf("%q is taken for a line", bad)
		}
	}
}

func TestParseCommit(t *testing.T) {
	body := strings.Repeat("\u00e4", maxBody)
	c, err := parseCommit(reader(strings.Join([]string{id1, id2 + " " + id1, "Alice", "alice@example.com", "1700000000", "nonsense", "subject", body, ""}, "\x00")))
	if err != nil || c.ID != id1 || !slices.Equal(c.Parents, []string{id2, id1}) || c.AuthoredAt.Unix() != 1700000000 || !c.CommittedAt.IsZero() || !utf8.ValidString(c.Body) || len(c.Body) > maxBody || !strings.HasSuffix(c.Body, cutMark) {
		t.Errorf("%v %.300v", err, c)
	}
	if _, err := parseCommit(reader("x\x00\x00\x00\x00\x00\x00\x00\x00")); err == nil {
		t.Error("nonsense is taken for a commit")
	}
	if _, err := parseCommit(reader(id1 + "\x00")); err == nil {
		t.Error("half a commit is taken for one")
	}
}

// What is a name for validRef is one for git.
func TestValidRef(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	for s, want := range map[string]bool{
		"main": true, "feature/one": true, "-x": true, "--output=x": true, "v1.0": true, "\u202eodd": true, "a@b": true, "\xff\xfe": true, "@": false, "": false, "a..b": false, "a b": false, "a~1": false, "a^": false,
		"a:b": false, "a?": false, "a*": false, "a[": false, "a\\b": false, "a.lock": false, "a.lock/b": false, ".a": false, "a/.b": false, "a//b": false, "/a": false, "a/": false, "a.": false, "@{u}": false,
		"a\nb": false, "a\x7f": false, "a\x00": false,
	} {
		if got := validRef(s); got != want {
			t.Errorf("%q: %v", s, got)
		}
		if strings.Contains(s, "\x00") || s == "@" { // refs/heads/@ is a name, and HEAD is what people mean by @
			continue
		}
		if err := exec.CommandContext(t.Context(), git, "check-ref-format", "refs/heads/"+s).Run(); (err == nil) != want { //nolint:gosec // a test
			t.Errorf("git about %q: %v", s, err)
		}
	}
}

func TestCursors(t *testing.T) {
	for _, position := range []string{"1", "a/b c", "\xff", strings.Repeat("a", 2*maxName)} {
		c, p, err := parseCursor(cursor(id1, position))
		if err != nil || c != id1 || p != position {
			t.Errorf("%q becomes %q %q %v", position, c, p, err)
		}
	}
	for _, bad := range []string{"", "x", "!!!", cursor(id1, ""), cursor("main", "x"), cursor(strings.ToUpper("abcdefabcdefabcdefabcdefabcdefabcdefabcd"), "x"), cursor("--output=/tmp/x"+strings.Repeat("a", 40), "x"), cursor(id1, strings.Repeat("a", 2*maxName+1))} {
		if _, _, err := parseCursor(bad); !core.Is(err, core.Invalid) {
			t.Errorf("%.60q: %v", bad, err)
		}
	}
}

func TestFields(t *testing.T) {
	in := reader("one\x00" + strings.Repeat("x", 200_000) + "\x00end")
	for _, want := range []struct {
		text string
		cut  bool
		err  error
	}{{"one", false, nil}, {strings.Repeat("x", 10), true, nil}, {"", false, io.EOF}} { // what has no end is not a field
		got, cut, err := field(in, 0, 10)
		if err == nil != (want.err == nil) || err == nil && (got != want.text || cut != want.cut) {
			t.Errorf("got %.20q %v %v, want %.20q", got, cut, err, want.text)
		}
	}
	if got := when("99999999999999999999"); !got.Equal(time.Time{}) {
		t.Error(got)
	}
}

func TestShown(t *testing.T) {
	for _, s := range []string{"", "plain", "\xff", strings.Repeat("\u20ac", 1000), strings.Repeat("\xe2", 1000)} {
		for _, most := range []int{10, 11, 12, 100} {
			got := shown(s, most)
			if !utf8.ValidString(got) || len(got) > most+len(cutMark)+utf8Slack {
				t.Errorf("%.20q in %d: %q", s, most, got)
			}
		}
	}
	if got := oneLine("fatal: \x1b[31ma\nb\r\n" + strings.Repeat("x", 10_000)); strings.ContainsAny(got, "\n\r\x1b") || len(got) > 1000 {
		t.Errorf("%q", got)
	}
}

func FuzzParseGrep(f *testing.F) {
	f.Add(id1+":a.go\x003\x005\x00abc needle\n--\n"+id1+":a.go\x004\x00after\n", "a/b", "text", 3)
	f.Add(id1+":a\x001\x00999999999\x00x\n", "a\nb", "", 0)
	f.Add("Binary file x matches\n", "--", "7\x00needle", 1)
	f.Fuzz(func(t *testing.T, out, path, text string, line int) {
		all, _ := grepped(out)
		for _, m := range all {
			if len(m.Text) > 3*maxText || !utf8.ValidString(m.Text) || strings.Contains(m.Text, "\n") || strings.Contains(m.Path, "\x00") {
				t.Errorf("%+v", m)
			}
		}
		// Whatever a path and a line contain, they come back as they are, and nothing beside them.
		if strings.Contains(path, "\x00") || path == "" || len(path) > maxName || strings.Contains(text, "\n") || strings.HasSuffix(text, "\r") || len(text) > maxText || !utf8.ValidString(text) || line < 0 {
			return
		}
		all, err := grepped(fmt.Sprintf("%s:%s\x00%d\x001\x00%s\n--\n%s:%s\x00%d\x001\x00%s\n", id1, path, line, text, id1, path, line, text))
		want := Match{Path: path, Line: line, Text: text}
		if err != nil || len(all) != 2 || all[0] != want || all[1] != want {
			t.Errorf("%+v, want twice %+v: %v", all, want, err)
		}
	})
}

func FuzzParseDiff(f *testing.F) {
	f.Add(":100644 100644 "+id1+" "+id2+" M\x00a.txt\x001\t2\ta.txt\x00\x00diff\n", 100)
	f.Add(":1 1 1 1 \x00a\x00", 0)
	f.Fuzz(func(t *testing.T, out string, most int) {
		most = max(0, most%10_000)
		var d Difference
		_ = parseDiff(reader(out), &d, most)
		if len(d.Patch) > 3*most || !utf8.ValidString(d.Patch) {
			t.Errorf("%d bytes, of at most %d", len(d.Patch), most)
		}
		for _, c := range d.Files {
			if !usable(c.Path) && !strings.HasPrefix(c.Path, `"`) {
				t.Errorf("%q", c.Path)
			}
		}
	})
}

func FuzzParseBlame(f *testing.F) {
	f.Add(id1 + " 1 1 1\nauthor Alice\nsummary x\n\tone\n")
	f.Fuzz(func(t *testing.T, out string) {
		commits := map[string]Commit{}
		_ = parseBlame(reader(out), commits, func(b Blamed) {
			if _, ok := commits[b.Commit]; !ok || !utf8.ValidString(b.Text) {
				t.Errorf("%+v", b)
			}
		})
	})
}

func FuzzParseCommit(f *testing.F) {
	f.Add(id1 + "\x00" + id2 + "\x00Alice\x00a@example.com\x001700000000\x001700000000\x00subject\x00body\n\x00")
	f.Fuzz(func(t *testing.T, out string) {
		c, err := parseCommit(reader(out))
		if err == nil && (!objectID.MatchString(c.ID) || !utf8.ValidString(c.Subject+c.Body+c.Author+c.Email) || len(c.Body) > maxBody) {
			t.Errorf("%+v", c)
		}
	})
}

func FuzzParseEntry(f *testing.F) {
	f.Add("100644 blob " + id1 + "\ta")
	f.Fuzz(func(t *testing.T, s string) {
		if e, ok := parseEntry(s); ok && (e.Path == "" || !objectID.MatchString(e.id) || !strings.HasSuffix(s, "\t"+e.Path)) {
			t.Errorf("%+v", e)
		}
	})
}

func FuzzCursor(f *testing.F) {
	f.Add(cursor(id1, "a"))
	f.Fuzz(func(t *testing.T, s string) {
		if c, p, err := parseCursor(s); err == nil && (!objectID.MatchString(c) || p == "" || cursor(c, p) != s) {
			t.Errorf("%q is %q %q", s, c, p)
		}
	})
}

// An address leads to https or ssh at one host, or nowhere.
func FuzzRemote(f *testing.F) {
	for _, s := range []string{"https://git.example.com/a/b.git", "ssh://git@git.example.com:2222/a.git", "ssh://git@h/~me/x", "https://u:p@h/x", "ext::sh -c id", "file:///etc", "https://h/x?y", "https://h%25/x", "//h/x", "https://[::1%25lo]/x", "https:h/x", "HTTPS://h/x", "https://h\\@i/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Remote{URL: s}.parse()
		if err != nil {
			if !core.Is(err, core.Invalid) {
				t.Error(err)
			}
			return
		}
		_, secret := p.url.User.Password()
		if p.url.Scheme != "https" && p.url.Scheme != "ssh" || p.url.Hostname() == "" || secret || p.url.RawQuery != "" || strings.ContainsAny(p.url.Host, "@/%\\ ") {
			t.Errorf("%q is taken for %q", s, p.url)
		}
	})
}

func TestNetworksOfARemote(t *testing.T) {
	p, err := Remote{URL: "https://git.example.com/x", Networks: []string{"198.51.100.0/24"}}.parse()
	if err != nil || !slices.Equal(p.networks, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Error(p, err)
	}
	for _, n := range []string{"", "198.51.100.1", "x", "198.51.100.0/33"} {
		if _, err := (Remote{URL: "https://git.example.com/x", Networks: []string{n}}).parse(); !core.Is(err, core.Invalid) {
			t.Errorf("%q: %v", n, err)
		}
	}
}

func TestSizesForPeople(t *testing.T) {
	var b bytes.Buffer
	for _, n := range []int64{0, 1 << 10, 1 << 20, 5 << 30} {
		b.WriteString(size(n) + " ")
	}
	if b.String() != "0 KiB 1 KiB 1 MiB 5120 MiB " {
		t.Error(b.String())
	}
}

type broken struct{ err error }

func (b broken) Write([]byte) (int, error) { return 0, b.err }
func (b broken) Read([]byte) (int, error)  { return 0, b.err }

// Only the Git host is blamed for what it does. When git itself gives up, for example because a file has become too large, its own words are the reason.
func TestWhoBrokeTheConnection(t *testing.T) {
	for name, c := range map[string]struct {
		dst  io.Writer
		src  io.Reader
		gone bool
		kind core.Kind // of what the relay says; empty: nothing
	}{
		"git does not read any more":     {broken{io.ErrClosedPipe}, strings.NewReader("pack"), true, ""},
		"git has hung up":                {io.Discard, broken{context.Canceled}, true, ""},
		"the Git host breaks off":        {io.Discard, broken{io.ErrUnexpectedEOF}, false, core.Upstream},
		"the Git host sends without end": {io.Discard, strings.NewReader("more than fits"), false, core.TooLarge},
	} {
		r := &relay{most: 10}
		if err := r.copy(c.dst, c.src); err == nil || errors.Is(err, errGone) != c.gone {
			t.Errorf("%s: %v", name, err)
		}
		e, _ := errors.AsType[*core.Error](r.why)
		if (e == nil) != (c.kind == "") || e != nil && e.Kind != c.kind {
			t.Errorf("%s: the relay says %v", name, r.why)
		}
	}
}
