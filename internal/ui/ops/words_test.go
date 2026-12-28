package ops_test

import (
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/ui/ops"
)

// source calls f with every Go file of the program that is not a test.
func source(t *testing.T, f func(path, text string)) {
	t.Helper()
	n := 0
	for _, root := range []string{"../../../internal", "../../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) && path != root { // somebody writes in the tree right now
					return nil
				}
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(filepath.ToSlash(path), "/internal/ui/") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			n++
			f(filepath.ToSlash(path), string(b))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 100 {
		t.Fatalf("only %d files were read", n)
	}
}

// Whatever the program writes into the audit log and shows on the dashboard has words for people.
func TestEverythingHasWords(t *testing.T) {
	action := regexp.MustCompile(`"((?:session|iam|policy|approval|audit|key|oauth|tools|code|system)\.[a-z_]+(?:\.[a-z_]+)*)"`)
	noAction := []string{"audit.events_", "audit.export_dir", "iam.sessions", "tools.secrets", "tools.idempotency", "tools.sign_ins", "tools.sign_in_attempts", "tools.cursor"} // tables, a setting and the label of a sealed value
	reason := regexp.MustCompile(`(?:\b[Rr]eason += "|\bWhy += "|\bWhy: +"|refuse\(user, ")([a-z_]+)"`)
	found := map[string]bool{}
	reasons := 0
	source(t, func(path, text string) {
		for _, m := range action.FindAllStringSubmatch(text, -1) {
			found[m[1]] = true
			if ops.Deeds[m[1]] == "" && !slices.Contains(noAction, m[1]) && !strings.Contains(path, "/config/") {
				t.Errorf("%s: the action %s has no words in words.go", path, m[1])
			}
		}
		for _, m := range reason.FindAllStringSubmatch(text, -1) {
			if reasons++; ops.Reasons[m[1]] == "" && m[1] != "allowed" && !strings.HasSuffix(path, "/admin/ops/audit.go") { // that one stands in an export
				t.Errorf("%s: the reason %s has no words in words.go", path, m[1])
			}
		}
	})
	if reasons < 40 {
		t.Errorf("only %d reasons were found", reasons)
	}
	for a := range ops.Deeds {
		if !found[a] && a != "tool:call" {
			t.Errorf("nothing writes the action %s", a)
		}
	}
	for code, text := range ops.Reasons {
		if !strings.HasSuffix(text, ".") || !unicode.IsUpper([]rune(text)[0]) {
			t.Errorf("%s: %q is not a sentence", code, text)
		}
	}

	notices := map[string]bool{}
	for _, file := range []string{"notices.go", "dashboard.go"} {
		b, err := os.ReadFile("../../admin/ops/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?:add\("(?:error|warning)", |Code: +)"([a-z_]+)"`).FindAllStringSubmatch(string(b), -1) {
			notices[m[1]] = true
		}
	}
	if got, want := slices.Sorted(maps.Keys(ops.NoticeTitles)), slices.Sorted(maps.Keys(notices)); !slices.Equal(got, want) {
		t.Errorf("the notices with a title are\n%q\nand those of the service\n%q", got, want)
	}
}

func TestBecause(t *testing.T) {
	for in, want := range map[string]string{
		"timeout": "It took too long.", "something_new": "something_new", "revoked by the authorization server": "Revoked by the authorization server.", "app changed.": "App changed.", "hid\u202eden": `hid\u202eden`, "a \u202eb": `A \u202eb.`, "": "",
	} {
		if got := ops.Because(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestLengths(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "under 1 ms", 999 * time.Microsecond: "under 1 ms", 38 * time.Millisecond: "38 ms", 999 * time.Millisecond: "999 ms", time.Second: "1.0 s", 1449 * time.Millisecond: "1.4 s", 9999 * time.Millisecond: "9.9 s",
		10 * time.Second: "10 s", 59999 * time.Millisecond: "59 s", 125 * time.Second: "2 min 5 s", 3 * time.Hour: "3 h 0 min", 100*time.Hour + 59*time.Minute: "100 h 59 min",
	} {
		if got := ops.Lasted(d); got != want {
			t.Errorf("%s: %q", d, got)
		}
	}
	for n, want := range map[int64]string{0: "0 bytes", 1: "1 byte", 812: "812 bytes", 1024: "1.0 KiB", 5321: "5.2 KiB", 1 << 20: "1.0 MiB", 5 << 30: "5120.0 MiB"} {
		if got := strings.Join(strings.FieldsFunc(ops.BytesOf(n), func(r rune) bool { return r == ' ' || r == '\u00a0' || r == '\u202f' }), " "); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
	for _, c := range []struct {
		n, of int64
		want  string
	}{{0, 0, ""}, {0, 10, ""}, {1, 100_000, "under 0.1 %"}, {581, 8954, "6.5 %"}, {10, 10, "100 %"}, {1, 3, "33 %"}} {
		if got := ops.Share(c.n, c.of); got != c.want {
			t.Errorf("%d of %d: %q", c.n, c.of, got)
		}
	}
}

func TestFirst(t *testing.T) {
	for _, c := range []struct {
		in   string
		most int
		want string
	}{
		{"Reads a file. Large files come in parts.", 100, "Reads a file."},
		{"Reads version 1.2 of a file", 100, "Reads version 1.2 of a file"},
		{"Reads e.g. a file. More.", 100, "Reads e.g. a file."},
		{"  many \n\n blanks ", 100, "many blanks"},
		{"One two three four", 12, "One two thr…"},
		{"", 10, ""},
		{". Dot", 10, ". Dot"},
		{"漢字漢字漢字", 4, "漢字漢…"},
	} {
		if got := ops.First(c.in, c.most); got != c.want {
			t.Errorf("%q: %q", c.in, got)
		}
	}
}

func FuzzFirst(f *testing.F) {
	f.Add("Reads a file. More.", 10)
	f.Add("\xff. \xff", 1)
	f.Fuzz(func(t *testing.T, text string, most int) {
		if most < 1 || most > 1000 {
			most = 80
		}
		if got := ops.First(text, most); utf8.RuneCountInString(got) > most {
			t.Errorf("%q has more than %d characters", got, most)
		}
	})
}

func TestBrowserNames(t *testing.T) {
	for agent, want := range map[string]string{
		"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0":                                                                  "Firefox on Linux",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36":                         "Chrome on Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0":           "Edge on Windows",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15":                   "Safari on macOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1": "Safari on iPhone",
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36":                         "Chrome on Android",
	} {
		if got := ops.BrowserOf(agent); got != want {
			t.Errorf("%s: %q", agent, got)
		}
	}
	for _, strange := range []string{"", "curl/8.0", "\u202e<script>", strings.Repeat("x", 100_000)} {
		if got := ops.BrowserOf(strange); got == "" || len(got) > 200 || strings.Contains(got, "\u202e") {
			t.Errorf("%.40q: %.200q", strange, got)
		}
	}
}

// The ready texts work as they stand, and none of them has a token in it: people put such files into repositories.
func TestGuides(t *testing.T) {
	const address = "https://gatehouse.example.com/mcp"
	withToken, withSignIn := ops.Guides(address), ops.SignIns(address)
	for i, g := range slices.Concat(withToken, withSignIn) {
		if g.Client == "" || g.How == "" || g.Place == "" || strings.Count(g.Text, address) != 1 {
			t.Errorf("%+v", g)
		}
		if signs := i >= len(withToken); signs {
			if strings.Contains(g.Text, "GATEHOUSE_TOKEN") || strings.Contains(g.Text, "uthorization") || !strings.Contains(g.How, "ign") || !slices.ContainsFunc(withToken, func(t ops.Guide) bool { return t.Client == g.Client }) {
				t.Errorf("%s: a sign-in needs the address only, and a word on how it begins: %+v", g.Client, g)
			}
		} else if strings.Contains(g.Text, "gh_") || !strings.Contains(g.Text, "GATEHOUSE_TOKEN") && !strings.Contains(g.Text, "${input:") {
			t.Errorf("%s: where does the token come from? %s", g.Client, g.Text)
		}
		if strings.HasPrefix(g.Text, "{") {
			var v map[string]any
			if err := json.Unmarshal([]byte(g.Text), &v); err != nil {
				t.Errorf("%s: %v\n%s", g.Client, err, g.Text)
			}
		}
	}
	// Freebuff fills in $NAME and sends ${NAME} as it stands, which ends with 401. It has no sign-in with a browser.
	freebuff := func(g ops.Guide) bool { return g.Client == "Freebuff" }
	if i := slices.IndexFunc(withToken, freebuff); i < 0 || !strings.Contains(withToken[i].Text, `"Bearer $GATEHOUSE_TOKEN"`) || slices.ContainsFunc(withSignIn, freebuff) {
		t.Errorf("Freebuff needs a token, and the variable without brackets: %+v", withToken)
	}
	const odd = `https://gatehouse.example.com/$(id)'"`
	for _, g := range slices.Concat(ops.Guides(odd), ops.SignIns(odd)) { // an address of a configuration cannot run anything
		if g.Client == "Claude Code" && !strings.Contains(g.Text, `'https://gatehouse.example.com/$(id)'\''"'`) {
			t.Errorf("%s", g.Text)
		}
	}
}

var update = flag.Bool("update", false, "write settings.txt again from docs/configuration.md")

const meanings = "settings.txt"

// Every setting says what it means, in the words of the reference.
func TestSettingsAreExplained(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\|(.*)\\|$").FindAllStringSubmatch(string(doc), -1) {
		cells := regexp.MustCompile(`(?:[^|\\]|\\.)+`).FindAllString(m[2], -1) // a bar within a cell stands behind a backslash
		if len(cells) != 3 {
			t.Fatalf("%s has %d cells", m[1], len(cells))
		}
		out.WriteString(m[1] + "\t" + strings.ReplaceAll(strings.TrimSpace(cells[2]), `\|`, "|") + "\n")
	}
	if *update {
		if err := os.WriteFile(meanings, []byte(out.String()), 0o644); err != nil { //nolint:gosec // a file of the repository
			t.Fatal(err)
		}
		return
	}
	now, err := os.ReadFile(meanings)
	if err != nil {
		t.Fatal(err)
	}
	if string(now) != out.String() {
		t.Error("settings.txt is out of date. Run: go test ./internal/ui/ops -run TestSettingsAreExplained -update")
	}
	c := config.Default()
	c.Auth.Issuers = make([]config.Issuer, 2)
	settings := c.Settings()
	if len(settings) < 80 {
		t.Errorf("only %d settings", len(settings))
	}
	for _, x := range settings {
		if e := ops.Explained[ops.Position.ReplaceAllString(x.Name, "[]")]; e.Meaning == "" {
			t.Errorf("%s is not explained", x.Name)
		}
	}
}
