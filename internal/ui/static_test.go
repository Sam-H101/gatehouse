package ui

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The library is the one that was looked at, with the settings that take its dangerous parts away.
func TestPinnedLibrary(t *testing.T) {
	b := files["htmx.min.js"].content
	sum := sha512.Sum384(b)
	if got := "sha384-" + base64.StdEncoding.EncodeToString(sum[:]); got != htmxIntegrity {
		t.Errorf("static/htmx.min.js has the hash %s", got)
	}
	if !strings.Contains(string(b), `version:"2.0.11"`) {
		t.Error("it is not the version that the comment names")
	}
	var c map[string]any
	if err := json.Unmarshal([]byte(htmxConfig), &c); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"allowEval": false, "allowScriptTags": false, "includeIndicatorStyles": false, "selfRequestsOnly": true, "historyCacheSize": 0.0, "refreshOnHistoryMiss": true,
	} {
		if c[k] != want {
			t.Errorf("%s is %v", k, c[k])
		}
		if !strings.Contains(string(b), k) {
			t.Errorf("the library does not know %s", k)
		}
	}
	has(t, html(t, bare("x", errorBody(problem{}))), `integrity="`+htmxIntegrity+`"`, `name="htmx-config"`)
}

// templates are the sources of all screens, also of those in the packages below this one.
func templates(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".templ" {
			return err
		}
		b, err := os.ReadFile(p)
		out[p] = string(b)
		return err
	})
	if err != nil || len(out) < 5 {
		t.Fatalf("%d templates, %v", len(out), err)
	}
	return out
}

// What the policy of the browser would block, and what would weaken a page without being blocked, is not in any template.
var forbidden = []struct {
	pattern *regexp.Regexp
	why     string
}{
	{regexp.MustCompile(`hx-on\b`), "is code in an attribute"},
	{regexp.MustCompile(`(?i)\bjs:|javascript:`), "is evaluated"},
	{regexp.MustCompile(`hx-trigger=(\{[^}]*|"[^"]*)\[`), "a filter in a trigger is evaluated"},
	{regexp.MustCompile(`hx-(vals|vars|headers|request|ext|params)\b`), "can be evaluated or loads code"},
	{regexp.MustCompile(`hx-(post|put|patch|delete)\b`), "changes are ordinary forms"},
	{regexp.MustCompile(`(?i)\sstyle=|<style`), "styles are in app.css"},
	{regexp.MustCompile(`(?i)\son[a-z]+=`), "is code in an attribute"},
	{regexp.MustCompile(`(?m)^script\s|templ\.(Raw|JS|ComponentScript|SafeCSS|SafeScript|JSONScript|JSExpression|OnceHandle)|\bcss\s+\w+\(`), "gets around the escaping or writes inline code"},
	{regexp.MustCompile(`templ\.(Safe)?URL\([^"]`), "gets around the check of addresses"},
	{regexp.MustCompile(`(src|href|action|hx-get)="(https?:)?//`), "is another site"},
	{regexp.MustCompile(`(?i)<(iframe|object|embed|base)\b`), "is blocked"},
	{regexp.MustCompile(`(?i)\splaceholder=`), "goes away when somebody types, and is hard to read: a label stays"},
}

func unsafe(source string) []string {
	var out []string
	for _, line := range strings.Split(source, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		for _, f := range forbidden {
			if m := f.pattern.FindString(line); m != "" {
				out = append(out, m+" "+f.why)
			}
		}
		if strings.Contains(line, "<script") && !regexp.MustCompile(`<script src=\{ asset\("[a-z.-]+"\) \}[^>]*></script>`).MatchString(line) {
			out = append(out, "a script element")
		}
	}
	return out
}

func TestNothingNeedsEval(t *testing.T) {
	for name, source := range templates(t) {
		for _, x := range unsafe(source) {
			t.Errorf("%s: %s", name, x)
		}
	}
	for _, bad := range []string{
		`<a hx-on:click="x()">`, `<a hx-vals="js:{a: 1}">`, `<input hx-trigger="keyup[key=='Enter']"/>`, `<input hx-trigger={ "keyup[x]" }/>`, `<p style="color: red">`, `<style>`, `<p onclick="x()">`,
		`<script>x()</script>`, `<script src="/x.js"></script>`, `@templ.Raw(name)`, `<a href={ templ.SafeURL(address) }>`, `<a href="//evil.example">`, `<iframe src="/x">`, `<button hx-post="/x">`, "script x() {",
	} {
		if len(unsafe(bad)) == 0 {
			t.Errorf("%s would pass", bad)
		}
	}
	js := string(files["app.js"].content) + string(files["editor.js"].content)
	for _, x := range []string{"eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "setHTMLUnsafe", `setTimeout("`, "import(", "http:", "https:"} {
		if strings.Contains(js, x) {
			t.Errorf("our scripts use %s", x)
		}
	}
	css := string(files["app.css"].content) + string(files["editor.css"].content)
	for _, x := range []string{"@import", "url(", "http:", "https:"} {
		if strings.Contains(css, x) {
			t.Errorf("our style sheets use %s", x)
		}
	}
}

func TestEveryIconExists(t *testing.T) {
	used := map[string]bool{string(Plain): true, string(Good): true, string(Warn): true, string(Bad): true, string(Off): true, string(Wait): true}
	for _, source := range templates(t) {
		for _, m := range regexp.MustCompile(`Icon\("([^"]+)"\)|ActionLink\("[^"]*", [^,]+, "([^"]+)"`).FindAllStringSubmatch(source, -1) {
			used[m[1]+m[2]] = true
		}
	}
	for _, m := range regexp.MustCompile(`\bicon\("([^"]+)"\)`).FindAllStringSubmatch(string(files["app.js"].content), -1) {
		used[m[1]] = true
	}
	for name := range used {
		if !icons[name] {
			t.Errorf("icons.svg has no %q", name)
		}
	}
}

// Classes that a template or the script uses and the style sheet does not know are left over from something.
func TestStylesAndScriptFit(t *testing.T) {
	css := string(files["app.css"].content) + string(files["editor.css"].content)
	for name, source := range templates(t) {
		for _, m := range regexp.MustCompile(`class="([^"]+)"`).FindAllStringSubmatch(source, -1) {
			for _, c := range strings.Fields(m[1]) {
				if !regexp.MustCompile(`\.` + regexp.QuoteMeta(c) + `\b`).MatchString(css) {
					t.Errorf("%s: app.css has no class %s", name, c)
				}
			}
		}
	}
	for _, tone := range []Tone{Warn, Bad} { // of a message. Without a rule of its own it has the colour of a good one
		if !strings.Contains(css, ".toast."+string(tone)+" {") {
			t.Errorf("app.css has no colour for a message with the tone %s", tone)
		}
	}
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`(--[a-z-]+):`).FindAllStringSubmatch(css, -1) {
		defined[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`var\((--[a-z-]+)`).FindAllStringSubmatch(css, -1) {
		if !defined[m[1]] {
			t.Errorf("app.css uses %s, which is not defined", m[1])
		}
	}
}

// The gallery, the browser driver and axe-core are for tests.
func TestProgramHasNoTestPages(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip(err)
	}
	out, err := exec.CommandContext(t.Context(), gobin, "list", "-deps", "../../cmd/gatehouse").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "example.com/gatehouse/internal/ui\n") {
		t.Fatal("the program has no web interface")
	}
	for _, p := range strings.Fields(string(out)) {
		if strings.HasSuffix(p, "/gallery") || strings.Contains(p, "/test/") || strings.Contains(p, "chromedp") {
			t.Errorf("the program contains %s", p)
		}
	}
}
