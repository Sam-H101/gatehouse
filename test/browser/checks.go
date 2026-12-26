package browser

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/page"
)

// axe-core looks for what keeps people with a disability from using a page. It is only for tests, see axe/LICENSE, and it gets into the page
// through the debugger, so the policy of the page stays as it is.
//
//go:embed axe/axe.min.js
var axe string

// Screens takes pictures of the page as it is now, at four widths and in both colour schemes, into dist/screens. At each of them the page
// must not scroll sideways, must have no fault that axe-core finds, and must have room for a finger where there is no mouse. Look at the
// pictures: no test does that.
func (b *Tab) Screens(name string) {
	b.t.Helper()
	b.locate("calm", "", "")
	size, dark := b.size, b.dark
	defer b.Show(size, dark)
	if b.mute { // axe-core needs them. The page has none that could still run.
		b.Scripts(true)
		defer b.Scripts(false)
	}
	for _, s := range sizes {
		for _, d := range []bool{false, true} {
			b.Show(s, d)
			scheme := map[bool]string{false: "light", true: "dark"}[d]
			b.settle()
			b.shoot(fmt.Sprintf("%s-%d-%s", name, s.Width, scheme))
			at := fmt.Sprintf("%s, %d wide, %s", name, s.Width, scheme)
			b.findings(at, "wide")
			b.findings(at, "unsaid")
			if s.Touch && !d {
				b.findings(at, "small")
			}
			for _, x := range few(b.Axe()) {
				b.t.Errorf("%s: %s", at, x)
			}
		}
	}
}

// Check looks at the page as it is, without a picture: nothing is wider than the page, nothing is there for nobody, and axe-core finds no fault.
func (b *Tab) Check(name string) {
	b.t.Helper()
	b.locate("calm", "", "")
	b.settle()
	b.findings(name, "wide")
	b.findings(name, "unsaid")
	for _, x := range few(b.Axe()) {
		b.t.Errorf("%s: %s", name, x)
	}
}

func (b *Tab) findings(at, what string) {
	b.t.Helper()
	v, err := b.look(what, "", "")
	b.must(what, err)
	for _, x := range few(v.List) {
		b.t.Errorf("%s: %s: %s", at, map[string]string{"wide": "too wide", "unsaid": "nobody can see", "small": "too small for a finger"}[what], x)
	}
}

// few keeps a list readable: in a table every row has the same fault.
func few(list []string) []string {
	if len(list) > 6 {
		return append(list[:5:5], fmt.Sprintf("and %d more", len(list)-5))
	}
	return list
}

// settle waits until what was changed is drawn.
func (b *Tab) settle() {
	b.t.Helper()
	b.Eval(`document.fonts.ready.then(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))`)
}

const tallest = 2600 // pixels of a page that a picture shows

func (b *Tab) shoot(name string) {
	b.t.Helper()
	yes := true
	h := float64(b.size.Height)
	if !Get[bool](b, `!!document.querySelector(":modal, :popover-open")`) { // these belong to the window and not to the page
		b.Eval(`scrollTo(0, 0)`)
		h = min(max(Get[float64](b, `document.documentElement.scrollHeight`), h), tallest)
	}
	r := call(b, page.CaptureScreenshot, page.CaptureScreenshotParams{CaptureBeyondViewport: &yes, Clip: &page.Viewport{Width: float64(b.size.Width), Height: h, Scale: 1}})
	dir := filepath.Join(root(b.t), "dist", "screens")
	b.must("make a folder", os.MkdirAll(dir, 0o755))
	b.must("write a picture", os.WriteFile(filepath.Join(dir, name+".png"), r.Data, 0o644))
}

// root is the folder of the repository.
func root(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	for err == nil {
		if _, e := os.Stat(filepath.Join(dir, "go.mod")); e == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			break
		}
		dir = up
	}
	t.Fatal("no go.mod above the test")
	return ""
}

const runAxe = `axe.run(document, {
  runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"], resultTypes: ["violations"],
}).then((r) => r.violations.flatMap((v) => v.nodes.map((n) => v.id + ": " + v.help + ": " + n.html.slice(0, 160) + ": " + (n.failureSummary ?? "").replace(/\s+/g, " "))))`

// Axe returns what axe-core has against the page as it is now. Screens calls it.
func (b *Tab) Axe() []string {
	b.t.Helper()
	if !Get[bool](b, `!!window.axe`) {
		b.Eval(axe + "\n;void 0")
	}
	return Get[[]string](b, runAxe)
}

// Walk goes through the page with the Tab key, from the beginning to the end, and returns where it stopped. Everything that can be used has
// to be reached, to be in view and not below something else, to have a name and to show that it has the focus.
func (b *Tab) Walk() []string {
	b.t.Helper()
	defer func() { // the last Tab has left the page, and our pages do not take the click with which somebody comes back for an answer
		if !Get[bool](b, `document.hasFocus()`) {
			b.Press(TabKey)
			b.Eval(`document.activeElement.blur()`)
		}
	}()
	// The browser goes on from what had the focus last, also after it has lost it. So the body gets it for a moment.
	b.Eval(`window.__stops = []; document.body.tabIndex = -1; document.body.focus(); document.body.blur(); document.body.removeAttribute("tabindex");
		getSelection().removeAllRanges(); scrollTo(0, 0)`)
	var out []string
	for range 600 {
		b.Press(TabKey)
		s, err := b.look("stop", "", "")
		b.must("walk", err)
		if s.Index >= 0 && s.Index == len(out)-1 {
			continue // a date has several parts
		}
		if s.Index < len(out) { // the end, or round to the first one
			missed, err := b.look("missed", "", "")
			b.must("walk", err)
			for _, m := range missed.List {
				b.t.Errorf("the keyboard does not reach %s", m)
			}
			return out
		}
		for _, p := range s.Problems {
			b.t.Errorf("by keyboard: %s %s", s.Text, p)
		}
		out = append(out, s.Text)
	}
	b.t.Errorf("the keyboard does not get out of %s", strings.Join(out[len(out)-5:], ", "))
	return out
}

var quoted = regexp.MustCompile(`“(.*)”`)

// names are the names of the things in a walk.
func names(walk []string) []string {
	out := make([]string, len(walk))
	for i, s := range walk {
		if m := quoted.FindStringSubmatch(s); m != nil {
			out[i] = m[1]
		}
	}
	return out
}
