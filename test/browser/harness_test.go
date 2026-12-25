package browser

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder is a test that writes down what it is told, to see that the checks of this package find something.
type recorder struct {
	testing.TB
	mu   sync.Mutex
	said []string
}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.said = append(r.said, fmt.Sprintf(format, args...))
}
func (r *recorder) Error(args ...any) { r.Errorf("%s", fmt.Sprint(args...)) }
func (r *recorder) Failed() bool      { return len(r.all()) > 0 }

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.said
}

// A check that finds nothing looks like a page without faults. Here every fault is there once.
func TestTheChecksFindFaults(t *testing.T) {
	service(t, "GATEHOUSE_TEST_CHROME")
	const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self' https://elsewhere.example:8443"
	const start, end = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>A page</title><link rel="icon" href="/icon.svg"><link rel="stylesheet" href="/page.css">`,
		`</main></body></html>`
	const body = `</head><body><main><h1>A page</h1>`
	nothing := func(*Tab) {}
	walk, unsaid := func(b *Tab) { b.Walk() }, func(b *Tab) { b.findings("here", "unsaid") }
	axe := func(b *Tab) {
		for _, x := range b.Axe() {
			b.t.Errorf("%s", x)
		}
	}
	for _, c := range []struct {
		name, page string
		check      func(*Tab)
		want       string // empty: nothing may be found
	}{
		{"nothing", start + body + `<p>A text.</p><button class="fine">A button</button> <a class="fine" href="/">A link</a>` + end, func(b *Tab) {
			b.Walk()
			axe(b)
			b.Show(Phone, false)
			b.findings("here", "wide")
			b.findings("here", "small")
		}, ""},
		{"an inline script", start + body + `<script>document.title = "x"</script>` + end, nothing, "content security policy stopped script-src"},
		{"an inline style", start + body + `<p style="color: red">x</p>` + end, nothing, "content security policy stopped style-src"},
		{"a handler in an attribute", start + body + `<button onclick="x()">A button</button>` + end, func(b *Tab) { b.Click("A button") }, "content security policy stopped script-src"},
		{"a picture from elsewhere", start + body + `<img alt="x" src="https://elsewhere.example/x.png">` + end, nothing, "content security policy stopped img-src"},
		{"a request to elsewhere", start + `<script src="/fetch.js" defer></script>` + body + end, nothing, "a page wants something from elsewhere.example:8443"},
		{"a picture that is not there", start + body + `<img alt="x" src="/nowhere.png">` + end, nothing, "/nowhere.png was answered with 404"},
		{"a script that fails", start + `<script src="/throw.js" defer></script>` + body + end, nothing, "a script failed: Uncaught Error: broken"},
		{"a word in the console", start + `<script src="/warn.js" defer></script>` + body + end, nothing, "the console has: \"careful\""},
		{"a dialog of the browser", start + `<script src="/alert.js" defer></script>` + body + end, nothing, "a dialog of the browser: alert hello"},
		{"a field without a label", start + body + `<input class="fine" type="text">` + end, axe, "label: "},
		{"grey on white", start + body + `<p class="pale">Hard to read</p>` + end, axe, "color-contrast: "},
		{"too wide", start + body + `<div class="broad">x</div>` + end, func(b *Tab) { b.findings("here", "wide") }, "too wide: the page is"},
		{"too small", start + body + `<button>x</button>` + end, func(b *Tab) {
			b.Show(Phone, false)
			b.findings("here", "small")
		}, "too small for a finger: "},
		{"a name for screen readers only", start + body + `<label><span class="unseen">City</span><input class="fine" type="text"></label>` + end, unsaid, "nobody can see: the name of input “City”"},
		{"a hint for screen readers only", start + body + `<label for="c">City</label><p id="h" class="unseen">Where you live</p><input class="fine" type="text" id="c" aria-describedby="h">` + end, unsaid, "nobody can see: “Where you live” about input#c “City”"},
		{"a hidden focus", start + body + `<button class="bare">A button</button>` + end, walk, "does not show that it has the focus"},
		{"something in the way", start + body + `<button class="fine">A button</button><div class="cover"></div>` + end, walk, "lies below"},
		{"no name", start + body + `<button class="fine"></button>` + end, walk, "has no name"},
		{"out of reach", start + `<script src="/steal.js" defer></script>` + body + `<button class="fine">One</button> <button class="fine" id="b">Two</button>` + end, walk, "the keyboard does not reach"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := &recorder{TB: t}
			s := Serve(r, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				files := map[string][2]string{
					"/icon.svg": {"image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"/>`},
					"/page.css": {"text/css", `.fine { min-width: 60px; min-height: 60px; display: inline-block; } :focus-visible { outline: 3px solid #00f; } .bare:focus-visible { outline: none; }
.pale { color: #ccc; } .broad { width: 3000px; } .cover { position: fixed; inset: 0; } .unseen { position: absolute; clip-path: inset(50%); }`},
					"/throw.js": {"text/javascript", `throw new Error("broken");`},
					"/warn.js":  {"text/javascript", `console.warn("careful");`},
					"/alert.js": {"text/javascript", `alert("hello");`},
					"/fetch.js": {"text/javascript", `fetch("https://elsewhere.example:8443/x").catch(() => {});`},
					"/steal.js": {"text/javascript", `document.addEventListener("focusin", (e) => { if (e.target.id === "b") e.target.blur(); });`},
				}
				w.Header().Set("Content-Security-Policy", policy)
				if f, ok := files[q.URL.Path]; ok {
					w.Header().Set("Content-Type", f[0])
					_, _ = w.Write([]byte(f[1]))
					return
				}
				if q.URL.Path != "/" {
					http.NotFound(w, q)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(c.page))
			}))
			b := s.Tab()
			b.Open("/")
			c.check(b)
			if c.want == "" {
				time.Sleep(300 * time.Millisecond) // what goes wrong by itself comes a little later
				b.report()
				if r.Failed() {
					t.Errorf("a page without faults: %s", strings.Join(r.all(), "\n"))
				}
				return
			}
			for end := time.Now().Add(5 * time.Second); !strings.Contains(strings.Join(r.all(), "\n"), c.want); time.Sleep(interval) {
				if b.report(); time.Now().After(end) {
					t.Fatalf("not found: %q\nfound: %s", c.want, strings.Join(r.all(), "\n"))
				}
			}
		})
	}
}
