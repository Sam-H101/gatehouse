package ui

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

var (
	alice = uuid.New()
	now   = time.Date(2026, 5, 4, 12, 30, 0, 0, time.UTC)
)

// world is everything behind the pages.
type world struct {
	choices []authn.Choice
	target  *url.URL
	pages   *UI
}

func (w *world) Choices(back string) []authn.Choice {
	out := slices.Clone(w.choices)
	for i := range out {
		out[i].URL += "&return=" + url.QueryEscape(back)
	}
	return out
}
func (w *world) SignOutTarget(context.Context) *url.URL { return w.target }

func newWorld() *world {
	return &world{choices: []authn.Choice{{Name: "Example", URL: "/auth/login?provider=0", Ready: true}}}
}

// options are the least that the pages need. The start page shows a text from outside.
func (w *world) options() Options {
	return Options{SignIn: w, Now: func() time.Time { return now }, Start: func(rw http.ResponseWriter, r *http.Request, p *core.Principal) error {
		return w.pages.Show(rw, r, View{Title: "Start", Body: Code("Arguments", Pretty(json.RawMessage(`{"text":"</pre><button name=\"decision\">"}`)))})
	}}
}

// serve sends one request as somebody, through the same layers as in the gateway.
func (w *world) serve(t *testing.T, who *core.Principal, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	u, err := New(w.options())
	if err != nil {
		t.Fatal(err)
	}
	w.pages = u
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", u.Home)
	mux.HandleFunc("GET /static/{file}", Static)
	mux.HandleFunc("/", NotFound)
	req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: cookie})
	h := httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if who != nil {
			r = r.WithContext(core.WithPrincipal(r.Context(), who))
		}
		mux.ServeHTTP(rw, r)
	})))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func session(id uuid.UUID, name string) *core.Principal {
	return &core.Principal{UserID: id, UserName: name, Credential: core.Session, CredentialID: uuid.New()}
}

func has(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("the page does not have %q:\n%s", p, body)
		}
	}
}

func hasNot(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(body, p) {
			t.Errorf("the page has %q:\n%s", p, body)
		}
	}
}

func TestStartPage(t *testing.T) {
	w := newWorld()
	w.choices = append(w.choices, authn.Choice{Name: "<b>Second</b>", URL: "/auth/login?provider=1"})
	res := w.serve(t, nil, "GET", "/?return=%2Fconfirm%2Fx", nil)
	has(t, res.Body.String(), "Continue with Example", `href="/auth/login?provider=0&amp;return=%2Fconfirm%2Fx"`, "&lt;b&gt;Second&lt;/b&gt;", "has not answered yet")
	hasNot(t, res.Body.String(), "Signed in as", "<b>")

	res = w.serve(t, session(alice, "Alice <script>"), "GET", "/", nil)
	has(t, res.Body.String(), "Signed in as <bdi>Alice &lt;script&gt;</bdi>", "<h1>Start</h1>", `action="/auth/logout"`)
	hasNot(t, res.Body.String(), "Continue with", "</pre><button")
	if strings.Contains(res.Header().Get("Content-Security-Policy"), "idp.example.com") {
		t.Error("a target that nobody asked for")
	}
	w.target, _ = url.Parse("https://idp.example.com/logout")
	res = w.serve(t, session(alice, "Alice"), "GET", "/", nil)
	if p := res.Header().Get("Content-Security-Policy"); !strings.Contains(p, "form-action 'self' https://idp.example.com") {
		t.Errorf("sign-out cannot lead to the provider: %s", p)
	}
}

// Every page works under the strict policy that httpx sends: no inline scripts, no inline styles, nothing from elsewhere.
func TestPagesNeedNothingInline(t *testing.T) {
	w := newWorld()
	inline := regexp.MustCompile(`(?i)<script>|<script [^>]*>[^<]|<style|\sstyle=|\son[a-z]+=|\shx-on|javascript:|(src|href|action)="(https?:)?//`)
	for name, res := range map[string]*httptest.ResponseRecorder{
		"sign-in": w.serve(t, nil, "GET", "/", nil), "start": w.serve(t, session(alice, "Alice"), "GET", "/", nil),
		"error": w.serve(t, nil, "GET", "/nowhere", nil),
	} {
		if m := inline.FindString(res.Body.String()); m != "" {
			t.Errorf("%s: %q", name, m)
		}
		if !strings.HasPrefix(res.Body.String(), "<!doctype html>") || res.Header().Get("Content-Type") != "text/html; charset=utf-8" || res.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %v", name, res.Header())
		}
	}
}

func TestStatic(t *testing.T) {
	w := newWorld()
	page := w.serve(t, nil, "GET", "/", nil).Body.String()
	links := regexp.MustCompile(`(?:href|src)="(/static/[^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(links) != 4 {
		t.Fatalf("links: %v", links)
	}
	types := map[string]string{"app.css": "text/css; charset=utf-8", "icon.svg": "image/svg+xml", "app.js": "text/javascript; charset=utf-8", "htmx.min.js": "text/javascript; charset=utf-8"}
	for _, m := range links {
		res := w.serve(t, nil, "GET", m[1], nil)
		name, _, _ := strings.Cut(strings.TrimPrefix(m[1], "/static/"), "?")
		if res.Code != 200 || res.Header().Get("Content-Type") != types[name] || !strings.Contains(res.Header().Get("Cache-Control"), "immutable") {
			t.Errorf("%s: %d %v", m[1], res.Code, res.Header())
		}
		// Without the right version a browser must ask again, or it would keep an old file for a year.
		for _, other := range []string{"/static/" + name, "/static/" + name + "?v=0"} {
			if c := w.serve(t, nil, "GET", other, nil).Header().Get("Cache-Control"); c != "no-cache" {
				t.Errorf("%s: %s", other, c)
			}
		}
	}
	for _, p := range []string{"/static/nothing.css", "/static/static", "/static/..%2fui.go", "/static/"} {
		if res := w.serve(t, nil, "GET", p, nil); res.Code != 404 {
			t.Errorf("%s: %d", p, res.Code)
		}
	}
}

// What a person allows is what they read. A character that hides or reorders text shows itself.
func TestArgumentsCannotHide(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":"plain ä 漢字 🙂"}`:       `"plain ä 漢字 🙂"`,
		"{\"a\":\"x\u202Ey\"}":       `x\u202ey`,
		"{\"a\":\"x\u2066y\u2069\"}": `x\u2066y\u2069`,
		"{\"a\":\"x\u200By\"}":       `x\u200by`,
		"{\"a\":\"x\u00A0y\"}":       `x\u00a0y`,
		"{\"a\":\"x\u00ADy\"}":       `x\u00ady`,
		"{\"a\":\"x\u3164y\"}":       `x\u3164y`, // a letter without a shape
		"{\"a\":\"x\u2800y\"}":       `x\u2800y`,
		"{\"a\":\"x\U000E0041y\"}":   `x\udb40\udc41y`, // an invisible copy of "A"
		"{\"a\":\"x\uFE0Fy\"}":       `x\ufe0fy`,
		`{"a":"x\ny"}`:               `x\ny`, // stays on its line
		"{\"a\":\"x\xffy\"}":         `x\xffy`,
	} {
		if got := Pretty(json.RawMessage(in)); !strings.Contains(got, want) {
			t.Errorf("%q is shown as %q, want %q", in, got, want)
		}
	}
}

func FuzzVisible(f *testing.F) {
	for _, s := range []string{`{"a":1}`, "{\"a\":\"\u202e\"}", "\xff", `{"a":`, `[]`, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range Pretty(json.RawMessage(s)) {
			if r != '\n' && (r < ' ' || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200b || r == '\uFFFD' && !strings.ContainsRune(s, '\uFFFD')) {
				t.Fatalf("%q lets %U through", s, r)
			}
		}
	})
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{"": "", "slow down": "Slow down.", "Done.": "Done.", "ärger 3": "Ärger 3.", "why?": "Why?", "a (b)": "A (b)."} {
		if got := sentence(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestPartsAreRequired(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("pages without anything behind them")
	}
}
