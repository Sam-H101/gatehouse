package code_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/code"
	"example.com/gatehouse/test/browser"
)

// app is a small application around the screens. Whoever asks for a sign-in gets one, as the person that they choose.
type app struct {
	http.Handler
	*store
	screens  *code.Screens
	ui       *ui.UI
	sessions sync.Map // token to *core.Principal
}

var people = map[string]admin.Ref{"Alice": alice, "Bob": bob, "Carol": carol}

func newApp(t testing.TB, change ...func(*code.Options)) *app {
	t.Helper()
	a := &app{store: newStore()}
	var err error
	a.ui, err = ui.New(ui.Options{SignIn: a, Account: a, Menu: code.Menu, Start: func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return a.ui.Show(w, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}})
	if err != nil {
		t.Fatal(err)
	}
	o := code.Options{UI: a.ui, Code: a.store, Projects: a.store, Tools: a.store, Workspaces: a.store, Repositories: a.store, Places: a.store, Runs: true}
	for _, f := range change {
		f(&o)
	}
	if a.screens, err = code.New(o); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.ui.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: a.signIn(people[r.URL.Query().Get("as")]), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther) //nolint:gosec // G710: LocalPath checks it
	})
	mux.HandleFunc("/", ui.NotFound)
	a.screens.Routes(mux.Handle)
	a.Handler = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(httpx.Routes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := a.sessions.Load(authn.SessionToken(r)); ok {
			r = r.WithContext(core.WithPrincipal(r.Context(), p.(*core.Principal)))
		}
		mux.ServeHTTP(w, r)
	}))))
	return a
}

func (a *app) signIn(who admin.Ref) string {
	token := uuid.New().String()
	a.sessions.Store(token, &core.Principal{UserID: who.ID, UserName: who.Name, Credential: core.Session, CredentialID: uuid.New(), SignedInAt: time.Now()})
	return token
}

// signOut ends every session, as an administrator or the time does.
func (a *app) signOut() { a.sessions.Clear() }

func (a *app) Choices(back string) []authn.Choice {
	var out []authn.Choice
	for _, name := range []string{"Alice", "Bob", "Carol"} {
		out = append(out, authn.Choice{Name: name, URL: "/auth/login?as=" + name + "&return=" + url.QueryEscape(authn.LocalPath(back)), Ready: true})
	}
	return out
}
func (a *app) SignOutTarget(context.Context) *url.URL { return nil }
func (a *app) Me(_ context.Context, p *core.Principal) (*admin.Me, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var me admin.Me
	for _, x := range a.may[p.UserID] {
		me.May = append(me.May, string(x))
	}
	return &me, nil
}

// open is a browser in which somebody has signed in.
func open(t *testing.T, a *app, who string) *browser.Tab {
	t.Helper()
	return enter(browser.Serve(t, a), who)
}

func enter(site *browser.Site, who string) *browser.Tab {
	tab := site.Tab()
	tab.Open("/")
	tab.Follow("Continue with " + who)
	return tab
}

// visitor is a browser without a screen.
type visitor struct {
	t     testing.TB
	app   *app
	token string
}

func (a *app) visitor(t testing.TB, who admin.Ref) *visitor { return &visitor{t, a, a.signIn(who)} }

type answer struct {
	status int
	header http.Header
	body   string
}

func (v *visitor) send(method, path, contentType string, body io.Reader) answer {
	v.t.Helper()
	r := httptest.NewRequestWithContext(v.t.Context(), method, "https://gatehouse.example.com"+path, body)
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Origin", "https://gatehouse.example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if v.token != "" {
		r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: v.token})
	}
	w := httptest.NewRecorder()
	v.app.ServeHTTP(w, r)
	return answer{w.Code, w.Header(), strings.ReplaceAll(w.Body.String(), "<wbr>", "")} // see ui.Identifier
}

func (v *visitor) get(path string) answer {
	v.t.Helper()
	return v.send(http.MethodGet, path, "", nil)
}

func (v *visitor) post(path string, pairs ...string) answer {
	v.t.Helper()
	form := url.Values{httpx.FormTokenField: {httpx.FormToken(v.token)}}
	for i := 0; i < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	return v.send(http.MethodPost, path, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

func (a answer) has(t testing.TB, texts ...string) answer {
	t.Helper()
	for _, x := range texts {
		if !strings.Contains(a.body, x) {
			t.Errorf("%d without %q in:\n%s", a.status, x, main(a.body))
		}
	}
	return a
}

func (a answer) hasNot(t testing.TB, texts ...string) answer {
	t.Helper()
	for _, x := range texts {
		if strings.Contains(a.body, x) {
			t.Errorf("%d with %q in:\n%s", a.status, x, main(a.body))
		}
	}
	return a
}

// shown is the page without what its buttons copy: that is the text as it is.
func (a answer) shown() answer {
	a.body = copies.ReplaceAllString(a.body, "")
	return a
}

func (a answer) is(t testing.TB, status int) answer {
	t.Helper()
	if a.status != status {
		t.Errorf("the status is %d, want %d in:\n%s", a.status, status, main(a.body))
	}
	return a
}

// leads checks where a form led and what the next page will say.
func (a answer) leads(t testing.TB, to, message string) {
	t.Helper()
	if a.status != http.StatusSeeOther || a.header.Get("Location") != to || a.message(t) != message {
		t.Errorf("%d to %q with %q, want %q with %q\n%s", a.status, a.header.Get("Location"), a.message(t), to, message, main(a.body))
	}
}

// text is what a person reads of a page.
func text(body string) string {
	if _, rest, ok := strings.Cut(body, "<main"); ok {
		body = "<main" + rest
	}
	return strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString(inline.ReplaceAllString(body, ""), " "))), " ")
}

var (
	inline = regexp.MustCompile(`</?(?:a|b|bdi|code|mark|ins|del)(?: [^>]*)?>`)
	copies = regexp.MustCompile(` data-copy="[^"]*"`)
	tags   = regexp.MustCompile(`<[^>]*>`)
)

// main is the beginning of it, for the message of a test.
func main(body string) string {
	body = text(body)
	return body[:min(len(body), 1200)]
}

// message is what the page after a redirect will say.
func (a answer) message(t testing.TB) string {
	t.Helper()
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if !strings.HasSuffix(c.Name, "-flash") {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(c.Value)
		var f struct{ Text string }
		if err != nil || len(b) < 32 || json.Unmarshal(b[32:], &f) != nil {
			t.Fatalf("the message cannot be read: %v", err)
		}
		return f.Text
	}
	return ""
}

// field reads the value of a hidden field.
func (a answer) field(t testing.TB, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(a.body, `name="`+name+`" value="`)
	if !ok {
		t.Fatalf("there is no field %s in:\n%s", name, main(a.body))
	}
	value, _, _ := strings.Cut(rest, `"`)
	return value
}
