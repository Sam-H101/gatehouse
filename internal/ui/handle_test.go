package ui

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// newUI makes the pages with an invented world behind them.
func newUI(t *testing.T, change ...func(*Options)) *UI {
	t.Helper()
	w := newWorld()
	o := w.options()
	for _, f := range change {
		f(&o)
	}
	u, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	w.pages = u
	return u
}

const cookie = "the-secret-session-of-alice"

// ask sends a request to a handler, as Alice with her cookie unless change says something else.
func ask(t *testing.T, h http.Handler, method, target, body string, change ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(core.WithPrincipal(t.Context(), session(alice, "Alice")), method, target, strings.NewReader(body))
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: cookie})
	for _, f := range change {
		f(r)
	}
	rec := httptest.NewRecorder()
	httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(h).ServeHTTP(rec, r)
	return rec
}

// form is a body with the right token.
func form(values ...string) string {
	q := url.Values{httpx.FormTokenField: {httpx.FormToken(cookie)}}
	for i := 0; i+1 < len(values); i += 2 {
		q.Add(values[i], values[i+1])
	}
	return q.Encode()
}

func as(p *core.Principal) func(*http.Request) {
	return func(r *http.Request) { *r = *r.WithContext(core.WithPrincipal(r.Context(), p)) }
}

func TestHandleLetsOnlySessionsAndOurFormsThrough(t *testing.T) {
	ran := false
	h := newUI(t).Handle(func(w http.ResponseWriter, _ *http.Request, p *core.Principal) error {
		ran = p.UserID == alice
		_, err := io.WriteString(w, "done")
		return err
	})
	token := session(alice, "Alice")
	token.Credential = core.APIToken
	for _, c := range []struct {
		name, method, body string
		change             func(*http.Request)
		code               int
		says               string
	}{
		{name: "a page", method: "GET", code: 200},
		{name: "our form", method: "POST", body: form("a", "1"), code: 200},
		{name: "nobody", method: "GET", change: as(nil), code: 401, says: "Your session has ended."},
		{name: "nobody with a form", method: "POST", body: form(), change: as(nil), code: 401, says: "Your session has ended."},
		{name: "an API token", method: "GET", change: as(token), code: 401},
		{name: "a form without the cookie", method: "POST", body: "a=1", change: func(r *http.Request) { r.Header.Del("Cookie") }, code: 401},
		{name: "a form without a token", method: "POST", body: "a=1", code: 403, says: "This page is out of date"},
		{name: "the token of another session", method: "POST", body: url.Values{httpx.FormTokenField: {httpx.FormToken("other")}}.Encode(), code: 403, says: "This page is out of date"},
		{name: "a token in the address", method: "POST", body: "a=1", change: func(r *http.Request) { r.URL.RawQuery = form() }, code: 403},
		{name: "another site", method: "POST", body: form(), change: func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, code: 403, says: "another web site"},
		{name: "another way to change something", method: "DELETE", code: 403},
		{name: "a form that is too large", method: "POST", body: form("a", strings.Repeat("x", formSize)), code: 413, says: "larger than 256 KiB"},
		{
			name: "one that does not say so", method: "POST", body: form("a", strings.Repeat("x", formSize)),
			change: func(r *http.Request) { r.ContentLength = -1 }, code: 413,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			ran = false
			res := ask(t, h, c.method, "/agents", c.body, func(r *http.Request) {
				if c.change != nil {
					c.change(r)
				}
			})
			if res.Code != c.code || ran != (c.code == 200) {
				t.Errorf("%d, the handler ran: %v\n%s", res.Code, ran, res.Body)
			}
			has(t, res.Body.String(), c.says)
			if c.code != 200 && !strings.HasPrefix(res.Header().Get("Content-Type"), "text/html") {
				t.Errorf("a person gets %s", res.Header().Get("Content-Type"))
			}
		})
	}
}

func TestErrorsBecomePages(t *testing.T) {
	menu := func(o *Options) {
		o.Menu, o.Account = []Entry{{AreaWork, "Tools", ToolsPath, "tool", nil, ""}}, account{}
	}
	for _, c := range []struct {
		name string
		err  error
		code int
		says []string
		not  string
	}{
		{"not there", core.Missing("agent"), 404, []string{"<h1>Not Found</h1>", "Agent not found."}, ""},
		{"not allowed", core.Errorf(core.Forbidden, "the agent <b> is not yours"), 403, []string{"The agent &lt;b&gt; is not yours."}, "<b>"},
		{"broken", errors.New("connection to 192.0.2.1 lost"), 500, []string{"Request <code>"}, "192.0.2.1"},
		{"wrapped", core.Errorf(core.Unavailable, "wait a moment").Because(errors.New("connection to 192.0.2.1 lost")), 503, []string{"Wait a moment."}, "192.0.2.1"},
		{"sign in again", core.Errorf(core.NeedsSignIn, "sign in again to make this change"), 403, []string{
			"<h1>Sign in again</h1>", "Sign in again to make this change.", `href="/auth/login?again=1&amp;return=%2Fagents%3Fq%3Da"`, "data-keep",
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newUI(t, menu).Handle(func(http.ResponseWriter, *http.Request, *core.Principal) error { return c.err })
			res := ask(t, h, "GET", "/agents?q=a", "", func(r *http.Request) { r.Header.Set("Accept", "text/html") })
			body := res.Body.String()
			if res.Code != c.code {
				t.Errorf("%d", res.Code)
			}
			has(t, body, append(c.says, `href="/tools"`, "Signed in as <bdi>Alice</bdi>")...) // inside the frame
			if c.not != "" {
				hasNot(t, body, c.not)
			}
			if limited := res.Header().Get("Retry-After") != ""; limited != (c.code == 503) {
				t.Errorf("Retry-After: %v", res.Header())
			}
		})
	}
	// What was sent can be sent again: the page leads back to the form.
	h := newUI(t).Handle(func(http.ResponseWriter, *http.Request, *core.Principal) error { return core.Missing("agent") })
	for referer, want := range map[string]string{
		"https://gatehouse.example.com/new/agent?kind=a": "/new/agent?kind=a", "": "/", "https://evil.example//evil.example/x": "/", "javascript:alert(1)": "/", "%zz": "/",
		"https://gatehouse.example.com/auth/logout": "/",
	} {
		res := ask(t, h, "POST", "/new/agent", form(), func(r *http.Request) { r.Header.Set("Referer", referer) })
		has(t, res.Body.String(), `<a class="button" href="`+want+`">Back to the form</a>`)
	}
}

// An answer that has begun cannot become an error page. The browser has to see that it is not whole.
func TestHandleBreaksOffWhatHasBegun(t *testing.T) {
	h := newUI(t).Handle(func(w http.ResponseWriter, _ *http.Request, _ *core.Principal) error {
		_, _ = io.WriteString(w, "a;b\n")
		return errors.New("the database went away")
	})
	defer func() {
		if e := recover(); e != http.ErrAbortHandler { //nolint:errorlint // a panic value
			t.Errorf("ended with %v", e)
		}
	}()
	r := httptest.NewRequestWithContext(core.WithPrincipal(t.Context(), session(alice, "Alice")), "GET", "/audit/export", nil)
	r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: cookie})
	h.ServeHTTP(httptest.NewRecorder(), r)
	t.Error("the answer looks complete")
}

func TestHomeForAPartOfAPage(t *testing.T) {
	part := func(r *http.Request) {
		r.Header.Set("HX-Request", "true")
		r.Header.Set("HX-Current-URL", "https://gatehouse.example.com/agents?q=a")
	}
	res := ask(t, http.HandlerFunc(newUI(t).Home), "GET", "/?return=%2Fagents", "", as(nil), part)
	if res.Code != 401 { // with 200, htmx would put the sign-in into the page
		t.Errorf("%d", res.Code)
	}
	has(t, res.Body.String(), "data-message", "Your session has ended.", `href="/?return=%2Fagents%3Fq%3Da" data-signin`)
}

func TestDoneAndStop(t *testing.T) {
	u := newUI(t)
	run := func(h Handler) *httptest.ResponseRecorder { return ask(t, u.Handle(h), "POST", "/new/agent", form()) }
	res := run(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return u.Done(w, r, "/agents/helper?tab=a", "Created.")
	})
	if res.Code != 303 || res.Header().Get("Location") != "/agents/helper?tab=a" || len(res.Result().Cookies()) != 1 {
		t.Errorf("%d %v", res.Code, res.Header())
	}
	for _, to := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`, "agents", ""} { // a screen could take the target from a form
		res := run(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
			return u.Done(w, r, to, "Created.")
		})
		if res.Code != 500 || res.Header().Get("Location") != "" {
			t.Errorf("%q: %d leads to %s", to, res.Code, res.Header().Get("Location"))
		}
	}
	res = run(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return u.Stop(w, r, "/agents", core.Errorf(core.Conflict, "it is in use"))
	})
	if f, ok := readFlash(cookie, res.Result().Cookies()[0].Value, now); res.Code != 303 || !ok || f.Tone != Bad || f.Text != "It is in use." {
		t.Errorf("%d %+v", res.Code, f)
	}
	for status, err := range map[int]error{404: core.Missing("agent"), 403: core.Errorf(core.Forbidden, "you do not have the right to do this")} {
		if res := run(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
			return u.Stop(w, r, "/agents", err)
		}); res.Code != status {
			t.Errorf("%v: %d", err, res.Code)
		}
	}
}

func TestRetryShowsTheFormAgain(t *testing.T) {
	u := newUI(t)
	show := func(err error) *httptest.ResponseRecorder {
		return ask(t, u.Handle(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
			return u.Retry(w, r, err, View{Title: "New agent", Body: templ.Join(
				InputField(Field{Name: "display_name", Label: "Name", Hint: "Shown to people", Value: `a"b`}), InputField(Field{Name: "slug", Label: "Short name"}))})
		}), "POST", "/new/agent", form())
	}
	res := show(&core.Error{Kind: core.Conflict, Field: "display_name", Message: "this name is taken"})
	body := res.Body.String()
	if res.Code != 409 {
		t.Errorf("%d", res.Code)
	}
	has(t, body, "<title>Error: New agent - Gatehouse</title>", `role="alert" tabindex="-1" data-focus`, `<a href="#f-display-name">Name: This name is taken.</a>`, `</svg> This name is taken.</p>`,
		`aria-invalid="true"`, `aria-describedby="f-display-name-hint f-display-name-fault"`, `id="f-display-name-fault"`, `value="a&#34;b"`)
	if n := strings.Count(body, `aria-invalid`); n != 1 {
		t.Errorf("%d fields are wrong", n)
	}
	// The list names a field as the page does, and not as the form does.
	body = show(Faults{{"slug", "Slug: this is needed."}, {"display_name", "Name: use another one."}, {"", "Try again."}, {"gone", "No such field."}}).Body.String()
	has(t, body, `<a href="#f-slug">Short name: this is needed.</a>`, `</svg> Short name: this is needed.</p>`, `<a href="#f-display-name">Name: use another one.</a>`, "<li>Try again.</li>", ">No such field.</a>")
	res = show(core.Errorf(core.Limited, "too many changes"))
	has(t, res.Body.String(), "This did not work", "Too many changes.")
	if res.Code != 429 || res.Header().Get("Retry-After") == "" {
		t.Errorf("%d %v", res.Code, res.Header())
	}
	for code, err := range map[int]error{404: core.Missing("agent"), 500: errors.New("x"), 403: core.Errorf(core.NeedsSignIn, "sign in again")} {
		if res := show(err); res.Code != code || strings.Contains(res.Body.String(), "display_name") {
			t.Errorf("%v: %d", err, res.Code)
		}
	}
}

// account says what somebody may do.
type account struct {
	may   []string
	tools []string
	err   error
}

func (a account) Me(context.Context, *core.Principal) (*admin.Me, error) {
	if a.err != nil {
		return nil, a.err
	}
	return &admin.Me{May: a.may, Tools: a.tools}, nil
}

func TestNavigation(t *testing.T) {
	menu := []Entry{
		{AreaWork, "Tools", ToolsPath, "tool", nil, ""},
		{AreaWork, "Workspaces", WorkspacesPath, "folder", []core.Action{core.AdminTools}, "files_"},
		{AreaAccess, "Agents", AgentsPath, "agent", SeeAccess, ""},
		{AreaAccess, "Clients", ClientsPath, "client", []core.Action{core.AdminClients}, ""},
		{AreaAccess, "Client requests", ClientRequestsPath, "client", []core.Action{core.AdminClients}, ""},
	}
	page := func(path, in string, a account) string {
		u := newUI(t, func(o *Options) { o.Menu, o.Account = menu, a })
		return ask(t, u.Handle(func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
			return u.Show(w, r, View{Title: "x", In: in})
		}), "GET", path, "").Body.String()
	}
	body := page("/", "", account{may: []string{"mcp:use"}})
	has(t, body, `href="/tools"`, `<a href="/" aria-current="page">`)
	hasNot(t, body, `href="/agents"`, `href="/clients"`, ">Access<", `href="/workspaces"`) // no heading over nothing
	has(t, page("/", "", account{tools: []string{"files_read"}}), `href="/workspaces"`)
	has(t, page("/", "", account{may: []string{"admin:tools"}}), `href="/workspaces"`)
	hasNot(t, page("/", "", account{tools: []string{"repo_files_read"}, may: []string{"tool:call"}}), `href="/workspaces"`)
	body = page("/agents/helper", "", account{may: []string{"admin:read"}})
	has(t, body, `<a href="/agents" aria-current="true">`, ">Access<")
	hasNot(t, body, `href="/clients"`)
	body = page("/clients/requests", "", account{may: []string{"admin:clients"}})
	has(t, body, `<a href="/clients/requests" aria-current="page">`)
	if strings.Count(body, "aria-current") != 1 {
		t.Error("two entries are current")
	}
	has(t, page("/new/agent", AgentsPath, account{may: []string{"admin:access"}}), `<a href="/agents" aria-current="true">`)
	body = page("/tools", "", account{err: errors.New("the policy is not there")})
	has(t, body, `href="/tools"`) // the page comes, with what everybody may see
	hasNot(t, body, `href="/agents"`)

	for name, e := range map[string]Entry{
		"no text": {AreaWork, "", "/x", "tool", nil, ""}, "another site": {AreaWork, "X", "//evil.example", "tool", nil, ""}, "no icon": {AreaWork, "X", "/x", "nothing", nil, ""}, "no area": {0, "X", "/x", "tool", nil, ""},
	} {
		o := newUI(t).o
		o.Menu, o.Account = []Entry{e}, account{}
		if _, err := New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	o := newUI(t).o
	o.Menu = menu
	if _, err := New(o); err == nil {
		t.Error("a menu that nobody filters")
	}
}

func TestChoices(t *testing.T) {
	var asked string
	h := newUI(t).Choices(func(_ context.Context, p *core.Principal, text string) ([]Choice, error) {
		asked = p.UserName + " " + text
		out := []Choice{{"id-1", `Dan "x" <b>`, "dan@example.com"}}
		for range pickAtMost {
			out = append(out, Choice{ID: "id-2", Text: "Another"})
		}
		return out, nil
	})
	res := ask(t, h, "GET", "/pick/people?q=+da+", "")
	if asked != "Alice da" || res.Code != 200 {
		t.Errorf("%d, asked for %q", res.Code, asked)
	}
	has(t, res.Body.String(), `data-id="id-1" data-text="Dan &#34;x&#34; &lt;b&gt;"`, "There are more.")
	if n := strings.Count(res.Body.String(), "data-id"); n != pickAtMost {
		t.Errorf("%d choices", n)
	}
	res = ask(t, newUI(t).Choices(func(context.Context, *core.Principal, string) ([]Choice, error) { return nil, nil }), "GET", "/pick/people", "")
	has(t, res.Body.String(), "Nothing fits")
	if res := ask(t, h, "GET", "/pick/people?q=a", "", as(nil)); res.Code != 401 {
		t.Errorf("nobody: %d", res.Code)
	}
}
