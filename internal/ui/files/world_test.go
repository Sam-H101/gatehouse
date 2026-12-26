package files_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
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
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/files"
)

// app is a small application around the screens, with the real service, the real tools, a database, and a datanode in memory.
type app struct {
	http.Handler
	*resourcestest.World
	t        testing.TB
	ui       *ui.UI
	screens  *files.Screens
	sessions sync.Map // token to *core.Principal
}

const everything = `[{"action":"tool:call","resource":"tool/**"}]`

// allow writes the grants for some tools. more is what each of them has as well: a condition, or a confirmation.
func allow(more string, tools ...string) string {
	var out []string
	for _, x := range tools {
		out = append(out, `{"action":"tool:call","resource":"tool/`+x+`"`+more+`}`)
	}
	return "[" + strings.Join(out, ",") + "]"
}

// team is who works here: writer uses all tools, reader those that read, limited only some paths, and stranger those of another project.
var team = []calls.Role{
	{Who: "writer", Project: resourcestest.Docs, Grants: everything},
	{Who: "reader", Project: resourcestest.Docs, Grants: allow("", "files_list", "files_stat", "files_search", "files_read", "files_trash", "files_restore", "files_workspaces", "repo_*")},
	{Who: "limited", Project: resourcestest.Docs, Grants: allow(`,"where":{"path":["open/**","notes/*.md"]}`, "*")},
	{Who: "drafter", Project: resourcestest.Docs, Grants: strings.TrimSuffix(allow("", "files_list", "files_stat", "files_read", "files_trash"), "]") + "," +
		strings.TrimPrefix(allow(`,"where":{"path":["open/**"]}`, "files_write", "files_delete", "files_restore"), "[")},
	{Who: "stranger", Project: resourcestest.Finance, Grants: everything},
	{Who: "auditor", Project: resourcestest.Docs, Grants: `[{"action":"admin:read","resource":"**"}]`},
	{Who: "coder", Project: resourcestest.Docs, Grants: allow("", "repo_*")},
	{Who: "guest", Project: resourcestest.Docs, Grants: allow("", "whoami")},
}

func newApp(t testing.TB, change ...func(*files.Options)) *app {
	t.Helper()
	a := &app{World: resourcestest.New(t), t: t}
	a.Now = time.Now() // the pages say how long ago something was, and some of it is what the database wrote
	a.Roles(t, team...)
	var err error
	a.ui, err = ui.New(ui.Options{SignIn: a, Account: a, Menu: files.Menu, Now: a.Clock, Start: func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return a.ui.Show(w, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}})
	if err != nil {
		t.Fatal(err)
	}
	o := files.Options{UI: a.ui, Workspaces: a.Service, Files: a.Service, Repositories: a.Service, Content: a.Service, Projects: a.Service, Stores: true}
	for _, f := range change {
		f(&o)
	}
	if a.screens, err = files.New(o); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.ui.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: a.signIn(r.Context().Value(whoKey{}).(string)), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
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

type whoKey struct{}

// of is the application for a browser in which who signs in.
func (a *app) of(who string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), whoKey{}, who)))
	})
}

func (a *app) signIn(who string) string {
	token := uuid.New().String()
	p := a.As(a.t, who)
	p.CredentialID = uuid.New()
	a.sessions.Store(token, p)
	return token
}

func (a *app) Choices(back string) []authn.Choice {
	return []authn.Choice{{Name: "Example", URL: "/auth/login?return=" + url.QueryEscape(authn.LocalPath(back)), Ready: true}}
}

func (a *app) SignOutTarget(context.Context) *url.URL { return nil }

// Me says for the menu and the buttons what somebody can do somewhere. As the real one, it has tools in a list of their own.
func (a *app) Me(_ context.Context, p *core.Principal) (*admin.Me, error) {
	snap, err := a.Get()
	if err != nil {
		return nil, err
	}
	me := &admin.Me{Tools: snap.Policy.VisibleTools(p, a.Clock())}
	for _, x := range snap.Policy.(*authz.Policy).Actions(authz.UserSubject, p.UserID, a.Clock()) {
		if x != core.ToolCall {
			me.May = append(me.May, string(x))
		}
	}
	return me, nil
}

// visitor is a browser without a screen.
type visitor struct {
	t     testing.TB
	app   *app
	token string
}

func (a *app) visitor(who string) *visitor { return &visitor{a.t, a, a.signIn(who)} }

type answer struct {
	t      testing.TB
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
	return answer{v.t, w.Code, w.Header(), strings.ReplaceAll(w.Body.String(), "<wbr>", "")}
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

// bring sends the parts in their order behind the token, as a browser does. A part "content=a.txt" is a file with that name.
func (v *visitor) bring(path string, parts ...string) answer {
	v.t.Helper()
	return v.raw(path, append([]string{httpx.FormTokenField, httpx.FormToken(v.token)}, parts...)...)
}

func (v *visitor) raw(path string, parts ...string) answer {
	v.t.Helper()
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	for i := 0; i < len(parts); i += 2 {
		name, file, isFile := strings.Cut(parts[i], "=")
		create := m.CreateFormField
		if isFile {
			create = func(name string) (io.Writer, error) { return m.CreateFormFile(name, file) }
		}
		w, err := create(name)
		if err != nil {
			v.t.Fatal(err)
		}
		_, _ = io.WriteString(w, parts[i+1])
	}
	_ = m.Close()
	return v.send(http.MethodPost, path, m.FormDataContentType(), &b)
}

func (a answer) is(status int) answer {
	a.t.Helper()
	if a.status != status {
		a.t.Errorf("the answer is %d and not %d:\n%s", a.status, status, content(a.body))
	}
	return a
}

func (a answer) has(texts ...string) answer {
	a.t.Helper()
	for _, x := range texts {
		if !strings.Contains(a.body, x) {
			a.t.Errorf("%d without %q in:\n%s", a.status, x, content(a.body))
		}
	}
	return a
}

func (a answer) hasNot(texts ...string) answer {
	a.t.Helper()
	for _, x := range texts {
		if strings.Contains(a.body, x) {
			a.t.Errorf("%d with %q in:\n%s", a.status, x, content(a.body))
		}
	}
	return a
}

// leads checks where a form led and what the next page will say.
func (a answer) leads(to, message string) {
	a.t.Helper()
	if a.status != http.StatusSeeOther || a.header.Get("Location") != to || a.message() != message {
		a.t.Errorf("%d to %q with %q, want %q with %q\n%s", a.status, a.header.Get("Location"), a.message(), to, message, content(a.body))
	}
}

var tags = regexp.MustCompile(`(?s)<svg.*?</svg>|<[^>]*>|\s+`)

// content is the text of the page, for a message about it.
func content(body string) string {
	if i := strings.Index(body, "<main"); i >= 0 {
		body = body[i:]
	}
	body = strings.Join(strings.Fields(tags.ReplaceAllString(body, " ")), " ")
	return body[:min(len(body), 1200)]
}

// message is what the page after a redirect will say.
func (a answer) message() string {
	a.t.Helper()
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if !strings.HasSuffix(c.Name, "-flash") {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(c.Value)
		var f struct{ Text string }
		if err != nil || len(b) < 32 || json.Unmarshal(b[32:], &f) != nil {
			a.t.Fatalf("the message cannot be read: %v", err)
		}
		return f.Text
	}
	return ""
}

// reports is a workspace with some files.
func (a *app) reports() *admin.Workspace {
	a.t.Helper()
	w := a.Workspace(a.t, "reports", resourcestest.Docs, func(e *admin.WorkspaceEdit) {
		e.Name, e.Description = "Monthly reports", "Reports for the management, one folder for each month."
	})
	a.Node.Put(w.ID, map[string]string{
		"summary.md": "# Summary\n\nAll is well.\n", "2026/may/costs.csv": "team,costs\nweb,100\n", "2026/may/logo.png": "\x89PNG\x00\x01", "2026/june/costs.csv": "team,costs\nweb,90\n",
		"open/plan.md": "# Plan\n", "notes/a.md": "a\n", "notes/b.txt": "b\n", "windows.txt": "one\r\ntwo\r\n",
	})
	return w
}

// shop is a repository with some commits and a mirror that is fresh.
func (a *app) shop() *admin.Repository {
	a.t.Helper()
	x := a.Repository(a.t, "shop", resourcestest.Docs, func(e *admin.RepositoryEdit) {
		e.Name, e.Description = "Web shop", "The shop of our customers, in Go."
	})
	one := a.Node.Commit(x.ID, "Alice Example", "Begin", map[string]string{"README.md": "# Shop\n", "open/main.go": "package main\n\nfunc main() {}\n"})
	a.Node.Commit(x.ID, "Bob Example", "Add prices", map[string]string{"open/price.go": "package main\n\n// Price is in cents.\ntype Price int\n", "secret/keys.go": "package secret // Price\n", "logo.png": "\x89PNG\x00"})
	a.Node.Ref(x.ID, "refs/tags/v1.0", one)
	a.synced(x, `requested_at = NULL, started_at = now() - interval '5 minutes', succeeded_at = now() - interval '4 minutes', finished_at = now() - interval '4 minutes', next_at = now() + interval '11 minutes', default_ref = 'main', refs = 2, size_bytes = 734003`)
	return x
}

// synced writes how the mirror of a repository is.
func (a *app) synced(x *admin.Repository, set string, args ...any) {
	a.t.Helper()
	a.Exec(a.t, `UPDATE tools.repository_sync SET `+set+` WHERE repository_id = $1`, append([]any{x.ID}, args...)...)
}

// join makes one list of grants out of two.
func join(a, b string) string { return strings.TrimSuffix(a, "]") + "," + strings.TrimPrefix(b, "[") }
