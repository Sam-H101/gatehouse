package console_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/console"
)

func id(n int) uuid.UUID { return uuid.MustParse(fmt.Sprintf("01890000-0000-7000-8000-%012d", n)) }

// app is the console with a service in memory. The real one is tested for itself, and with the whole program in test/browser.
type app struct {
	http.Handler
	may      []string
	sessions sync.Map // token to *core.Principal

	mu     sync.Mutex
	agents []admin.MyAgent
	tools  map[string][]admin.ConsoleTool // by the slug of the agent
	runs   []admin.ToolRun
	answer func(admin.ToolRun) (*admin.ToolOutcome, error)
}

func newApp(t testing.TB) *app {
	t.Helper()
	a := &app{tools: map[string][]admin.ConsoleTool{}}
	for _, x := range core.Actions[1:] {
		a.may = append(a.may, string(x))
	}
	var pages *ui.UI
	start := func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return pages.Show(w, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}
	pages, err := ui.New(ui.Options{SignIn: a, Start: start, Account: a, Menu: console.Menu})
	if err != nil {
		t.Fatal(err)
	}
	screens, err := console.New(console.Options{UI: pages, Console: a, Agents: a})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", pages.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: a.signIn(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther) //nolint:gosec // G710: LocalPath checks it
	})
	mux.HandleFunc("/", ui.NotFound)
	screens.Routes(mux.Handle)
	a.Handler = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(httpx.Routes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := a.sessions.Load(authn.SessionToken(r)); ok {
			r = r.WithContext(core.WithPrincipal(r.Context(), p.(*core.Principal)))
		}
		mux.ServeHTTP(w, r)
	}))))
	return a
}

func (a *app) signIn() string {
	token := uuid.New().String()
	a.sessions.Store(token, &core.Principal{UserID: id(1), UserName: "Alice Example", Credential: core.Session, CredentialID: uuid.New(), SignedInAt: time.Now()})
	return token
}

func (a *app) Choices(back string) []authn.Choice {
	return []authn.Choice{{Name: "Example", URL: "/auth/login?return=" + url.QueryEscape(authn.LocalPath(back)), Ready: true}}
}
func (a *app) SignOutTarget(context.Context) *url.URL { return nil }
func (a *app) Me(context.Context, *core.Principal) (*admin.Me, error) {
	return &admin.Me{May: a.may}, nil
}

func (a *app) AgentsForMe(context.Context, *core.Principal) ([]admin.MyAgent, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.agents), nil
}

func (a *app) ConsoleTools(_ context.Context, _ *core.Principal, agent string, l admin.Listing) (out admin.Page[admin.ConsoleTool], err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !slices.ContainsFunc(a.agents, func(x admin.MyAgent) bool { return x.Slug == agent }) {
		return out, core.Missing("agent")
	}
	for _, t := range a.tools[agent] {
		if t.Name <= l.After || !strings.Contains(strings.ToLower(t.Name+"\n"+t.Title), strings.ToLower(l.Search)) {
			continue
		}
		if len(out.Items) == 20 {
			out.Next = out.Items[19].Name
			break
		}
		out.Items = append(out.Items, t)
	}
	return out, nil
}

func (a *app) RunTool(_ context.Context, _ *core.Principal, r admin.ToolRun) (*admin.ToolOutcome, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.runs = append(a.runs, r)
	return a.answer(r)
}

func (a *app) last(t testing.TB) admin.ToolRun {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.runs) == 0 {
		t.Fatal("nothing ran")
	}
	return a.runs[len(a.runs)-1]
}

func (a *app) count() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.runs) }

func (a *app) add(agent, name, title, description, schema string, change ...func(*admin.ConsoleTool)) {
	t := admin.ConsoleTool{Tool: admin.Tool{Name: name, Title: title, Description: description, Family: "files", ReadOnly: true, Input: json.RawMessage(schema)}}
	for _, f := range change {
		f(&t)
	}
	a.tools[agent] = append(a.tools[agent], t)
	slices.SortFunc(a.tools[agent], func(x, y admin.ConsoleTool) int { return strings.Compare(x.Name, y.Name) })
}

func changes(t *admin.ConsoleTool)  { t.ReadOnly = false }
func destroys(t *admin.ConsoleTool) { t.ReadOnly, t.Destructive = false, true }
func asks(m core.ConfirmMode) func(*admin.ConsoleTool) {
	return func(t *admin.ConsoleTool) { t.Confirm = m }
}

const (
	readSchema = `{"type":"object","additionalProperties":false,"required":["workspace","path"],"properties":{
		"workspace":{"type":"string","minLength":1,"maxLength":64,"description":"Name of the workspace, as files_workspaces lists it."},
		"path":{"type":"string","minLength":1,"maxLength":1024,"description":"The file, relative to the top of the workspace, such as docs/plan.md."},
		"offset":{"type":"integer","minimum":0,"default":0,"description":"Where to begin, in bytes."},
		"as_file":{"type":"boolean","default":false,"description":"Attach the content as a file, also when it is text."}}}`
	orderSchema = `{"type":"object","additionalProperties":false,"required":["customer","positions","speed"],"properties":{
		"customer":{"type":"integer","minimum":1,"description":"Number of the customer."},
		"positions":{"type":"array","items":{"type":"object","properties":{"article":{"type":"string"},"count":{"type":"integer"}}},"description":"What is ordered."},
		"speed":{"enum":["normal","express"],"description":"How it is sent."},
		"note":{"type":"string","description":"A text for the people in the warehouse."},
		"tags":{"type":"array","items":{"type":"string","maxLength":40},"description":"Words to find the order again."},
		"extras":{"type":"array","items":{"enum":["gift wrap","insurance","signature"]},"description":"What the customer wants besides."},
		"gross":{"type":"boolean","description":"The prices contain the tax."},
		"until":{"type":"string","maxLength":40,"format":"date","description":"When it has to be there."}}}`
)

// company is an app like that of a small company.
func company(t testing.TB) *app {
	t.Helper()
	a := newApp(t)
	a.agents = []admin.MyAgent{
		{Ref: admin.Ref{ID: id(11), Slug: "helper", Name: "Team helper"}, Tools: 5},
		{Ref: admin.Ref{ID: id(12), Slug: "orders", Name: "Order desk"}, Tools: 1},
		{Ref: admin.Ref{ID: id(13), Slug: "nightly", Name: "Nightly report"}},
	}
	a.add("helper", "whoami", "Who am I", "Says for whom the agent works, and what it may use.", `{"type":"object","additionalProperties":false,"properties":{}}`)
	a.add("helper", "files_read", "Read a file", "Reads a file of a workspace. Long files come in parts.", readSchema)
	a.add("helper", "files_delete", "Delete a file", "Moves a file or an empty folder to the trash.", readSchema, destroys, asks(core.ConfirmUser))
	a.add("helper", "shop_order", "Place an order", "Places an order in the shop.", orderSchema, changes, func(t *admin.ConsoleTool) {
		t.Project = &admin.Ref{ID: id(31), Slug: "web-shop", Name: "Web shop"}
	})
	a.add("helper", "report_publish", "Publish a report", "Sends a report to everybody.", `{"type":"object","properties":{}}`, changes, asks(core.ConfirmApproval))
	a.add("orders", "shop_order", "Place an order", "Places an order in the shop.", orderSchema, changes)
	a.answer = func(r admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{
			Request: id(501), Event: new(id(601)), Text: "# Plan\n\n1. Write it down.\n2. Do it.\n", Structured: json.RawMessage(`{"path":"docs/plan.md","size":34,"truncated":false}`),
			TookMS: 41, Answer: allowed(r.Tool),
		}, nil
	}
	return a
}

func allowed(tool string) *admin.Answer {
	return &admin.Answer{Allowed: true, Reason: authz.Allowed, Text: "It is allowed.", PolicyVersion: 12, Steps: []admin.Step{
		{Side: authz.UserSubject, Via: "group engineering", Role: "file-reader", Grant: authz.Grant{Action: "tool:call", Resource: "tool/" + tool}, Matched: true},
		{Side: authz.UserSubject, Via: "user Alice Example", Role: "no-secrets", Grant: authz.Grant{Effect: "deny", Action: "tool:call", Resource: "tool/**"}, Why: "the argument path does not match"},
		{Side: authz.AgentSubject, Via: "agent Team helper", Role: "helper", Grant: authz.Grant{Action: "tool:call", Resource: "tool/files_*"}, Matched: true},
	}}
}

func refused(kind core.Kind, message, reason string) func(admin.ToolRun) (*admin.ToolOutcome, error) {
	return func(admin.ToolRun) (*admin.ToolOutcome, error) {
		return &admin.ToolOutcome{
			Request: id(502), Problem: &admin.ToolProblem{Kind: kind, Message: message}, TookMS: 3,
			Answer: &admin.Answer{Text: reason, Reason: authz.NoAgentGrant, AgentHidden: true, Steps: []admin.Step{}},
		}, nil
	}
}

// visitor is a browser without a screen.
type visitor struct {
	t     testing.TB
	app   *app
	token string
}

func (a *app) visitor(t testing.TB) *visitor { return &visitor{t, a, a.signIn()} }

type answer struct {
	t      testing.TB
	status int
	body   string
}

func (v *visitor) send(method, path string, form url.Values) answer {
	v.t.Helper()
	r := httptest.NewRequestWithContext(v.t.Context(), method, "https://gatehouse.example.com"+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://gatehouse.example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: v.token})
	w := httptest.NewRecorder()
	v.app.ServeHTTP(w, r)
	return answer{v.t, w.Code, w.Body.String()}
}

func (v *visitor) get(path string) answer { v.t.Helper(); return v.send(http.MethodGet, path, nil) }

func (v *visitor) post(path string, pairs ...string) answer {
	v.t.Helper()
	form := url.Values{httpx.FormTokenField: {httpx.FormToken(v.token)}}
	for i := 0; i < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	return v.send(http.MethodPost, path, form)
}

var (
	within = regexp.MustCompile(`</?(?:wbr|bdi)>`) // stand within a word
	tags   = regexp.MustCompile(`<[^>]*>`)
)

// text is what a person reads in the content of the page.
func (a answer) text() string {
	_, body, _ := strings.Cut(a.body, "<main")
	return strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString(within.ReplaceAllString(body, ""), " "))), " ")
}

func (a answer) has(status int, texts ...string) answer {
	a.t.Helper()
	if a.status != status {
		a.t.Errorf("status %d", a.status)
	}
	for _, x := range texts {
		if !strings.Contains(a.text(), x) {
			a.t.Errorf("no %q in: %s", x, a.text())
		}
	}
	return a
}

func (a answer) hasNot(texts ...string) answer {
	a.t.Helper()
	for _, x := range texts {
		if strings.Contains(a.text(), x) {
			a.t.Errorf("%q is in: %s", x, a.text())
		}
	}
	return a
}

// value is what stands in a field: in the attribute value of an input, or within a textarea.
func (a answer) value(name string) string {
	a.t.Helper()
	quoted := regexp.QuoteMeta(html.EscapeString(name))
	for _, tag := range regexp.MustCompile(`<input[^>]*>`).FindAllString(a.body, -1) {
		if regexp.MustCompile(` name="` + quoted + `"`).MatchString(tag) {
			if m := regexp.MustCompile(` value="([^"]*)"`).FindStringSubmatch(tag); m != nil {
				return html.UnescapeString(m[1])
			}
		}
	}
	if m := regexp.MustCompile(`(?s)<textarea[^>]* name="` + quoted + `"[^>]*>\n?(.*?)</textarea>`).FindStringSubmatch(a.body); m != nil {
		return html.UnescapeString(m[1])
	}
	a.t.Errorf("there is no field %s", name)
	return ""
}
