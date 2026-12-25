package ui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/snapshot"
)

var (
	alice, bob, helper = uuid.New(), uuid.New(), uuid.New()
	project            = uuid.New()
	now                = time.Date(2026, 5, 4, 12, 30, 0, 0, time.UTC)
)

// world is everything behind the pages, and it notes the order of what happens.
type world struct {
	choices   []authn.Choice
	target    *url.URL
	record    approvals.Record
	getErr    error
	decideErr error
	auditErr  error
	syncErr   error // of LogSync alone
	snapErr   error
	approvers map[uuid.UUID]bool // people with admin:approvals
	steps     []string
	events    []audit.Event
	decision  approvals.Decision
}

func (w *world) Choices(back string) []authn.Choice {
	out := slices.Clone(w.choices)
	for i := range out {
		out[i].URL += "&return=" + url.QueryEscape(back)
	}
	return out
}
func (w *world) SignOutTarget(context.Context) *url.URL { return w.target }

func (w *world) Get(_ context.Context, who *core.Principal, id uuid.UUID, may approvals.Approver) (approvals.Record, error) {
	if w.getErr != nil {
		return approvals.Record{}, w.getErr
	}
	if id != w.record.ID || who.UserID != w.record.User && !may(w.record.Project) {
		return approvals.Record{}, core.Missing("call")
	}
	return w.record, nil
}

func (w *world) Decide(_ context.Context, _ *core.Principal, _ uuid.UUID, d approvals.Decision, _ approvals.Approver) (approvals.Record, error) {
	w.steps = append(w.steps, "decide")
	w.decision = d
	return w.record, w.decideErr
}

func (w *world) LogSync(_ context.Context, e audit.Event) error {
	if w.auditErr != nil {
		return w.auditErr
	}
	w.steps, w.events = append(w.steps, "audit "+string(e.Status)), append(w.events, e)
	return w.syncErr
}

func (w *world) Log(_ context.Context, e audit.Event) error {
	if w.auditErr != nil {
		return w.auditErr
	}
	w.steps, w.events = append(w.steps, "audit "+string(e.Status)), append(w.events, e)
	return nil
}

type policy struct {
	authz.Authorizer
	w *world
}

func (p policy) Decide(who *core.Principal, q *authz.Query) authz.Decision {
	return authz.Decision{Allowed: p.w.approvers[who.UserID] && q.Action == core.AdminApprovals && q.Resource == "approvals" && q.Project == project}
}

type snapshots struct{ w *world }

func (s snapshots) Get() (*snapshot.Snapshot, error) {
	if s.w.snapErr != nil {
		return nil, s.w.snapErr
	}
	tools, _ := catalog.New(1, []*catalog.Tool{{Name: "files_write", Title: "Write a file", Description: "Replaces a file."}})
	return &snapshot.Snapshot{
		Version: 7, Policy: policy{w: s.w}, Catalog: tools,
		Users:    map[uuid.UUID]snapshot.User{alice: {Name: "Alice"}, bob: {Name: "Bob"}},
		Agents:   map[uuid.UUID]snapshot.Agent{helper: {Name: "Helper"}},
		Projects: map[uuid.UUID]snapshot.Project{project: {Name: "Handbook"}},
	}, nil
}

func newWorld() *world {
	return &world{
		choices: []authn.Choice{{Name: "Example", URL: "/auth/login?provider=0", Ready: true}},
		record: approvals.Record{
			ID: uuid.New(), Mode: core.ConfirmUser, Status: approvals.Pending, Project: project, User: alice, Agent: helper, Tool: "files_write",
			Args: json.RawMessage(`{"path":"a/b.txt","text":"hello"}`), CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		},
		approvers: map[uuid.UUID]bool{},
	}
}

// serve sends one request as somebody, through the same layers as in the gateway.
func (w *world) serve(t *testing.T, who *core.Principal, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	u, err := New(Options{SignIn: w, Snapshots: snapshots{w}, Decisions: w, Audit: w, Endpoint: "https://gatehouse.example.com/mcp", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", u.Home)
	mux.HandleFunc("GET /static/{file}", Static)
	mux.HandleFunc("GET /confirm/{id}", u.Confirm)
	mux.HandleFunc("POST /confirm/{id}", u.Decide)
	mux.HandleFunc("/", NotFound)
	req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: "session-of-somebody"})
	h := httpx.Front(httpx.FrontOptions{})(httpx.SecurityHeaders(true)(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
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
	has(t, res.Body.String(), "Signed in as <bdi>Alice &lt;script&gt;</bdi>", "https://gatehouse.example.com/mcp", `action="/auth/logout"`)
	hasNot(t, res.Body.String(), "Continue with")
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
	path := "/confirm/" + w.record.ID.String()
	inline := regexp.MustCompile(`(?i)<script|<style|\sstyle=|\son[a-z]+=|javascript:|(src|href)="(https?:)?//`)
	for name, res := range map[string]*httptest.ResponseRecorder{
		"sign-in": w.serve(t, nil, "GET", "/", nil), "start": w.serve(t, session(alice, "Alice"), "GET", "/", nil),
		"confirm": w.serve(t, session(alice, "Alice"), "GET", path, nil), "error": w.serve(t, nil, "GET", "/nowhere", nil),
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
	links := regexp.MustCompile(`href="(/static/[^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(links) != 2 {
		t.Fatalf("links: %v", links)
	}
	types := map[string]string{"app.css": "text/css; charset=utf-8", "icon.svg": "image/svg+xml"}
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

func TestConfirmPage(t *testing.T) {
	w := newWorld()
	path := "/confirm/" + w.record.ID.String()
	body := w.serve(t, session(alice, "Alice"), "GET", path, nil).Body.String()
	has(t, body, "<h1>Confirm a call</h1>", "waits for your decision", "<bdi>Helper</bdi>", "You", "files_write", "Write a file", "Replaces a file.", "<bdi>Handbook</bdi>",
		"&#34;path&#34;: &#34;a/b.txt&#34;", `value="approve"`, `value="deny"`, `name="_token"`, "4 May 2026, 12:29:00 UTC")

	for _, c := range []struct {
		name    string
		who     uuid.UUID
		mode    core.ConfirmMode
		status  approvals.Status
		may     bool
		code    int
		buttons bool
		says    string
	}{
		{"somebody else's confirmation", bob, core.ConfirmUser, approvals.Pending, false, 404, false, "Not Found"},
		{"an approver looks at a confirmation", bob, core.ConfirmUser, approvals.Pending, true, 200, false, "waits for a decision"},
		{"own call, somebody else approves", alice, core.ConfirmApproval, approvals.Pending, false, 200, false, "cannot approve a call that is made for you"},
		{"own call, although Alice may approve others", alice, core.ConfirmApproval, approvals.Pending, true, 200, false, "cannot approve a call that is made for you"},
		{"an approver", bob, core.ConfirmApproval, approvals.Pending, true, 200, true, "waits for your decision"},
		{"approved", alice, core.ConfirmUser, approvals.Approved, false, 200, false, "The assistant can make it now, once."},
		{"used", alice, core.ConfirmUser, approvals.Used, false, 200, false, "the assistant has made it"},
		{"denied", alice, core.ConfirmUser, approvals.Denied, false, 200, false, "was denied"},
		{"withdrawn", alice, core.ConfirmUser, approvals.Withdrawn, false, 200, false, "no longer wanted"},
		{"expired", alice, core.ConfirmUser, approvals.Expired, false, 200, false, "too late"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld()
			w.record.Mode, w.record.Status = c.mode, c.status
			w.approvers[c.who] = c.may
			res := w.serve(t, session(c.who, "Somebody"), "GET", "/confirm/"+w.record.ID.String(), nil)
			if res.Code != c.code || strings.Contains(res.Body.String(), `name="decision"`) != c.buttons {
				t.Errorf("%d, buttons %v", res.Code, !c.buttons)
			}
			has(t, res.Body.String(), c.says)
		})
	}

	w = newWorld()
	w.record.Agent, w.record.User, w.record.Tool, w.record.Project, w.record.Mode = uuid.New(), uuid.UUID{}, "gone_tool", uuid.UUID{}, core.ConfirmApproval
	w.approvers[bob] = true
	if res := w.serve(t, session(bob, "Bob"), "GET", "/confirm/"+w.record.ID.String(), nil); res.Code != 404 { // the grant is for one project
		t.Errorf("another project: %d", res.Code)
	}
	for _, id := range []string{"x", uuid.New().String(), strings.ToUpper(newWorld().record.ID.String())} {
		if res := w.serve(t, session(alice, "Alice"), "GET", "/confirm/"+id, nil); res.Code != 404 {
			t.Errorf("%s: %d", id, res.Code)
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
		if got := visible(json.RawMessage(in)); !strings.Contains(got, want) {
			t.Errorf("%q is shown as %q, want %q", in, got, want)
		}
	}
	w := newWorld()
	w.record.Args = json.RawMessage(`{"text":"</pre><button name=\"decision\">"}`)
	hasNot(t, w.serve(t, session(alice, "Alice"), "GET", "/confirm/"+w.record.ID.String(), nil).Body.String(), `</pre><button`)
}

func FuzzVisible(f *testing.F) {
	for _, s := range []string{`{"a":1}`, "{\"a\":\"\u202e\"}", "\xff", `{"a":`, `[]`, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range visible(json.RawMessage(s)) {
			if r != '\n' && (r < ' ' || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200b || r == '\uFFFD' && !strings.ContainsRune(s, '\uFFFD')) {
				t.Fatalf("%q lets %U through", s, r)
			}
		}
	})
}

func TestDecide(t *testing.T) {
	broken := errors.New("connection to 192.0.2.1 lost")
	for _, c := range []struct {
		name  string
		who   uuid.UUID
		form  url.Values
		link  string
		set   func(*world)
		code  int
		steps []string
		says  string
	}{
		{name: "approve", who: alice, form: url.Values{"decision": {"approve"}, "comment": {" fine\r\nby me "}}, code: 303, steps: []string{"audit started", "decide", "audit ok"}},
		{name: "deny", who: alice, form: url.Values{"decision": {"deny"}}, code: 303, steps: []string{"audit started", "decide", "audit ok"}},
		{name: "nothing chosen", who: alice, form: url.Values{}, code: 400, says: "Choose whether the call may run."},
		{name: "chosen by the link", who: alice, link: "?decision=approve", form: url.Values{}, code: 400},
		{name: "something else chosen", who: alice, form: url.Values{"decision": {"Approve"}}, code: 400},
		{name: "somebody else", who: bob, form: url.Values{"decision": {"approve"}}, code: 404},
		{name: "no audit log", who: alice, form: url.Values{"decision": {"approve"}}, set: func(w *world) { w.auditErr = broken }, code: 503, says: "Nothing was decided"},
		{
			name: "audit log slow", who: alice, form: url.Values{"decision": {"approve"}}, set: func(w *world) { w.syncErr = audit.ErrUnconfirmed },
			code: 503, steps: []string{"audit started", "audit refused"}, says: "Nothing was decided",
		},
		{name: "no policy", who: alice, form: url.Values{"decision": {"approve"}}, set: func(w *world) { w.snapErr = core.Errorf(core.Unavailable, "wait") }, code: 503},
		{
			name: "decided before", who: alice, form: url.Values{"decision": {"approve"}},
			set: func(w *world) {
				w.decideErr = core.Errorf(core.Conflict, "this call is no longer waiting for a decision")
			},
			code: 409, steps: []string{"audit started", "decide", "audit refused"}, says: "This call is no longer waiting for a decision.",
		},
		{
			name: "an error with an address in it", who: alice, form: url.Values{"decision": {"approve"}}, set: func(w *world) { w.decideErr = broken },
			code: 500, steps: []string{"audit started", "decide", "audit refused"}, says: "Internal",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld()
			if c.set != nil {
				c.set(w)
			}
			path := "/confirm/" + w.record.ID.String()
			res := w.serve(t, session(c.who, "Somebody"), "POST", path+c.link, c.form)
			if res.Code != c.code || !slices.Equal(w.steps, c.steps) {
				t.Errorf("%d %v\n%s", res.Code, w.steps, res.Body)
			}
			if c.code == 303 && res.Header().Get("Location") != path {
				t.Errorf("goes to %s", res.Header().Get("Location"))
			}
			has(t, res.Body.String(), c.says)
			hasNot(t, res.Body.String(), "192.0.2.1")
			for _, e := range w.events {
				if e.Concludes != (e.Status != audit.Started) {
					t.Errorf("the event %q concludes something: %v", e.Status, e.Concludes)
				}
				if e.User != alice || e.Resource != "approvals/"+w.record.ID.String() || e.Tool != "files_write" || e.PolicyVersion != 7 || e.RequestID == (uuid.UUID{}) {
					t.Errorf("event %+v", e)
				}
			}
		})
	}
	w := newWorld()
	w.serve(t, session(alice, "Alice"), "POST", "/confirm/"+w.record.ID.String(), url.Values{"decision": {"approve"}, "comment": {" fine\r\nby me "}})
	if w.decision != (approvals.Decision{Approve: true, Comment: "fine\nby me"}) || w.events[0].Action != "approval.approve" {
		t.Errorf("%+v", w.decision)
	}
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
