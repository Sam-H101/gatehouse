package integration

import (
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/authn"
)

// browser follows redirects and keeps cookies, and it can fill in a form.
type browser struct {
	t  *testing.T
	hc *http.Client
}

type page struct {
	status int
	url    *url.URL
	header http.Header
	body   string
}

func (r *replica) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{r.in.t, &http.Client{Transport: r.http.Transport, Timeout: 20 * time.Second, Jar: jar}}
}

func (b *browser) send(method, address string, form url.Values) page {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, address, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	if method == http.MethodPost {
		u := req.URL
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	}
	res, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return page{res.StatusCode, res.Request.URL, res.Header, string(text)}
}

func (b *browser) get(path string) page {
	b.t.Helper()
	return b.send(http.MethodGet, base+path, nil)
}

var (
	formAction = regexp.MustCompile(`(?s)<form[^>]*method="post"[^>]*action="([^"]*)"`)
	hidden     = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)"`)
)

// submit fills in the last form of a page.
func (b *browser) submit(p page, values url.Values) page {
	b.t.Helper()
	forms := formAction.FindAllStringSubmatchIndex(p.body, -1)
	if len(forms) == 0 {
		b.t.Fatalf("no form on %s: %d %s", p.url, p.status, p.body)
	}
	last := forms[len(forms)-1]
	to, err := p.url.Parse(html.UnescapeString(p.body[last[2]:last[3]]))
	if err != nil {
		b.t.Fatal(err)
	}
	for _, m := range hidden.FindAllStringSubmatch(p.body[last[0]:], -1) {
		values.Set(m[1], html.UnescapeString(m[2]))
	}
	return b.send(http.MethodPost, to.String(), values)
}

// atProvider follows the sign-in link of a page. A program that has just started needs a moment to get to know its provider, and answers 503 until then.
func (b *browser) atProvider(path string) (form page) {
	b.t.Helper()
	start := b.get(path)
	m := regexp.MustCompile(`href="(/auth/login[^"]*)"`).FindStringSubmatch(start.body)
	if m == nil {
		b.t.Fatalf("no sign-in on %s: %d %s", start.url, start.status, start.body)
	}
	eventually(b.t, "the provider is ready", 10*time.Second, func() bool {
		form = b.get(html.UnescapeString(m[1]))
		return form.status != http.StatusServiceUnavailable
	})
	return form
}

// signIn goes through the page of the provider and comes back.
func (r *replica) signIn(name, path string) (*browser, page) {
	r.in.t.Helper()
	b := r.browser()
	return b, b.submit(b.atProvider(path), url.Values{"login": {name + "@example.com"}, "password": {"password"}})
}

// An assistant asks for something that needs a person. The person follows the link, signs in, reads what will run, and allows it. Then, and
// only then, exactly that call runs, once.
func TestConfirmInTheBrowser(t *testing.T) {
	in := install(t, "")
	in.role("ask-me", `[{"action":"tool:call","resource":"tool/ledger_add","confirm":"user"}]`)
	r, other := in.start("a"), in.start("b")

	// Alice signs in for the first time, which makes her known.
	alice, home := r.signIn("alice", "/")
	if home.status != http.StatusOK || !strings.Contains(home.body, "<bdi>alice</bdi>") || !strings.Contains(home.body, "<h1>Dashboard</h1>") {
		t.Fatalf("start page: %d %s", home.status, home.body)
	}
	tok := in.token(app.TokenRequest{Agent: "helper", User: "alice@example.com", Roles: []string{"ask-me"}}).Text
	eventually(t, "the token is known", 5*time.Second, func() bool {
		return r.ask(tok, "tools/list", "").status == http.StatusOK && other.ask(tok, "tools/list", "").status == http.StatusOK
	})
	cs := r.connect(tok)
	const sneaky = "<script>alert(1)</script> \u202e42\u202c"
	call := func(cs *mcp.ClientSession, item string) string {
		t.Helper()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "ledger_add", Arguments: map[string]any{"item": item}})
		if err != nil {
			t.Fatal(err)
		}
		return text(res)
	}
	link := func(said string) string {
		t.Helper()
		m := regexp.MustCompile(regexp.QuoteMeta(base) + `(/confirm/[0-9a-f-]{36})`).FindStringSubmatch(said)
		if m == nil {
			t.Fatalf("no link in %q", said)
		}
		return m[1]
	}
	rows := func() int { return one[int](in, `SELECT count(*) FROM public.ledger`) }
	path := link(call(cs, sneaky))

	// Whoever is not signed in goes through the sign-in and lands on the same page.
	fresh, p := other.signIn("alice", path)
	if p.status != http.StatusOK || p.url.Path != path {
		t.Fatalf("after the sign-in: %s %d", p.url, p.status)
	}
	for _, part := range []string{"This call waits for your decision.", "ledger_add", "<bdi>helper</bdi>", `&lt;script&gt;alert(1)&lt;/script&gt; \u202e42\u202c`, "Allow this call once"} {
		if !strings.Contains(p.body, part) {
			t.Errorf("the page does not show %q:\n%s", part, p.body)
		}
	}
	if strings.Contains(p.body, "<script>") || strings.Contains(p.body, "\u202e") || strings.Contains(p.header.Get("Content-Security-Policy"), "unsafe") {
		t.Error("the page can be made to lie")
	}

	// Somebody else sees nothing, not even that it exists.
	bob, q := r.signIn("bob", path)
	unknown := bob.get("/confirm/" + newID())
	if q.status != http.StatusNotFound || unknown.status != http.StatusNotFound || !strings.Contains(unknown.body, "<h1>Not Found</h1>") {
		t.Errorf("another person: %d, an unknown call: %d", q.status, unknown.status)
	}
	// A form without the token of the session, as another page could send it.
	if a := alice.send(http.MethodPost, base+path, url.Values{"decision": {"approve"}}); a.status != http.StatusForbidden {
		t.Errorf("a form without its token: %d", a.status)
	}
	if said := call(cs, sneaky); link(said) != path || rows() != 0 {
		t.Errorf("before the decision: %q, %d rows", said, rows())
	}

	if p = fresh.submit(p, url.Values{"decision": {"approve"}, "comment": {"fine"}}); p.status != http.StatusOK || !strings.Contains(p.body, "This call was allowed.") {
		t.Fatalf("after the decision: %d %s", p.status, p.body)
	}
	if said := call(cs, "something else"); link(said) == path || rows() != 0 {
		t.Errorf("the decision was good for another call: %q, %d rows", said, rows())
	}
	if said := call(cs, sneaky); !strings.Contains(said, "42") || rows() != 1 {
		t.Errorf("after the decision: %q, %d rows", said, rows())
	}
	if said := call(cs, sneaky); link(said) == path || rows() != 1 {
		t.Errorf("the decision was good for two calls: %q, %d rows", said, rows())
	}
	if p = fresh.get(path); !strings.Contains(p.body, "the app has made it") || strings.Contains(p.body, `name="decision"`) {
		t.Errorf("afterwards: %s", p.body)
	}
	eventually(t, "the decision is in the audit log", 5*time.Second, func() bool {
		return one[string](in, `SELECT coalesce(string_agg(status || ' ' || decision, ', ' ORDER BY seq), '') FROM audit.events WHERE action = 'approval.approve'
			AND resource = $1 AND person_id = (SELECT id FROM iam.users WHERE display_name = 'alice')`, "approvals/"+strings.TrimPrefix(path, "/confirm/")) == "started allow, ok allow"
	})

	// Signing out ends the session on every replica at once.
	if p = alice.submit(home, url.Values{}); p.url.Path != "/" || !strings.Contains(p.body, "Continue with") {
		t.Errorf("sign-out: %s %d", p.url, p.status)
	}
	for _, c := range alice.hc.Jar.Cookies(home.url) {
		if c.Name == authn.SessionCookie && c.Value != "" {
			t.Error("the browser still has the cookie")
		}
	}
}
