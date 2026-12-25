package browser

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// assistant is a real MCP client with a token and nothing else.
func assistant(t *testing.T, s *Installation, token string) (*mcp.ClientSession, error) {
	t.Helper()
	h := s.Client(t)
	h.Transport = bearer{token, h.Transport}
	c := mcp.NewClient(&mcp.Implementation{Name: "browser-test", Version: "1"}, nil)
	cs, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: Origin + "/mcp", HTTPClient: h, MaxRetries: -1}, nil)
	if err == nil {
		t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

func whoami(ctx context.Context, cs *mcp.ClientSession) string {
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		return "error: " + err.Error()
	}
	var out []string
	for _, c := range res.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			out = append(out, text.Text)
		}
	}
	return strings.Join(out, "\n")
}

// From an installation in which nobody has ever been to an assistant that works for somebody, and back, with nothing but the pages: no command, no
// REST API, no row in the database. An official MCP client uses what comes out of it.
func TestFromNothingToAWorkingAssistant(t *testing.T) {
	t.Parallel()
	s := Gateway(t)
	var before string
	if err := s.DB.Pool.QueryRow(t.Context(), `SELECT concat_ws(' ', (SELECT count(*) FROM iam.users), (SELECT count(*) FROM iam.agents), (SELECT count(*) FROM iam.api_tokens),
		(SELECT count(*) FROM policy.bindings), (SELECT count(*) FROM policy.roles WHERE NOT built_in))`).Scan(&before); err != nil || before != "0 0 0 0 0" {
		t.Fatalf("the installation is not empty: %q, %v", before, err)
	}

	alice, bob := s.Tab(), s.Tab()
	alice.Open("/")
	alice.SignIn("alice")
	alice.See("Dashboard", "Next steps")
	alice.Follow("New agent")
	alice.Fill("Name", "Release notes")
	alice.Fill("Short name", "release-notes")
	alice.Follow("Create agent")
	alice.See("The agent Release notes was created")
	alice.In("main").Follow("Give a role")
	alice.Fill("Role", "connect")
	alice.In("[role=listbox]").Click("connect")
	alice.Follow("Give the role")
	alice.See("Release notes now has the role connect")

	// Bob comes for the first time. He has an account at once, and no right that anybody has not given him.
	bob.Open("/")
	bob.SignIn("bob")
	bob.Miss("Audit log", "Who has which role")
	alice.Follow("People")
	alice.In("main").Follow("bob")
	alice.In("main").Follow("Give a role")
	alice.Fill("Role", "connect")
	alice.In("[role=listbox]").Click("connect")
	alice.Follow("Give the role")
	alice.See("bob now has the role connect")

	// He makes the token himself, because nobody can make one in his name.
	bob.Follow("My account")
	bob.In("main nav").Follow("API tokens")
	bob.Follow("Create a token")
	bob.Fill("Name", "Laptop")
	bob.Follow("Create token")
	token := Get[string](bob, `document.querySelector("[data-secret]").value`)

	cs, err := assistant(t, s, token)
	if err != nil {
		t.Fatal(err)
	}
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != "whoami" {
		t.Fatalf("the tools are %+v, %v", list, err)
	}
	if got := whoami(t.Context(), cs); !strings.Contains(got, "The agent Release notes acts for bob.") {
		t.Fatalf("whoami says %s", got)
	}

	// Taking away works as well, within a second each time.
	within := func(what, want string) {
		t.Helper()
		got := ""
		for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if got = whoami(t.Context(), cs); strings.Contains(got, want) {
				return
			}
		}
		t.Errorf("%s: a second later the call still gets %q", what, got)
	}
	alice.Follow("Who has which role")
	alice.In("tbody tr:has(a[href^='/people/']):not(:has(a[href*='release-notes']))").Click("Take away")
	alice.In("dialog[open]").Follow("Take away")
	alice.See("no longer has the role connect")
	within("without the role", "unknown tool")
	bob.Follow("I have stored it")
	bob.In("tbody tr").Click("Revoke")
	bob.In("dialog[open]").Follow("Revoke")
	bob.See("was revoked")
	within("without the token", "Unauthorized")
	if _, err := assistant(t, s, token); err == nil {
		t.Error("the token still opens a connection")
	}
}

// What only the whole program has: a real sign-in, and the way back from the provider.
func TestGateway(t *testing.T) {
	t.Parallel()
	s := Gateway(t)
	b := s.Tab()
	b.Open("/")
	b.See("Sign in", "Continue with Example")
	b.Screens("gateway-sign-in")
	b.SignIn("alice")
	b.See("Dashboard", "Next steps", "Connect an assistant")
	b.Screens("gateway-start")
	b.Walk()
	b.Follow("See how to connect")
	b.See("Address of Gatehouse for assistants", Origin+"/mcp")
	b.Clipboard(true)
	b.Click("Copy the address for assistants")
	b.See("Copied.")

	b.Expect(404)
	b.Open("/confirm/01890000-0000-7000-8000-000000000001")
	b.See("Not Found")

	other := s.Tab() // a browser of its own: nobody is signed in there
	other.Open("/confirm/01890000-0000-7000-8000-000000000001")
	other.At("/?return=%2Fconfirm%2F01890000-0000-7000-8000-000000000001")
	other.Expect(404)
	other.Follow("Continue with Example")
	other.password("bob")
	other.At("/confirm/01890000-0000-7000-8000-000000000001") // back where the link led to
	other.See("Signed in as bob")
	other.Open("/")
	other.Follow("Sign out")
	other.See("Continue with Example")
	if n := Get[int](b, `document.cookie.length`); n != 0 {
		t.Error("a script can read a cookie")
	}
	b.Open("/")
	b.See("Signed in as alice") // Bob's sign-out was his own

	// The browser goes to the provider and back, and what waits in the tab waits for this person.
	b.Eval(`sessionStorage.setItem("gatehouse.form", JSON.stringify({ page: "/", form: "/nowhere", person: document.documentElement.dataset.person, at: Date.now(), wait: true, fields: [] }))`)
	b.Open("/auth/login?again=1&return=%2F")
	if at := b.URL(); !strings.HasPrefix(at, "http://idp.localhost:") {
		t.Fatalf("signing in again begins at %s", at)
	}
	b.Eval(`history.length`)
	b.password("alice")
	b.At("/")
	b.See("Signed in as alice")
	if k := Get[string](b, kept); k != "" {
		t.Errorf("the tab still keeps %s", k)
	}
}
