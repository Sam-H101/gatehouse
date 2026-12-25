package browser

import (
	"strings"
	"testing"
)

// The pages that the program itself has so far, with a real sign-in.
func TestGateway(t *testing.T) {
	t.Parallel()
	s := Gateway(t)
	b := s.Tab()
	b.Open("/")
	b.See("Sign in", "Continue with Example")
	b.Screens("gateway-sign-in")
	b.SignIn("alice")
	b.See("Address for MCP clients", Origin+"/mcp")
	b.Screens("gateway-start")
	b.Walk()
	b.Clipboard(true)
	b.Click("Copy the address for MCP clients")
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
