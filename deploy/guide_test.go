package deploy

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/test/browser"
)

// TestGettingStarted goes the way of docs/getting-started.md with a real browser, from an empty installation: an agent, a role, a token, a call, its
// place in the audit log, a refusal and the reason for it. It also looks for every button and page that the guide names.
func TestGettingStarted(t *testing.T) {
	if !joined(t) {
		t.Skip("internal/app does not serve the screens of internal/ui/access yet")
	}
	guide := read(t, "../docs/getting-started.md")
	from, to := strings.Index(guide, "## 3. "), strings.Index(guide, "### Without the web pages")
	if from < 0 || to < from {
		t.Fatal("the guide has other headings now")
	}
	guide = guide[from:to]

	s := browser.Gateway(t, func(c *config.Config) { c.Auth.Issuers[0].Name = "Example sign-in" }) // as in deploy/compose/gatehouse.yaml
	b := s.Tab()
	var seen strings.Builder
	look := func() { seen.WriteString(strings.Join(strings.Fields(b.Text()), " ") + "\n") }
	follow := func(name string) { look(); b.Follow(name) }

	b.Open("/")
	look()
	b.SignIn("alice")
	b.See("Dashboard")

	follow("Agents")
	b.In("#agents").Follow("New agent")
	b.Fill("Name", "My assistant")
	b.Fill("Short name", "my-assistant")
	follow("Create agent")
	b.See("The agent My assistant was created")

	b.In("main").Follow("Give a role")
	b.Fill("Role", "connect")
	b.See("The least that an assistant needs")
	b.In("[role=listbox]").Click("connect")
	follow("Give the role")
	b.See("My assistant now has the role connect")

	follow("My account")
	b.In("main nav").Follow("API tokens")
	follow("Create a token")
	b.Fill("Name", "First try")
	follow("Create token")
	token := browser.Get[string](b, `document.querySelector("[data-secret]").value`)
	if !strings.HasPrefix(token, "ght_") {
		t.Fatal("the page after creating a token does not have it")
	}
	if text := browser.Get[string](b, request(t, guide, token)); !strings.Contains(text, "The agent My assistant acts for alice.") {
		t.Fatalf("the request of the guide gets %s", text)
	}

	follow("Audit log")
	b.Eval(`document.querySelector("#events tbody tr td:nth-child(2) code")?.closest("tr").querySelector("a").click()`)
	b.See("Everything that belongs to it", "My assistant", "Done")

	follow("Who has which role")
	b.In("tbody tr:has(a[href*='my-assistant'])").Click("Take away")
	look()
	b.In("dialog[open]").Follow("Take away")
	text := ""
	for range 40 { // the change needs a moment
		if text = browser.Get[string](b, request(t, guide, token)); strings.Contains(text, "unknown tool") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(text, "unknown tool") {
		t.Fatalf("without the role, the request of the guide gets %s", text)
	}

	follow("Audit log")
	b.See("Denied", "None of the agent's roles allows it.")
	look()
	b.Eval(`[...document.querySelectorAll("#events tbody tr")].find((r) => r.textContent.includes("Denied")).querySelector("a").click()`)
	b.See("See which roles were looked at")
	follow("See which roles were looked at")
	b.See("No role of the agent says anything about it.")

	follow("Simulator")
	b.See("Nothing is called")
	look()

	// A program that nobody has approved. Its address does not have to exist, because nothing is fetched before the approval.
	b.Expect(403)
	b.Open("/oauth/authorize?response_type=code&client_id=https%3A%2F%2Fclients.example.com%2Fapp.json&redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcallback" +
		"&scope=mcp+offline_access&state=0123456789abcdef&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256" +
		"&resource=https%3A%2F%2Fgatehouse.localhost%3A8443%2Fmcp")
	follow("Review it now")
	b.See("clients.example.com")
	b.Fill("Name", "Some program")
	b.Fill("Acts as the agent", "My")
	b.See("my-assistant")
	b.In("[role=listbox]").Click("My assistant")
	follow("Approve client")
	b.See("Approved")
	look()

	// What the guide writes in italics is on a page. The button of the page for the consent needs a program that answers, see clients-check.sh.
	names := regexp.MustCompile(`(?:^|[^*])\*([^*\n]+)\*(?:[^*]|$)`).FindAllStringSubmatch(guide, -1)
	if len(names) < 15 {
		t.Errorf("the guide names only %d buttons and pages", len(names))
	}
	for _, m := range names {
		if m[1] != "agent" && m[1] != "Allow" && !strings.Contains(seen.String(), m[1]) {
			t.Errorf("the guide names %q, and no page has it", m[1])
		}
	}
}

// joined reports whether the program has the screens.
func joined(t *testing.T) bool {
	t.Helper()
	files, err := os.ReadDir("../internal/app")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".go") && strings.Contains(read(t, "../internal/app/"+f.Name()), `"example.com/gatehouse/internal/ui/access"`) {
			return true
		}
	}
	return false
}

// request makes a script out of the command of the guide, with the same headers and the same body.
func request(t *testing.T, guide, token string) string {
	t.Helper()
	headers := map[string]string{}
	for _, m := range regexp.MustCompile(`-H ['"]([^:'"]+): ([^'"]+)['"]`).FindAllStringSubmatch(guide, -1) {
		headers[m[1]] = strings.ReplaceAll(m[2], "$GATEHOUSE_TOKEN", token)
	}
	body := regexp.MustCompile(`-d '([^']+)'`).FindStringSubmatch(guide)
	if len(headers) != 4 || body == nil {
		t.Fatalf("the command of the guide has the headers %d and the body %q", len(headers), body)
	}
	h, _ := json.Marshal(headers)
	d, _ := json.Marshal(body[1])
	return fmt.Sprintf(`fetch("/mcp", { method: "POST", credentials: "omit", headers: %s, body: %s }).then((r) => r.text())`, h, d)
}
