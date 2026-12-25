package deploy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/tlsid"
	"example.com/gatehouse/test/browser"
)

// TestGettingStarted goes the way of docs/getting-started.md with a real browser, from an empty installation: an agent, a role, a token, a call, its
// place in the audit log, a refusal and the reason for it. It also looks for every button and page that the guide names.
func TestGettingStarted(t *testing.T) {
	guide := read(t, "../docs/getting-started.md")
	from, to := strings.Index(guide, "## 3. "), strings.Index(guide, "### Without the web pages")
	if from < 0 || to < from {
		t.Fatal("the guide has other headings now")
	}
	guide = guide[from:to]

	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	s := browser.Gateway(t, func(c *config.Config) { // as in deploy/compose/gatehouse.yaml, without the profile "tools"
		c.Auth.Issuers[0].Name = "Example sign-in"
		c.Internal.CertDir, c.Internal.ExecutorAddr, c.Internal.DatanodeAddr = dir+"/gateway", "127.0.0.1:1", "127.0.0.1:1"
	})
	b := s.Tab()
	var seen strings.Builder
	look := func() { seen.WriteString(strings.Join(strings.Fields(b.Text()), " ") + "\n") }
	follow := func(name string) { look(); b.Follow(name) }

	b.Open("/")
	look()
	b.SignIn("alice")
	b.See("Dashboard")
	// The guide explains the warnings of the first dashboard, all of them, and there is nothing worse.
	for _, title := range browser.Get[[]string](b, `[...document.querySelectorAll("main .notice .title")].map((e) => e.textContent)`) {
		if !strings.Contains(guide, "| *"+title+"* |") && title != "The figures are not up to date" {
			t.Errorf("the first dashboard says %q, and the guide does not", title)
		}
	}
	if n := browser.Get[int](b, `document.querySelectorAll("main .notice.bad").length`); n != 0 {
		t.Errorf("the first dashboard has %d errors", n)
	}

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
	for range 20 { // calls that only read are written a moment later, and nobody who reads the guide is this fast
		if browser.Get[bool](b, `!!document.querySelector("#events tbody tr td:nth-child(2) code")`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
		b.Reload()
	}
	b.Eval(`document.querySelector("#events tbody tr td:nth-child(2) code").closest("tr").querySelector("a").click()`)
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

	time.Sleep(time.Second) // as above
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
