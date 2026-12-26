package guides

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const apiToken = "token-of-the-sample-api"

// sampleAPI runs the program of the Compose stack. It returns its address and its certificate.
func sampleAPI(t *testing.T) (address, certificate string) {
	t.Helper()
	dir := t.TempDir()
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(dir, "mockapi"), "../fixtures/mockapi").CombinedOutput(); err != nil { //nolint:gosec // a test
		t.Fatalf("%v %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(apiToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(dir, "mockapi"), "-state", dir, "-token-file", filepath.Join(dir, "token"), "-https", "127.0.0.1:0", "-http", "127.0.0.1:0") //nolint:gosec,noctx // ends below
	out, err := cmd.StderrPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	})
	for lines := bufio.NewScanner(out); lines.Scan(); {
		if _, rest, ok := strings.Cut(lines.Text(), "https="); ok {
			address, _, _ = strings.Cut(rest, " ")
			break
		}
	}
	cert, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if address == "" || err != nil {
		t.Fatal("the sample API does not serve", err)
	}
	return "https://" + address, string(cert)
}

// docs/connectors.md, with the sample API.
func TestConnectors(t *testing.T) {
	t.Parallel()
	address, certificate := sampleAPI(t)
	document, err := os.ReadFile("../fixtures/mockapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const project = "Customer support"
	g := open(t, "connectors.md", project)

	g.has("open *Connectors*, *New connector*", "test/fixtures/mockapi/openapi.yaml", "`https://mock-api:8443`")
	g.menu("Connectors")
	g.follow("New connector")
	g.alice.Click("Certificates of the API") // in the stack, the gateway knows the sample API
	g.alice.Fill("Certificates to trust", certificate)
	g.fill("2. Create the connector", map[string]string{"Address of the API": address, "Private networks that it may reach": "127.0.0.1/32"})
	g.follow("Create connector")
	g.has("*Token in a header*", "the header `Authorization` and the word\n`Bearer`")
	g.look()
	if h, p := g.alice.Value("Header"), g.alice.Value("Word before the token"); h != "Authorization" || strings.TrimSpace(p) != "Bearer" {
		t.Errorf("the form begins with %q and %q", h, p)
	}
	g.alice.Fill("Token or key", apiToken)
	g.follow("Save")

	g.has("Press *Test the connection*")
	g.follow("Test the connection")
	g.has("the status\nis 404")
	g.alice.See("The API answered", "404")

	g.has("follow *Go on to the operations*", "Press *Import a document*, choose the file and press *Read the document*")
	g.follow("Go on to the operations")
	g.follow("Import a document")
	choose(g.alice, "openapi.yaml", string(document))
	g.follow("Read the document")
	g.has("Tick `list_tickets`, `get_ticket` and `create_ticket`")
	for _, o := range []string{"list_tickets GET /v1/tickets", "get_ticket GET /v1/tickets/{id}", "create_ticket POST /v1/tickets"} {
		g.alice.Click(o)
	}
	g.follow("Take the chosen ones")

	// "Fields of the answer that a model gets. For a ticket, /id, /title and /status may be enough."
	g.has("*Fields of the answer that a model gets*", "`/id`, `/title` and `/status`")
	g.alice.In("main").Follow("get_ticket")
	g.look()
	g.follow("Edit")
	g.paste("Fields of the answer that a model gets", "/id", "/title", "/status")
	g.follow("Save")
	g.menu("Connectors")
	g.alice.In("main").Follow("Ticket system")
	g.follow("Switch some on")
	for _, o := range []string{"list_tickets GET /v1/tickets", "get_ticket GET /v1/tickets/{id}", "create_ticket POST /v1/tickets"} {
		g.alice.Click(o)
	}
	g.follow("Switch on")
	g.alice.See("3 operations are tools now.")

	g.has("needs the scope `api:call`")
	app := g.connect(g.role("6. Allow it", "ticket-helper", project, "Get data from internal systems and send data to them"),
		"api_tickets_list_tickets", "api_tickets_get_ticket", "api_tickets_create_ticket")
	// "Before a new ticket is made, the person has to agree."
	g.confirmed(app, "api_tickets_create_ticket", map[string]any{"title": "Printer on fire", "description": "On the second floor."}, "Printer on fire")
	text := g.answer(app, "api_tickets_list_tickets", map[string]any{"search": "printer on fire"}, "Printer on fire")
	_, id, _ := strings.Cut(text, `"id":`)
	id, _, _ = strings.Cut(strings.TrimLeft(id, ` "`), `"`)
	text = g.answer(app, "api_tickets_get_ticket", map[string]any{"id": id}, "Printer on fire", "open")
	if strings.Contains(text, "second floor") || strings.Contains(text, apiToken) {
		t.Errorf("the answer has more than was chosen: %s", text)
	}
	g.names()
	g.walk([]string{"/connectors", "/console", "/new/import", "/new/operation", "/new/connector"}, false, "/connectors/*", "/connectors/*/operations/*", "/console?agent&tool")
}
