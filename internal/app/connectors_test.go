package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

// send makes a request and returns the status and the answer.
func send(t *testing.T, a *App, method, path string, header http.Header, body []byte) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://"+a.Addr().String()+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = strings.TrimPrefix(a.o.Config.PublicURL, "https://")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

// office is a gateway with a project, an agent that may call the tools with a prefix, and an administrator.
type office struct {
	t              *testing.T
	a              *App
	db             *testdb.DB
	project, token string
	manager        http.Header // cookie and what goes with it
}

func newOffice(t *testing.T, tools string, log *slog.Logger, change ...func(*config.Config)) *office {
	t.Helper()
	d := testdb.New(t)
	o := &office{t: t, db: d}
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	cfg := gatewayConfig(t, d.App, fmt.Sprintf(`egress: {private_networks: ["127.0.0.0/8"]}
internal: {cert_dir: %s, executor_addr: "127.0.0.1:1"}`, filepath.Join(dir, "gateway")))
	for _, f := range change {
		f(cfg)
	}
	o.a = launch(t, cfg, log)

	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO policy.roles (name, grants) VALUES ('reader', jsonb_build_array(jsonb_build_object('action', 'tool:call', 'resource', $1::text)))`, "tool/"+tools); err != nil {
		t.Fatal(err)
	}
	if err := d.Pool.QueryRow(t.Context(), `INSERT INTO policy.projects (slug, name) VALUES ('support', 'Support') RETURNING id::text`).Scan(&o.project); err != nil {
		t.Fatal(err)
	}
	helper, err := CreateToken(t.Context(), d.Pool, TokenRequest{
		Agent: "helper", CreateAgent: true, Headless: true, Name: "test", Roles: []string{"reader"}, Scopes: []string{"mcp", "api:call"}, Life: time.Hour,
	}, 24*time.Hour, "test", quiet)
	if err != nil {
		t.Fatal(err)
	}
	o.token = helper.Text
	o.manager = o.person("Alice Example", "alice", "administrator")
	wait(t, "the rights are known", func() bool {
		code, _ := send(t, o.a, http.MethodGet, "/api/v1/connectors", o.manager, nil)
		return code == http.StatusOK
	})
	return o
}

// person makes somebody who has a role, or none, and returns what their browser sends.
func (o *office) person(name, subject, role string) http.Header {
	o.t.Helper()
	cookie := strings.Repeat(subject[:1], 43)
	sum := sha256.Sum256([]byte(cookie))
	if _, err := o.db.Pool.Exec(o.t.Context(), `WITH who AS (INSERT INTO iam.users (display_name, email) VALUES ($2::text, $3::text || '@example.com') RETURNING id),
		may AS (INSERT INTO policy.bindings (role_id, user_id) SELECT r.id, who.id FROM policy.roles r, who WHERE r.name = $4)
		INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, signed_in_at, expires_at)
		SELECT $1, id, 'https://idp.example.com', $3, now(), now() + interval '8 hours' FROM who`, sum[:], name, subject, role); err != nil {
		o.t.Fatal(err)
	}
	return http.Header{
		"Cookie": {authn.SessionCookie + "=" + cookie}, "Origin": {o.a.o.Config.PublicURL}, httpx.FormTokenHeader: {httpx.FormToken(cookie)},
	}
}

// rest sends something to the REST API below /connectors and wants to see a text in the status and the answer. None of the secrets may be there.
func (o *office) rest(method, path, body, want string, secrets ...string) string {
	o.t.Helper()
	code, answer := send(o.t, o.a, method, "/api/v1/connectors"+path, o.manager, []byte(body))
	if got := fmt.Sprintf("%d %s", code, answer); !strings.Contains(got, want) {
		o.t.Fatalf("%s %s: %s\nwant %s", method, path, got, want)
	}
	for _, s := range secrets {
		if strings.Contains(answer, s) {
			o.t.Errorf("%s %s shows a credential", method, path)
		}
	}
	return answer
}

func (o *office) call(tool, args string) (int, string) {
	return send(o.t, o.a, http.MethodPost, "/mcp", http.Header{
		"Authorization":        {"Bearer " + o.token},
		"Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"tools/call"}, "Mcp-Name": {tool},
	}, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`,"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},
			"io.modelcontextprotocol/clientCapabilities":{}}}}`))
}

// The same for an MCP server: its tools are read, chosen, switched on and called, and nobody gets to know the credential or the session.
func TestServersFromSettingToCall(t *testing.T) {
	const secret, session = "a-token-for-the-inventory", "the-session-of-the-gateway" //nolint:gosec // G101: made up
	s := mcp.NewServer(&mcp.Implementation{Name: "Inventory", Version: "1.2"}, &mcp.ServerOptions{GetSessionID: func() string { return session }})
	var calls atomic.Int64
	for name, reads := range map[string]bool{"Get-Item": true, "Delete-Item": false} {
		s.AddTool(&mcp.Tool{Name: name, Description: "Works with " + secret, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: reads}, InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`)},
			func(_ context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				calls.Add(1)
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("printer %s %v", r.Params.Arguments, r.Extra.Header)}}}, nil
			})
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	inventory := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer inventory.Close()

	o := newOffice(t, "api_inventory_*", quiet)
	made, err := json.Marshal(map[string]any{
		"slug": "inventory", "name": "Inventory", "kind": "mcp", "project": o.project, "base_url": inventory.URL + "/mcp", "networks": []string{"127.0.0.1/32"},
		"ca":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inventory.Certificate().Raw})),
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	rest := func(method, path, body, want string) string {
		t.Helper()
		return o.rest(method, path, body, want, secret, session)
	}
	rest(http.MethodPost, "", string(made), `"kind":"mcp"`)
	rest(http.MethodPost, "/inventory/tests", "", `"server":"Inventory 1.2"`)
	var read struct {
		ID         string
		Operations []struct{ Key, Description string }
	}
	if err := json.Unmarshal([]byte(rest(http.MethodPost, "/inventory/readings", "", `"Get-Item"`)), &read); err != nil || len(read.Operations) != 2 || read.Operations[0].Description != "Works with [secret]" {
		t.Fatalf("%+v, %v", read, err)
	}
	if code, answer := o.call("api_inventory_get_item", `{"id":"7"}`); calls.Load() != 0 {
		t.Fatalf("a tool was called that nobody has chosen: %d %s", code, answer)
	}
	rest(http.MethodPost, "/inventory/imports/"+read.ID+"/choices", `{"keys":["Get-Item"]}`, `"api_inventory_get_item"`)
	rest(http.MethodPost, "/inventory/switches", `{"operations":["get_item"],"on":true}`, "20")

	var answer string
	wait(t, "the tool works", func() bool {
		_, answer = o.call("api_inventory_get_item", `{"id":"7"}`)
		return strings.Contains(answer, "printer")
	})
	if strings.Contains(answer, secret) || strings.Contains(answer, session) || strings.Contains(answer, o.token) || !strings.Contains(answer, "[secret]") {
		t.Errorf("%s", answer)
	}
	n := calls.Load()
	if _, answer := o.call("api_inventory_get_item", `{"id":"7","all":true}`); calls.Load() != n || !strings.Contains(answer, "all") {
		t.Errorf("an argument that nobody has read went to the server: %s", answer)
	}
	if v := metric(t, o.a, `gatehouse_connector_requests_total{connector="inventory",result="2xx"}`); v == "" {
		t.Error("the requests are not counted")
	}
	// The files for a bridge name the image of the release that runs.
	form := o.manager.Clone()
	form.Set("Content-Type", "application/x-www-form-urlencoded")
	if code, page := send(t, o.a, http.MethodPost, "/new/bridge", form, []byte("name=depot&image=depot-mcp%3A1&command=depot-mcp")); code != http.StatusOK || !strings.Contains(html.UnescapeString(page), `image: "gatehouse-bridge:1" `) {
		t.Errorf("%d %s", code, page)
	}
	rest(http.MethodDelete, "/inventory", "", "204")
	for open := range s.Sessions() { // Gatehouse leaves the one for the calls to the server, which forgets it some time
		_ = open.Close()
	}
}

// A connector that is made over the REST API becomes a tool that an app can call: the parts of the family fit together, and the gateway has them all.
func TestConnectorsFromSettingToCall(t *testing.T) {
	const secret = "a-token-for-the-ticket-system" //nolint:gosec // G101: made up
	var asked atomic.Value
	tickets := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked.Store(r.Method + " " + r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"T-1","title":"Printer on fire","echo":%q}`, r.Header.Get("Authorization"))
	}))
	defer tickets.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tickets.Certificate().Raw}))

	o := newOffice(t, "api_tickets_get_*", quiet)
	a, call := o.a, o.call
	if code, page := send(t, a, http.MethodGet, "/connectors", o.manager, nil); code != http.StatusOK || !strings.Contains(page, "No connectors yet") {
		t.Errorf("the page of the connectors: %d", code)
	}
	rest := func(method, path, body, want string) {
		t.Helper()
		o.rest(method, path, body, want, secret)
	}
	made, err := json.Marshal(map[string]any{
		"slug": "tickets", "name": "Ticket system", "project": o.project, "base_url": tickets.URL, "ca": ca, "networks": []string{"127.0.0.1/32"},
		"auth": map[string]any{"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	rest(http.MethodPost, "", string(made), `"slug":"tickets"`)
	rest(http.MethodPost, "/tickets/tests", "", `"reached":true`)
	rest(http.MethodPost, "/tickets/operations", `{"slug":"get_ticket","description":"Reads one ticket.","method":"GET","path":"/tickets/{id}",
		"input_schema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false},
		"params":{"id":{"in":"path","name":"id"}},"keep_fields":["/title","/echo"]}`, `"tool":"api_tickets_get_ticket"`)
	rest(http.MethodPost, "/tickets/switches", `{"operations":["get_ticket"],"on":true}`, "20")

	var code int
	var answer string
	defer func() {
		if t.Failed() {
			t.Logf("the last answer: %d %s", code, answer)
		}
	}()
	wait(t, "the tool works", func() bool {
		code, answer = call("api_tickets_get_ticket", `{"id":"T 1?x"}`)
		return code == http.StatusOK && strings.Contains(answer, "Printer on fire")
	})
	if strings.Contains(answer, secret) || strings.Contains(answer, "T-1") {
		t.Errorf("the answer has more than it should: %s", answer)
	}
	if got := asked.Load(); got != "GET /tickets/T%201%3Fx" {
		t.Errorf("the API was asked for %s", got)
	}
	if _, got := call("api_tickets_get_ticket", `{"id":"../admin"}`); !strings.Contains(got, "has a slash") {
		t.Errorf("another path: %s", got)
	}
	if v := metric(t, a, `gatehouse_connector_requests_total{connector="tickets",result="2xx"}`); v == "" {
		t.Error("the requests are not counted")
	}
	rest(http.MethodPost, "/tickets/imports", `openapi: 3.1.0`, "503") // the executor is not there
	rest(http.MethodDelete, "/tickets", "", "204")
	wait(t, "the tool is gone", func() bool {
		_, got := call("api_tickets_get_ticket", `{"id":"1"}`)
		return !strings.Contains(got, "Printer")
	})

	var pages int
	for _, r := range a.Routes() {
		if strings.Contains(r.Pattern, " /connectors") {
			if pages++; r.Access != Person {
				t.Errorf("%s is for %s", r.Pattern, r.Access)
			}
		}
	}
	if pages < 10 {
		t.Errorf("%d pages", pages)
	}
	if !slices.ContainsFunc(a.gate.jobs.list, func(j job) bool { return j.name == "imports" }) {
		t.Error("nobody removes old imports")
	}
}
