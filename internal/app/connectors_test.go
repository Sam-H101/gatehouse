package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/authn"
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
	req.Host = "gatehouse.example.com"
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

	d := testdb.New(t)
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	a := launch(t, gatewayConfig(t, d.App, fmt.Sprintf(`egress: {private_networks: ["127.0.0.0/8"]}
internal: {cert_dir: %s, executor_addr: "127.0.0.1:1"}`, filepath.Join(dir, "gateway"))), quiet)

	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO policy.roles (name, grants) VALUES ('ticket-reader', '[{"action":"tool:call","resource":"tool/api_tickets_get_*"}]')`); err != nil {
		t.Fatal(err)
	}
	var project string
	if err := d.Pool.QueryRow(t.Context(), `INSERT INTO policy.projects (slug, name) VALUES ('support', 'Support') RETURNING id::text`).Scan(&project); err != nil {
		t.Fatal(err)
	}
	helper, err := CreateToken(t.Context(), d.Pool, TokenRequest{
		Agent: "helper", CreateAgent: true, Headless: true, Name: "test", Roles: []string{"ticket-reader"}, Scopes: []string{"mcp", "api:call"}, Life: time.Hour,
	}, 24*time.Hour, "test", quiet)
	if err != nil {
		t.Fatal(err)
	}
	cookie := strings.Repeat("c", 43)
	sum := sha256.Sum256([]byte(cookie))
	if _, err := d.Pool.Exec(t.Context(), `WITH who AS (INSERT INTO iam.users (display_name, email) VALUES ('Alice Example', 'alice@example.com') RETURNING id),
		may AS (INSERT INTO policy.bindings (role_id, user_id) SELECT r.id, who.id FROM policy.roles r, who WHERE r.name = 'administrator')
		INSERT INTO iam.sessions (id_hash, user_id, issuer, subject, signed_in_at, expires_at)
		SELECT $1, id, 'https://idp.example.com', 'alice', now(), now() + interval '8 hours' FROM who`, sum[:]); err != nil {
		t.Fatal(err)
	}
	manager := http.Header{
		"Cookie": {authn.SessionCookie + "=" + cookie}, "Origin": {"https://gatehouse.example.com"}, httpx.FormTokenHeader: {httpx.FormToken(cookie)},
	}
	wait(t, "the rights are known", func() bool {
		code, _ := send(t, a, http.MethodGet, "/api/v1/connectors", manager, nil)
		return code == http.StatusOK
	})
	if code, page := send(t, a, http.MethodGet, "/connectors", manager, nil); code != http.StatusOK || !strings.Contains(page, "No connectors yet") {
		t.Errorf("the page of the connectors: %d", code)
	}

	rest := func(method, path, body, want string) {
		t.Helper()
		code, answer := send(t, a, method, "/api/v1/connectors"+path, manager, []byte(body))
		if got := fmt.Sprintf("%d %s", code, answer); !strings.Contains(got, want) {
			t.Fatalf("%s %s: %s\nwant %s", method, path, got, want)
		}
		if strings.Contains(answer, secret) {
			t.Errorf("%s %s shows the credential", method, path)
		}
	}
	made, err := json.Marshal(map[string]any{
		"slug": "tickets", "name": "Ticket system", "project": project, "base_url": tickets.URL, "ca": ca, "networks": []string{"127.0.0.1/32"},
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

	call := func(tool, args string) (int, string) {
		return send(t, a, http.MethodPost, "/mcp", http.Header{
			"Authorization":        {"Bearer " + helper.Text},
			"Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"tools/call"}, "Mcp-Name": {tool},
		}, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`,"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},
			"io.modelcontextprotocol/clientCapabilities":{}}}}`))
	}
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
