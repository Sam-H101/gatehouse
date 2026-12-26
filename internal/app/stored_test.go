package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor/manifest"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/mcpserver"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tlsid"
)

// A published program is found by an agent in discovery mode, called through tool_invoke, and run by the executor in the name of the caller, with the real
// keys, certificates and settings of both roles.
func TestStoredToolFromSearchToCall(t *testing.T) {
	d := testdb.New(t)
	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{"gateway", "executor"}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	c := gatewayConfig(t, d.App, "")
	box, err := Box(c)
	if err != nil {
		t.Fatal(err)
	}
	own, err := OpenKeys(t.Context(), c, d.Pool, box, quiet)
	if err != nil {
		t.Fatal(err)
	}
	id, signer, err := own.Signer(keys.ManifestSigning)
	if err != nil {
		t.Fatal(err)
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("the key is a %T", signer.Public())
	}
	runs := launch(t, load(t, fmt.Sprintf(`
roles: [executor]
shutdown_delay: 0s
http: {admin_listen: "127.0.0.1:0"}
internal: {listen: "127.0.0.1:0", cert_dir: %s}
executor: {worker: %s, slots: 4, manifest_keys: ["%s:%s"]}
`, filepath.Join(dir, "executor"), worker, id, base64.StdEncoding.EncodeToString(public))), quiet)

	store := codetest.New(t, d)
	added := store.Add(t, codetest.Version{Path: "ops/greet", Spec: codestore.Spec{
		Title: "Greeting", Description: "Writes a greeting for a person.", Capabilities: codestore.Capabilities{Tools: []string{"whoami"}},
		Input: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"}}}`),
	}, Code: "def main(input):\n    return 'Good morning, ' + input['name']\n"})
	signature, err := manifest.Sign(signer, added.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(t.Context(), "UPDATE code.versions SET signature = $2, signing_key = $3 WHERE id = $1", added.ID, signature, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(t.Context(), `INSERT INTO policy.roles (name, grants) VALUES ('greeter', '[{"action":"tool:call","resource":"tool/ops_*"}]')`); err != nil {
		t.Fatal(err)
	}
	token := func(name string, roles []string, scopes ...string) string {
		t.Helper()
		x, err := CreateToken(t.Context(), d.Pool, TokenRequest{Agent: name, CreateAgent: true, Headless: true, Name: "test", Roles: roles, Scopes: scopes, Life: time.Hour}, 24*time.Hour, "test", quiet)
		if err != nil {
			t.Fatal(err)
		}
		return x.Text
	}
	full := token("full", []string{"connect", "greeter"}, "mcp", "code:run")
	narrow := token("narrow", []string{"connect", "greeter"}, "mcp")
	direct := token("direct", []string{"connect", "greeter"}, "mcp", "code:run")
	stranger := token("stranger", []string{"connect"}, "mcp", "code:run")
	if _, err := d.Pool.Exec(t.Context(), "UPDATE iam.agents SET tool_mode = 'discovery' WHERE slug = 'full'"); err != nil {
		t.Fatal(err)
	}

	a := launch(t, gatewayConfig(t, d.App, fmt.Sprintf("internal: {cert_dir: %s, executor_addr: %q}", filepath.Join(dir, "gateway"), runs.InternalAddr())), quiet)
	ask := func(token, method, name, params string) (int, string) {
		t.Helper()
		h := http.Header{"Authorization": {"Bearer " + token}, "Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {method}}
		if name != "" {
			h["Mcp-Name"] = []string{name}
		}
		return send(t, a, http.MethodPost, "/mcp", h, []byte(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":{`+params+`"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},
			"io.modelcontextprotocol/clientCapabilities":{}}}}`))
	}
	call := func(token, tool, args string) (int, string) {
		t.Helper()
		return ask(token, "tools/call", tool, `"name":"`+tool+`","arguments":`+args+`,`)
	}
	listed := func(token string) []string {
		t.Helper()
		_, answer := ask(token, "tools/list", "", "")
		var out struct {
			Result struct{ Tools []struct{ Name string } }
		}
		_, data, _ := strings.Cut(answer, "data: ") // it comes as a stream of one event
		if err := json.Unmarshal([]byte(data), &out); err != nil {
			t.Fatalf("%v: %s", err, answer)
		}
		var names []string
		for _, x := range out.Result.Tools {
			names = append(names, x.Name)
		}
		return names
	}
	if got, want := listed(full), []string{"tool_describe", "tool_invoke", "tool_search", "whoami"}; !slices.Equal(got, want) {
		t.Errorf("in discovery mode the list is %q, want %q", got, want)
	}
	if got, want := listed(direct), []string{"ops_greet", "whoami"}; !slices.Equal(got, want) {
		t.Errorf("in direct mode the list is %q, want %q", got, want)
	}
	if _, got := call(full, "tool_search", `{"query":"greeting"}`); !strings.Contains(got, "ops_greet") {
		t.Errorf("the search: %s", got)
	}
	if _, got := call(stranger, "tool_search", `{"query":"greeting"}`); strings.Contains(got, "ops_greet") {
		t.Errorf("the search of somebody without the tool: %s", got)
	}
	if _, got := call(full, "tool_describe", `{"tools":["ops_greet"]}`); !strings.Contains(got, "additionalProperties") {
		t.Errorf("the description: %s", got)
	}
	var code int
	var got string
	wait(t, "the executor is reached", func() bool {
		code, got = call(full, "tool_invoke", `{"tool":"ops_greet","arguments":{"name":"Ada"}}`)
		return code == http.StatusOK && !strings.Contains(got, "cannot be reached")
	})
	if !strings.Contains(got, "Good morning, Ada") {
		t.Errorf("through tool_invoke: %d %s", code, got)
	}
	if code, got = call(full, "ops_greet", `{"name":"Bob"}`); code != http.StatusOK || !strings.Contains(got, "Good morning, Bob") {
		t.Errorf("called directly: %d %s", code, got)
	}
	// An API token cannot get another scope by itself, so this is no answer 403. That is in internal/mcpserver.
	if _, got = call(narrow, "tool_invoke", `{"tool":"ops_greet","arguments":{"name":"Ada"}}`); !strings.Contains(got, "does not have the scopes that the tool needs: code:run mcp") {
		t.Errorf("without the scope: %s", got)
	}
	if _, got = call(stranger, "tool_invoke", `{"tool":"ops_greet","arguments":{"name":"Ada"}}`); strings.Contains(got, "morning") || !strings.Contains(got, "tool_search") {
		t.Errorf("without the right: %s", got)
	}
	if v := metric(t, a, `gatehouse_stored_runs_total{outcome="ok",tool="ops_greet"}`); v != "2" {
		t.Errorf("%q runs are counted", v)
	}
	wait(t, "the audit log has the real tool", func() bool {
		var n int
		if err := d.Pool.QueryRow(t.Context(), `SELECT count(*) FROM audit.events WHERE action = 'tool:call' AND resource = 'tool/ops_greet' AND status = 'ok' AND detail->>'through' = 'tool_invoke'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	})

	// An app with a sign-in is asked to get the scope of the real tool, as it is when it calls that directly.
	signedIn, err := mcpserver.New(mcpserver.Deps{
		Config: c.MCP, Limits: c.Limits, PublicURL: c.PublicURL, Version: "1", Log: quiet, Verifier: grown{a.gate.verifier}, Snapshots: a.gate.holder, Invoker: a.gate.engine,
		Approvals: approvals.New(d.Pool, approvals.Options{}), Keys: a.gate.keys, Audit: a.gate.audit, EdgeChecked: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signedIn.Shutdown(context.WithoutCancel(t.Context())) }()
	for tool, args := range map[string]string{"ops_greet": `{"name":"Ada"}`, "tool_invoke": `{"tool":"ops_greet","arguments":{"name":"Ada"}}`} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gatehouse.example.com/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`))
		for k, v := range map[string]string{"Authorization": "Bearer " + narrow, "Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": "2025-11-25"} {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		signedIn.ServeHTTP(w, r)
		if h := w.Header().Get("WWW-Authenticate"); w.Code != http.StatusForbidden || !strings.Contains(h, `error="insufficient_scope", scope="mcp code:run"`) {
			t.Errorf("%s with too few scopes: %d, %q %s", tool, w.Code, h, w.Body)
		}
	}

	store.Change(t, added, codestore.Revoked)
	wait(t, "the revoked tool is gone", func() bool {
		_, got := call(full, "ops_greet", `{"name":"Bob"}`)
		return !strings.Contains(got, "morning")
	})
}

// grown makes an API token look like one that an app has from a sign-in, and that can grow.
type grown struct{ authn.BearerVerifier }

func (g grown) Authenticate(ctx context.Context, token string, source netip.Addr) (*core.Principal, error) {
	p, err := g.BearerVerifier.Authenticate(ctx, token, source)
	if err == nil {
		p.Credential = core.AccessToken
	}
	return p, err
}

// Without an executor there is nothing that checks or runs a program, and the search is there all the same.
func TestStoredFamily(t *testing.T) {
	d := testdb.New(t)
	store := codetest.New(t, d)
	store.Add(t, codetest.Version{Path: "ops/program", Spec: codestore.Spec{Description: "x"}, Code: "def main(input):\n    return 1\n"})
	a := launch(t, gatewayConfig(t, d.App, ""), quiet)
	s, err := a.gate.holder.Get()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range s.Catalog.All() {
		if x.Family == catalog.System || x.Family == catalog.Stored {
			names = append(names, x.Name)
		}
	}
	if want := []string{"tool_describe", "tool_invoke", "tool_search", "whoami"}; !slices.Equal(names, want) {
		t.Errorf("the catalogue has %q, want %q", names, want)
	}
	b := &base{c: gatewayConfig(t, d.App, ""), pool: d.Pool, keys: store, log: quiet, snapshots: a.gate.holder.Get, engine: func() *invoke.Engine { return a.gate.engine }}
	if _, err := storedFamily(b); err != nil || b.runner != nil {
		t.Errorf("a runner without an executor: %v, %v", b.runner, err)
	}
	if b.executor, err = grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials())); err != nil {
		t.Fatal(err)
	}
	defer b.executor.Close()
	if _, err := storedFamily(b); err != nil || b.runner == nil {
		t.Errorf("no runner with an executor: %v", err)
	}
}
