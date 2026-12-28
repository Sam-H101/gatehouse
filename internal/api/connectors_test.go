package api

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

const (
	crmPath    = "/connectors/crm"
	importPath = crmPath + "/imports/" + id1

	// What the fake service has, as an edit that changes nothing.
	authNow      = "Auth:{Kind:none Header:a Header Prefix:a Prefix Username:a Username TokenURL:a TokenURL ClientID:a ClientID Scopes:[a Scopes a Scopes]}"
	connectorNow = "{Slug:a Slug Name:a Name Description:a Description Kind:api Project:#1 BaseURL:a BaseURL " + authNow + " CA:a CA Networks:[192.0.2.0/24 192.0.2.0/24] TimeoutMS:3 MaxRequest:3 MaxResponse:3 Revision:3}"
	operationNow = `{Slug:a Slug Title:a Title Description:a Description Method:a Method Path:a Path Input:{"type":"object"} Output:{"type":"object"} Params:{"type":"object"} ` +
		`KeepFields:[a KeepFields a KeepFields] Mutates:true Destructive:true AuditArgs:a AuditArgs Revision:3}`
)

func edited(now string, oldnew ...string) string { return strings.NewReplacer(oldnew...).Replace(now) }

// connectorCalls belongs to calls. The methods of services for ConnectorServices stand here as well.
var connectorCalls = map[string][]call{
	"connectors": {
		{want: []string{"Connectors.Connectors({Limit:50})"}},
		{path: "/connectors" + listed + "&project=" + id2, want: []string{"Connectors.Connectors({Search:ali After:c1 Limit:10 Project:#2})"}},
	},
	"createConnector": {
		{want: []string{"Connectors.CreateConnector({Slug:crm Name:Customers Project:#1 BaseURL:https://crm.example.com/v1 Auth:{Kind:header Header:Authorization Prefix:Bearer } Credential:[secret]})"}},
		{
			body: `{"slug":"s","name":"n","description":"d","kind":"mcp","project":"` + id2 + `","base_url":"u","auth":{"kind":"oauth","token_url":"t","client_id":"c","scopes":["x"]},"ca":"p","networks":["192.0.2.0/24"],` +
				`"timeout_ms":100,"max_request":2000,"max_response":3000}`,
			want: []string{"Connectors.CreateConnector({Slug:s Name:n Description:d Kind:mcp Project:#2 BaseURL:u Auth:{Kind:oauth TokenURL:t ClientID:c Scopes:[x]} CA:p Networks:[192.0.2.0/24] TimeoutMS:100 MaxRequest:2000 MaxResponse:3000})"},
		},
	},
	"connector": {{path: crmPath, want: []string{"Connectors.Connector(crm)"}}},
	"updateConnector": {
		{path: crmPath, want: []string{"Connectors.Connector(crm)", "Connectors.UpdateConnector(crm, " + edited(connectorNow, "TimeoutMS:3", "TimeoutMS:30000") + ")"}},
		{
			path: crmPath, body: `{"name":"n","description":null,"base_url":"u","auth":{"kind":"basic","username":"x"},"credential":"planted","ca":null,"networks":[],"max_request":1024,"max_response":2048}`,
			want: []string{
				"Connectors.Connector(crm)",
				"Connectors.UpdateConnector(crm, {Slug:a Slug Name:n Kind:api Project:#1 BaseURL:u Auth:{Kind:basic Username:x} Credential:[secret] Networks:[] TimeoutMS:3 MaxRequest:1024 MaxResponse:2048 Revision:3})",
			},
		},
	},
	"switchConnector": {
		{path: crmPath + "/status", want: []string{"Connectors.SwitchConnector(crm, false)"}},
		{path: crmPath + "/status", body: `{"active":true}`, want: []string{"Connectors.SwitchConnector(crm, true)"}},
	},
	"deleteConnector":  {{path: crmPath, want: []string{"Connectors.DeleteConnector(crm)"}}},
	"testConnector":    {{path: crmPath + "/tests", want: []string{"Connectors.TestConnector(crm)"}}},
	"signOutConnector": {{path: crmPath + "/sign-in", want: []string{"SignIns.SignOut(crm)"}}},

	"connectorOperations": {{path: crmPath + "/operations" + listed, want: []string{"Connectors.Operations(crm, " + listing + ")"}}},
	"createConnectorOperation": {
		{
			path: crmPath + "/operations",
			want: []string{`Connectors.CreateOperation(crm, {Slug:get_customer Description:Read a customer by number. Method:GET Path:/customers/{id} Input:{"type": "object", "properties": {"id": {"type": "string"}}, ` +
				`"required": ["id"], "additionalProperties": false} Params:{"id": {"in": "path", "name": "id"}}})`},
		},
		{
			path: crmPath + "/operations",
			body: `{"slug":"s","title":"t","description":"d","method":"POST","path":"/p","input_schema":{},"output_schema":{"a":1},"params":{},"keep_fields":["/a"],"mutates":true,"destructive":true,"audit_args":"hash"}`,
			want: []string{`Connectors.CreateOperation(crm, {Slug:s Title:t Description:d Method:POST Path:/p Input:{} Output:{"a":1} Params:{} KeepFields:[/a] Mutates:true Destructive:true AuditArgs:hash})`},
		},
	},
	"switchConnectorOperations": {
		{path: crmPath + "/switches", want: []string{"Connectors.SwitchOperations(crm, [get_customer list_customers], true)"}},
		{path: crmPath + "/switches", body: `{"operations":["a"],"on":false}`, want: []string{"Connectors.SwitchOperations(crm, [a], false)"}},
	},
	"connectorOperation": {{path: crmPath + "/operations/get", want: []string{"Connectors.Operation(crm, get)"}}},
	"updateConnectorOperation": {
		{
			path: crmPath + "/operations/get",
			want: []string{"Connectors.Operation(crm, get)", "Connectors.UpdateOperation(crm, get, " + edited(operationNow, "a Description", "Read a customer by number. Use list_customers to find the number.") + ")"},
		},
		{
			path: crmPath + "/operations/get",
			body: `{"slug":"s","title":null,"method":"PUT","path":"/p","input_schema":{},"output_schema":{"a":1},"params":{"b":2},"keep_fields":[],"mutates":false,"destructive":false,"audit_args":"none"}`,
			want: []string{
				"Connectors.Operation(crm, get)",
				`Connectors.UpdateOperation(crm, get, {Slug:s Description:a Description Method:PUT Path:/p Input:{} Output:{"a":1} Params:{"b":2} KeepFields:[] AuditArgs:none Revision:3})`,
			},
		},
	},
	"deleteConnectorOperation": {{path: crmPath + "/operations/get", want: []string{"Connectors.DeleteOperation(crm, get)"}}},

	"connectorImports": {{path: crmPath + "/imports", want: []string{"Connectors.Imports(crm)"}}},
	"importConnectorDocument": {
		{path: crmPath + "/imports", body: "openapi: 3.1.0", header: []string{"Content-Type", "application/yaml"}, want: []string{"Connectors.ImportDocument(crm, openapi: 3.1.0)"}},
		{path: crmPath + "/imports", body: `{"openapi":"3.1.0"}`, header: []string{"Content-Type", "application/json"}, want: []string{`Connectors.ImportDocument(crm, {"openapi":"3.1.0"})`}},
	},
	"readConnectorTools":        {{path: crmPath + "/readings", want: []string{"Connectors.ReadTools(crm)"}}},
	"connectorImport":           {{path: importPath, want: []string{"Connectors.Import(crm, #1)"}}},
	"chooseConnectorOperations": {{path: importPath + "/choices", want: []string{"Connectors.ChooseOperations(crm, #1, [GET /customers GET /customers/{id}])"}}},
	"deleteConnectorImport":     {{path: importPath, want: []string{"Connectors.DropImport(crm, #1)"}}},
}

func (s *services) Connectors(c ctx, p who, f admin.ResourceFilter) (admin.Page[admin.Connector], error) {
	return answer[admin.Page[admin.Connector]](s, c, p, "Connectors.Connectors", f)
}

func (s *services) Connector(c ctx, p who, slug string) (*admin.Connector, error) {
	return answer[*admin.Connector](s, c, p, "Connectors.Connector", slug)
}

func (s *services) CreateConnector(c ctx, p who, e admin.ConnectorEdit) (*admin.Connector, error) {
	return answer[*admin.Connector](s, c, p, "Connectors.CreateConnector", e)
}

func (s *services) UpdateConnector(c ctx, p who, slug string, e admin.ConnectorEdit) (*admin.Connector, error) {
	return answer[*admin.Connector](s, c, p, "Connectors.UpdateConnector", slug, e)
}

func (s *services) SwitchConnector(c ctx, p who, slug string, on bool) error {
	return s.did(c, p, "Connectors.SwitchConnector", slug, on)
}

func (s *services) DeleteConnector(c ctx, p who, slug string) error {
	return s.did(c, p, "Connectors.DeleteConnector", slug)
}

func (s *services) SignOut(c ctx, p who, slug string) (*admin.SignedOut, error) {
	return answer[*admin.SignedOut](s, c, p, "SignIns.SignOut", slug)
}

func (s *services) TestConnector(c ctx, p who, slug string) (*admin.Probe, error) {
	return answer[*admin.Probe](s, c, p, "Connectors.TestConnector", slug)
}

func (s *services) Operations(c ctx, p who, connector string, l admin.Listing) (admin.Page[admin.Operation], error) {
	return answer[admin.Page[admin.Operation]](s, c, p, "Connectors.Operations", connector, l)
}

func (s *services) Operation(c ctx, p who, connector, operation string) (*admin.Operation, error) {
	return answer[*admin.Operation](s, c, p, "Connectors.Operation", connector, operation)
}

func (s *services) CreateOperation(c ctx, p who, connector string, e admin.OperationEdit) (*admin.Operation, error) {
	return answer[*admin.Operation](s, c, p, "Connectors.CreateOperation", connector, e)
}

func (s *services) UpdateOperation(c ctx, p who, connector, operation string, e admin.OperationEdit) (*admin.Operation, error) {
	return answer[*admin.Operation](s, c, p, "Connectors.UpdateOperation", connector, operation, e)
}

func (s *services) SwitchOperations(c ctx, p who, connector string, operations []string, on bool) error {
	return s.did(c, p, "Connectors.SwitchOperations", connector, operations, on)
}

func (s *services) DeleteOperation(c ctx, p who, connector, operation string) error {
	return s.did(c, p, "Connectors.DeleteOperation", connector, operation)
}

func (s *services) ReadTools(c ctx, p who, connector string) (*admin.Import, error) {
	return answer[*admin.Import](s, c, p, "Connectors.ReadTools", connector)
}

func (s *services) ImportDocument(c ctx, p who, connector string, document io.Reader) (*admin.Import, error) {
	b, err := io.ReadAll(document)
	if err != nil {
		return nil, err
	}
	return answer[*admin.Import](s, c, p, "Connectors.ImportDocument", connector, string(b))
}

func (s *services) Imports(c ctx, p who, connector string) ([]admin.Import, error) {
	return answer[[]admin.Import](s, c, p, "Connectors.Imports", connector)
}

func (s *services) Import(c ctx, p who, connector string, id uuid.UUID) (*admin.Import, error) {
	return answer[*admin.Import](s, c, p, "Connectors.Import", connector, id)
}

func (s *services) ChooseOperations(c ctx, p who, connector string, id uuid.UUID, keys []string) ([]admin.Operation, error) {
	return answer[[]admin.Operation](s, c, p, "Connectors.ChooseOperations", connector, id, keys)
}

func (s *services) DropImport(c ctx, p who, connector string, id uuid.UUID) error {
	return s.did(c, p, "Connectors.DropImport", connector, id)
}

// The names in our bodies are those of the contract, and nothing of it is missing.
func TestNamesOfConnectors(t *testing.T) {
	for _, tt := range []struct {
		own, contract reflect.Type
		missing       []string
	}{
		{reflect.TypeFor[newConnector](), reflect.TypeFor[admin.ConnectorEdit](), []string{"revision"}},
		{reflect.TypeFor[connectorChange](), reflect.TypeFor[admin.ConnectorEdit](), []string{"slug", "kind", "project", "revision"}},
		{reflect.TypeFor[newConnectorOperation](), reflect.TypeFor[admin.OperationEdit](), []string{"revision"}},
		{reflect.TypeFor[connectorOperationChange](), reflect.TypeFor[admin.OperationEdit](), []string{"revision"}},
	} {
		var own, contract []string
		for _, m := range members(tt.own) {
			own = append(own, m.name)
		}
		for _, m := range members(tt.contract) {
			if !slices.Contains(tt.missing, m.name) {
				contract = append(contract, m.name)
			}
		}
		if slices.Sort(own); !slices.Equal(own, slices.Sorted(slices.Values(contract))) {
			t.Errorf("%v has %v, and %v has %v", tt.own, own, tt.contract, contract)
		}
	}
}

func TestConnectorsOverHTTP(t *testing.T) {
	w := newWorld(t)
	// A credential that somebody sends is in no answer, also when something else is wrong with the request.
	for _, body := range []string{`{"slug":"x","credential":"planted-credential","unknown":1}`, `{"slug":"x","credential":{"a":"planted-credential"}}`, `{"credential":"planted-credential"`} {
		if rec := w.send(http.MethodPost, "/connectors", body); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "planted") {
			t.Errorf("%d %s", rec.Code, rec.Body)
		}
	}
	w.refused(t, http.StatusBadRequest, "", http.MethodPatch, "/connectors/crm/status", `{}`)
	w.refused(t, http.StatusBadRequest, "on", http.MethodPost, "/connectors/crm/switches", `{"operations":["a"]}`)
	w.refused(t, http.StatusBadRequest, "kind", http.MethodPatch, "/connectors/crm", `{"kind":"mcp"}`) // it never changes
	w.refused(t, http.StatusBadRequest, "kind", http.MethodPost, "/connectors", strings.Replace(w.op("createConnector").example, `{`, `{"kind": "soap", `, 1))
	for body, field := range map[string]string{
		`{"timeout_ms":0}`: "timeout_ms", `{"timeout_ms":120001}`: "timeout_ms", `{"max_request":16777217}`: "max_request", `{"max_response":1023}`: "max_response",
		`{"auth":{"header":"X"}}`: "auth/kind", `{"auth":{"kind":"zz"}}`: "auth/kind", `{"networks":["10"]}`: "networks/0",
	} {
		w.refused(t, http.StatusBadRequest, field, http.MethodPatch, "/connectors/crm", body)
	}
	if got := w.took(); len(got) != 0 {
		t.Errorf("the service was asked: %v", got)
	}
	for path, want := range map[string]string{
		"/connectors/crm/operations": "/connectors/a Tool/operations/a Slug", "/connectors": "/connectors/a Slug",
	} {
		body := w.op(map[string]string{"/connectors/crm/operations": "createConnectorOperation", "/connectors": "createConnector"}[path]).example
		if rec := w.send(http.MethodPost, path, body); !strings.HasSuffix(strings.ReplaceAll(rec.Header().Get("Location"), "%20", " "), want) {
			t.Errorf("%s: %d at %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := w.send(http.MethodPost, "/connectors/crm/readings", ""); rec.Code != http.StatusCreated || rec.Header().Get("Location") != Prefix+"/connectors/a Connector/imports/"+id1 {
		t.Errorf("the tools of a server: %d at %q", rec.Code, rec.Header().Get("Location"))
	}
	rec := w.send(http.MethodPost, "/connectors/crm/imports", strings.Repeat("a", admin.MaxDocument+1), "Content-Type", "application/yaml")
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a large document: %d", rec.Code)
	}
	w.err = &core.Error{Kind: core.Invalid, Field: "credential", Message: "enter it again"}
	rec = w.send(http.MethodPost, "/connectors", w.op("createConnector").example)
	var problem struct{ Detail string }
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "the-token-of-the-api") {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
