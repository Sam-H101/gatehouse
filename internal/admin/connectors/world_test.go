package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/tools/connector"
)

func id(n int) uuid.UUID { return uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-%012x", n)) }

// alice may do everything, carol sees everything, dave manages the connectors of the project one, bob uses the tool api_crm_get_customer, and eve
// has nothing.
var (
	alice, bob, carol, dave, eve = id(1), id(2), id(3), id(4), id(5)
	one, two                     = id(0xf1), id(0xf2)
	start                        = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
)

const planted = "planted-credential-1"

type recorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recorder) Log(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}
func (r *recorder) LogSync(ctx context.Context, e audit.Event) error { return r.Log(ctx, e) }

func (r *recorder) last(t *testing.T) audit.Event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		t.Fatal("nothing in the audit log")
	}
	return r.events[len(r.events)-1]
}

// all is everything that the log has, as text.
func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, e := range r.events {
		fmt.Fprintf(&b, "%s %s %s %s\n", e.Action, e.Resource, e.Status, e.Detail)
	}
	return b.String()
}

type world struct {
	*Service
	d      *testdb.DB
	log    *recorder
	now    time.Time
	policy *authz.Policy
	health map[uuid.UUID]connector.Health
	probed []*connector.Settings
	probe  func(context.Context) *connector.Reached
	asked  []*connector.Settings // for the tools of a server
	offer  func(context.Context) (*connector.Offer, error)
	read   func(ctx context.Context, document []byte) (*executorv1.ImportOpenAPIResponse, error)
}

func (w *world) Get() (*snapshot.Snapshot, error) {
	return &snapshot.Snapshot{Policy: w.policy, Projects: map[uuid.UUID]snapshot.Project{one: {ID: one, Slug: "one", Name: "One"}, two: {ID: two, Slug: "two", Name: "Two"}}}, nil
}

// runtime has the one method of connector.Runtime whose name the Service has as well.
type runtime struct{ *world }

func (r runtime) ReadTools(ctx context.Context, s *connector.Settings) (*connector.Offer, error) {
	r.asked = append(r.asked, s)
	return r.offer(ctx)
}

// Nobody signs in with this one. sign_ins_test.go has the real one for that.
func (runtime) FindSignIn(context.Context, *connector.Settings) (*connector.Way, error) {
	return nil, errors.New("not here")
}

func (runtime) Register(context.Context, *connector.Settings, *connector.Way, string, []string) (*connector.Client, error) {
	return nil, errors.New("not here")
}

func (runtime) Exchange(context.Context, *connector.Settings, *connector.Begun, string) (*connector.Received, error) {
	return nil, errors.New("not here")
}

func (runtime) RevokeSoon(context.Context, *connector.Settings, *connector.Grant) <-chan error {
	return nil
}

func (w *world) Probe(ctx context.Context, s *connector.Settings) *connector.Reached {
	w.probed = append(w.probed, s)
	if w.probe != nil {
		return w.probe(ctx)
	}
	return &connector.Reached{Reached: true, Status: 200, Took: 12 * time.Millisecond}
}

func (w *world) Health(id uuid.UUID) (connector.Health, bool) { h, ok := w.health[id]; return h, ok }

func (w *world) ReadOpenAPI(ctx context.Context, document []byte) (*executorv1.ImportOpenAPIResponse, error) {
	return w.read(ctx, document)
}

func setup(t *testing.T) *world {
	t.Helper()
	w := &world{d: testdb.New(t), log: &recorder{}, now: start, health: map[uuid.UUID]connector.Health{}}
	w.exec(t, `INSERT INTO iam.users (id, display_name) VALUES ($1, 'Alice'), ($2, 'Bob'), ($3, 'Carol'), ($4, 'Dave'), ($5, 'Eve')`, alice, bob, carol, dave, eve)
	w.exec(t, `INSERT INTO policy.projects (id, slug, name) VALUES ($1, 'one', 'One'), ($2, 'two', 'Two')`, one, two)
	src := &authz.Source{Version: 7, Tools: []authz.Tool{
		{Name: "api_crm_delete_customer", Project: one, Scopes: []string{core.ScopeAPICall}},
		{Name: "api_crm_get_customer", Project: one, Scopes: []string{core.ScopeAPICall}},
		{Name: "api_crmx_get_customer", Project: one, Scopes: []string{core.ScopeAPICall}},
	}}
	for i, r := range []struct {
		who    uuid.UUID
		in     uuid.UUID
		grants string
	}{
		{alice, core.NoProject, `[{"action":"*","resource":"**"}]`},
		{bob, one, `[{"action":"tool:call","resource":"tool/api_crm_get_customer"}]`},
		{carol, core.NoProject, `[{"action":"admin:read","resource":"**"}]`},
		{dave, one, `[{"action":"admin:tools","resource":"connector/**"}]`},
	} {
		src.Users = append(src.Users, authz.Subject{ID: r.who, Name: "user"})
		src.Roles = append(src.Roles, authz.Role{ID: id(0x100 + i), Name: "role", Grants: []byte(r.grants)})
		src.Bindings = append(src.Bindings, authz.Binding{ID: id(0x200 + i), Role: id(0x100 + i), Kind: authz.UserSubject, Subject: r.who, Project: r.in})
	}
	src.Users = append(src.Users, authz.Subject{ID: eve, Name: "user"})
	var err error
	if w.policy, err = authz.Compile(src); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.NewKeyring(secrets.Key{ID: "test", Key: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := httpx.NewOpened([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	if w.Service, err = New(&admin.Guard{
		Pool: w.d.Pool, Snapshots: w, Audit: w.log, Fresh: 15 * time.Minute, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return w.now },
	}, Options{Box: box, Runtime: runtime{w}, Opened: opened, Importer: w}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := w.d.Pool.Exec(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (w *world) text(t *testing.T, q string, args ...any) (out string) {
	t.Helper()
	if err := w.d.Pool.QueryRow(t.Context(), `SELECT coalesce((`+q+`)::text, 'null')`, args...).Scan(&out); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return out
}

// session is somebody at a browser who signed in a minute ago.
func (w *world) session(user uuid.UUID) *core.Principal {
	of := user
	of[0] = 5
	return &core.Principal{UserID: user, Credential: core.Session, CredentialID: of, SignedInAt: w.now.Add(-time.Minute)}
}

func (w *world) stale(user uuid.UUID) *core.Principal {
	p := w.session(user)
	p.SignedInAt = w.now.Add(-time.Hour)
	return p
}

func crm() admin.ConnectorEdit {
	return admin.ConnectorEdit{Slug: "crm", Name: "Customers", Project: one, BaseURL: "https://crm.example.com/v1", Auth: admin.ConnectorAuth{Kind: admin.ConnectorPublic}}
}

// inventory is an MCP server. The slash at the end of its address counts.
func inventory() admin.ConnectorEdit {
	return admin.ConnectorEdit{
		Slug: "inv", Name: "Inventory", Kind: admin.ConnectorMCP, Project: one, BaseURL: "https://inventory.example.com/mcp/", Auth: admin.ConnectorAuth{Kind: admin.ConnectorPublic},
	}
}

func withToken(e admin.ConnectorEdit) admin.ConnectorEdit {
	e.Auth = admin.ConnectorAuth{Kind: admin.ConnectorHeader, Header: "Authorization", Prefix: "Bearer "}
	e.Credential = new(admin.NewSecret(planted))
	return e
}

func (w *world) create(t *testing.T, e admin.ConnectorEdit) *admin.Connector {
	t.Helper()
	c, err := w.CreateConnector(t.Context(), w.session(alice), e)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// again is the edit that changes nothing.
func again(c *admin.Connector) admin.ConnectorEdit {
	return admin.ConnectorEdit{
		Name: c.Name, Description: c.Description, BaseURL: c.BaseURL, Auth: c.Auth, CA: c.CA, Networks: c.Networks, TimeoutMS: c.TimeoutMS, MaxRequest: c.MaxRequest,
		MaxResponse: c.MaxResponse, Revision: c.Revision,
	}
}

func getCustomer() admin.OperationEdit {
	return admin.OperationEdit{
		Slug: "get_customer", Description: "Read a customer.", Method: "GET", Path: "/customers/{id}",
		Input:  json.RawMessage(`{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}`),
		Params: json.RawMessage(`{"id":{"in":"path","name":"id"}}`),
	}
}

func (w *world) operation(t *testing.T, e admin.OperationEdit, on bool) *admin.Operation {
	t.Helper()
	o, err := w.CreateOperation(t.Context(), w.session(alice), "crm", e)
	if err != nil {
		t.Fatal(err)
	}
	if on {
		if err := w.SwitchOperations(t.Context(), w.session(alice), "crm", []string{o.Slug}, true); err != nil {
			t.Fatal(err)
		}
		if o, err = w.Operation(t.Context(), w.session(alice), "crm", o.Slug); err != nil {
			t.Fatal(err)
		}
	}
	return o
}

func editOp(o *admin.Operation) admin.OperationEdit {
	return admin.OperationEdit{
		Slug: o.Slug, Title: o.Title, Description: o.Description, Method: o.Method, Path: o.Path, Input: o.Input, Output: o.Output, Params: o.Params, KeepFields: o.KeepFields,
		Mutates: o.Mutates, Destructive: o.Destructive, AuditArgs: o.AuditArgs, Revision: o.Revision,
	}
}

// documented is an operation as the executor returns it.
type documented struct {
	ID, Method, Path, Summary, Description, Input, Output, Params string
	Mutates, Destructive                                          bool
}

func answer(title string, ops ...documented) *executorv1.ImportOpenAPIResponse {
	b := executorv1.ImportOpenAPIResponse_builder{Title: &title, Servers: []string{"https://crm.example.com"}}
	for _, o := range ops {
		b.Operations = append(b.Operations, executorv1.Operation_builder{
			Id: &o.ID, Method: &o.Method, Path: &o.Path, Summary: &o.Summary, Description: &o.Description, InputSchema: []byte(o.Input), OutputSchema: []byte(o.Output),
			Params: []byte(o.Params), Mutates: &o.Mutates, Destructive: &o.Destructive,
		}.Build())
	}
	return b.Build()
}

func customers() []documented {
	return []documented{
		{
			ID: "list_customers", Method: "GET", Path: "/customers", Summary: "List customers", Description: "List customers by name.",
			Input:  `{"type":"object","properties":{"q":{"type":"string"},"limit":{"type":"integer"}},"additionalProperties":false}`,
			Output: `{"type":"object","properties":{"customers":{"type":"array"}}}`, Params: `{"q":{"in":"query","name":"q"},"limit":{"in":"query","name":"limit"}}`,
		},
		{
			ID: "get_customer", Method: "GET", Path: "/customers/{id}", Summary: "Read a customer", Description: "Read a customer.",
			Input:  `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`,
			Params: `{"id":{"in":"path","name":"id"}}`,
		},
		{
			ID: "delete_customer", Method: "DELETE", Path: "/customers/{id}", Summary: "Delete a customer", Description: "Delete a customer.",
			Input:  `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`,
			Params: `{"id":{"in":"path","name":"id"}}`, Mutates: true, Destructive: true,
		},
	}
}

// stock are the tools of the inventory.
func stock() []connector.OfferedTool {
	return []connector.OfferedTool{
		{
			Name: "list-items", Title: "List items", Description: "List items by name.",
			Input: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}},"additionalProperties":false}`),
		},
		{
			Name: "getItem", Description: "Read an item.",
			Input:  json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`),
			Output: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`),
		},
		{
			Name: "remove item", Title: "Remove an item",
			Input:   json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`),
			Mutates: true, Destructive: true,
		},
	}
}

// tools reads what the server offers.
func (w *world) tools(t *testing.T, tools ...connector.OfferedTool) *admin.Import {
	t.Helper()
	w.offer = func(context.Context) (*connector.Offer, error) {
		return &connector.Offer{Server: "Inventory 1.2", Protocol: "2025-11-25", Tools: tools, Sum: [32]byte{1, 2, 3}, Bytes: 1234}, nil
	}
	w.now = w.now.Add(testsEach) // so that nobody has to wait
	m, err := w.ReadTools(t.Context(), w.session(alice), "inv")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (w *world) document(t *testing.T, ops ...documented) *admin.Import {
	t.Helper()
	w.read = func(context.Context, []byte) (*executorv1.ImportOpenAPIResponse, error) {
		return answer("CRM", ops...), nil
	}
	m, err := w.ImportDocument(t.Context(), w.session(alice), "crm", strings.NewReader("openapi: 3.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func kind(err error) core.Kind {
	if err == nil {
		return ""
	}
	return core.Public(err).Kind
}

func field(err error) string {
	if err == nil {
		return ""
	}
	return core.Public(err).Field
}
