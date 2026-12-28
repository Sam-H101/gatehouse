package connectors_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/connectors"
)

var (
	alice   = uuid.MustParse("01890000-0000-7000-8000-000000000001")
	support = admin.Ref{ID: uuid.MustParse("01890000-0000-7000-8000-0000000000b1"), Slug: "support", Name: "Customer support"}
	billing = admin.Ref{ID: uuid.MustParse("01890000-0000-7000-8000-0000000000b2"), Slug: "billing", Name: "Billing"}
)

// store is an admin.Connectors in memory. It has the few rules that the screens depend on; the real ones are tested with the real service.
type store struct {
	mu         sync.Mutex
	connectors []*admin.Connector
	operations map[string][]*admin.Operation
	imports    map[string][]*admin.Import
	calls      []string
	edits      []admin.ConnectorEdit
	changes    []admin.OperationEdit
	documents  []string
	fail       map[string]error // by the name of the method
	offer      admin.Import     // what an MCP server has
	probe      admin.Probe
	plain      bool // the caller only uses the tools
	people          // see browser_test.go
}

func newStore() *store {
	return &store{operations: map[string][]*admin.Operation{}, imports: map[string][]*admin.Import{}, fail: map[string]error{}, probe: admin.Probe{Reached: true, Status: 200, TookMS: 38}, offer: inventory(), people: newPeople()}
}

func (s *store) called(name string, args ...any) error {
	if !slices.Contains([]string{"Connectors", "Connector", "Operations", "Operation", "Imports", "Import", "ConnectorProjects"}, name) {
		s.calls = append(s.calls, strings.TrimSpace(name+" "+fmt.Sprintln(args...)))
	}
	return s.fail[name]
}

// made are the calls that change something, since the last time.
func (s *store) made() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.calls
	s.calls = nil
	return out
}

func page[T any](all []T, l admin.Listing) (p admin.Page[T]) {
	from := 0
	fmt.Sscan(l.After, &from)
	limit := cmp.Or(l.Limit, 50)
	p.Items = all[min(from, len(all)):min(from+limit, len(all))]
	if from+limit < len(all) {
		p.Next = fmt.Sprint(from + limit)
	}
	return p
}

func (s *store) add(c admin.Connector) *admin.Connector {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.ID, c.Revision = uuid.New(), 1
	c.CreatedAt = time.Now().Add(-40 * 24 * time.Hour)
	c.UpdatedAt, c.UpdatedBy = time.Now().Add(-3*time.Hour), &admin.Ref{ID: alice, Name: "Alice Example"}
	c.Project, c.Kind = cmp.Or(c.Project, support), cmp.Or(c.Kind, admin.ConnectorAPI)
	c.Auth.Kind = cmp.Or(c.Auth.Kind, admin.ConnectorPublic)
	c.TimeoutMS, c.MaxRequest, c.MaxResponse = cmp.Or(c.TimeoutMS, 15000), cmp.Or(c.MaxRequest, 1<<20), cmp.Or(c.MaxResponse, 1<<20)
	s.connectors = append(s.connectors, &c)
	return &c
}

func (s *store) operate(connector string, all ...admin.Operation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range all {
		o.ID, o.Revision, o.Tool = uuid.New(), 1, "api_"+connector+"_"+o.Slug
		o.UpdatedAt, o.UpdatedBy = time.Now().Add(-2*time.Hour), &admin.Ref{ID: alice, Name: "Alice Example"}
		o.AuditArgs = cmp.Or(o.AuditArgs, "redacted")
		if o.Input == nil {
			o.Input, o.Params = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`), json.RawMessage(`{}`)
		}
		s.operations[connector] = append(s.operations[connector], &o)
	}
}

func (s *store) document(connector string, m admin.Import) *admin.Import {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.ID, m.Connector, m.CreatedAt, m.ExpiresAt, m.CreatedBy = uuid.New(), connector, time.Now().Add(-5*time.Minute), time.Now().Add(23*time.Hour), &admin.Ref{ID: alice, Name: "Alice Example"}
	s.imports[connector] = append(s.imports[connector], &m)
	return &m
}

// see is what the caller gets: with the counts, and without the settings for whoever only uses the tools.
func (s *store) see(c *admin.Connector) *admin.Connector {
	now := *c
	for _, o := range s.operations[c.Slug] {
		if o.On {
			now.Operations++
		} else {
			now.Drafts++
		}
	}
	if s.plain {
		now.BaseURL, now.Auth, now.HasCredential, now.CA, now.Networks, now.Drafts, now.Health, now.SignIn = "", admin.ConnectorAuth{}, false, "", nil, 0, nil, nil
	}
	return &now
}

func (s *store) find(slug string) (*admin.Connector, error) {
	for _, c := range s.connectors {
		if c.Slug == slug {
			return c, nil
		}
	}
	return nil, core.Missing("connector")
}

func (s *store) Connectors(_ context.Context, _ *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Connector], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fit []admin.Connector
	for _, c := range s.connectors {
		if strings.Contains(strings.ToLower(c.Name+" "+c.Slug), strings.ToLower(f.Search)) {
			fit = append(fit, *s.see(c))
		}
	}
	return page(fit, f.Listing), s.called("Connectors")
}

func (s *store) Connector(_ context.Context, _ *core.Principal, slug string) (*admin.Connector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("Connector"); err != nil {
		return nil, err
	}
	c, err := s.find(slug)
	if err != nil {
		return nil, err
	}
	return s.see(c), nil
}

func (s *store) CreateConnector(_ context.Context, _ *core.Principal, e admin.ConnectorEdit) (*admin.Connector, error) {
	s.mu.Lock()
	s.edits = append(s.edits, e)
	err := s.called("CreateConnector", e.Slug)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	project := support
	if e.Project == billing.ID {
		project = billing
	}
	return s.add(admin.Connector{
		Slug: e.Slug, Name: e.Name, Description: e.Description, Kind: e.Kind, Project: project, BaseURL: e.BaseURL, Auth: e.Auth, HasCredential: e.Credential != nil, CA: e.CA,
		Networks: e.Networks, TimeoutMS: e.TimeoutMS, MaxRequest: e.MaxRequest, MaxResponse: e.MaxResponse, Active: true,
	}), nil
}

func (s *store) UpdateConnector(_ context.Context, _ *core.Principal, slug string, e admin.ConnectorEdit) (*admin.Connector, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edits = append(s.edits, e)
	if err := s.called("UpdateConnector", slug); err != nil {
		return nil, err
	}
	c, err := s.find(slug)
	if err != nil {
		return nil, err
	}
	if e.Revision != c.Revision {
		return nil, core.Errorf(core.Conflict, "somebody has changed this in the meantime; load it again")
	}
	if e.BaseURL != c.BaseURL || e.Auth.Kind != c.Auth.Kind || e.CA != c.CA || !slices.Equal(e.Networks, c.Networks) {
		c.SignIn = nil
	}
	c.Name, c.Description, c.BaseURL, c.Auth, c.CA, c.Networks = e.Name, e.Description, e.BaseURL, e.Auth, e.CA, e.Networks
	c.TimeoutMS, c.MaxRequest, c.MaxResponse, c.Revision = e.TimeoutMS, e.MaxRequest, e.MaxResponse, c.Revision+1
	c.HasCredential = e.Auth.Kind != admin.ConnectorPublic && e.Auth.Kind != admin.ConnectorBrowser && (c.HasCredential || e.Credential != nil)
	return s.see(c), nil
}

func (s *store) SwitchConnector(_ context.Context, _ *core.Principal, slug string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.find(slug)
	if err != nil {
		return err
	}
	if err := s.called("SwitchConnector", slug, on); err != nil {
		return err
	}
	c.Active = on
	return nil
}

func (s *store) DeleteConnector(_ context.Context, _ *core.Principal, slug string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("DeleteConnector", slug); err != nil {
		return err
	}
	s.connectors = slices.DeleteFunc(s.connectors, func(c *admin.Connector) bool { return c.Slug == slug })
	return nil
}

func (s *store) TestConnector(_ context.Context, _ *core.Principal, slug string) (*admin.Probe, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return new(s.probe), s.called("TestConnector", slug)
}

func (s *store) Operations(_ context.Context, _ *core.Principal, connector string, l admin.Listing) (admin.Page[admin.Operation], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fit []admin.Operation
	for _, o := range s.operations[connector] {
		if strings.Contains(strings.ToLower(o.Slug+" "+o.Title+" "+o.Path+" "+o.Remote), strings.ToLower(l.Search)) && (o.On || !s.plain) {
			fit = append(fit, *o)
		}
	}
	return page(fit, l), s.called("Operations")
}

func (s *store) one(connector, operation string) (*admin.Operation, error) {
	for _, o := range s.operations[connector] {
		if o.Slug == operation {
			return o, nil
		}
	}
	return nil, core.Missing("operation")
}

func (s *store) Operation(_ context.Context, _ *core.Principal, connector, operation string) (*admin.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.one(connector, operation)
	if err != nil {
		return nil, err
	}
	now := *o
	return &now, s.called("Operation")
}

func (s *store) CreateOperation(_ context.Context, _ *core.Principal, connector string, e admin.OperationEdit) (*admin.Operation, error) {
	s.mu.Lock()
	s.changes = append(s.changes, e)
	err := cmp.Or(s.called("CreateOperation", connector, e.Slug), s.refuses(connector, admin.ConnectorAPI))
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	o := admin.Operation{
		Slug: e.Slug, Title: e.Title, Description: e.Description, Method: e.Method, Path: e.Path, Input: e.Input, Output: e.Output, Params: e.Params, KeepFields: e.KeepFields,
		Mutates: e.Mutates, Destructive: e.Destructive, AuditArgs: e.AuditArgs,
	}
	s.operate(connector, o)
	return &o, nil
}

func (s *store) UpdateOperation(_ context.Context, _ *core.Principal, connector, operation string, e admin.OperationEdit) (*admin.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changes = append(s.changes, e)
	if err := s.called("UpdateOperation", connector, operation); err != nil {
		return nil, err
	}
	o, err := s.one(connector, operation)
	if err != nil {
		return nil, err
	}
	o.Slug, o.Title, o.Description, o.Method, o.Path, o.Input, o.Output, o.Params = e.Slug, e.Title, e.Description, e.Method, e.Path, e.Input, e.Output, e.Params
	o.KeepFields, o.Mutates, o.Destructive, o.AuditArgs, o.Revision = e.KeepFields, e.Mutates, e.Destructive, e.AuditArgs, o.Revision+1
	now := *o
	return &now, nil
}

func (s *store) SwitchOperations(_ context.Context, _ *core.Principal, connector string, operations []string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.called("SwitchOperations", connector, operations, on); err != nil {
		return err
	}
	for _, name := range operations {
		o, err := s.one(connector, name)
		if err != nil {
			return err
		}
		o.On = on
	}
	return nil
}

func (s *store) DeleteOperation(_ context.Context, _ *core.Principal, connector, operation string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.operations[connector] = slices.DeleteFunc(s.operations[connector], func(o *admin.Operation) bool { return o.Slug == operation })
	return s.called("DeleteOperation", connector, operation)
}

// refuses is the answer of what only the other kind of connector has.
func (s *store) refuses(connector string, kind admin.ConnectorKind) error {
	if c, err := s.find(connector); err != nil || c.Kind == kind {
		return err
	}
	return core.Errorf(core.Conflict, "this connector is of the other kind")
}

func (s *store) ReadTools(_ context.Context, _ *core.Principal, connector string) (*admin.Import, error) {
	s.mu.Lock()
	err := cmp.Or(s.called("ReadTools", connector), s.refuses(connector, admin.ConnectorMCP))
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.document(connector, s.offer), nil
}

func (s *store) ImportDocument(_ context.Context, _ *core.Principal, connector string, d io.Reader) (*admin.Import, error) {
	s.mu.Lock()
	err := cmp.Or(s.called("ImportDocument", connector), s.refuses(connector, admin.ConnectorAPI))
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(d, admin.MaxDocument+1))
	if err != nil {
		return nil, err
	}
	if len(b) > admin.MaxDocument {
		return nil, core.Errorf(core.TooLarge, "the document is larger than 4 MiB; take out the parts that are not needed")
	}
	s.mu.Lock()
	s.documents = append(s.documents, string(b))
	s.mu.Unlock()
	return s.document(connector, tickets()), nil
}

func (s *store) Imports(_ context.Context, _ *core.Principal, connector string) ([]admin.Import, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []admin.Import
	for _, m := range s.imports[connector] {
		now := *m
		now.Operations, now.Skipped = nil, nil
		out = append(out, now)
	}
	return out, s.called("Imports")
}

func (s *store) Import(_ context.Context, _ *core.Principal, connector string, id uuid.UUID) (*admin.Import, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.imports[connector] {
		if m.ID == id {
			now := *m
			return &now, s.called("Import")
		}
	}
	return nil, core.Missing("import")
}

func (s *store) ChooseOperations(ctx context.Context, p *core.Principal, connector string, id uuid.UUID, keys []string) ([]admin.Operation, error) {
	m, err := s.Import(ctx, p, connector, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	err = s.called("ChooseOperations", connector, strings.Join(keys, ", "))
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var out []admin.Operation
	for _, k := range keys {
		i := slices.IndexFunc(m.Operations, func(o admin.ImportOperation) bool { return o.Key == k })
		if i < 0 {
			return nil, &core.Error{Kind: core.Invalid, Field: "keys", Message: "the document has no operation " + k + " that can be chosen"}
		}
		x := m.Operations[i]
		o := admin.Operation{Slug: x.Slug, Title: x.Title, Description: x.Description, Method: x.Method, Path: x.Path, Remote: x.Remote, Mutates: x.Mutates, Destructive: x.Destructive, Imported: true}
		if !x.Exists {
			s.operate(connector, o)
		} else {
			o.On = !x.SwitchesOff
		}
		out = append(out, o)
	}
	return out, nil
}

func (s *store) DropImport(_ context.Context, _ *core.Principal, connector string, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.imports[connector] = slices.DeleteFunc(s.imports[connector], func(m *admin.Import) bool { return m.ID == id })
	return s.called("DropImport", connector)
}

func (s *store) ConnectorProjects(context.Context, *core.Principal) ([]admin.Ref, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []admin.Ref{billing, support}, s.called("ConnectorProjects")
}

// tickets is what the executor makes of a small document.
func tickets() admin.Import {
	return admin.Import{
		Title: "Ticket API", Servers: []string{"https://tickets.example.com/api"}, SHA256: strings.Repeat("ab", 32),
		Operations: []admin.ImportOperation{
			{Key: "GET /tickets", Slug: "list_tickets", Title: "List tickets", Description: "Lists tickets, the newest first. Use it to find the number of a ticket.", Method: "GET", Path: "/tickets"},
			{Key: "GET /tickets/{id}", Slug: "get_ticket", Title: "Read a ticket", Description: "Reads one ticket with its comments.", Method: "GET", Path: "/tickets/{id}"},
			{Key: "POST /tickets", Slug: "create_ticket", Title: "Create a ticket", Description: "Creates a ticket for a customer.", Method: "POST", Path: "/tickets", Mutates: true},
			{Key: "DELETE /tickets/{id}", Slug: "delete_ticket", Title: "Delete a ticket", Description: "Deletes a ticket with everything in it.", Method: "DELETE", Path: "/tickets/{id}", Mutates: true, Destructive: true},
			{Key: "GET /customers/{id}", Slug: "get_customer", Method: "GET", Path: "/customers/{id}"},
		},
		Skipped: []admin.SkippedOperation{{Method: "POST", Path: "/files", Reason: "its body is multipart/form-data, and Gatehouse sends JSON, forms and plain text"}},
	}
}

// inventory is what an MCP server says that it has.
func inventory() admin.Import {
	return admin.Import{
		Title: "Inventory 2.3.1", SHA256: strings.Repeat("cd", 32),
		Operations: []admin.ImportOperation{
			{Key: "list-items", Slug: "list_items", Title: "List items", Description: "Lists what is in the store, with the counts.", Remote: "list-items"},
			{Key: "get-item", Slug: "get_item", Title: "Read an item", Description: "Reads one item. Use list-items to find its number.", Remote: "get-item"},
			{Key: "set-count", Slug: "set_count", Title: "Set the count", Description: "Sets how many of an item there are.", Remote: "set-count", Mutates: true},
			{Key: "remove-item", Slug: "remove_item", Description: "Takes an item out of the store.", Remote: "remove-item", Mutates: true, Destructive: true},
		},
		Skipped: []admin.SkippedOperation{{Remote: "watch-items", Reason: "its arguments are no JSON schema of an object"}},
	}
}

// app is a small application around the screens. Whoever asks for a sign-in gets one.
type app struct {
	http.Handler
	*store
	screens  *connectors.Screens
	ui       *ui.UI
	sessions sync.Map // token to *core.Principal
	may      []string
}

func newApp(t testing.TB, change ...func(*connectors.Options)) *app {
	t.Helper()
	a := &app{store: newStore()}
	for _, x := range core.Actions[1:] {
		a.may = append(a.may, string(x))
	}
	var err error
	a.ui, err = ui.New(ui.Options{SignIn: a, Account: a, Menu: connectors.Menu, Start: func(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
		return a.ui.Show(w, r, ui.View{Title: "Start", Body: templ.NopComponent})
	}})
	if err != nil {
		t.Fatal(err)
	}
	o := connectors.Options{UI: a.ui, Connectors: a.store, Projects: a.store, SignIns: a.store, Reads: true}
	for _, f := range change {
		f(&o)
	}
	if a.screens, err = connectors.New(o); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.ui.Home)
	mux.HandleFunc("GET /static/{file}", ui.Static)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: authn.SessionCookie, Value: a.signIn(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, authn.LocalPath(r.URL.Query().Get("return")), http.StatusSeeOther) //nolint:gosec // G710: LocalPath checks it
	})
	mux.HandleFunc("/", ui.NotFound)
	a.screens.Routes(mux.Handle)
	mux.HandleFunc("GET "+admin.ConnectorCallback+"{key}", a.screens.Callback)
	mux.HandleFunc("GET "+connectors.Unfinished, connectors.ServeUnfinished)
	a.Handler = httpx.Front(httpx.FrontOptions{Log: slog.New(slog.DiscardHandler)})(httpx.SecurityHeaders(true)(httpx.Routes(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := a.sessions.Load(authn.SessionToken(r)); ok {
			r = r.WithContext(core.WithPrincipal(r.Context(), p.(*core.Principal)))
		}
		mux.ServeHTTP(w, r)
	}))))
	return a
}

func (a *app) signIn() string {
	token := uuid.New().String()
	a.sessions.Store(token, &core.Principal{UserID: alice, UserName: "Alice Example", Credential: core.Session, CredentialID: uuid.New(), SignedInAt: time.Now()})
	return token
}

func (a *app) Choices(back string) []authn.Choice {
	return []authn.Choice{{Name: "Example", URL: "/auth/login?return=" + url.QueryEscape(authn.LocalPath(back)), Ready: true}}
}
func (a *app) SignOutTarget(context.Context) *url.URL { return nil }
func (a *app) Me(context.Context, *core.Principal) (*admin.Me, error) {
	return &admin.Me{May: a.may}, nil
}

// fill makes a connector with everything.
func fill(a *app) *admin.Connector {
	c := a.add(admin.Connector{
		Slug: "tickets", Name: "Ticket system", Description: "Tickets of our customers, with their comments.", BaseURL: "https://tickets.example.com/api", Active: true,
		Auth: admin.ConnectorAuth{Kind: admin.ConnectorHeader, Header: "Authorization", Prefix: "Bearer "}, HasCredential: true,
		Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}, Health: &admin.ConnectorHealth{State: admin.HealthWorking},
	})
	input := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"The number of the ticket."},"fields":{"type":"string"}},"required":["id"],"additionalProperties":false}`)
	places := json.RawMessage(`{"id":{"in":"path","name":"ticketId"},"fields":{"in":"query","name":"fields"}}`)
	a.operate(
		"tickets",
		admin.Operation{Slug: "get_ticket", Title: "Read a ticket", Description: "Reads one ticket with its comments.\n\nUse list_tickets to find its number.", Method: "GET", Path: "/tickets/{ticketId}", Input: input, Params: places, On: true, Imported: true, KeepFields: []string{"/title", "/state"}},
		admin.Operation{Slug: "list_tickets", Title: "List tickets", Description: "Lists tickets, the newest first.", Method: "GET", Path: "/tickets", On: true, Imported: true},
		admin.Operation{Slug: "create_ticket", Title: "Create a ticket", Description: "Creates a ticket for a customer.", Method: "POST", Path: "/tickets", Mutates: true, Imported: true},
		admin.Operation{Slug: "delete_ticket", Title: "Delete a ticket", Description: "Deletes a ticket with everything in it.", Method: "DELETE", Path: "/tickets/{ticketId}", Mutates: true, Destructive: true, Input: input, Params: places, Imported: true},
		admin.Operation{Slug: "search", Description: "Searches in all tickets.", Method: "POST", Path: "/search"},
	)
	return c
}

// attach makes a connector for an MCP server, with some of its tools.
func attach(a *app) *admin.Connector {
	c := a.add(admin.Connector{
		Slug: "inventory", Name: "Inventory", Description: "What is in the store.", Kind: admin.ConnectorMCP, BaseURL: "https://inventory.example.com/mcp", Active: true,
		Auth: admin.ConnectorAuth{Kind: admin.ConnectorHeader, Header: "Authorization", Prefix: "Bearer "}, HasCredential: true, Health: &admin.ConnectorHealth{State: admin.HealthWorking},
	})
	input := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"The number of the item."},"note":true},"required":["id"]}`)
	a.operate(
		"inventory",
		admin.Operation{Slug: "get_item", Title: "Read an item", Description: "Reads one item.\n\nUse list-items to find its number.", Remote: "get-item", Input: input, Params: json.RawMessage(`{}`), On: true, Imported: true},
		admin.Operation{Slug: "list_items", Title: "List items", Description: "Lists what is in the store, with the counts.", Remote: "list-items", On: true, Imported: true},
		admin.Operation{Slug: "remove_item", Description: "Takes an item out of the store.", Remote: "remove-item", Input: input, Params: json.RawMessage(`{}`), Mutates: true, Destructive: true, Imported: true},
	)
	return c
}

// visitor is a browser without a screen.
type visitor struct {
	t     testing.TB
	app   *app
	token string
}

func (a *app) visitor(t testing.TB) *visitor { return &visitor{t, a, a.signIn()} }

type answer struct {
	status int
	header http.Header
	body   string
}

func (v *visitor) send(method, path, contentType string, body io.Reader) answer {
	v.t.Helper()
	r := httptest.NewRequestWithContext(v.t.Context(), method, "https://gatehouse.example.com"+path, body)
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Origin", "https://gatehouse.example.com")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if v.token != "" {
		r.AddCookie(&http.Cookie{Name: authn.SessionCookie, Value: v.token})
	}
	w := httptest.NewRecorder()
	v.app.ServeHTTP(w, r)
	return answer{w.Code, w.Header(), strings.ReplaceAll(w.Body.String(), "<wbr>", "")} // see ui.Identifier
}

func (v *visitor) get(path string) answer {
	v.t.Helper()
	return v.send(http.MethodGet, path, "", nil)
}

func (v *visitor) post(path string, pairs ...string) answer {
	v.t.Helper()
	form := url.Values{httpx.FormTokenField: {httpx.FormToken(v.token)}}
	for i := 0; i < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	return v.send(http.MethodPost, path, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

// upload sends the parts in their order, as a browser does. A part with the name of the document is a file.
func (v *visitor) upload(path string, parts ...string) answer {
	v.t.Helper()
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	for i := 0; i < len(parts); i += 2 {
		make := m.CreateFormField
		if parts[i] == "document" {
			make = func(name string) (io.Writer, error) { return m.CreateFormFile(name, "openapi.yaml") }
		}
		w, err := make(parts[i])
		if err != nil {
			v.t.Fatal(err)
		}
		_, _ = io.WriteString(w, parts[i+1])
	}
	_ = m.Close()
	return v.send(http.MethodPost, path, m.FormDataContentType(), &b)
}

func (a answer) has(t testing.TB, texts ...string) answer {
	t.Helper()
	for _, x := range texts {
		if !strings.Contains(a.body, x) {
			t.Errorf("%d without %q in:\n%s", a.status, x, main(a.body))
		}
	}
	return a
}

func (a answer) hasNot(t testing.TB, texts ...string) answer {
	t.Helper()
	for _, x := range texts {
		if strings.Contains(a.body, x) {
			t.Errorf("%d with %q in:\n%s", a.status, x, main(a.body))
		}
	}
	return a
}

// leads checks where a form led and what the next page will say.
func (a answer) leads(t testing.TB, to, message string) {
	t.Helper()
	if a.status != http.StatusSeeOther || a.header.Get("Location") != to || a.message(t) != message {
		t.Errorf("%d to %q with %q, want %q with %q\n%s", a.status, a.header.Get("Location"), a.message(t), to, message, main(a.body))
	}
}

func main(body string) string {
	if i := strings.Index(body, "<main"); i >= 0 {
		return body[i:]
	}
	return body
}

// message is what the page after a redirect will say.
func (a answer) message(t testing.TB) string {
	t.Helper()
	for _, c := range (&http.Response{Header: a.header}).Cookies() {
		if !strings.HasSuffix(c.Name, "-flash") {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(c.Value)
		var f struct{ Text string }
		if err != nil || len(b) < 32 || json.Unmarshal(b[32:], &f) != nil {
			t.Fatalf("the message cannot be read: %v", err)
		}
		return f.Text
	}
	return ""
}
