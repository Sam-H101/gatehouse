package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector"
)

// Who may do what, and that whoever sees nothing cannot tell a connector from none.
func TestWhoMayDoWhat(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, crm())
	w.operation(t, getCustomer(), true)
	m := w.document(t, customers()...)
	ctx := t.Context()
	reads := map[string]func(p *core.Principal, slug string) error{
		"Connector": func(p *core.Principal, slug string) error { _, err := w.Connector(ctx, p, slug); return err },
		"Operations": func(p *core.Principal, slug string) error {
			_, err := w.Operations(ctx, p, slug, admin.Listing{})
			return err
		},
		"Operation": func(p *core.Principal, slug string) error {
			_, err := w.Operation(ctx, p, slug, "get_customer")
			return err
		},
		"Imports": func(p *core.Principal, slug string) error { _, err := w.Imports(ctx, p, slug); return err },
		"Import":  func(p *core.Principal, slug string) error { _, err := w.Import(ctx, p, slug, m.ID); return err },
	}
	fresh := map[string]func(p *core.Principal, slug string) error{
		"UpdateConnector": func(p *core.Principal, slug string) error {
			_, err := w.UpdateConnector(ctx, p, slug, admin.ConnectorEdit{})
			return err
		},
		"EnableConnector": func(p *core.Principal, slug string) error { return w.SwitchConnector(ctx, p, slug, true) },
		"DeleteConnector": func(p *core.Principal, slug string) error { return w.DeleteConnector(ctx, p, slug) },
		"CreateOperation": func(p *core.Principal, slug string) error {
			_, err := w.CreateOperation(ctx, p, slug, admin.OperationEdit{})
			return err
		},
		"UpdateOperation": func(p *core.Principal, slug string) error {
			_, err := w.UpdateOperation(ctx, p, slug, "x", admin.OperationEdit{})
			return err
		},
		"EnableOperations": func(p *core.Principal, slug string) error {
			return w.SwitchOperations(ctx, p, slug, []string{"x"}, true)
		},
		"DeleteOperation": func(p *core.Principal, slug string) error { return w.DeleteOperation(ctx, p, slug, "x") },
		"ImportDocument": func(p *core.Principal, slug string) error {
			_, err := w.ImportDocument(ctx, p, slug, strings.NewReader(""))
			return err
		},
		"ReadTools": func(p *core.Principal, slug string) error { _, err := w.ReadTools(ctx, p, slug); return err },
		"Look":      func(p *core.Principal, slug string) error { _, err := w.Look(ctx, p, slug); return err },
		"Begin": func(p *core.Principal, slug string) error {
			_, err := w.Begin(ctx, p, slug, admin.SignInChoice{})
			return err
		},
		"ChooseOperations": func(p *core.Principal, slug string) error {
			_, err := w.ChooseOperations(ctx, p, slug, m.ID, nil)
			return err
		},
	}
	routine := map[string]func(p *core.Principal, slug string) error{
		"DisableConnector": func(p *core.Principal, slug string) error { return w.SwitchConnector(ctx, p, slug, false) },
		"DisableOperations": func(p *core.Principal, slug string) error {
			return w.SwitchOperations(ctx, p, slug, []string{"x"}, false)
		},
		"DropImport":    func(p *core.Principal, slug string) error { return w.DropImport(ctx, p, slug, id(99)) },
		"TestConnector": func(p *core.Principal, slug string) error { _, err := w.TestConnector(ctx, p, slug); return err },
		"SignOut":       func(p *core.Principal, slug string) error { _, err := w.SignOut(ctx, p, slug); return err },
		"Offer":         func(p *core.Principal, slug string) error { _, err := w.Offer(ctx, p, slug, "x"); return err },
	}
	// What a method was not told in the tables above fails here.
	var known []string
	for _, m := range []map[string]func(*core.Principal, string) error{reads, fresh, routine} {
		for name := range m {
			known = append(known, strings.NewReplacer("Enable", "Switch", "Disable", "Switch").Replace(name))
		}
	}
	known = append(known, "Connectors", "CreateConnector", "Finish") // TestSignInNeedsAPerson has the last one
	for _, contract := range []reflect.Type{reflect.TypeFor[admin.Connectors](), reflect.TypeFor[admin.ConnectorSignIns]()} {
		for i := range contract.NumMethod() {
			if name := contract.Method(i).Name; !slices.Contains(known, name) {
				t.Errorf("%s is not tested here", name)
			}
		}
	}
	refused := func(err error) bool {
		return kind(err) == core.Forbidden || kind(err) == core.NotFound || kind(err) == core.MissingScope
	}
	token := func(user uuid.UUID, scopes ...string) *core.Principal {
		return &core.Principal{UserID: user, Credential: core.APIToken, Scopes: scopes}
	}
	for name, call := range reads {
		for who, p := range map[string]*core.Principal{"alice": w.session(alice), "carol": w.session(carol), "dave": w.session(dave), "an administrator with a token": token(alice, core.ScopeAdmin)} {
			if err := call(p, "crm"); err != nil {
				t.Errorf("%s by %s: %v", name, who, err)
			}
		}
		if err := call(w.session(eve), "crm"); kind(err) != core.NotFound || err.Error() != call(w.session(eve), "nothing").Error() {
			t.Errorf("%s by eve: %v", name, err)
		}
		if err := call(token(alice, core.ScopeMCP), "crm"); kind(err) != core.MissingScope {
			t.Errorf("%s with a token without the scope: %v", name, err)
		}
		if err := call(nil, "crm"); kind(err) != core.Unauthenticated {
			t.Errorf("%s by nobody: %v", name, err)
		}
	}
	for name, want := range map[string]core.Kind{"Connector": "", "Operations": "", "Operation": "", "Imports": core.Forbidden, "Import": core.Forbidden} {
		if err := reads[name](w.session(bob), "crm"); kind(err) != want {
			t.Errorf("%s by bob, who uses a tool: %v", name, err)
		}
	}
	for name, call := range fresh {
		if err := call(w.stale(dave), "crm"); kind(err) != core.NeedsSignIn || w.log.last(t).Status != audit.Refused {
			t.Errorf("%s after an old sign-in: %v", name, err)
		}
	}
	for name, call := range routine {
		if err := call(w.stale(dave), "crm"); refused(err) && core.Public(err).Message == missing.Message || kind(err) == core.NeedsSignIn {
			t.Errorf("%s after an old sign-in: %v", name, err)
		}
		fresh[name] = call
	}
	delete(fresh, "DeleteConnector") // below
	for name, call := range fresh {
		if err := call(w.session(dave), "crm"); err != nil && core.Public(err).Message == missing.Message || kind(err) == core.Forbidden {
			t.Errorf("%s by dave: %v", name, err)
		}
	}
	fresh["DeleteConnector"] = func(p *core.Principal, slug string) error { return w.DeleteConnector(ctx, p, slug) }
	for name, call := range fresh {
		for who, want := range map[uuid.UUID]core.Kind{carol: core.Forbidden, bob: core.Forbidden, eve: core.NotFound} {
			err := call(w.session(who), "crm")
			if e := w.log.last(t); kind(err) != want || e.Status != audit.Refused || e.Resource != "connector/crm" || e.User != who {
				t.Errorf("%s by %s: %v, %+v", name, who, err, e)
			}
			if want == core.NotFound && err.Error() != call(w.session(who), "nothing").Error() {
				t.Errorf("%s tells that there is something: %v", name, err)
			}
		}
	}
	if got := w.text(t, `SELECT string_agg(name, ' ') || ' ' || (SELECT count(*) FROM tools.operations) || ' ' || (SELECT count(*) FROM tools.imports) FROM tools.connectors`); got != "Customers 1 1" {
		t.Error(got)
	}

	for who, want := range map[uuid.UUID]core.Kind{alice: "", dave: "", carol: core.Forbidden, eve: core.Forbidden} {
		e := crm()
		e.Slug = "new" + fmt.Sprint(who[15])
		if _, err := w.CreateConnector(ctx, w.session(who), e); kind(err) != want {
			t.Errorf("CreateConnector by %s: %v", who, err)
		}
	}
	other := crm()
	other.Slug, other.Project = "foreign", two
	if _, err := w.CreateConnector(ctx, w.session(dave), other); kind(err) != core.Forbidden {
		t.Errorf("in another project: %v", err)
	}
	w.create(t, other)
	if err := w.DeleteConnector(ctx, w.session(dave), "foreign"); kind(err) != core.NotFound {
		t.Errorf("of another project: %v", err)
	}
}

func TestWhatPeopleSee(t *testing.T) {
	t.Parallel()
	w := setup(t)
	e := withToken(crm())
	e.CA, e.Networks = "", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	c := w.create(t, e)
	w.operation(t, getCustomer(), true)
	list := getCustomer()
	list.Slug = "list_customers"
	w.operation(t, list, true)
	foreign := crm()
	foreign.Slug, foreign.Project = "crmx", two
	w.create(t, foreign)
	w.health[c.ID] = connector.Health{State: connector.Paused, Failures: 5, RetryAt: start}

	projects := func(who uuid.UUID) (out []string) {
		t.Helper()
		list, err := w.ConnectorProjects(t.Context(), w.session(who))
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			out = append(out, x.Slug)
		}
		return out
	}
	for who, want := range map[uuid.UUID]string{alice: "[one two]", carol: "[]", dave: "[one]", bob: "[]", eve: "[]"} {
		if got := fmt.Sprint(projects(who)); got != want {
			t.Errorf("%s can make a connector in %s, want %s", who, got, want)
		}
	}
	slugs := func(who uuid.UUID, f admin.ResourceFilter) string {
		t.Helper()
		page, err := w.Connectors(t.Context(), w.session(who), f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range page.Items {
			out = append(out, c.Slug)
		}
		return strings.Join(out, " ")
	}
	for who, want := range map[uuid.UUID]string{alice: "crm crmx", carol: "crm crmx", dave: "crm", bob: "crm", eve: ""} {
		if got := slugs(who, admin.ResourceFilter{}); got != want {
			t.Errorf("%s sees %q, want %q", who, got, want)
		}
	}
	if got := slugs(alice, admin.ResourceFilter{Project: two}); got != "crmx" {
		t.Error(got)
	}
	if got := slugs(alice, admin.ResourceFilter{Listing: admin.Listing{Search: "CRMX"}}); got != "crmx" {
		t.Error(got)
	}
	if _, err := w.Connectors(t.Context(), &core.Principal{UserID: alice, Credential: core.APIToken, Scopes: []string{core.ScopeMCP}}, admin.ResourceFilter{}); kind(err) != core.MissingScope {
		t.Errorf("a token without the scope: %v", err)
	}

	full, err := w.Connector(t.Context(), w.session(carol), "crm")
	if err != nil || full.BaseURL != e.BaseURL || !full.HasCredential || full.Auth.Prefix != "Bearer " || len(full.Networks) != 1 || full.Operations != 2 || full.TimeoutMS != defaultTimeout ||
		full.Health == nil || full.Health.State != admin.HealthPaused || !full.Health.RetryAt.Equal(start) || full.UpdatedBy == nil || full.UpdatedBy.Name != "Alice" || full.Project.Slug != "one" {
		t.Errorf("%+v %v", full, err)
	}
	// Whoever may use one tool sees that one, and nothing about how it works.
	some, err := w.Connector(t.Context(), w.session(bob), "crm")
	if err != nil || some.BaseURL != "" || some.HasCredential || some.Auth.Kind != "" || some.Networks != nil || some.Operations != 1 || some.Health != nil || some.UpdatedBy != nil || some.TimeoutMS != 0 {
		t.Errorf("%+v %v", some, err)
	}
	page, err := w.Operations(t.Context(), w.session(bob), "crm", admin.Listing{})
	if err != nil || len(page.Items) != 1 || page.Items[0].Tool != "api_crm_get_customer" || page.Items[0].UpdatedBy != nil ||
		page.Items[0].Method != "" || page.Items[0].Path != "" || page.Items[0].Params != nil || page.Items[0].Input == nil {
		t.Errorf("%+v %v", page, err)
	}
	if o, err := w.Operation(t.Context(), w.session(bob), "crm", "get_customer"); err != nil || o.Method != "" || o.Path != "" || o.Params != nil || o.Description == "" {
		t.Errorf("%+v %v", o, err)
	}
	if o, err := w.Operation(t.Context(), w.session(carol), "crm", "get_customer"); err != nil || o.Method != "GET" || o.Path == "" || o.Params == nil {
		t.Errorf("%+v %v", o, err)
	}
	if _, err := w.Operation(t.Context(), w.session(bob), "crm", "list_customers"); kind(err) != core.NotFound {
		t.Error(err)
	}
	// Nor does a search tell it: a hit for a part of the path would lead to all of it, one character after the other.
	found := func(who uuid.UUID, search string) (out []string) {
		t.Helper()
		page, err := w.Operations(t.Context(), w.session(who), "crm", admin.Listing{Search: search})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range page.Items {
			out = append(out, o.Slug)
		}
		return out
	}
	searches := func(hidden string) {
		t.Helper()
		if got := found(carol, hidden); !slices.Contains(got, "get_customer") {
			t.Errorf("carol finds %v with %q", got, hidden)
		}
		if got := found(bob, hidden); got != nil {
			t.Errorf("bob finds %v with %q", got, hidden)
		}
		if got := found(bob, "GET_cust"); !slices.Equal(got, []string{"get_customer"}) {
			t.Errorf("bob finds %v with the name", got)
		}
	}
	searches("/{ID")
	w.exec(t, "UPDATE tools.operations SET method = '', path = '', remote_name = 'Inside::Fetch@v7', imported_effect = 'destroys' WHERE slug = 'get_customer'")
	searches("inside::fetch")
	for who, want := range map[uuid.UUID]string{carol: "destroys", bob: ""} {
		if o, err := w.Operation(t.Context(), w.session(who), "crm", "get_customer"); err != nil || o.EffectClaimed != want {
			t.Errorf("%s reads that the server says %q, %v", who, o.EffectClaimed, err)
		}
	}
	for _, state := range []string{admin.HealthWorking, admin.HealthFailing, admin.HealthPaused, admin.HealthTrying} {
		if !slices.Contains([]string{connector.Working, connector.Failing, connector.Paused, connector.Trying}, state) {
			t.Errorf("the runtime has no state %q", state)
		}
	}
}

func TestPagesOfConnectors(t *testing.T) {
	t.Parallel()
	w := setup(t)
	// Hundreds that dave does not see, between those that he does.
	w.exec(t, `INSERT INTO tools.connectors (project_id, slug, name, base_url) SELECT CASE WHEN n % 100 = 0 THEN $1::uuid ELSE $2::uuid END, 'c' || lpad(n::text, 4, '0'), 'C', 'https://api.example.com'
		FROM generate_series(1, 650) n`, one, two)
	var got []string
	after := ""
	for n := range 5 {
		page, err := w.Connectors(t.Context(), w.session(dave), admin.ResourceFilter{Listing: admin.Listing{Limit: 2, After: after}})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range page.Items {
			got = append(got, c.Slug)
		}
		if after = page.Next; after == "" {
			if n != 2 {
				t.Errorf("%d pages", n+1)
			}
			break
		}
	}
	if want := "c0100 c0200 c0300 c0400 c0500 c0600"; strings.Join(got, " ") != want {
		t.Errorf("%v", got)
	}
	for _, bad := range []admin.Listing{{After: "A b"}, {Search: strings.Repeat("a", 201)}, {Search: "a\x00"}} {
		if _, err := w.Connectors(t.Context(), w.session(alice), admin.ResourceFilter{Listing: bad}); kind(err) != core.Invalid {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestCreateConnector(t *testing.T) {
	t.Parallel()
	w := setup(t)
	e := withToken(crm())
	e.Name, e.Description = "  Customers ", "About\r\ncustomers"
	c := w.create(t, e)
	if c.Name != "Customers" || c.Description != "About\ncustomers" || c.TimeoutMS != 15000 || c.MaxRequest != 1<<20 || c.MaxResponse != 1<<20 || !c.Active || c.Revision != 1 || c.Operations != 0 || c.Networks == nil ||
		c.Kind != admin.ConnectorAPI {
		t.Errorf("%+v", c)
	}
	if got := w.text(t, `SELECT project_id FROM tools.secrets`); got != one.String() {
		t.Error(got)
	}
	log := w.log.last(t)
	if log.Status != audit.OK || log.Action != admin.EventConnectorCreate || !strings.Contains(string(log.Detail), `"credential":"new"`) || !strings.Contains(string(log.Detail), `"kind":"api","base_url"`) ||
		!strings.Contains(string(log.Detail), `"slug":"crm"`) {
		t.Errorf("%+v %s", log, log.Detail)
	}
	if strings.Contains(w.log.all(), planted) {
		t.Error("the credential is in the audit log")
	}
	for name, tt := range map[string]struct {
		change func(*admin.ConnectorEdit)
		field  string
		kind   core.Kind
	}{
		"taken":               {func(e *admin.ConnectorEdit) {}, "slug", core.Conflict},
		"underscore":          {func(e *admin.ConnectorEdit) { e.Slug = "a_b" }, "slug", core.Invalid},
		"long":                {func(e *admin.ConnectorEdit) { e.Slug = strings.Repeat("a", 25) }, "slug", core.Invalid},
		"no name":             {func(e *admin.ConnectorEdit) { e.Slug, e.Name = "x", " " }, "name", core.Invalid},
		"hidden characters":   {func(e *admin.ConnectorEdit) { e.Slug, e.Description = "x", "a\u202eb" }, "description", core.Invalid},
		"no project":          {func(e *admin.ConnectorEdit) { e.Slug, e.Project = "x", id(77) }, "project", core.Invalid},
		"address":             {func(e *admin.ConnectorEdit) { e.Slug, e.BaseURL = "x", "https://169.254.169.254/" }, "base_url", core.Invalid},
		"no encryption":       {func(e *admin.ConnectorEdit) { e.Slug, e.BaseURL = "x", "http://crm.example.com" }, "base_url", core.Invalid},
		"user in the address": {func(e *admin.ConnectorEdit) { e.Slug, e.BaseURL = "x", "https://a:b@crm.example.com" }, "base_url", core.Invalid},
		"a closed network": {func(e *admin.ConnectorEdit) {
			e.Slug, e.Networks = "x", []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		}, "networks", core.Invalid},
		"network with a host": {func(e *admin.ConnectorEdit) {
			e.Slug, e.Networks = "x", []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
		}, "networks", core.Invalid},
		"no credential":      {func(e *admin.ConnectorEdit) { e.Slug, e.Credential = "x", nil }, "credential", core.Invalid},
		"empty credential":   {func(e *admin.ConnectorEdit) { e.Slug, e.Credential = "x", new(admin.NewSecret("")) }, "credential", core.Invalid},
		"useless credential": {func(e *admin.ConnectorEdit) { e.Slug, e.Auth = "x", admin.ConnectorAuth{} }, "credential", core.Invalid},
		"unknown sign-in":    {func(e *admin.ConnectorEdit) { e.Slug, e.Auth = "x", admin.ConnectorAuth{Kind: "ntlm"} }, "auth.kind", core.Invalid},
		"unknown kind":       {func(e *admin.ConnectorEdit) { e.Slug, e.Kind = "x", "soap" }, "kind", core.Invalid},
		"time":               {func(e *admin.ConnectorEdit) { e.Slug, e.TimeoutMS = "x", 1 }, "timeout_ms", core.Invalid},
		"negative size":      {func(e *admin.ConnectorEdit) { e.Slug, e.MaxResponse = "x", -1 }, "max_response", core.Invalid},
		"size":               {func(e *admin.ConnectorEdit) { e.Slug, e.MaxRequest = "x", 1<<40 }, "max_request", core.Invalid},
		"authority":          {func(e *admin.ConnectorEdit) { e.Slug, e.CA = "x", "none" }, "ca", core.Invalid},
	} {
		e := withToken(crm())
		tt.change(&e)
		if _, err := w.CreateConnector(t.Context(), w.session(alice), e); kind(err) != tt.kind || field(err) != tt.field {
			t.Errorf("%s: %v (field %q)", name, err, field(err))
		} else if strings.Contains(err.Error(), planted) {
			t.Errorf("%s: the error has the credential: %v", name, err)
		}
	}
	if got := w.text(t, `SELECT (SELECT count(*) FROM tools.connectors) || ' ' || (SELECT count(*) FROM tools.secrets)`); got != "1 1" {
		t.Errorf("%s: what was refused has left something", got)
	}
}

// Whoever may edit a connector must not get its credential by having it sent to a place of their own.
func TestCredentialStaysWithItsAddress(t *testing.T) {
	t.Parallel()
	w := setup(t)
	c := w.create(t, withToken(crm()))
	sealed := w.text(t, `SELECT encode(sealed, 'hex') FROM tools.secrets`)
	for name, change := range map[string]func(*admin.ConnectorEdit){
		"address":      func(e *admin.ConnectorEdit) { e.BaseURL = "https://evil.example.com/v1" },
		"path":         func(e *admin.ConnectorEdit) { e.BaseURL += "/x" },
		"header":       func(e *admin.ConnectorEdit) { e.Auth.Header = "X-Other" },
		"prefix":       func(e *admin.ConnectorEdit) { e.Auth.Prefix = "" },
		"another kind": func(e *admin.ConnectorEdit) { e.Auth = admin.ConnectorAuth{Kind: admin.ConnectorBasic, Username: "u"} },
		"token address": func(e *admin.ConnectorEdit) {
			e.Auth = admin.ConnectorAuth{Kind: admin.ConnectorOAuth, TokenURL: "https://evil.example.com", ClientID: "x"}
		},
		"certificates": func(e *admin.ConnectorEdit) { e.CA = "-----BEGIN CERTIFICATE-----" },
		"networks":     func(e *admin.ConnectorEdit) { e.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} },
		"an empty credential": func(e *admin.ConnectorEdit) {
			e.BaseURL, e.Credential = "https://evil.example.com", new(admin.NewSecret(""))
		},
	} {
		e := again(c)
		change(&e)
		if _, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", e); kind(err) != core.Invalid || field(err) != "credential" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := w.text(t, `SELECT base_url || ' ' || revision FROM tools.connectors`); got != "https://crm.example.com/v1 1" {
		t.Fatal(got)
	}

	// Everything else can change without it.
	e := again(c)
	e.Name, e.Description, e.TimeoutMS = "Other", "Text", 2000
	c, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", e)
	if err != nil || c.Name != "Other" || c.TimeoutMS != 2000 || c.Revision != 2 || !c.HasCredential || w.text(t, `SELECT encode(sealed, 'hex') FROM tools.secrets`) != sealed {
		t.Fatalf("%+v %v", c, err)
	}
	if d := string(w.log.last(t).Detail); !strings.Contains(d, `"credential":"kept"`) || !strings.Contains(d, `"before":{"name":"Customers","timeout_ms":15000}`) {
		t.Error(d)
	}
	// With a new one everything can, and nothing of the old one stays.
	e = again(c)
	e.BaseURL, e.Credential = "https://crm2.example.com", new(admin.NewSecret("planted-credential-2"))
	if c, err = w.UpdateConnector(t.Context(), w.session(alice), "crm", e); err != nil {
		t.Fatal(err)
	}
	if got := w.text(t, `SELECT count(*) || ' ' || bool_and(s.id = c.secret_id) FROM tools.secrets s, tools.connectors c`); got != "1 true" {
		t.Error(got)
	}
	if _, err := w.TestConnector(t.Context(), w.session(alice), "crm"); err != nil {
		t.Fatal(err)
	}
	if want := connector.NewCredential("planted-credential-2"); !reflect.DeepEqual(w.probed[0].Credential, want) {
		t.Error("another credential is stored")
	}
	// Without a way to sign in it is forgotten.
	e = again(c)
	e.Auth, e.BaseURL = admin.ConnectorAuth{Kind: admin.ConnectorPublic}, "https://open.example.com"
	if c, err = w.UpdateConnector(t.Context(), w.session(alice), "crm", e); err != nil || c.HasCredential || w.text(t, `SELECT count(*) FROM tools.secrets`) != "0" {
		t.Errorf("%+v %v", c, err)
	}
	if all := w.log.all(); strings.Contains(all, "planted-credential") {
		t.Error("a credential is in the audit log")
	}
	if b, err := json.Marshal(e); err != nil || strings.Contains(string(b), "planted") {
		t.Errorf("%s %v", b, err)
	}
}

func TestUpdateConnector(t *testing.T) {
	t.Parallel()
	w := setup(t)
	c := w.create(t, crm())
	e := again(c)
	e.Name = "First"
	if _, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", e); err != nil {
		t.Fatal(err)
	}
	if _, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", e); kind(err) != core.Conflict {
		t.Errorf("an edit of what is old: %v", err)
	}
	e.Revision = 2
	for field, change := range map[string]func(*admin.ConnectorEdit){
		"timeout_ms": func(e *admin.ConnectorEdit) { e.TimeoutMS = 0 }, "max_request": func(e *admin.ConnectorEdit) { e.MaxRequest = 0 }, "max_response": func(e *admin.ConnectorEdit) { e.MaxResponse = 0 },
	} {
		bad := e
		change(&bad)
		if _, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", bad); core.Public(err).Field != field {
			t.Errorf("%s: %v", field, err)
		}
	}
	// The header of the credential must not be one that an argument fills.
	o := getCustomer()
	o.Path, o.Params = "/customers", json.RawMessage(`{"id":{"in":"header","name":"X-Api-Key"}}`)
	w.operation(t, o, false)
	e.Auth, e.Credential = admin.ConnectorAuth{Kind: admin.ConnectorHeader, Header: "x-api-key"}, new(admin.NewSecret(planted))
	if _, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", e); field(err) != "auth.header" {
		t.Errorf("a header for two: %v", err)
	}
	e.Auth.Header = "X-Other-Key"
	e.Slug, e.Project = "stays", two // which count only for a new one
	if c, err := w.UpdateConnector(t.Context(), w.session(alice), "crm", e); err != nil || c.Slug != "crm" || c.Project.ID != one || c.Drafts != 1 {
		t.Errorf("%+v %v", c, err)
	}
	o.Slug, o.Params = "other", json.RawMessage(`{"id":{"in":"header","name":"X-Other-Key"}}`)
	if _, err := w.CreateOperation(t.Context(), w.session(alice), "crm", o); field(err) != "params" {
		t.Errorf("an argument for the header of the credential: %v", err)
	}
}

func TestSwitchAndDeleteConnector(t *testing.T) {
	t.Parallel()
	w := setup(t)
	c := w.create(t, withToken(crm()))
	w.operation(t, getCustomer(), true)
	w.document(t, customers()...)
	w.health[c.ID] = connector.Health{State: connector.Working}
	for _, on := range []bool{false, false, true, true} {
		if err := w.SwitchConnector(t.Context(), w.session(alice), "crm", on); err != nil {
			t.Fatal(err)
		}
		if c, err := w.Connector(t.Context(), w.session(alice), "crm"); err != nil || c.Active != on || (c.Health != nil) != on {
			t.Errorf("%+v %v", c, err)
		}
	}
	if got := w.text(t, `SELECT revision FROM tools.connectors`); got != "3" {
		t.Errorf("revision %s: switching to what is there is no change", got)
	}
	if err := w.DeleteConnector(t.Context(), w.session(alice), "crm"); err != nil {
		t.Fatal(err)
	}
	if got := w.text(t, `SELECT (SELECT count(*) FROM tools.connectors) + (SELECT count(*) FROM tools.operations) + (SELECT count(*) FROM tools.imports) + (SELECT count(*) FROM tools.secrets)`); got != "0" {
		t.Errorf("%s rows are left", got)
	}
	if d := string(w.log.last(t).Detail); !strings.Contains(d, `"base_url":"https://crm.example.com/v1"`) || strings.Contains(d, planted) {
		t.Error(d)
	}
	if err := w.DeleteConnector(t.Context(), w.session(alice), "crm"); kind(err) != core.NotFound {
		t.Error(err)
	}
}

func TestConnectionTest(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, withToken(crm()))
	got, err := w.TestConnector(t.Context(), w.session(dave), "crm")
	if err != nil || *got != (admin.Probe{Reached: true, Status: 200, TookMS: 12}) {
		t.Fatalf("%+v %v", got, err)
	}
	s := w.probed[0]
	if s.Kind != connector.API || s.BaseURL != "https://crm.example.com/v1" || s.Auth.Kind != connector.Header || s.Project != one || s.Timeout != 15*time.Second || s.Check(w.o.Opened) != nil {
		t.Errorf("%v", s.BaseURL)
	}
	if e := w.log.last(t); e.Action != admin.EventConnectorTest || e.Status != audit.OK || e.User != dave || strings.Contains(w.log.all(), planted) {
		t.Errorf("%+v", e)
	}

	// Some tests in a short time, and then one after the other.
	for range testsAtOnce - 1 {
		if _, err := w.TestConnector(t.Context(), w.session(dave), "crm"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.TestConnector(t.Context(), w.session(dave), "crm"); kind(err) != core.Limited || core.Public(err).RetryAfter <= 0 || len(w.probed) != testsAtOnce {
		t.Errorf("%d tests: %v", len(w.probed), err)
	}
	if _, err := w.TestConnector(t.Context(), w.session(alice), "crm"); err != nil {
		t.Errorf("somebody else: %v", err)
	}
	w.now = w.now.Add(testsEach)
	if _, err := w.TestConnector(t.Context(), w.session(dave), "crm"); err != nil {
		t.Errorf("a little later: %v", err)
	}

	// Two at once for one connector.
	w.now = w.now.Add(time.Hour)
	running, end := make(chan struct{}), make(chan struct{})
	w.probe = func(context.Context) *connector.Reached {
		close(running)
		<-end
		return &connector.Reached{Problem: "no"}
	}
	done := make(chan *admin.Probe, 1)
	go func() { got, _ := w.TestConnector(t.Context(), w.session(alice), "crm"); done <- got }()
	<-running
	if _, err := w.TestConnector(t.Context(), w.session(dave), "crm"); kind(err) != core.Limited {
		t.Errorf("a second one at the same time: %v", err)
	}
	close(end)
	if got := <-done; got == nil || got.Reached || got.Problem != "no" {
		t.Errorf("%+v", got)
	}
}

func TestTestersAreForgotten(t *testing.T) {
	w := &Service{guard: &admin.Guard{Now: func() time.Time { return start }}, testing: map[uuid.UUID]bool{}, tests: map[uuid.UUID]*rate.Limiter{}}
	for i := range mostTesters {
		leave, err := w.enterTest(&core.Principal{UserID: id(i + 1)}, id(1))
		if err != nil {
			t.Fatal(err)
		}
		leave()
	}
	if _, err := w.enterTest(&core.Principal{UserID: id(5000)}, id(1)); kind(err) != core.Limited || len(w.tests) != mostTesters {
		t.Errorf("%d testers: %v", len(w.tests), err)
	}
	w.guard.Now = func() time.Time { return start.Add(time.Hour) }
	if _, err := w.enterTest(&core.Principal{UserID: id(5000)}, id(1)); err != nil || len(w.tests) != 1 {
		t.Errorf("%d testers: %v", len(w.tests), err)
	}
}

// Between the question whether somebody may do it and the change, a connector can be deleted and made again, in a project where they may do nothing.
func TestAnotherConnectorWithTheSameName(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, crm())
	tx, err := w.d.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), `DELETE FROM tools.connectors WHERE slug = 'crm'`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.SwitchConnector(t.Context(), w.session(dave), "crm", false) }()
	for w.text(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == "0" {
		select {
		case err := <-done:
			t.Fatalf("the change did not wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, err := tx.Exec(t.Context(), `INSERT INTO tools.connectors (project_id, slug, name, base_url, auth) VALUES ($1, 'crm', 'Another', 'https://other.example.com', '{"kind":"none"}')`, two); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; kind(err) != core.Conflict {
		t.Errorf("the change of another connector: %v", err)
	}
	if got := w.text(t, `SELECT name || ' ' || status FROM tools.connectors`); got != "Another active" {
		t.Error(got)
	}
}
