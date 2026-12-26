package connectors

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

func TestOperations(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, crm())
	e := getCustomer()
	e.Title, e.Method, e.Destructive, e.KeepFields = " Read ", "get", true, []string{"/id", " /id", "", "/name"}
	o := w.operation(t, e, false)
	if o.On || o.Imported || o.Tool != "api_crm_get_customer" || o.Title != "Read" || o.Method != "GET" || !o.Mutates || !o.Destructive || o.AuditArgs != "redacted" || o.Revision != 1 ||
		!slices.Equal(o.KeepFields, []string{"/id", "/name"}) || o.Output != nil || o.UpdatedBy == nil || o.UpdatedBy.Name != "Alice" {
		t.Errorf("%+v", o)
	}
	for name, tt := range map[string]struct {
		change func(*admin.OperationEdit)
		field  string
		kind   core.Kind
	}{
		"taken":              {func(e *admin.OperationEdit) {}, "slug", core.Conflict},
		"slug":               {func(e *admin.OperationEdit) { e.Slug = "Get" }, "slug", core.Invalid},
		"long slug":          {func(e *admin.OperationEdit) { e.Slug = strings.Repeat("a", 36) }, "slug", core.Invalid},
		"no description":     {func(e *admin.OperationEdit) { e.Description = " \n" }, "description", core.Invalid},
		"hidden text":        {func(e *admin.OperationEdit) { e.Description = "Read.\U000e0049\U000e0067" }, "description", core.Invalid},
		"long description":   {func(e *admin.OperationEdit) { e.Description = strings.Repeat("a", 2001) }, "description", core.Invalid},
		"method":             {func(e *admin.OperationEdit) { e.Method = "TRACE" }, "method", core.Invalid},
		"path":               {func(e *admin.OperationEdit) { e.Path = "/../{id}" }, "path", core.Invalid},
		"place":              {func(e *admin.OperationEdit) { e.Params = json.RawMessage(`{}`) }, "params", core.Invalid},
		"no places":          {func(e *admin.OperationEdit) { e.Params = nil }, "params", core.Invalid},
		"no schema":          {func(e *admin.OperationEdit) { e.Input = nil }, "input_schema", core.Invalid},
		"oneOf at the top":   {func(e *admin.OperationEdit) { e.Input = json.RawMessage(`{"type":"object","oneOf":[]}`) }, "input_schema", core.Invalid},
		"answer":             {func(e *admin.OperationEdit) { e.Output = json.RawMessage(`{"type":"list"}`) }, "output_schema", core.Invalid},
		"kept field":         {func(e *admin.OperationEdit) { e.KeepFields = []string{"id"} }, "keep_fields", core.Invalid},
		"audit":              {func(e *admin.OperationEdit) { e.AuditArgs = "some" }, "audit_args", core.Invalid},
		"header of the host": {func(e *admin.OperationEdit) { e.Params = json.RawMessage(`{"id":{"in":"header","name":"Host"}}`) }, "params", core.Invalid},
	} {
		e := getCustomer()
		if name != "taken" {
			e.Slug = "other"
		}
		tt.change(&e)
		if _, err := w.CreateOperation(t.Context(), w.session(alice), "crm", e); kind(err) != tt.kind || field(err) != tt.field {
			t.Errorf("%s: %v (field %q)", name, err, field(err))
		}
	}
	for _, slug := range []string{"b_two", "a_one", "c_three"} {
		e := getCustomer()
		e.Slug, e.Title = slug, "Number "+slug
		w.operation(t, e, false)
	}
	var got []string
	for after := ""; ; {
		page, err := w.Operations(t.Context(), w.session(alice), "crm", admin.Listing{Limit: 3, After: after})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range page.Items {
			got = append(got, o.Slug)
		}
		if after = page.Next; after == "" {
			break
		}
	}
	if want := "a_one b_two c_three get_customer"; strings.Join(got, " ") != want {
		t.Error(got)
	}
	for search, want := range map[string]int{"number": 3, "GET_": 1, "/customers": 4, "read a": 4, "%": 0} {
		if page, err := w.Operations(t.Context(), w.session(alice), "crm", admin.Listing{Search: search}); err != nil || len(page.Items) != want {
			t.Errorf("%s: %d %v", search, len(page.Items), err)
		}
	}
	if err := w.DeleteOperation(t.Context(), w.session(alice), "crm", "a_one"); err != nil || !strings.Contains(string(w.log.last(t).Detail), `"path":"/customers/{id}"`) {
		t.Errorf("%v %s", err, w.log.last(t).Detail)
	}
	for _, slug := range []string{"a_one", "A b"} {
		if err := w.DeleteOperation(t.Context(), w.session(alice), "crm", slug); kind(err) != core.NotFound {
			t.Error(err)
		}
	}
}

func TestUpdateOperation(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, crm())
	o := w.operation(t, getCustomer(), true)
	e := editOp(o)
	e.Path, e.Description, e.Slug = "/people/{id}", "Read a person.", ""
	o, err := w.UpdateOperation(t.Context(), w.session(alice), "crm", "get_customer", e)
	if err != nil || o.Path != "/people/{id}" || o.Description != "Read a person." || !o.On || o.Revision != 3 {
		t.Fatalf("%+v %v", o, err)
	}
	if d := string(w.log.last(t).Detail); !strings.Contains(d, "Read a person.") || !strings.Contains(d, "Read a customer.") {
		t.Error(d)
	}
	if _, err := w.UpdateOperation(t.Context(), w.session(alice), "crm", "get_customer", e); kind(err) != core.Conflict {
		t.Errorf("an edit of what is old: %v", err)
	}
	e = editOp(o)
	e.Slug = "get_person"
	if _, err := w.UpdateOperation(t.Context(), w.session(alice), "crm", "get_customer", e); kind(err) != core.Conflict || field(err) != "slug" {
		t.Errorf("another name for a tool: %v", err)
	}
	if err := w.SwitchOperations(t.Context(), w.session(alice), "crm", []string{"get_customer"}, false); err != nil {
		t.Fatal(err)
	}
	e.Revision++
	if o, err = w.UpdateOperation(t.Context(), w.session(alice), "crm", "get_customer", e); err != nil || o.Slug != "get_person" || o.On {
		t.Errorf("%+v %v", o, err)
	}
	if _, err := w.UpdateOperation(t.Context(), w.session(alice), "crm", "get_customer", e); kind(err) != core.NotFound {
		t.Error(err)
	}
}

func TestSwitchOperations(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, crm())
	for _, slug := range []string{"a", "b", "a_b"} {
		e := getCustomer()
		e.Slug = slug
		w.operation(t, e, false)
	}
	on := func() string {
		t.Helper()
		return w.text(t, `SELECT string_agg(slug, ' ' ORDER BY slug COLLATE "C") FROM tools.operations WHERE enabled`)
	}
	for _, tt := range []struct {
		slugs []string
		on    bool
		kind  core.Kind
		want  string
	}{
		{[]string{"a", "a", "a_b"}, true, "", "a a_b"},
		{[]string{"b", "nothing"}, true, core.NotFound, "a a_b"}, // all or nothing
		{[]string{"b", "A b"}, true, core.NotFound, "a a_b"},
		{nil, true, core.Invalid, "a a_b"},
		{make([]string, 0), false, core.Invalid, "a a_b"},
		{[]string{"a", "b"}, false, "", "a_b"},
	} {
		if err := w.SwitchOperations(t.Context(), w.session(alice), "crm", tt.slugs, tt.on); kind(err) != tt.kind || on() != tt.want {
			t.Errorf("%v %v: %v, on are %s", tt.slugs, tt.on, err, on())
		}
	}
	var many []string
	for i := range mostAtOnce + 1 {
		many = append(many, fmt.Sprint("x", i))
	}
	if err := w.SwitchOperations(t.Context(), w.session(alice), "crm", many, false); kind(err) != core.Invalid {
		t.Error(err)
	}
	// What the rules of now refuse does not become a tool, whoever stored it.
	w.exec(t, `UPDATE tools.operations SET path = '/a/../{id}' WHERE slug = 'b'`)
	if err := w.SwitchOperations(t.Context(), w.session(alice), "crm", []string{"b"}, true); kind(err) != core.Invalid || !strings.Contains(err.Error(), "the operation b cannot be a tool") {
		t.Error(err)
	}
}

func TestMostOperations(t *testing.T) {
	t.Parallel()
	w := setup(t)
	w.create(t, crm())
	w.exec(t, `INSERT INTO tools.operations (connector_id, slug, description, method, path, input_schema, params, mutates)
		SELECT id, 'x' || n, 'X.', 'GET', '/x', '{}', '{}', false FROM tools.connectors, generate_series(1, $1) n`, mostOperations)
	if _, err := w.CreateOperation(t.Context(), w.session(alice), "crm", getCustomer()); kind(err) != core.Conflict {
		t.Error(err)
	}
	m := w.document(t, customers()...)
	if _, err := w.ChooseOperations(t.Context(), w.session(alice), "crm", m.ID, []string{"GET /customers"}); kind(err) != core.Conflict {
		t.Error(err)
	}
	if got := w.text(t, `SELECT count(*) FROM tools.operations`); got != fmt.Sprint(mostOperations) {
		t.Error(got)
	}
}
