package connectors

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector/params"
	"example.com/gatehouse/internal/ui"
)

func (s *Screens) both(r *http.Request, p *core.Principal) (*admin.Connector, *admin.Operation, error) {
	c, err := s.Connectors.Connector(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return nil, nil, err
	}
	o, err := s.Connectors.Operation(r.Context(), p, c.Slug, r.PathValue("operation"))
	return c, o, err
}

func nameOf(o *admin.Operation) string {
	if o.Title != "" {
		return first(o.Title, 200)
	}
	return o.Slug
}

func (s *Screens) operation(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, o, err := s.both(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: nameOf(o), Crumbs: above(c), Actions: operationButtons(c, o), Body: operationPage(c, o, argumentsOf(o))})
}

// argument is one line about an argument of an operation.
type argument struct {
	Name, Text, Place string
	Must              bool
}

// argumentsOf reads the two schemas for people. What it cannot read is left out: the page shows the JSON as well.
func argumentsOf(o *admin.Operation) []argument {
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if json.Unmarshal(o.Input, &schema) != nil {
		return nil
	}
	about := func(property json.RawMessage) string {
		var p struct {
			Description string `json:"description"`
		}
		if json.Unmarshal(property, &p) != nil { // a schema can be "true", which allows everything and says nothing
			return ""
		}
		return first(p.Description, 300)
	}
	places := placesOf(o.Params)
	var out []argument
	for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
		out = append(out, argument{Name: name, Text: about(schema.Properties[name]), Place: where(places[name]), Must: slices.Contains(schema.Required, name)})
	}
	return out
}

func placesOf(raw json.RawMessage) map[string]params.Place {
	var out map[string]params.Place
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func where(p params.Place) string {
	name := ui.Visible(p.Name)
	switch p.In {
	case params.Path:
		return "Path, as {" + name + "}"
	case params.Query:
		return "Query, as " + name
	case params.Header:
		return "Header " + name
	case params.Body:
		if p.Name == "" {
			return "The whole body"
		}
		return "Body, as " + name
	}
	return "Not known"
}

// What an operation can do at worst, as one choice instead of two marks that depend on each other.
const (
	reads    = "reads"
	changes  = "changes"
	destroys = "destroys"
)

var effects = []ui.Option{
	{Value: reads, Text: "It only reads", Hint: "A call can be repeated when the connection breaks. Some APIs search with POST: then this is right, too."},
	{Value: changes, Text: "It adds or changes something", Hint: "A call is never sent twice."},
	{Value: destroys, Text: "It can delete or overwrite something", Hint: "Apps warn people before they use such a tool, and roles can demand a confirmation."},
}

var auditArgs = []ui.Option{
	{Value: "redacted", Text: "The arguments, without what looks like a secret"},
	{Value: "hash", Text: "A fingerprint of the arguments"},
	{Value: "none", Text: "Nothing of the arguments"},
	{Value: "full", Text: "The arguments as they are"},
}

// effectsOf leaves out what is about HTTP where the tools come from an MCP server, and says instead whose word the effect was at first.
func effectsOf(t terms) (hint string, options []ui.Option) {
	if !t.mcp() {
		return "Roles, confirmations and apps rely on this.", effects
	}
	options = slices.Clone(effects)
	options[0].Hint = "A call can be repeated when the connection breaks."
	return "At first it is what the server says. Roles, confirmations and apps rely on this, so correct it when it is wrong.", options
}

func auditWords(v string) string {
	for _, o := range auditArgs {
		if o.Value == v {
			return o.Text
		}
	}
	return ui.Visible(v)
}

var methods = []ui.Option{{Value: "GET", Text: "GET"}, {Value: "HEAD", Text: "HEAD"}, {Value: "POST", Text: "POST"}, {Value: "PUT", Text: "PUT"}, {Value: "PATCH", Text: "PATCH"}, {Value: "DELETE", Text: "DELETE"}}

// operationForm is the form for an operation. For an imported one, its method, path and schemas are not in it.
type operationForm struct {
	operationFields
	connector *admin.Connector
	now       *admin.Operation // nil: a new one
}

type operationFields struct {
	Revision    int      `form:"revision"`
	Slug        string   `form:"slug"`
	Title       string   `form:"title"`
	Description string   `form:"description"`
	Method      string   `form:"method"`
	Path        string   `form:"path"`
	Input       string   `form:"input_schema"`
	Output      string   `form:"output_schema"`
	Params      string   `form:"params"`
	KeepFields  []string `form:"keep_fields"`
	Effect      string   `form:"effect"`
	AuditArgs   string   `form:"audit_args"`
	Slashes     []string `form:"slashes"`
}

func (f *operationForm) imported() bool { return f.now != nil && f.now.Imported }

const (
	emptySchema = `{
  "type": "object",
  "properties": {
    "id": {"type": "string", "description": "The number of the ticket, such as T-1042."}
  },
  "required": ["id"],
  "additionalProperties": false
}`
	emptyParams = `{
  "id": {"in": "path", "name": "id"}
}`
)

func (s *Screens) newOperation(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	if termsOf(c.Kind).mcp() { // the service says the same about the form
		return core.Errorf(core.Conflict, "the tools of an MCP server are not written by hand: read them from the server")
	}
	return s.ui.Show(w, r, newOperationView(operationForm{operationFields{Method: "GET", Input: emptySchema, Params: emptyParams, Effect: reads, AuditArgs: "redacted"}, c, nil}))
}

func newOperationView(f operationForm) ui.View {
	return ui.View{
		Title: "New operation", Lead: "For an API without an OpenAPI document. It is off until you switch it on.", Crumbs: above(f.connector), In: ui.ConnectorsPath,
		Body: operationFormOf(f, newOperationPath(f.connector.Slug), "Add operation", ui.ConnectorPath(f.connector.Slug)),
	}
}

// onto puts what was entered into an edit.
func (f *operationForm) onto(e *admin.OperationEdit) error {
	var wrong ui.Faults
	e.Slug, e.Title, e.Description, e.KeepFields, e.AuditArgs = f.Slug, f.Title, f.Description, f.KeepFields, f.AuditArgs
	switch f.Effect {
	case reads, changes, destroys:
		e.Mutates, e.Destructive = f.Effect != reads, f.Effect == destroys
	default:
		wrong = append(wrong, ui.Fault{Field: "effect", Text: "Choose what it can do."})
	}
	if f.imported() {
		e.Params = withSlashes(e.Params, f.Slashes)
	} else {
		e.Method, e.Path = f.Method, f.Path
		for _, x := range []struct {
			field, text string
			to          *json.RawMessage
			needed      bool
		}{{"input_schema", f.Input, &e.Input, true}, {"params", f.Params, &e.Params, true}, {"output_schema", f.Output, &e.Output, false}} {
			*x.to = nil
			if x.text == "" && !x.needed {
				continue
			}
			var v jsontext.Value
			if err := json.Unmarshal([]byte(x.text), &v); err != nil {
				wrong = append(wrong, ui.Fault{Field: x.field, Text: things[x.field] + " is no JSON" + line(x.text, err) + "."})
				continue
			}
			*x.to = json.RawMessage(v)
		}
	}
	if wrong != nil {
		return wrong
	}
	return nil
}

// line says where JSON stops being JSON. The text of the parser is for programmers.
func line(text string, err error) string {
	if e, ok := errors.AsType[*json.SyntaxError](err); ok && e.Offset > 0 && int(e.Offset) <= len(text) {
		return ": look at line " + ui.Number(1+strings.Count(text[:e.Offset-1], "\n"))
	}
	return ""
}

// withSlashes sets the one thing about the places of an imported operation that no document says.
func withSlashes(raw json.RawMessage, chosen []string) json.RawMessage {
	places := placesOf(raw)
	for name, p := range places {
		if p.In == params.Path {
			p.Slashes = slices.Contains(chosen, name)
			places[name] = p
		}
	}
	out, err := json.Marshal(places)
	if err != nil || places == nil {
		return raw // as it was; the service decides
	}
	return out
}

func (s *Screens) createOperation(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	f := operationForm{connector: c}
	if err = ui.Decode(r, &f.operationFields); err == nil {
		var e admin.OperationEdit
		if err = f.onto(&e); err == nil {
			var o *admin.Operation
			if o, err = s.Connectors.CreateOperation(r.Context(), p, c.Slug, e); err == nil {
				return s.ui.Done(w, r, ui.OperationPath(c.Slug, o.Slug), "The operation was added. It is off: look at it, and then switch it on.")
			}
		}
	}
	return s.ui.Retry(w, r, explained(err), newOperationView(f))
}

func operationFormFor(c *admin.Connector, o *admin.Operation) operationForm {
	f := operationForm{operationFields{
		Revision: o.Revision, Slug: o.Slug, Title: o.Title, Description: o.Description, Method: o.Method, Path: o.Path, Input: ui.Pretty(o.Input),
		Params: ui.Pretty(o.Params), KeepFields: o.KeepFields, Effect: reads, AuditArgs: o.AuditArgs,
	}, c, o}
	if len(o.Output) > 0 {
		f.Output = ui.Pretty(o.Output)
	}
	if o.Mutates {
		f.Effect = changes
	}
	if o.Destructive {
		f.Effect = destroys
	}
	for name, x := range placesOf(o.Params) {
		if x.Slashes {
			f.Slashes = append(f.Slashes, name)
		}
	}
	return f
}

// inPath are the arguments in the path, with a tick at those that may have a slash.
func (f *operationForm) inPath() []ui.Option {
	var out []ui.Option
	places := placesOf(f.now.Params)
	for _, name := range slices.Sorted(maps.Keys(places)) {
		if places[name].In == params.Path {
			out = append(out, ui.Option{Value: name, Text: name, Chosen: slices.Contains(f.Slashes, name)})
		}
	}
	return out
}

func editOperationView(f operationForm) ui.View {
	path := ui.OperationPath(f.connector.Slug, f.now.Slug)
	return ui.View{
		Title: "Edit " + nameOf(f.now), Crumbs: append(above(f.connector), ui.Link{Text: nameOf(f.now), Path: path}),
		Body: operationFormOf(f, path+"/edit", "Save", path),
	}
}

func (s *Screens) editOperation(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	o, err := s.Connectors.Operation(r.Context(), p, c.Slug, r.PathValue("operation"))
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editOperationView(operationFormFor(c, o)))
}

func (s *Screens) updateOperation(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.settings(r, p)
	if err != nil {
		return err
	}
	o, err := s.Connectors.Operation(r.Context(), p, c.Slug, r.PathValue("operation"))
	if err != nil {
		return err
	}
	f := operationForm{connector: c, now: o}
	if err = ui.Decode(r, &f.operationFields); err == nil {
		if o.On {
			f.Slug = o.Slug // the form does not have it
		}
		e := admin.OperationEdit{Method: o.Method, Path: o.Path, Input: o.Input, Output: o.Output, Params: o.Params, Revision: f.Revision}
		if err = f.onto(&e); err == nil {
			var made *admin.Operation
			if made, err = s.Connectors.UpdateOperation(r.Context(), p, c.Slug, o.Slug, e); err == nil {
				return s.ui.Done(w, r, ui.OperationPath(c.Slug, made.Slug), "The "+termsOf(c.Kind).one+" was changed.")
			}
		}
	}
	return s.ui.Retry(w, r, explained(err), editOperationView(f))
}

func switchingOne(c *admin.Connector, o *admin.Operation, on bool) ui.Confirmation {
	path, t := ui.OperationPath(c.Slug, o.Slug), termsOf(c.Kind)
	if !on {
		q := ui.Confirmation{
			Action: path + "/disable", Title: "Switch off " + o.Slug + "?", Button: "Switch off", Mild: true, Cancel: path,
			Effects: []string{"The tool is gone at once, for everybody.", "The operation and the roles stay as they are."},
		}
		if t.mcp() {
			q.Effects[1] = "What you have set here stays as it is, and so do the roles."
		}
		return q
	}
	q := ui.Confirmation{
		Action: path + "/enable", Title: "Switch on " + o.Slug + "?", Button: "Switch on", Mild: true, Cancel: path,
		Effects: []string{"It becomes the tool " + o.Tool + ", for everybody whose roles allow it."},
	}
	if o.Mutates || o.Destructive {
		_, text := effect(o.Mutates, o.Destructive)
		q.Effects = append(q.Effects, "Look at its description first. This "+t.one+": "+strings.ToLower(text[:1])+text[1:]+".")
	}
	return q
}

func (s *Screens) askOperation(on bool) asker {
	return func(r *http.Request, p *core.Principal) (*question, error) {
		c, o, err := s.both(r, p)
		if err != nil {
			return nil, err
		}
		t := termsOf(c.Kind)
		q := &question{Confirmation: switchingOne(c, o, on), page: "Switch " + t.article(), crumbs: above(c), then: ui.OperationPath(c.Slug, o.Slug)}
		q.do = func(ctx context.Context) (string, error) {
			if on && t.mcp() {
				return "The tool is on now, and apps know it as " + o.Tool + ".", explained(s.Connectors.SwitchOperations(ctx, p, c.Slug, []string{o.Slug}, on))
			}
			if on {
				return "The operation is the tool " + o.Tool + " now.", explained(s.Connectors.SwitchOperations(ctx, p, c.Slug, []string{o.Slug}, on))
			}
			return "The " + t.one + " is switched off.", explained(s.Connectors.SwitchOperations(ctx, p, c.Slug, []string{o.Slug}, on))
		}
		return q, nil
	}
}

func deletingOne(c *admin.Connector, o *admin.Operation) ui.Confirmation {
	t := termsOf(c.Kind)
	q := ui.Confirmation{Action: ui.OperationPath(c.Slug, o.Slug) + "/delete", Title: "Delete " + o.Slug + "?", Button: "Delete " + t.one, Cancel: ui.OperationPath(c.Slug, o.Slug)}
	if o.On {
		q.Effects = append(q.Effects, "The tool "+o.Tool+" is gone at once, for everybody.")
	}
	if t.mcp() {
		q.Effects = append(q.Effects, "The server keeps it, and it can be taken again after its tools were read again. What was changed here is lost.")
	} else if o.Imported {
		q.Effects = append(q.Effects, "It can be chosen again from the document of the API. What was changed here is lost.")
	} else {
		q.Effects = append(q.Effects, "It was written by hand, and nothing brings it back.")
	}
	return q
}

func (s *Screens) askDeleteOperation(r *http.Request, p *core.Principal) (*question, error) {
	c, o, err := s.both(r, p)
	if err != nil {
		return nil, err
	}
	t := termsOf(c.Kind)
	return &question{
		Confirmation: deletingOne(c, o), page: "Delete " + t.article(), crumbs: above(c), then: ui.ConnectorPath(c.Slug),
		do: func(ctx context.Context) (string, error) {
			return "The " + t.one + " " + o.Slug + " was deleted.", s.Connectors.DeleteOperation(ctx, p, c.Slug, o.Slug)
		},
	}, nil
}
