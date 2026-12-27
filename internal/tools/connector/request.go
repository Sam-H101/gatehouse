package connector

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
	"example.com/gatehouse/internal/tools/connector/params"
)

const (
	maxURL    = 8 << 10 // what servers commonly accept
	maxHeader = 4 << 10 // of one value
)

// Operation is an operation as it is stored.
type Operation struct {
	ID          uuid.UUID
	Slug        string
	Title       string
	Description string
	Method      string
	Path        string
	Remote      string // what the MCP server calls the tool; then there is no method, no path and no place for any argument
	Input       json.RawMessage
	Output      json.RawMessage // empty: none
	Params      json.RawMessage
	Keep        []string
	Mutates     bool
	Destructive bool
	AuditArgs   string
}

// operation is one that calls can use.
type operation struct {
	print   [32]byte
	slug    string
	method  string
	mutates bool
	path    *params.Template
	params  params.Params
	args    []string // the names of params, sorted
	bodied  bool     // some argument goes into the body
	keep    *node    // nil: everything
	input   catalog.Validator
	output  *schema.Schema   // nil: nothing to compare with
	remote  string           // of a tool of an MCP server, which has no path and no places
	mirrors []mcpwire.Mirror // arguments that the server wants in headers as well
}

var methods = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// ToolName is what an operation is called as a tool.
func ToolName(connector, operation string) string { return "api_" + connector + "_" + operation }

// Check says what is wrong with an operation, for whoever wrote it or imported it.
func (o *Operation) Check() error {
	_, err := o.compile()
	return err
}

func (o *Operation) compile() (*operation, error) {
	out := &operation{slug: o.Slug, method: o.Method, mutates: o.Mutates}
	var err error
	if o.Remote != "" {
		err = out.message(o)
	} else {
		err = out.request(o)
	}
	if err != nil {
		return nil, err
	}
	if len(o.Output) > 0 {
		if out.output, err = schema.Compile(o.Output); err != nil {
			return nil, inField("output_schema", err)
		}
	}
	if out.keep, err = parseKeep(o.Keep); err != nil {
		return nil, err
	}
	return out, nil
}

// request takes what is about an HTTP request: where it goes and where each argument goes.
func (op *operation) request(o *Operation) (err error) {
	if !slices.Contains(methods, o.Method) {
		return invalid("method", "has to be GET, HEAD, POST, PUT, PATCH or DELETE")
	}
	if op.input, err = schema.CompileInput(o.Input); err != nil {
		return inField("input_schema", err)
	}
	if op.params, err = params.Parse(o.Params); err != nil {
		return err
	}
	if err := op.params.Check(o.Method, o.Path, o.Input); err != nil {
		return err
	}
	op.args = slices.Sorted(maps.Keys(op.params))
	if op.path, err = params.ParseTemplate(o.Path); err != nil {
		return err
	}
	for _, at := range op.params {
		op.bodied = op.bodied || at.In == params.Body
	}
	return nil
}

// message takes what is about a tool of an MCP server. It has one address and one place for all arguments, so nobody can choose them.
func (op *operation) message(o *Operation) (err error) {
	if err := mcpwire.CheckName(o.Remote); err != nil {
		return invalid("remote_name", "%s", err)
	}
	if o.Method != "" {
		return invalid("method", "means nothing for a tool of an MCP server")
	}
	if o.Path != "" {
		return invalid("path", "means nothing for a tool of an MCP server")
	}
	if places, err := params.Parse(o.Params); len(o.Params) > 0 && (err != nil || len(places) > 0) {
		return invalid("params", "means nothing for a tool of an MCP server: all arguments go to the server as they are")
	}
	if op.input, err = schema.CompileInput(o.Input); err != nil {
		return inField("input_schema", err)
	}
	if op.mirrors, err = mcpwire.Mirrors(o.Input); err != nil {
		return invalid("input_schema", "%s", err)
	}
	op.method, op.remote = http.MethodPost, o.Remote
	return nil
}

func inField(field string, err error) error {
	e := *core.Public(err)
	e.Field = field
	return &e
}

func wrongArg(arg, format string, args ...any) error {
	return &core.Error{Kind: core.Invalid, Field: arg, Message: fmt.Sprintf("the argument %s %s", arg, fmt.Sprintf(format, args...))}
}

// build makes the request. Its address is that of the connector, the path of the operation and the arguments, each encoded for its place. The errors
// are for the model.
func (h *host) build(op *operation, args map[string]any) (*request, error) {
	if op.remote != "" {
		return h.toolCall(op, args)
	}
	q := &request{op: op, header: http.Header{}}
	for arg := range args {
		if _, ok := op.params[arg]; !ok { // the input schema has refused it
			return nil, wrongArg(cutText(arg, 100), "does not exist")
		}
	}
	inPath := map[string]string{}
	for arg, at := range op.params {
		if at.In == params.Path {
			inPath[at.Name] = arg
		}
	}
	path, err := op.path.Fill(func(name string) (params.Value, error) {
		arg := inPath[name]
		plain, encoded, err := simple(op.params[arg], args[arg], params.EscapeSegment)
		if err != nil {
			return params.Value{}, wrongArg(arg, "%s", err)
		}
		return params.Value{Plain: plain, Encoded: encoded, Slashes: op.params[arg].Slashes}, nil
	})
	if err != nil {
		if e := core.Public(err); e.Field != "" && op.params[inPath[e.Field]].In == params.Path {
			return nil, &core.Error{Kind: e.Kind, Field: inPath[e.Field], Message: e.Message}
		}
		return nil, err
	}
	var query []string
	for _, arg := range op.args {
		v, there := args[arg]
		if at := op.params[arg]; there && v != nil {
			switch at.In {
			case params.Query:
				more, err := pairs(at.Name, at.Style, v)
				if err != nil {
					return nil, wrongArg(arg, "%s", err)
				}
				query = append(query, more...)
			case params.Header:
				text, _, err := simple(at, v, func(s string) string { return s })
				if err != nil {
					return nil, wrongArg(arg, "%s", err)
				}
				if !visible(text) || len(text) > maxHeader {
					return nil, wrongArg(arg, "goes into a header, so it can have at most %d ASCII characters and no line break", maxHeader)
				}
				q.header[http.CanonicalHeaderKey(at.Name)] = []string{text}
			}
		}
	}
	if err := q.fill(op, args); err != nil {
		return nil, err
	}
	if err := h.fits(q.body); err != nil {
		return nil, err
	}
	q.url, err = h.address(path, strings.Join(query, "&"))
	return q, err
}

func (h *host) fits(body []byte) error {
	if len(body) > h.s.MaxRequest {
		return core.Errorf(core.TooLarge, "the request to %s would have %d bytes, and this connector allows %d; send less at once", h.s.Name, len(body), h.s.MaxRequest)
	}
	return nil
}

// address puts the parts together and looks at the result once more: whatever the parts were, it must be below the address of the connector.
func (h *host) address(path, query string) (*url.URL, error) {
	text := strings.TrimSuffix(h.s.BaseURL, "/") + path
	if query != "" {
		text += "?" + query
	}
	if len(text) > maxURL {
		return nil, core.Errorf(core.TooLarge, "the arguments make an address of %d bytes, and %d are the most; send less at once", len(text), maxURL)
	}
	u, err := url.Parse(text)
	if err != nil {
		return nil, core.Errorf(core.Invalid, "the arguments do not make an address")
	}
	below := strings.TrimSuffix(h.base.EscapedPath(), "/") + "/"
	if u.Scheme != h.base.Scheme || u.Host != h.base.Host || u.User != nil || u.Fragment != "" || u.Opaque != "" || !strings.HasPrefix(u.EscapedPath(), below) ||
		slices.ContainsFunc(strings.Split(u.EscapedPath(), "/"), func(part string) bool { return part == "." || part == ".." }) {
		return nil, core.Errorf(core.Invalid, "the arguments would lead to another address")
	}
	return u, nil
}

// pairs writes a parameter of a query or a form. What a style has no form for, such as an object inside a list, is written as JSON.
func pairs(name, style string, v any) ([]string, error) {
	one := func(name, value string) string { return url.QueryEscape(name) + "=" + value }
	between := map[string]string{params.Comma: ",", params.Space: "%20", params.Pipe: "%7C"}
	if style == params.JSONText {
		return []string{one(name, url.QueryEscape(jsonText(v)))}, nil
	}
	switch v := v.(type) {
	case []any:
		switch sign := between[style]; {
		case style == params.Deep:
			return deep(name, v), nil
		case sign != "":
			values := texts(v)
			for i, x := range values {
				values[i] = url.QueryEscape(x)
			}
			return []string{one(name, strings.Join(values, sign))}, nil
		default:
			out := make([]string, len(v))
			for i, x := range texts(v) {
				out[i] = one(name, url.QueryEscape(x))
			}
			return out, nil
		}
	case map[string]any:
		switch style {
		case params.Deep:
			return deep(name, v), nil
		case params.Spread:
			var out []string
			for _, k := range slices.Sorted(maps.Keys(v)) {
				if v[k] == nil {
					continue
				}
				if params.ChangesMethod(k) {
					return nil, fmt.Errorf("must not have %s, because it can change what the request does", k)
				}
				more, err := pairs(k, params.Repeat, v[k])
				if err != nil {
					return nil, err
				}
				out = append(out, more...)
			}
			return out, nil
		}
	}
	return []string{one(name, url.QueryEscape(text(v)))}, nil
}

// deep writes name[key]=value for every value, however far down it is. The place in a list is its key.
func deep(name string, v any) []string {
	var out []string
	switch v := v.(type) {
	case []any:
		for i, x := range v {
			out = append(out, deep(name+"["+strconv.Itoa(i)+"]", x)...)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			out = append(out, deep(name+"["+k+"]", v[k])...)
		}
	case nil:
	default:
		out = append(out, url.QueryEscape(name)+"="+url.QueryEscape(text(v)))
	}
	return out
}

// simple writes a value for a path or a header: plain, and with each part encoded.
func simple(at params.Place, v any, encode func(string) string) (plain, encoded string, err error) {
	switch list, ok := v.([]any); {
	case v == nil:
		return "", "", errors.New("is missing")
	case at.Style == params.JSONText:
		p := jsonText(v)
		return p, encode(p), nil
	case ok:
		p := texts(list)
		e := make([]string, len(p))
		for i, x := range p {
			e[i] = encode(x)
		}
		return strings.Join(p, ","), strings.Join(e, ","), nil
	}
	p := text(v)
	return p, encode(p), nil
}

func texts(vs []any) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = text(v)
	}
	return out
}

// text writes a value as a parameter.
func text(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	}
	return jsonText(v) // numbers as well
}

func jsonText(v any) string {
	b, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return "" // cannot happen: it was JSON
	}
	return string(b)
}

// fill writes the body.
func (q *request) fill(op *operation, args map[string]any) error {
	if !op.bodied {
		return nil
	}
	members := map[string]any{}
	var form []string
	for _, arg := range op.args {
		at := op.params[arg]
		if at.In != params.Body {
			continue
		}
		q.kind = at.MediaType()
		v, there := args[arg]
		if at.Name != "" {
			switch {
			case !there:
			case params.IsJSON(q.kind):
				members[at.Name] = v // also null, which takes a value away in many APIs
			case v != nil:
				more, err := pairs(at.Name, at.Style, v)
				if err != nil {
					return wrongArg(arg, "%s", err)
				}
				form = append(form, more...)
			}
			continue
		}
		if !there { // a body that is optional
			q.kind = ""
			return nil
		}
		switch {
		case params.IsJSON(q.kind):
			return q.json(v)
		case q.kind == params.Text:
			s, ok := v.(string)
			if !ok {
				return wrongArg(arg, "has to be a text")
			}
			q.body, q.kind = []byte(s), params.Text+"; charset=utf-8"
			return nil
		}
		m, ok := v.(map[string]any)
		if !ok {
			return wrongArg(arg, "has to be an object")
		}
		more, err := pairs("", params.Spread, m)
		if err != nil {
			return wrongArg(arg, "%s", err)
		}
		form = more
	}
	if params.IsJSON(q.kind) {
		return q.json(members)
	}
	q.body = []byte(strings.Join(form, "&"))
	return nil
}

func (q *request) json(v any) (err error) {
	q.body, err = jsonv2.Marshal(v, jsonv2.Deterministic(true))
	return err
}

// cutText cuts at a whole character.
func cutText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
