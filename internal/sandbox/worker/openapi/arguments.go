package openapi

import (
	"slices"
	"strings"
)

// arguments collects what an operation takes, and where each part goes.
type arguments struct {
	d       *document
	taken   map[string]bool
	places  []place
	whole   *place  // of the body, when it stays in one piece or may be spread over arguments of its own
	form    *object // the encoding of a form
	media   string
	needed  bool     // the body
	missing []string // what is optional and cannot be sent
}

// place is one argument. Its members are described in executor.proto, message Operation.
type place struct {
	arg, in, name string
	schema        any
	note          string
	required      bool
	choose        func(types) (style string, ok bool) // how a list or an object is written; ok is false for one that cannot be sent
}

// types says what an argument can be, for the choice of its style.
type types struct{ plain, list, object, listOfPlain bool }

// ownHeaders are those that an argument must not set, because the connection, the sign-in or the method depends on them. The connector refuses them, too
// (package params, which this program does not link because of its size; a test compares the two). Here they are known early, so that an operation is
// not lost for a header that it can do without.
var ownHeaders = []string{
	"accept", "accept-encoding", "authorization", "connection", "content-encoding", "content-length", "content-type", "cookie", "cookie2", "expect",
	"forwarded", "host", "http2-settings", "keep-alive", "origin", "range", "referer", "te", "trailer", "transfer-encoding", "upgrade", "user-agent",
	"via", "x-http-method", "x-http-method-override", "x-method-override", "x-original-host", "x-original-method", "x-original-uri",
	"x-original-url", "x-real-ip", "x-rewrite-url",
}

// settable reports whether an argument may set a header with this name.
func settable(name string) bool {
	if !token(name) {
		return false
	}
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-") // the same to some servers
	return !slices.Contains(ownHeaders, name) && !slices.ContainsFunc([]string{"proxy-", "sec-", "x-forwarded-"}, func(p string) bool { return strings.HasPrefix(name, p) })
}

func (a *arguments) parameters(path string, item, o *object) error {
	names, err := holes(path)
	if err != nil {
		return err
	}
	type key struct{ in, name string }
	seen := map[key]*object{}
	var order []key
	for _, list := range [][]any{item.list("parameters"), o.list("parameters")} { // those of the operation replace those of the path
		for _, v := range list {
			v, _, err := a.d.follow(v)
			if err != nil {
				return err
			}
			p, ok := v.(*object)
			if !ok {
				continue
			}
			k := key{p.text("in"), p.text("name")}
			if k.in == "header" {
				k.name = strings.ToLower(k.name)
			}
			if seen[k] == nil {
				order = append(order, k)
			}
			seen[k] = p
		}
	}
	for _, name := range names { // some documents forget one; it is a text then
		if k := (key{"path", name}); seen[k] == nil {
			p := &object{}
			p.set("name", name)
			p.set("in", "path")
			p.set("schema", &object{names: []string{"type"}, values: map[string]any{"type": "string"}})
			seen[k], order = p, append(order, k)
		}
	}
	if len(order) > maxArguments {
		return refuse("it has %s, and a tool can have %d", plural(len(order), "parameter"), maxArguments)
	}
	for _, k := range order {
		p := seen[k]
		if k.in == "path" && !slices.Contains(names, k.name) {
			continue
		}
		if err := a.parameter(p, k.in, p.text("name")); err != nil {
			return err
		}
	}
	return nil
}

func (a *arguments) parameter(p *object, in, name string) error {
	required := p.is("required") || in == "path"
	cannot := func(why string) error {
		if required {
			return refuse("it needs the parameter %s, %s", quote(name), why)
		}
		a.missing = append(a.missing, clean(name, 60))
		return nil
	}
	switch {
	case name == "" || !plain(name) || len(name) > 200:
		return cannot("which has no usable name")
	case in == "cookie":
		return cannot("which is a cookie")
	case in == "header" && !settable(name):
		if slices.Contains([]string{"accept", "authorization", "content-type"}, strings.ToLower(name)) {
			return nil // the specification says so
		}
		return cannot("which is a header that a caller cannot set")
	case in == "query" && strings.EqualFold(name, "_method"):
		return cannot("which would change the method")
	case in != "path" && in != "query" && in != "header":
		return cannot("and it is not known where that goes")
	}
	schema, media := p.get("schema"), false
	if schema == nil && p.object("content") != nil {
		kind, m := jsonMedia(p.object("content"))
		if m == nil || kind != "" {
			return cannot("which is not written as JSON or as plain text")
		}
		schema, media = m.get("schema"), true
	}
	style := p.text("style")
	explode := p.is("explode") || !p.has("explode") && (style == "" || style == "form")
	a.places = append(a.places, place{
		arg: argument(name, in), in: in, name: name, schema: schema, note: p.text("description"), required: required,
		choose: func(t types) (string, bool) {
			if media {
				return "json", true
			}
			return written(in, style, explode, t)
		},
	})
	return nil
}

// written chooses how a value is written: see "style" of Operation.params in executor.proto.
func written(in, style string, explode bool, t types) (string, bool) {
	if in == "query" && style == "" {
		style = "form"
	}
	if in != "query" {
		if style != "" && style != "simple" {
			return "", false
		}
		if t.list {
			return "comma", t.listOfPlain
		}
		return "", !t.object
	}
	switch {
	case style == "deepObject" && (t.list || t.object):
		return "deep", true
	case t.list && !t.listOfPlain:
		return "", false
	case t.list && explode:
		return "repeat", true
	case t.list:
		joined, ok := map[string]string{"form": "comma", "spaceDelimited": "space", "pipeDelimited": "pipe"}[style]
		return joined, ok
	case t.object:
		return "spread", explode && style == "form"
	}
	return "", true
}

// token reports whether a header can have this name.
func token(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		return !letter && !strings.ContainsRune("!#$%&'*+-.^_`|~", r)
	})
}

const formMedia = "application/x-www-form-urlencoded"

// body finds the form in which the body is sent.
func (a *arguments) body(method string, o *object) error {
	if o.get("requestBody") == nil {
		return nil
	}
	v, _, err := a.d.follow(o.get("requestBody"))
	if err != nil {
		return err
	}
	b, ok := v.(*object)
	content := b.object("content")
	if !ok || content == nil || len(content.names) == 0 {
		return nil
	}
	a.needed = b.is("required")
	if method == "GET" || method == "HEAD" { // servers and proxies drop it, and some documents have an empty one everywhere
		if a.needed {
			return refuse("it takes a body with the method %s, which cannot be sent", method)
		}
		return nil
	}
	kind, media := jsonMedia(content)
	switch {
	case media != nil:
		a.media = kind
	case content.object(formMedia) != nil:
		a.media, media = formMedia, content.object(formMedia)
		if a.form = media.object("encoding"); a.form == nil {
			a.form = &object{}
		}
	case content.object("text/plain") != nil:
		a.media, media = "text/plain", &object{}
		media.set("schema", &object{names: []string{"type"}, values: map[string]any{"type": "string"}})
	default:
		why := "it takes a body of the type " + quote(content.names[0])
		if strings.HasPrefix(content.names[0], "multipart/") {
			why = "it takes files in a form (multipart/form-data)"
		}
		if !a.needed {
			a.missing = append(a.missing, "the body")
			return nil
		}
		return refuse("%s, and a tool can send JSON, plain forms and text", why)
	}
	a.whole = &place{in: "body", schema: media.get("schema"), note: b.text("description"), required: a.needed}
	return nil
}

// schema builds the schema of all arguments and the list of their places.
func (a *arguments) schema() (input, params []byte, err error) {
	input, err = a.d.fit(inputLevels, maxInput, false, func(s *shaper) (*object, error) {
		in, places, err := a.build(s)
		if err != nil {
			return nil, err
		}
		params, err = write(nil, places)
		return in, err
	})
	return input, params, err
}

func (a *arguments) build(s *shaper) (input, places *object, err error) {
	clear(a.taken)
	props, required := &object{}, []any{}
	places = &object{}
	missing := len(a.missing)
	add := func(p place, shaped any) error {
		o, ok := shaped.(*object)
		if !ok {
			o = &object{}
		}
		if p.note != "" { // what the parameter says about itself is nearer than what its schema says
			old := o.text("description")
			o.drop("description")
			describe(o, p.note)
			if tail := old[max(strings.Index(old, "Default: "), 0):]; strings.HasPrefix(tail, "Default: ") {
				describe(o, tail)
			}
		}
		style, sendable := "", true
		if p.choose != nil {
			style, sendable = p.choose(typesOf(o))
		}
		if !sendable {
			if p.required {
				return refuse("its parameter %s is a list or an object that is written in a way that is not supported", quote(p.name))
			}
			a.missing = append(a.missing, clean(p.name, 60))
			return nil
		}
		arg := p.arg
		if a.taken[arg] && p.in != "path" {
			arg = argument(p.in+"_"+arg, p.in)
		}
		arg = unique(a.taken, arg, maxArgument)
		props.set(arg, o)
		if p.required {
			required = append(required, arg)
		}
		at := &object{}
		at.set("in", p.in)
		if p.name != "" {
			at.set("name", p.name)
		}
		if style != "" {
			at.set("style", style)
		}
		if p.in == "body" && a.media != "" {
			at.set("media", a.media)
		}
		places.set(arg, at)
		return nil
	}
	a.missing = a.missing[:missing:missing]
	for _, p := range a.places {
		shaped, err := s.shape(p.schema, 1)
		if err != nil {
			return nil, nil, err
		}
		if err := add(p, shaped); err != nil {
			return nil, nil, err
		}
	}
	if a.whole != nil {
		if err := a.addBody(s, add); err != nil {
			return nil, nil, err
		}
	}
	input = &object{}
	input.set("type", "object")
	input.set("properties", props)
	if len(required) > 0 {
		input.set("required", required)
	}
	input.set("additionalProperties", false)
	return input, places, nil
}

// addBody spreads a simple object over arguments of its own, because models fill in a flat list of arguments better than an object inside of one.
func (a *arguments) addBody(s *shaper, add func(place, any) error) error {
	shaped, err := s.shape(a.whole.schema, 1)
	if err != nil {
		return err
	}
	prune(shaped)
	body, _ := shaped.(*object)
	if a.spreads(body) {
		props, required := body.object("properties"), body.list("required")
		for _, name := range props.names {
			p := place{arg: argument(name, "body"), in: "body", name: name, required: slices.Contains(required, any(name))}
			if a.form != nil && strings.EqualFold(name, "_method") {
				p.choose = func(types) (string, bool) { return "", false } // some servers take it for the method of the request
			} else if a.form != nil {
				p.choose = a.formStyle(name)
			}
			if err := add(p, props.values[name]); err != nil {
				return err
			}
		}
		return nil
	}
	if props := body.object("properties"); a.form != nil {
		if props == nil || len(props.names) > 0 {
			return refuse("its form has no fixed list of fields")
		}
		return nil // it has no fields at all
	}
	p := *a.whole
	p.arg = "body"
	return add(p, shaped)
}

func (a *arguments) spreads(body *object) bool {
	props := body.object("properties")
	if props == nil || len(props.names) == 0 || len(props.names)+len(a.places) > maxArguments {
		return false
	}
	if t := body.get("type"); t != nil && t != "object" {
		return false
	}
	for _, word := range []string{"anyOf", "enum", "const"} {
		if body.has(word) {
			return false
		}
	}
	if a.form != nil {
		return true
	}
	if more := body.get("additionalProperties"); more != nil && more != false {
		return false
	}
	// Without its body such a call would be fine, and with a part of it not. Only one argument for all of it can say that.
	return a.needed || len(body.list("required")) == 0
}

// formStyle chooses how a field of a form is written.
func (a *arguments) formStyle(name string) func(types) (string, bool) {
	e := a.form.object(name)
	return func(t types) (string, bool) {
		if t.object && e.text("style") == "" {
			return "json", true // what the specification says for an object in a form
		}
		style := e.text("style")
		return written("query", style, e.is("explode") || !e.has("explode") && (style == "" || style == "form"), t)
	}
}

// typesOf looks at a finished schema.
func typesOf(o *object) types {
	var t types
	add := func(v any) {
		switch v {
		case "array":
			t.list = true
			items := typesOf(o.object("items"))
			t.listOfPlain = !items.list && !items.object
		case "object":
			t.object = true
		case "string", "number", "integer", "boolean":
			t.plain = true
		}
	}
	add(o.get("type"))
	for _, v := range o.list("type") {
		add(v)
	}
	for _, v := range o.list("anyOf") {
		if form, ok := v.(*object); ok {
			f := typesOf(form)
			t.plain, t.object = t.plain || f.plain, t.object || f.object
			if f.list {
				t.list, t.listOfPlain = true, f.listOfPlain
			}
		}
	}
	return t
}
