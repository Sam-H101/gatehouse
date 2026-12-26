// Package openapi reads an OpenAPI document of somebody else and makes tools of its operations: a schema for the arguments, the place of each
// argument in the request, a schema of the answer, a name and a text. It runs in a sandboxed child, because a document can be made to
// use up memory and time, and it never opens a file or an address that a document names.
//
// It reads the tree itself and does not use a library for OpenAPI. Those check the whole document, so a small mistake anywhere refuses all of it, and
// one of them could be sent into an endless recursion by a valid document of 335 bytes. Here every operation stands for itself: what is wrong with one,
// or cannot be a tool, is a reason beside its name.
package openapi

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/sandbox/wire"
)

// Document is what was found.
type Document struct {
	Title      string
	Servers    []string
	Operations []Operation
	Skipped    []Skipped
}

// Operation is described in executor.proto, message Operation.
type Operation struct {
	ID, Method, Path, Summary, Description string
	Input, Output, Params                  []byte
	Mutates, Destructive                   bool
}

// Skipped is an operation that cannot be a tool.
type Skipped struct{ Method, Path, Reason string }

const (
	maxTitle       = 200
	maxDescription = 1500 // bytes of the text of an operation
	maxArguments   = 100
)

type document struct {
	root     any
	found    map[string]any // by reference
	servers  []string
	taken    slugs
	document Document
	size     int
}

// Read reads a document. An error is of the type Error.
func Read(b []byte) (*Document, error) {
	root, err := parse(b)
	if err != nil {
		return nil, err
	}
	top, _ := root.(*object)
	if top == nil {
		return nil, refuse("this is not an OpenAPI document")
	}
	version, _ := top.get("openapi").(string)
	if n, ok := top.get("openapi").(number); ok { // 3.1 without quotes is a number in YAML
		version = string(n)
	}
	switch {
	case top.has("swagger"):
		return nil, refuse("this is a document of Swagger 2.0: convert it to OpenAPI 3 first")
	case version == "":
		return nil, refuse("this is not an OpenAPI document: it has no \"openapi\" with the version")
	case !slices.Contains([]string{"3.0", "3.1", "3.2"}, version[:min(3, len(version))]):
		return nil, refuse("version %s of OpenAPI is not supported, only 3.0, 3.1 and 3.2", quote(version))
	}
	d := &document{root: root, found: map[string]any{}, taken: slugs{}}
	d.document.Title = clean(top.object("info").text("title"), maxTitle)
	d.servers = addresses(top.list("servers"))
	d.document.Servers = d.servers

	paths := top.object("paths")
	if paths == nil || len(paths.names) == 0 {
		return nil, refuse("the document has no paths, so there is nothing to make tools of")
	}
	count := 0
	for _, path := range paths.names {
		if strings.HasPrefix(path, "x-") {
			continue
		}
		v, _, err := d.follow(paths.values[path])
		item, ok := v.(*object)
		if err != nil || !ok {
			if err == nil {
				err = refuse("it is not described")
			}
			if count++; count > wire.MaxOperations {
				return nil, tooMany()
			}
			d.skip("", path, err)
			continue
		}
		for _, name := range item.names {
			method := strings.ToUpper(name)
			if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "QUERY"}, method) {
				continue // parameters, servers, texts and extensions
			}
			if count++; count > wire.MaxOperations {
				return nil, tooMany()
			}
			o, err := d.operation(method, path, item, item.values[name])
			if err != nil {
				d.skip(method, path, err)
				continue
			}
			d.document.Operations = append(d.document.Operations, *o)
		}
	}
	return &d.document, nil
}

func tooMany() error {
	return refuse("the document has more than %d operations: take out the parts that are not needed", wire.MaxOperations)
}

func (d *document) skip(method, path string, why error) {
	d.document.Skipped = append(d.document.Skipped, Skipped{method, clean(path, wire.MaxPath), clean(why.Error(), wire.MaxReason)})
}

// addresses fills in the variables of servers. They are a proposal for whoever makes the connector.
func addresses(list []any) []string {
	var out []string
	for _, v := range list {
		s, ok := v.(*object)
		if !ok || len(out) == wire.MaxServers {
			continue
		}
		address := s.text("url")
		if vars := s.object("variables"); vars != nil {
			for _, name := range vars.names {
				address = strings.ReplaceAll(address, "{"+name+"}", vars.object(name).text("default"))
				if len(address) > wire.MaxAddress {
					break
				}
			}
		}
		address = strings.TrimSuffix(address, "/")
		u, err := url.Parse(address)
		if err != nil || u.User != nil || u.Scheme != "" && u.Scheme != "https" && u.Scheme != "http" || !plain(address) || address == "" || len(address) > wire.MaxAddress {
			continue
		}
		if !slices.Contains(out, address) {
			out = append(out, address)
		}
	}
	return out
}

func (d *document) operation(method, path string, item *object, v any) (*Operation, error) {
	o, ok := v.(*object)
	if !ok {
		return nil, refuse("it is not described")
	}
	switch method {
	case "OPTIONS", "TRACE":
		return nil, refuse("%s is about the connection and does nothing that a tool could use", method)
	case "QUERY":
		return nil, refuse("the method QUERY is not supported")
	}
	if err := goodPath(path); err != nil {
		return nil, err
	}
	for _, at := range []*object{o, item} { // the nearest list of servers counts
		if own := addresses(at.list("servers")); len(own) > 0 {
			if len(d.servers) > 0 && !slices.ContainsFunc(own, func(a string) bool { return slices.Contains(d.servers, a) }) {
				return nil, refuse("it is at another address, %s: make a connector for that one", quote(own[0]))
			}
			break
		}
	}
	a := &arguments{d: d, taken: map[string]bool{}}
	if err := a.parameters(path, item, o); err != nil {
		return nil, err
	}
	if err := a.body(method, o); err != nil {
		return nil, err
	}
	out := &Operation{Method: method, Path: path, Mutates: method != "GET" && method != "HEAD"}
	var err error
	if out.Input, out.Params, err = a.schema(); err != nil {
		return nil, err
	}
	out.Output = d.answer(o)
	out.Summary, out.Description = d.texts(o, item, method, path, a.missing)

	size := len(out.Input) + len(out.Output) + len(out.Params) + len(out.Summary) + len(out.Description) + len(path)
	if d.size+size > wire.MaxDocument {
		return nil, refuse("the operations before it have used up the room for one import: take out the parts of the document that are not needed")
	}
	d.size += size
	id := o.text("operationId")
	out.ID = d.taken.name(id, method, path)
	out.Destructive = method == "DELETE" || out.Mutates && destroys(id, path)
	return out, nil
}

// goodPath refuses paths that would change what is asked for, or that nobody could check on the page.
func goodPath(path string) error {
	switch {
	case !strings.HasPrefix(path, "/"):
		return refuse("its path does not begin with a slash")
	case len(path) > wire.MaxPath:
		return refuse("its path is longer than %d bytes", wire.MaxPath)
	case !plain(path) || strings.ContainsAny(path, "?#\\ "):
		return refuse("its path has characters that do not belong there")
	}
	for _, part := range strings.Split(path, "/") {
		if plain, err := url.PathUnescape(part); err != nil || plain == "." || plain == ".." {
			return refuse("its path leads somewhere else")
		}
	}
	return nil
}

// holes finds the {names} in a path.
func holes(path string) ([]string, error) {
	var out []string
	for rest := path; ; {
		i := strings.IndexAny(rest, "{}")
		if i < 0 {
			return out, nil
		}
		j := strings.IndexAny(rest[i+1:], "{}/")
		if rest[i] == '}' || j <= 0 || rest[i+1+j] != '}' {
			return nil, refuse("the braces in its path do not fit together")
		}
		name := rest[i+1 : i+1+j]
		if slices.Contains(out, name) {
			return nil, refuse("its path has {%s} twice", clean(name, 60))
		}
		out, rest = append(out, name), rest[i+j+2:]
	}
}

// destroys guesses from the name of an operation that is no DELETE.
func destroys(id, path string) bool {
	last := path[strings.LastIndexByte(path, '/')+1:]
	return slices.ContainsFunc(append(words(id), words(last)...), func(w string) bool {
		return slices.Contains([]string{"delete", "remove", "destroy", "purge", "erase", "wipe", "drop", "terminate", "revoke"}, w)
	})
}

// texts are what a person and then a model read about an operation.
func (d *document) texts(o, item *object, method, path string, missing []string) (summary, description string) {
	summary, description = clean(o.text("summary"), maxTitle), paragraphs(o.text("description"), maxDescription)
	switch {
	case description == "" && summary == "":
		description = method + " " + clean(path, 200) + " of " + orElse(d.document.Title, "the API") + "."
		// The text of the path is about all of its methods, so it cannot stand alone.
		if about := orElse(paragraphs(item.text("description"), maxDescription/2), clean(item.text("summary"), maxTitle)); about != "" {
			description += " " + strings.TrimRight(about, ".") + "."
		}
	case description == "":
		description = strings.TrimRight(summary, ".") + "."
	case summary != "" && !strings.HasPrefix(strings.ToLower(description), strings.ToLower(strings.TrimRight(summary, "."))):
		description = cut(strings.TrimRight(summary, ".")+".\n"+description, maxDescription)
	}
	if o.is("deprecated") {
		description = "Deprecated. " + description
	}
	missing = slices.DeleteFunc(slices.Clone(missing), func(s string) bool { return s == "" })
	if len(missing) > 0 {
		description += "\nNot available here: " + clean(strings.Join(missing, ", "), 200) + "."
	}
	return summary, description
}

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

// answer is the schema of the first good answer in JSON, or nothing: many answers are lists or texts, and a tool can do without.
func (d *document) answer(o *object) []byte {
	responses := o.object("responses")
	if responses == nil {
		return nil
	}
	for _, code := range []string{"200", "201", "202", "203", "2XX", "2xx", "default"} {
		if !responses.has(code) {
			continue
		}
		v, _, err := d.follow(responses.get(code))
		r, ok := v.(*object)
		if err != nil || !ok {
			return nil
		}
		_, media := jsonMedia(r.object("content"))
		if media == nil || !media.has("schema") {
			return nil
		}
		b, err := d.fit(outputLevels, maxOutput, true, func(s *shaper) (*object, error) {
			v, err := s.shape(media.get("schema"), 0)
			if err != nil {
				return nil, err
			}
			out, ok := v.(*object)
			if !ok || out.object("properties") == nil {
				return nil, refuse("no object")
			}
			if t := out.list("type"); len(t) > 0 && !slices.Contains(t, any("object")) {
				return nil, refuse("no object")
			}
			out.set("type", "object")
			return out, nil
		})
		if err != nil {
			return nil
		}
		return b
	}
	return nil
}

// jsonMedia finds JSON among the forms of a body. The name is empty for application/json.
func jsonMedia(content *object) (name string, media *object) {
	if content == nil {
		return "", nil
	}
	best := 0
	for _, n := range content.names {
		m := content.object(n)
		if m == nil {
			m = &object{}
		}
		kind, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(n)), ";")
		kind = strings.TrimSpace(kind)
		rank := 0
		switch {
		case kind == "application/json":
			rank = 4
		case jsonKind.MatchString(kind):
			rank = 3
		case kind == "application/*" || kind == "*/*" || kind == "text/json":
			rank = 2
		}
		if rank > best {
			best, media, name = rank, m, ""
			if rank == 3 {
				name = kind
			}
		}
	}
	return name, media
}

// jsonKind is a media type of JSON with a name of its own.
var jsonKind = regexp.MustCompile(`^application/[a-z0-9][a-z0-9._-]{0,80}\+json$`)

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}
