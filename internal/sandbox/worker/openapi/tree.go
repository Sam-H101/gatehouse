package openapi

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	maxDepth  = 200       // levels of a document
	maxValues = 1_000_000 // in a document; an alias of YAML counts once, because all its uses share one value
	maxHops   = 32        // references that lead to references
)

// A document is a tree of *object, []any, string, number, bool and nil. JSON and YAML give the same tree.

// object keeps the order in which the document names its members, because that is the order in which people and models read them.
type object struct {
	names  []string
	values map[string]any
}

func (o *object) get(name string) any {
	if o == nil {
		return nil
	}
	return o.values[name]
}

func (o *object) has(name string) bool {
	if o == nil {
		return false
	}
	_, ok := o.values[name]
	return ok
}

func (o *object) set(name string, v any) {
	if o.values == nil {
		o.values = map[string]any{}
	}
	if _, ok := o.values[name]; !ok {
		o.names = append(o.names, name)
	}
	o.values[name] = v
}

func (o *object) drop(name string) {
	if o.has(name) {
		delete(o.values, name)
		for i, n := range o.names {
			if n == name {
				o.names = append(o.names[:i:i], o.names[i+1:]...)
				return
			}
		}
	}
}

func (o *object) text(name string) string {
	s, _ := o.get(name).(string)
	return s
}

func (o *object) object(name string) *object {
	v, _ := o.get(name).(*object)
	return v
}

func (o *object) list(name string) []any {
	v, _ := o.get(name).([]any)
	return v
}

func (o *object) is(name string) bool { return o.get(name) == true }

// number is a number as JSON writes it.
type number string

// write adds the JSON of a value to b.
func write(b []byte, v any) ([]byte, error) {
	var err error
	switch v := v.(type) {
	case nil:
		return append(b, "null"...), nil
	case bool:
		return strconv.AppendBool(b, v), nil
	case number:
		return append(b, v...), nil
	case string:
		return jsontext.AppendQuote(b, strings.ToValidUTF8(v, "\uFFFD"))
	case []any:
		b = append(b, '[')
		for i, e := range v {
			if i > 0 {
				b = append(b, ',')
			}
			if b, err = write(b, e); err != nil {
				return nil, err
			}
		}
		return append(b, ']'), nil
	case *object:
		b = append(b, '{')
		for i, name := range v.names {
			if i > 0 {
				b = append(b, ',')
			}
			if b, err = jsontext.AppendQuote(b, name); err != nil {
				return nil, err
			}
			if b, err = write(append(b, ':'), v.values[name]); err != nil {
				return nil, err
			}
		}
		return append(b, '}'), nil
	}
	return nil, fmt.Errorf("openapi: a %T in the tree", v)
}

// parse reads JSON or YAML.
func parse(doc []byte) (any, error) {
	doc = bytes.TrimPrefix(doc, []byte("\xef\xbb\xbf"))
	start := bytes.TrimLeft(doc, " \t\r\n")
	if len(start) == 0 {
		return nil, refuse("the document is empty")
	}
	if start[0] == '{' {
		p := &parser{}
		v, err := p.json(jsontext.NewDecoder(bytes.NewReader(doc)))
		if err == nil {
			return v, nil
		}
		// A YAML document can begin with a brace as well, but nobody writes one, so the first error is the useful one.
		return nil, err
	}
	var root yaml.Node
	if err := yaml.Load(doc, &root); err != nil {
		if at := yamlError.FindStringSubmatch(err.Error()); at != nil {
			return nil, refuse("the document is not valid YAML or JSON: line %s: %s", at[1], at[2])
		}
		return nil, refuse("the document is not valid YAML or JSON")
	}
	p := &parser{known: map[*yaml.Node]any{}, open: map[*yaml.Node]bool{}}
	return p.yaml(&root, 0)
}

// yamlError finds the line and the reason in an error of the library, whose other words are for programmers.
var yamlError = regexp.MustCompile(`\bat L(\d+)\.C\d+[^:]*: (.+)$`)

type parser struct {
	values int
	known  map[*yaml.Node]any  // what an anchor stands for
	open   map[*yaml.Node]bool // anchors that are being read
}

func (p *parser) count(depth int) error {
	if p.values++; p.values > maxValues {
		return refuse("the document has more than %d values", maxValues)
	}
	if depth > maxDepth {
		return refuse("the document is nested deeper than %d levels", maxDepth)
	}
	return nil
}

func (p *parser) json(d *jsontext.Decoder) (any, error) {
	v, err := p.jsonValue(d)
	if err == nil {
		if _, more := d.ReadToken(); !errors.Is(more, io.EOF) {
			return nil, refuse("more follows after the end of the JSON document")
		}
		return v, nil
	}
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return nil, refuse("the document is not valid JSON: the same name stands twice in %s", clean(string(d.StackPointer()), 200))
	}
	if _, ours := errors.AsType[Error](err); ours {
		return nil, err
	}
	where := "at the top"
	if at := string(d.StackPointer()); at != "" {
		where = "in " + quote(at)
	}
	return nil, refuse("the document is not valid JSON at byte %d, %s", d.InputOffset(), where)
}

func (p *parser) jsonValue(d *jsontext.Decoder) (any, error) {
	if err := p.count(d.StackDepth()); err != nil {
		return nil, err
	}
	t, err := d.ReadToken()
	if err != nil {
		return nil, err
	}
	switch t.Kind() {
	case 'n':
		return nil, nil
	case 't', 'f':
		return t.Bool(), nil
	case '"':
		return t.String(), nil
	case '0':
		return number(t.String()), nil
	case '[':
		list := []any{}
		for d.PeekKind() != ']' {
			v, err := p.jsonValue(d)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := d.ReadToken()
		return list, err
	default:
		o := &object{}
		for d.PeekKind() != '}' {
			t, err := d.ReadToken()
			if err != nil {
				return nil, err
			}
			name := t.String() // before the next token, which uses its memory again
			v, err := p.jsonValue(d)
			if err != nil {
				return nil, err
			}
			o.set(name, v)
		}
		_, err := d.ReadToken()
		return o, err
	}
}

func (p *parser) yaml(n *yaml.Node, depth int) (any, error) {
	if err := p.count(depth); err != nil {
		return nil, err
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, refuse("the document is empty")
		}
		return p.yaml(n.Content[0], depth)
	case yaml.AliasNode:
		return p.alias(n)
	case yaml.ScalarNode:
		return p.anchored(n, scalar(n)), nil
	case yaml.SequenceNode:
		return p.opened(n, func() (any, error) {
			list := make([]any, 0, len(n.Content))
			for _, c := range n.Content {
				v, err := p.yaml(c, depth+1)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			return list, nil
		})
	case yaml.MappingNode:
		return p.opened(n, func() (any, error) { return p.mapping(n, depth) })
	}
	return nil, refuse("the document is empty")
}

func (p *parser) mapping(n *yaml.Node, depth int) (any, error) {
	o := &object{}
	var merged []*object
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, c := n.Content[i], n.Content[i+1]
		if k.Kind == yaml.AliasNode && k.Alias != nil {
			k = k.Alias
		}
		if k.Kind != yaml.ScalarNode {
			return nil, refuse("line %d: a name is not a text", k.Line)
		}
		v, err := p.yaml(c, depth+1)
		if err != nil {
			return nil, err
		}
		if k.ShortTag() == "!!merge" {
			switch v := v.(type) {
			case *object:
				merged = append(merged, v)
			case []any:
				for _, e := range v {
					if e, ok := e.(*object); ok {
						merged = append(merged, e)
					}
				}
			}
			continue
		}
		if o.has(k.Value) { // the library compares names with their types, so it lets 200 and "200" pass
			return nil, refuse("line %d: the name %q stands twice", k.Line, clean(k.Value, 100))
		}
		o.set(k.Value, v)
	}
	for _, m := range merged { // what the mapping says itself wins, and then the first
		for _, name := range m.names {
			if err := p.count(depth); err != nil {
				return nil, err
			}
			if !o.has(name) {
				o.set(name, m.values[name])
			}
		}
	}
	return o, nil
}

func (p *parser) opened(n *yaml.Node, read func() (any, error)) (any, error) {
	if n.Anchor == "" {
		return read()
	}
	p.open[n] = true
	v, err := read()
	delete(p.open, n)
	return p.anchored(n, v), err
}

func (p *parser) anchored(n *yaml.Node, v any) any {
	if n.Anchor != "" {
		p.known[n] = v
	}
	return v
}

func (p *parser) alias(n *yaml.Node) (any, error) {
	if p.open[n.Alias] {
		return nil, refuse("line %d: *%s stands inside of what it names", n.Line, clean(n.Value, 100))
	}
	v, ok := p.known[n.Alias]
	if !ok {
		return nil, refuse("line %d: *%s names nothing", n.Line, clean(n.Value, 100))
	}
	return v, nil
}

// scalar turns a plain value into what the JSON form of the document would have. Dates and everything else that JSON does not know stay texts.
func scalar(n *yaml.Node) any {
	switch n.ShortTag() {
	case "!!null":
		return nil
	case "!!bool":
		switch strings.ToLower(n.Value) {
		case "true":
			return true
		case "false":
			return false
		}
	case "!!int", "!!float":
		if jsontext.Value(n.Value).IsValid() {
			return number(n.Value)
		}
		plain := strings.ReplaceAll(n.Value, "_", "")
		if i, err := strconv.ParseInt(plain, 0, 64); err == nil {
			return number(strconv.FormatInt(i, 10))
		}
		if f, err := strconv.ParseFloat(plain, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return number(strconv.FormatFloat(f, 'g', -1, 64))
		}
	}
	return n.Value
}

// follow leads from a value to what it refers to. A value that is no reference is its own target. at is the last reference, and empty for none.
func (d *document) follow(v any) (target any, at string, err error) {
	for range maxHops {
		o, ok := v.(*object)
		if !ok {
			return v, at, nil
		}
		ref, ok := o.get("$ref").(string)
		if !ok {
			return v, at, nil
		}
		if v, err = d.find(ref); err != nil {
			return nil, ref, err
		}
		at = ref
	}
	return nil, at, refuse("%s refers to itself", quote(at))
}

// find looks a reference up in the document. References to files and addresses are never followed.
func (d *document) find(ref string) (any, error) {
	pointer, inside := strings.CutPrefix(ref, "#")
	switch {
	case !inside:
		return nil, refuse("it refers to %s, which is outside of the document: join the files first", quote(ref))
	case pointer != "" && pointer[0] != '/':
		return nil, refuse("it refers to the anchor %s, and only references like #/components/schemas/Name are supported", quote(ref))
	}
	if v, ok := d.found[ref]; ok {
		return v, nil
	}
	v := d.root
	for i, part := range strings.Split(pointer, "/") {
		if i == 0 {
			continue
		}
		if strings.Contains(part, "%") {
			if plain, err := url.PathUnescape(part); err == nil {
				part = plain
			}
		}
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		var next any
		var ok bool
		switch v := v.(type) {
		case *object:
			next, ok = v.values[part]
		case []any:
			n, err := strconv.Atoi(part)
			if ok = err == nil && n >= 0 && n < len(v); ok {
				next = v[n]
			}
		}
		if !ok {
			return nil, refuse("it refers to %s, and there is nothing", quote(ref))
		}
		v = next
	}
	d.found[ref] = v
	return v, nil
}
