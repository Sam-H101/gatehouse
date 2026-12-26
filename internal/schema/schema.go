// Package schema checks JSON values against JSON Schemas that are only known at run time: the arguments of connector
// operations and stored tools, and what they return. Both the schema and the value come from outside, so a schema is
// accepted only when validating against it has a known upper cost, and every call has a budget of its own.
//
// Objects become map[string]any, arrays []any. Whole numbers are int64 (uint64 above that range) and exact; everything
// else is float64.
package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"example.com/gatehouse/internal/core"
)

const maxDepth = 64

// Schema is a compiled schema. It is safe for concurrent use and implements catalog.Validator.
type Schema struct {
	v      *jsonschema.Schema
	root   map[string]any // the decoded schema, for defaults; never changed after Compile
	load   load
	unique bool // "uniqueItems" occurs somewhere
}

// Compile checks an untrusted schema: its form, its references and what validating against it can cost. The error is a
// *core.Error for the author of the schema.
func Compile(raw json.RawMessage) (*Schema, error) {
	if len(raw) > maxSchemaBytes {
		return nil, core.Errorf(core.TooLarge, "the schema is larger than %d bytes", maxSchemaBytes)
	}
	root, _, err := decode(raw)
	if err != nil {
		return nil, core.Errorf(core.Invalid, "the schema is %s", err)
	}
	if root["type"] != "object" {
		return nil, core.Errorf(core.Invalid, `the schema must have "type": "object"`)
	}
	w := &walker{root: root, memo: map[string]load{}, open: map[string]bool{}, oldDraft: oldDraft(root), found: &found{defaults: map[string]any{}}}
	total, err := w.schema(root, "", 0)
	if err != nil {
		return nil, refuse(err)
	}
	const url = "mem:///schema.json"
	c := jsonschema.NewCompiler()
	c.UseLoader(noLoader{})
	if err := c.AddResource(url, root); err != nil {
		return nil, refuse(err)
	}
	v, err := c.Compile(url)
	if err != nil {
		return nil, refuse(err)
	}
	for ptr, def := range w.found.defaults { // a default that breaks its own schema would make every call fail
		s, err := c.Compile(url + "#" + ptr)
		if err != nil {
			return nil, refuse(err)
		}
		if err := s.Validate(def); err != nil {
			return nil, core.Errorf(core.Invalid, "the default at %s does not match its schema", cut(ptr, 200))
		}
	}
	s := &Schema{v: v, root: root, load: total, unique: w.found.unique}
	// What a call without arguments costs must fit the budget, or no call ever would.
	if _, err := s.fill(map[string]any{}, 1, 2); err != nil {
		return nil, core.Errorf(core.Invalid, "the defaults of the schema are too large")
	}
	return s, nil
}

// CompileInput compiles the input schema of a tool. It refuses what several MCP clients and model providers do not take at the top of one, although
// JSON Schema allows it. It also demands that unknown arguments are an error: otherwise a model that misspells one never hears of it.
func CompileInput(raw json.RawMessage) (*Schema, error) {
	s, err := Compile(raw)
	if err != nil {
		return nil, err
	}
	for _, word := range []string{"oneOf", "anyOf", "allOf", "not", "if", "then", "else", "$ref", "enum", "const", "patternProperties", "dependentSchemas"} {
		if _, there := s.root[word]; there {
			return nil, core.Errorf(core.Invalid, "the schema must not have %s at the top: many apps accept only a plain object with properties there", word)
		}
	}
	if s.root["additionalProperties"] != false {
		return nil, core.Errorf(core.Invalid, `the schema needs "additionalProperties": false at the top, so that a wrong argument is an error and is not ignored`)
	}
	return s, nil
}

// refuse turns an error about the schema into one for its author. The text can quote the schema, so it is cut.
func refuse(err error) error {
	return core.Errorf(core.Invalid, "the schema is not accepted: %s", cut(err.Error(), 500))
}

type noLoader struct{}

func (noLoader) Load(string) (any, error) {
	return nil, errors.New("references to other documents are not supported")
}

// Decode turns raw JSON into the value a tool gets, with defaults filled in. Nothing means {}. The caller caps len(raw)
// first. Duplicate names are refused, so a filter and the tool cannot read different values.
//
// The error is a *core.Error that names the wrong argument and never quotes its value.
func (s *Schema) Decode(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	m, tokens, err := decode(raw)
	if err != nil {
		return nil, core.Errorf(core.Invalid, "the arguments are %s", err)
	}
	if tokens, err = s.fill(m, tokens, len(raw)); err != nil {
		return nil, err
	}
	if s.load.nodes*tokens > heavySteps {
		select {
		case heavy <- struct{}{}:
		case <-time.After(heavyWait):
			e := core.Errorf(core.Unavailable, "too many large calls are being checked, try again")
			e.RetryAfter = time.Second
			return nil, e
		}
		defer func() { <-heavy }()
	}
	if err := s.v.Validate(m); err != nil {
		return nil, explain(err)
	}
	return m, nil
}

// fill applies the defaults and compares the cost of validating the result with the budget of a call. Validate cannot be
// cancelled, so this is what bounds its work: each value is visited by at most load.nodes subschemas.
func (s *Schema) fill(m map[string]any, tokens, size int) (int, error) {
	tooLarge := core.Errorf(core.TooLarge, "the arguments are too large for the input schema of this tool")
	over := func(tokens, size int) bool {
		return s.load.nodes*tokens > maxCallSteps || s.load.text*size > maxCallText
	}
	if over(tokens, size) || (s.unique && !fewContainers(m)) {
		return 0, tooLarge
	}
	b := budget{values: maxCallSteps/s.load.nodes - tokens, bytes: maxCallText}
	before := b
	applyDefaults(s.root, s.root, m, 0, &b)
	tokens, size = tokens+before.values-b.values, size+before.bytes-b.bytes
	if b.spent || over(tokens, size) {
		return 0, tooLarge
	}
	return tokens, nil
}

// budget is how much the defaults may still add. A definition with a long default can be used in thousands of places.
type budget struct {
	values, bytes int
	spent         bool
}

func (b *budget) take(bytes int) bool {
	b.values--
	b.bytes -= bytes
	b.spent = b.spent || b.values < 0 || b.bytes < 0
	return !b.spent
}

// applyDefaults fills in missing properties of objects that are there. It does not create an optional object only
// because something inside it has a default: the new object would then lack its own required fields.
func applyDefaults(root, schema, m map[string]any, depth int, b *budget) {
	if depth > maxDepth || b.spent {
		return
	}
	if ref, ok := schema["$ref"].(string); ok {
		if t, err := lookup(root, ref); err == nil {
			if t, ok := t.(map[string]any); ok {
				applyDefaults(root, t, m, depth+1, b)
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	for name, p := range props {
		p, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if _, there := m[name]; !there {
			if def, ok := p["default"]; ok {
				m[name] = clone(def, b)
			}
		}
		if child, ok := m[name].(map[string]any); ok {
			applyDefaults(root, p, child, depth+1, b)
		}
	}
}

// clone keeps callers from changing the shared schema through a default.
func clone(v any, b *budget) any {
	s, _ := v.(string)
	if !b.take(len(s)) {
		return nil
	}
	switch v := v.(type) {
	case map[string]any:
		c := make(map[string]any, len(v))
		for k, e := range v {
			b.take(len(k))
			c[k] = clone(e, b)
		}
		return c
	case []any:
		c := make([]any, 0, min(len(v), max(b.values, 0)))
		for _, e := range v {
			if b.spent {
				break
			}
			c = append(c, clone(e, b))
		}
		return c
	}
	return v
}

// fewContainers reports whether no array holds many objects or arrays. The validator finds equal items through a hash that
// does not tell [[],[]] from [[[]]], so thousands of crafted items land in one bucket and are compared in pairs.
func fewContainers(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for _, e := range v {
			if !fewContainers(e) {
				return false
			}
		}
	case []any:
		n := 0
		for _, e := range v {
			switch e.(type) {
			case map[string]any, []any:
				n++
			}
			if !fewContainers(e) {
				return false
			}
		}
		return n <= maxUniqueContainers
	}
	return true
}

var errNumber = errors.New("not usable: a number is out of range")

// decode returns the object and how many JSON tokens it has.
func decode(raw []byte) (map[string]any, int, error) {
	tokens, err := checkSyntax(raw)
	if err != nil {
		return nil, 0, err
	}
	var m map[string]any
	err = jsonv2.Unmarshal(raw, &m, jsonv2.WithUnmarshalers(jsonv2.UnmarshalFromFunc(func(d *jsontext.Decoder, v *any) error {
		if d.PeekKind() != '0' {
			return errors.ErrUnsupported
		}
		t, err := d.ReadToken()
		if err != nil {
			return err
		}
		*v, err = number(t.String())
		return err
	})))
	switch {
	case errors.Is(err, errNumber):
		return nil, 0, errNumber
	case err != nil || m == nil:
		return nil, 0, errors.New("not a JSON object")
	}
	return m, tokens, nil
}

// number keeps 64-bit integers exact and refuses what a float64 cannot hold (1e999999 costs seconds as a big.Rat).
func number(s string) (any, error) {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, nil
	}
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		return u, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	// A larger whole number is good only if it keeps all digits. 2e20 is one, and it is written out when arguments are encoded.
	if err != nil || !strings.ContainsAny(s, ".eE") && strconv.FormatFloat(f, 'f', -1, 64) != s {
		return nil, errNumber
	}
	if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
		return int64(f), nil // 3.0 and 1e2 are integers in JSON Schema
	}
	return f, nil
}

func checkSyntax(raw []byte) (tokens int, err error) {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		t, err := d.ReadToken()
		if err != nil {
			return 0, errors.New("not valid JSON, or a name appears twice")
		}
		tokens++
		if t.Kind() == '0' {
			tokens += digits(t.String())
		}
		if (t.Kind() == '{' || t.Kind() == '[') && d.StackDepth() > maxDepth {
			return 0, errors.New("nested deeper than " + strconv.Itoa(maxDepth) + " levels")
		}
		if d.StackDepth() == 0 {
			break
		}
	}
	if _, err := d.ReadToken(); !errors.Is(err, io.EOF) {
		return 0, errors.New("followed by more data")
	}
	return tokens, nil
}

// digits is the extra cost of a number far from 1. The validator calculates with exact fractions, and 1e-300 is one with
// 300 digits.
func digits(s string) int {
	_, exp, ok := strings.Cut(strings.ToLower(s), "e")
	if !ok {
		return len(s) / 32
	}
	n, err := strconv.Atoi(exp)
	if err != nil {
		return 0 // number refuses it
	}
	return (len(s) + max(n, -n)) / 32
}
