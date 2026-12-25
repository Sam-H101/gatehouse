package ops

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"slices"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/ui"
)

// shape is a JSON schema as a list of fields that a person can read.
type shape struct {
	Fields []schemaField
	Whole  bool // false: the schema says more than the list, so the reader has to look at the JSON
}

type schemaField struct {
	Path  string // options.mode, items[].name
	Type  string // "Text", "List of whole numbers"
	Text  string // the description
	Must  bool
	Rules []string // "1 to 200 characters"
}

const (
	schemaDepth  = 6   // further down nobody reads a table
	schemaFields = 200 // schemas of stored tools come from people
	// schemaWork is how many bytes are read at most, again and again included. A schema can refer to itself in several places, and then it
	// is short and has no end.
	schemaWork = 8 << 20
)

// readSchema lists the fields of a schema in its own order. It understands what tools use and says when there is more. A schema that is not
// one gives an empty list.
func readSchema(raw json.RawMessage) shape {
	r := schemaReader{whole: true, left: schemaWork, homes: map[string]members{}}
	r.root, _ = r.open(raw)
	if r.root.names != nil {
		r.object(r.root, "", 0)
	}
	return shape{r.fields, r.whole}
}

type schemaReader struct {
	root   members
	homes  map[string]members // $defs and the like, which every reference looks into
	fields []schemaField
	whole  bool
	left   int // of schemaWork
}

// open reads an object as long as there is work left.
func (r *schemaReader) open(raw jsontext.Value) (members, bool) {
	if r.left -= len(raw); r.left < 0 {
		r.whole = false
		return members{}, false
	}
	return openObject(raw)
}

// members are the parts of a JSON object in their order.
type members struct {
	names  []string
	values map[string]jsontext.Value
}

func openObject(raw []byte) (m members, ok bool) {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	if d.PeekKind() != '{' {
		return m, false
	}
	if _, err := d.ReadToken(); err != nil {
		return m, false
	}
	m = members{names: []string{}, values: map[string]jsontext.Value{}}
	for d.PeekKind() != '}' {
		name, err := d.ReadToken()
		if err != nil {
			return members{}, false
		}
		key := name.String()
		v, err := d.ReadValue()
		if err != nil {
			return members{}, false
		}
		m.names = append(m.names, key)
		m.values[key] = v.Clone()
	}
	return m, true
}

// get reads a member. A value of another type than expected counts as missing: the schema is then shown as JSON only.
func get[T any](m members, name string) (v T, ok bool) {
	raw, there := m.values[name]
	if !there {
		return v, false
	}
	return v, json.Unmarshal(raw, &v) == nil
}

func (m members) has(name string) bool { _, ok := m.values[name]; return ok }

// object lists the properties of a schema.
func (r *schemaReader) object(m members, path string, depth int) {
	raw, there := m.values["properties"]
	if !there {
		return
	}
	properties, ok := r.open(raw)
	if !ok || depth >= schemaDepth {
		r.whole = false
		return
	}
	must, _ := get[[]string](m, "required")
	for _, name := range properties.names {
		if len(r.fields) >= schemaFields {
			r.whole = false
			return
		}
		one, ok := r.open(properties.values[name])
		if !ok { // true and false are schemas, too
			r.whole = false
		}
		one = r.follow(one)
		at := path + name
		f := schemaField{Path: at, Must: slices.Contains(must, name)}
		f.Text, _ = get[string](one, "description")
		var inner members
		var below string
		f.Type, inner, below = r.kind(one, 0)
		f.Rules = r.rules(one, 0)
		r.fields = append(r.fields, f)
		if inner.names != nil {
			r.object(inner, at+below+".", depth+1)
		}
	}
}

// follow replaces a reference within the schema by what it points to.
func (r *schemaReader) follow(m members) members {
	for range schemaDepth {
		ref, ok := get[string](m, "$ref")
		if !ok {
			return m
		}
		home, name, _ := strings.Cut(strings.TrimPrefix(ref, "#/"), "/")
		all, known := r.homes[home]
		if !known {
			all, _ = r.open(r.root.values[home])
			r.homes[home] = all
		}
		next, ok := r.open(all.values[strings.NewReplacer("~1", "/", "~0", "~").Replace(name)])
		if !ok {
			break
		}
		if text, there := m.values["description"]; there { // what stands beside the reference says more about this field
			next.values["description"] = text
			if !slices.Contains(next.names, "description") {
				next.names = append(next.names, "description")
			}
		}
		m = next
	}
	if m.has("$ref") {
		r.whole = false
	}
	return m
}

// kind names the type. inner is the schema with further fields, and below what stands between their names and this one.
func (r *schemaReader) kind(m members, depth int) (name string, inner members, below string) {
	if depth > schemaDepth {
		r.whole = false
		return "Anything", inner, ""
	}
	for _, k := range []string{"oneOf", "anyOf", "allOf", "not", "if", "patternProperties", "dependentSchemas", "prefixItems"} {
		if !m.has(k) {
			continue
		}
		if k == "oneOf" || k == "anyOf" {
			if one, ok := r.optional(m, k); ok {
				return r.kind(one, depth+1)
			}
		}
		r.whole = false
	}
	types, ok := get[[]string](m, "type")
	if !ok {
		if t, ok := get[string](m, "type"); ok {
			types = []string{t}
		}
	}
	seen := map[string]bool{"null": true}
	types = slices.DeleteFunc(types, func(t string) bool { again := seen[t]; seen[t] = true; return again })
	if len(types) == 0 {
		switch {
		case m.has("enum") || m.has("const"):
			return "One of a few values", inner, ""
		case m.has("properties"):
			types = []string{"object"}
		default:
			return "Anything", inner, ""
		}
	}
	var names []string
	for _, t := range types {
		switch t {
		case "object":
			names, inner = append(names, "Object"), m
			if sub, ok := r.open(m.values["additionalProperties"]); ok {
				of, _, _ := r.kind(r.follow(sub), depth+1)
				names[len(names)-1] = "Object with names of your choice and " + plural(of)
			}
		case "array":
			item, ok := r.open(m.values["items"])
			if !ok {
				names = append(names, "List")
				continue
			}
			item = r.follow(item)
			of, in, under := r.kind(item, depth+1)
			names, inner, below = append(names, "List of "+plural(of)), in, "[]"+under
		default:
			names = append(names, typeWord(t))
		}
	}
	return strings.Join(names, " or "), inner, below
}

// optional finds the only form besides null, which is how "may be missing" is often written.
func (r *schemaReader) optional(m members, key string) (members, bool) {
	forms, _ := get[[]json.RawMessage](m, key)
	var rest []members
	for _, f := range forms {
		one, ok := r.open(jsontext.Value(f))
		if !ok {
			return members{}, false
		}
		if t, _ := get[string](one, "type"); t != "null" {
			rest = append(rest, one)
		}
	}
	if len(rest) != 1 || len(forms) == 1 {
		return members{}, false
	}
	return r.follow(rest[0]), true
}

func typeWord(t string) string {
	switch t {
	case "string":
		return "Text"
	case "integer":
		return "Whole number"
	case "number":
		return "Number"
	case "boolean":
		return "Yes or no"
	}
	return ui.Visible(first(t, 40))
}

func plural(of string) string {
	switch of {
	case "Text":
		return "texts"
	case "Whole number":
		return "whole numbers"
	case "Number":
		return "numbers"
	case "Object":
		return "objects"
	case "Yes or no":
		return "true or false values"
	case "Anything":
		return "anything"
	case "One of a few values":
		return "a few values"
	case "List":
		return "lists"
	}
	if rest, ok := strings.CutPrefix(of, "List of "); ok {
		return "lists of " + rest
	}
	return strings.ToLower(of[:1]) + of[1:]
}

// rules are the limits of a value in words. Each one is looked at alone, so that a strange one does not hide the others.
func (r *schemaReader) rules(m members, depth int) []string {
	if depth > schemaDepth {
		r.whole = false
		return nil
	}
	var out []string
	if items, ok := r.open(m.values["items"]); ok {
		for _, rule := range r.rules(r.follow(items), depth+1) {
			out = append(out, "each: "+rule)
		}
	}
	if one, ok := r.optional(m, "anyOf"); ok {
		out = append(out, r.rules(one, depth+1)...)
	}
	if one, ok := r.optional(m, "oneOf"); ok {
		out = append(out, r.rules(one, depth+1)...)
	}
	between := func(low, high, one, many string) {
		a, hasLow := get[json.Number](m, low)
		b, hasHigh := get[json.Number](m, high)
		noun := func(n json.Number) string {
			word := many
			if n == "1" {
				word = one
			}
			if word == "" {
				return n.String()
			}
			return n.String() + " " + word
		}
		switch {
		case hasLow && hasHigh && a == b:
			out = append(out, "exactly "+noun(a))
		case hasLow && hasHigh:
			out = append(out, a.String()+" to "+noun(b))
		case hasLow && a != "0":
			out = append(out, "at least "+noun(a))
		case hasHigh:
			out = append(out, "at most "+noun(b))
		}
	}
	between("minLength", "maxLength", "character", "characters")
	between("minimum", "maximum", "", "")
	between("minItems", "maxItems", "entry", "entries")
	if n, ok := get[json.Number](m, "exclusiveMinimum"); ok {
		out = append(out, "more than "+n.String())
	}
	if n, ok := get[json.Number](m, "exclusiveMaximum"); ok {
		out = append(out, "less than "+n.String())
	}
	if n, ok := get[json.Number](m, "multipleOf"); ok {
		out = append(out, "a multiple of "+n.String())
	}
	if yes, _ := get[bool](m, "uniqueItems"); yes {
		out = append(out, "no entry twice")
	}
	if format, ok := get[string](m, "format"); ok {
		out = append(out, formatWord(format))
	}
	if pattern, ok := get[string](m, "pattern"); ok {
		out = append(out, "fits the pattern "+ui.Visible(clipped(pattern, 120)))
	}
	if list, ok := get[[]json.RawMessage](m, "enum"); ok {
		out = append(out, "one of "+values(list))
	}
	if v, ok := m.values["const"]; ok {
		out = append(out, "always "+values([]json.RawMessage{json.RawMessage(v)}))
	}
	if v, ok := m.values["default"]; ok {
		out = append(out, "if missing: "+values([]json.RawMessage{json.RawMessage(v)}))
	}
	return out
}

func formatWord(format string) string {
	switch format {
	case "date-time":
		return "a date and time such as 2026-01-31T09:30:00Z"
	case "date":
		return "a date such as 2026-01-31"
	case "uri":
		return "an address such as https://example.com"
	case "email":
		return "an e-mail address"
	case "uuid":
		return "a UUID"
	}
	return "of the format " + ui.Visible(clipped(format, 40))
}

// values lists JSON values the way people write them: texts without quotation marks, unless it would be hard to see where they end.
func values(list []json.RawMessage) string {
	const most = 20
	var out []string
	for _, raw := range list[:min(len(list), most)] {
		var text string
		if bytes.HasPrefix(raw, []byte{'"'}) && json.Unmarshal(raw, &text) == nil {
			if text == "" || strings.ContainsAny(text, " ,\"") || text != ui.Visible(text) {
				text = strconv.Quote(text)
			}
		} else {
			text = string(raw)
		}
		out = append(out, ui.Visible(clipped(text, 80)))
	}
	if more := len(list) - most; more > 0 {
		out = append(out, "and "+count(int64(more), "more", "more"))
	}
	return strings.Join(out, ", ")
}

func clipped(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return s
}
