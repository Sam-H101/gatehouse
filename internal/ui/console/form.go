package console

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"example.com/gatehouse/internal/ui"
)

// kind is how somebody enters a value.
type kind int

const (
	asJSON  kind = iota // whatever has no field of its own: objects, lists of objects, several types
	line                // a short text
	text                // a text that can be long or have several lines
	number              // also a whole one: the schema says so, and the tool checks it
	yesNo               // with a third answer, because "no" is not the same as nothing
	choice              // one of a few values
	choices             // any number of a few values
	lines               // a list of texts
	numbers             // a list of numbers
)

// field is one argument.
type field struct {
	Name    string
	Kind    kind
	Must    bool
	Filled  bool // it is needed and must not be empty
	Hint    string
	Max     int
	Options []ui.Option // their values are JSON
	Given   []string    // what is entered
}

// form is what a person fills in for a tool.
type form struct {
	Fields []field // those that are needed come first
	Open   bool    // the tool also takes arguments that its schema does not name
	Many   bool    // there are more than anybody would fill in, so the page has the JSON alone
}

const (
	mostFields  = 200
	shortText   = 1024 // characters; a longer text gets more than one line
	mostOptions = 50   // of a list; a longer one is entered as JSON
	mostChecks  = 20
	mostHops    = 8 // of references in a schema
)

// members are the parts of a JSON object in their order.
type members struct {
	names  []string
	values map[string]jsontext.Value
}

func open(raw jsontext.Value) (m members, ok bool) {
	d := jsontext.NewDecoder(bytes.NewReader(raw))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return m, false
	}
	m.values = map[string]jsontext.Value{}
	for d.PeekKind() != '}' {
		t, err := d.ReadToken()
		if err != nil {
			return members{}, false
		}
		name := t.String()
		v, err := d.ReadValue()
		if err != nil {
			return members{}, false
		}
		m.names, m.values[name] = append(m.names, name), v.Clone()
	}
	return m, true
}

// get reads a member. A value of another type counts as missing: then the schema is one that this page does not understand, and the tool checks the call.
func get[T any](m members, name string) (v T, ok bool) {
	raw, there := m.values[name]
	if !there || json.Unmarshal(raw, &v) != nil {
		var none T
		return none, false
	}
	return v, true
}

// schema is that of a tool. The groups that references lead to are read once: a schema can have thousands of references.
type schema struct {
	members
	groups map[string]members
}

func (s *schema) group(name string) members {
	m, there := s.groups[name]
	if !there {
		m, _ = open(s.values[name])
		s.groups[name] = m
	}
	return m
}

// formOf makes a form out of the input schema of a tool.
func formOf(input []byte) form {
	top, _ := open(input)
	root := &schema{top, map[string]members{}}
	properties := root.group("properties")
	must, _ := get[[]string](top, "required")
	var f form
	if extra, there := top.values["additionalProperties"]; there {
		f.Open = extra.Kind() != 'f'
	}
	if len(properties.names) > mostFields {
		f.Many = true
		return f
	}
	for _, name := range properties.names {
		x := field{Name: name, Must: slices.Contains(must, name)}
		one, ok := open(properties.values[name])
		if ok {
			x.read(root, one)
		}
		f.Fields = append(f.Fields, x)
	}
	slices.SortStableFunc(f.Fields, func(a, b field) int {
		switch {
		case a.Must == b.Must:
			return 0
		case a.Must:
			return -1
		}
		return 1
	})
	return f
}

// follow replaces a reference inside the schema, and "this or null", by what is meant.
func follow(root *schema, m members) members {
	for range mostHops {
		if ref, ok := get[string](m, "$ref"); ok {
			home, name, _ := strings.Cut(strings.TrimPrefix(ref, "#/"), "/")
			next, ok := open(root.group(home).values[strings.NewReplacer("~1", "/", "~0", "~").Replace(name)])
			if !ok {
				return m
			}
			m = next
			continue
		}
		other, ok := orNull(m)
		if !ok {
			return m
		}
		m = other
	}
	return m
}

func orNull(m members) (members, bool) {
	for _, key := range []string{"anyOf", "oneOf"} {
		forms, _ := get[[]jsontext.Value](m, key)
		if len(forms) != 2 {
			continue
		}
		for i, f := range forms {
			one, ok := open(f)
			if t, _ := get[string](one, "type"); ok && t == "null" {
				return open(forms[1-i])
			}
		}
	}
	return members{}, false
}

// typeOf is the only type of a schema besides null.
func typeOf(m members) string {
	if t, ok := get[string](m, "type"); ok {
		return t
	}
	list, _ := get[[]string](m, "type")
	if list = slices.DeleteFunc(list, func(t string) bool { return t == "null" }); len(list) == 1 {
		return list[0]
	}
	return ""
}

// read finds out how an argument is entered, and what to say about it.
func (x *field) read(root *schema, m members) {
	about, _ := get[string](m, "description") // beside a reference it says more about this argument
	m = follow(root, m)
	if about == "" {
		about, _ = get[string](m, "description")
	}
	var rules []string
	if options, ok := optionsOf(m, mostOptions); ok {
		x.Kind, x.Options = choice, options
	} else {
		rules = x.readType(root, m)
	}
	if v, ok := m.values["default"]; ok {
		rules = append(rules, "If empty: "+shown(v)+".")
	}
	if x.Kind == asJSON {
		rules = append(rules, "Write it as JSON.")
	}
	x.Hint = strings.TrimSpace(ui.Visible(strings.Join(strings.Fields(about), " ")) + " " + strings.Join(rules, " "))
}

// shaped texts have a rule of their own, which the empty one need not fit.
func shaped(m members) bool {
	return m.values["pattern"] != nil || m.values["format"] != nil
}

func (x *field) readType(root *schema, m members) (rules []string) {
	for _, many := range []string{"anyOf", "oneOf", "allOf", "not", "if", "enum", "const"} {
		if _, there := m.values[many]; there {
			return nil
		}
	}
	switch typeOf(m) {
	case "string":
		least, _ := get[int](m, "minLength")
		most, bounded := get[int](m, "maxLength")
		x.Kind, x.Filled = text, x.Must && least > 0
		if bounded && most <= shortText {
			x.Kind, x.Max = line, most
		}
		if x.Must && least == 0 && !shaped(m) {
			rules = append(rules, "It can be empty.")
		}
		if f, ok := get[string](m, "format"); ok {
			rules = append(rules, format(f))
		}
	case "integer", "number":
		x.Kind, x.Filled = number, x.Must
		low, hasLow := get[jsontext.Value](m, "minimum")
		high, hasHigh := get[jsontext.Value](m, "maximum")
		switch {
		case hasLow && hasHigh:
			rules = append(rules, low.String()+" to "+high.String()+".")
		case hasLow:
			rules = append(rules, "At least "+low.String()+".")
		case hasHigh:
			rules = append(rules, "At most "+high.String()+".")
		}
	case "boolean":
		x.Kind, x.Filled = yesNo, x.Must
	case "array":
		items, ok := open(m.values["items"])
		if !ok {
			return nil
		}
		items = follow(root, items)
		if options, ok := optionsOf(items, mostChecks); ok {
			x.Kind, x.Options = choices, options
			return nil
		}
		for _, many := range []string{"anyOf", "oneOf", "allOf", "enum", "const"} {
			if _, there := items.values[many]; there {
				return nil
			}
		}
		switch typeOf(items) {
		case "string":
			x.Kind = lines
		case "integer", "number":
			x.Kind = numbers
		}
	}
	return rules
}

// optionsOf reads an enum, or a const, which is an enum with one value.
func optionsOf(m members, most int) (out []ui.Option, ok bool) {
	list, ok := get[[]jsontext.Value](m, "enum")
	if !ok {
		only, there := m.values["const"]
		if !there {
			return nil, false
		}
		list = []jsontext.Value{only}
	}
	if len(list) > most {
		return nil, false
	}
	for _, v := range list {
		v = v.Clone()
		if v.Kind() == '{' || v.Kind() == '[' || v.Compact() != nil {
			return nil, false
		}
		if v.Kind() != 'n' { // nothing chosen says the same
			out = append(out, ui.Option{Value: string(v), Text: shown(v)})
		}
	}
	return out, len(out) > 0
}

// shown is a JSON value for a sentence: a text without quotes, unless they are needed to see it.
func shown(v jsontext.Value) string {
	var s string
	if v.Kind() == '"' && json.Unmarshal(v, &s) == nil && s != "" && s == strings.TrimSpace(s) {
		return cut(ui.Visible(s), 100)
	}
	v = v.Clone()
	_ = v.Compact()
	return cut(ui.Visible(string(v)), 100)
}

func cut(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return s
}

func format(f string) string {
	switch f {
	case "date-time":
		return "A date and time such as 2026-01-31T09:30:00Z."
	case "date":
		return "A date such as 2026-01-31."
	case "uri":
		return "An address such as https://example.com."
	}
	return "Its format is " + cut(ui.Visible(f), 40) + "."
}

// prefix keeps the names of arguments apart from the other fields of the page.
const prefix = "arg."

// read takes what was entered out of a form that was sent, and makes the arguments of a call. What is wrong stays in the fields, so that it can be put
// right. An argument that is left empty is not sent.
func (f *form) read(post url.Values) (jsontext.Value, ui.Faults) {
	var faults ui.Faults
	var b bytes.Buffer
	e := jsontext.NewEncoder(&b)
	ok := e.WriteToken(jsontext.BeginObject) == nil
	known := map[string]bool{}
	for i := range f.Fields {
		x := &f.Fields[i]
		known[prefix+x.Name] = true
		x.Given = nil
		for _, v := range post[prefix+x.Name] {
			x.Given = append(x.Given, strings.ReplaceAll(v, "\r\n", "\n")) // browsers send every line end like this
		}
		v, wrong := x.value()
		if wrong != "" {
			faults = append(faults, ui.Fault{Field: prefix + x.Name, Text: wrong})
		} else if v != nil {
			ok = ok && e.WriteToken(jsontext.String(x.Name)) == nil && e.WriteValue(v) == nil
		}
	}
	for name := range post {
		if strings.HasPrefix(name, prefix) && !known[name] {
			faults = append(faults, ui.Fault{Text: "The arguments of the tool have changed since the page was opened. Check them and run it again."})
			break
		}
	}
	if len(faults) == 0 && (!ok || e.WriteToken(jsontext.EndObject) != nil) {
		faults = ui.Faults{{Text: "The arguments cannot be written as JSON."}}
	}
	if len(faults) > 0 {
		return nil, faults
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

// value is the JSON of what was entered, or nil for nothing.
func (x *field) value() (v jsontext.Value, wrong string) {
	one := ""
	if len(x.Given) > 0 {
		one = x.Given[0]
	}
	switch x.Kind {
	case line, text:
		if one == "" && !x.Must {
			return nil, ""
		}
		return quoted(one)
	case lines, numbers, choices:
		return x.list()
	}
	one = strings.TrimSpace(one)
	if one == "" {
		return nil, "" // when it is needed, the tool says so
	}
	v = jsontext.Value(one)
	switch x.Kind {
	case number:
		if !v.IsValid() || v.Kind() != '0' {
			return nil, "This is not a number such as 12 or 0.5."
		}
	case yesNo, choice:
		if x.Kind == yesNo && one != "true" && one != "false" || x.Kind == choice && !x.offers(one) {
			return nil, "Choose one of the values."
		}
	default:
		if !v.IsValid() {
			return nil, `This is not JSON. A text needs quotes: "like this".`
		}
	}
	return v, ""
}

func (x *field) list() (jsontext.Value, string) {
	out := []jsontext.Value{}
	for _, s := range x.Given {
		if strings.TrimSpace(s) == "" {
			continue
		}
		v, wrong := jsontext.Value(strings.TrimSpace(s)), ""
		switch {
		case x.Kind == lines:
			v, wrong = quoted(s)
		case x.Kind == choices && !x.offers(s):
			wrong = "Choose some of the values."
		case x.Kind == numbers && (!v.IsValid() || v.Kind() != '0'):
			wrong = "“" + cut(ui.Visible(s), 60) + "” is not a number such as 12 or 0.5."
		}
		if wrong != "" {
			return nil, wrong
		}
		out = append(out, v)
	}
	if len(out) == 0 && !x.Must {
		return nil, ""
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, "This cannot be written as JSON."
	}
	return b, ""
}

func (x *field) offers(v string) bool {
	return slices.ContainsFunc(x.Options, func(o ui.Option) bool { return o.Value == v })
}

func quoted(s string) (jsontext.Value, string) {
	if !utf8.ValidString(s) {
		return nil, "This has characters that are not possible here."
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, "This cannot be written as JSON."
	}
	return b, ""
}

// fill puts arguments into the fields. It fails when they do not all fit, because nothing may get lost on the way.
func (f *form) fill(args []byte) error {
	all, ok := open(args)
	if !ok || !jsontext.Value(args).IsValid() {
		return ui.Faults{{Field: argsField, Text: notAnObject}}
	}
	for i := range f.Fields {
		x := &f.Fields[i]
		v, there := all.values[x.Name]
		delete(all.values, x.Name)
		if x.Given = nil; !there {
			continue
		}
		if x.Given, ok = x.entered(v); !ok {
			return ui.Faults{{Field: argsField, Text: "The field for " + strconv.Quote(cut(ui.Visible(x.Name), 60)) + " cannot hold this value, so it is left as JSON."}}
		}
	}
	for _, name := range all.names {
		if _, left := all.values[name]; left {
			return ui.Faults{{Field: argsField, Text: "The form has no field for " + strconv.Quote(cut(ui.Visible(name), 60)) + ", so it is left as JSON."}}
		}
	}
	return nil
}

// entered is what somebody would have to enter to get a value.
func (x *field) entered(v jsontext.Value) (out []string, ok bool) {
	switch x.Kind {
	case line, text:
		var s string
		if v.Kind() != '"' || json.Unmarshal(v, &s) != nil || s == "" && !x.Must || strings.Contains(s, "\r") {
			return nil, false
		}
		return []string{s}, true
	case number:
		return []string{v.String()}, v.Kind() == '0'
	case yesNo:
		return []string{v.String()}, v.Kind() == 't' || v.Kind() == 'f'
	case choice:
		if v.Compact() != nil || !x.offers(string(v)) {
			return nil, false
		}
		return []string{string(v)}, true
	case lines, numbers, choices:
		var list []jsontext.Value
		if v.Kind() != '[' || json.Unmarshal(v, &list) != nil || len(list) == 0 && !x.Must {
			return nil, false
		}
		for _, one := range list {
			var s string
			switch {
			case x.Kind == numbers && one.Kind() == '0':
				s = one.String()
			case x.Kind == choices && one.Compact() == nil && x.offers(string(one)):
				s = string(one)
			case x.Kind == lines && one.Kind() == '"' && json.Unmarshal(one, &s) == nil && strings.TrimSpace(s) != "" && !strings.ContainsAny(s, "\r\n"):
			default:
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return []string{ui.Pretty([]byte(v))}, true
}
