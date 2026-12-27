package mcpwire

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/schema"
)

const (
	maxSchema  = 512 << 10 // of what a server sends; what is left of it has to be much smaller
	maxValues  = 20_000    // in it, for the same reason; the names of members count too
	maxLevels  = 200
	maxPattern = 512 // bytes
	maxSteps   = 500 // instructions of one pattern

	// Reading patterns is by far the most expensive part, and a few bytes can cost milliseconds. So each has a price: one for a character and one for an instruction.
	// A schema has so much to spend, and patterns beyond that are left out. It is no time, or a slow moment would give the same schema another form.
	maxWork   = 16_000
	setWork   = 1_000 // \p{L} and its like, which stand for hundreds of ranges
	shortNote = 200   // bytes of a description, when the schema has to become smaller
)

// Arguments brings the schema of the arguments of a tool into the form that Gatehouse accepts: a plain object that names all its arguments. The rest is
// changed as little as possible, and only so that the schema allows more than before: the server checks its arguments itself, and a call that is refused
// here for something that Gatehouse cannot check could never be made. The order of the properties stays. The error says why the tool cannot be used, or that ctx
// has ended.
func Arguments(ctx context.Context, raw []byte) (json.RawMessage, error) {
	return shape(ctx, raw, func(root *object) { plainObject(root) }, func(b []byte) error { _, err := schema.CompileInput(b); return err })
}

// Answer does the same for the schema of the structured content. nil: it cannot be used, and a tool can do without.
func Answer(ctx context.Context, raw []byte) json.RawMessage {
	b, err := shape(ctx, raw, func(*object) {}, func(b []byte) error { _, err := schema.Compile(b); return err })
	if err != nil {
		return nil
	}
	return b
}

// limits are how much of a schema is kept.
type limits struct {
	refs     int // how many references may follow each other
	defaults bool
	bare     bool // without what costs the most when a value is checked, and with short texts
}

// tries are from "almost everything" to "only the names and the types". What is lost first is what makes schemas fail most often.
var tries = []limits{{40, true, false}, {40, false, false}, {4, false, true}, {1, false, true}, {0, false, true}}

func shape(ctx context.Context, raw []byte, finish func(*object), check func([]byte) error) (json.RawMessage, error) {
	var first error
	for _, by := range tries {
		if err := ctx.Err(); err != nil { // compiling a large one takes a while, and nobody may wait for it any more
			return nil, err
		}
		v, err := parse(raw)
		if err != nil {
			return nil, err
		}
		root, ok := v.(*object)
		if !ok {
			return nil, errors.New("its schema is no object")
		}
		s := &shaper{root: root, limits: by, work: maxWork, open: map[*object]bool{}, done: map[*object]bool{}}
		s.top()
		if s.schema(root, 0); s.err != nil {
			return nil, s.err
		}
		finish(root)
		b := write(nil, root)
		if err = check(b); err == nil {
			return b, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, errors.New(core.Public(first).Message)
}

// combined are the keywords that a schema of arguments must not have at the top, see schema.CompileInput.
var combined = []string{"oneOf", "anyOf", "allOf", "not", "if", "then", "else", "$ref", "enum", "const", "patternProperties", "dependentSchemas"}

// plainObject gives the top of a schema the form that every app understands. Only arguments that it names can be used, so whatever is beside them goes.
func plainObject(root *object) {
	v, _ := root.get("properties")
	props, _ := v.(*object)
	if props == nil || len(props.members) == 0 {
		if slices.ContainsFunc(combined, root.has) {
			return // the arguments are in there somewhere: the check says that this does not work
		}
		props = &object{}
		root.set("properties", props)
	}
	for _, name := range combined {
		root.drop(name)
	}
	root.drop("unevaluatedProperties")
	root.set("additionalProperties", false)
	if v, there := root.get("required"); there {
		names, _ := v.([]any)
		names = slices.DeleteFunc(slices.Clone(names), func(n any) bool { s, _ := n.(string); return !props.has(s) }) // nobody could send it
		if root.set("required", names); len(names) == 0 {
			root.drop("required")
		}
	}
}

// shaper loosens a schema in place.
type shaper struct {
	root *object
	limits
	work int              // what is left of maxWork
	old  bool             // before draft 2019-09
	open map[*object]bool // schemas that are being looked at, to find those that contain themselves
	done map[*object]bool // the others: whether they allow more than before
	err  error
}

// top takes care of what only the root of a document has.
func (s *shaper) top() {
	if d, _ := s.root.get("$schema"); d != nil {
		text, _ := d.(string)
		s.old = !strings.Contains(text, "/2019-09/") && !strings.Contains(text, "/2020-12/")
	}
	if s.based(s.root, true) { // "#/..." means something else below a schema with an address of its own
		s.refs = 0
	}
	s.root.drop("$schema")
	s.root.drop("$id")
	// Some generators write the whole schema as a reference to one of its own definitions.
	for range 5 {
		ref, there := s.root.get("$ref")
		if !there || s.root.has("properties") {
			break
		}
		text, _ := ref.(string)
		target, _ := s.lookup(text)
		if target == nil || target == s.root {
			break
		}
		s.root.drop("$ref")
		for _, m := range target.members {
			if !s.root.has(m.name) {
				s.root.set(m.name, m.value)
			}
		}
	}
	switch t, _ := s.root.get("type"); t := t.(type) {
	case nil: // the protocol allows nothing else
		s.root.set("type", "object")
	case []any:
		if slices.Contains(t, any("object")) {
			s.root.set("type", "object")
		}
	}
}

// based reports whether a schema below the root has an address of its own.
func (s *shaper) based(o *object, root bool) bool {
	if id, _ := o.get("$id"); id != nil && !root {
		return true
	}
	for _, m := range o.members {
		for _, sub := range within(m.name, m.value) {
			if sub, ok := sub.(*object); ok && s.based(sub, false) {
				return true
			}
		}
	}
	return false
}

// schema loosens one schema and everything below it. It returns what stands in its place, and whether that allows more than before. The latter matters
// where allowing more in one place would forbid something in another, such as below "not".
func (s *shaper) schema(v any, refs int) (_ any, looser bool) {
	o, ok := v.(*object)
	if !ok {
		if _, is := v.(bool); is {
			return v, false
		}
		return &object{}, true
	}
	if l, known := s.done[o]; known {
		return o, l
	}
	s.open[o] = true
	looser = s.keywords(o, refs)
	delete(s.open, o)
	s.done[o] = looser
	return o, looser
}

func (s *shaper) keywords(o *object, refs int) (looser bool) {
	s.modern(o)
	looser = s.reference(o, refs) || s.old && o.has("format") // what was a check is a note now
	gone := map[string]bool{}
	for _, m := range slices.Clone(o.members) {
		keep, costs := s.keyword(o, m)
		if !keep {
			gone[m.name], looser = true, looser || costs
		}
	}
	o.dropIf(func(m member) bool { return gone[m.name] })
	below := map[string]bool{}
	for _, defs := range []bool{false, true} { // the definitions at the end, so that references are followed from where they are used
		for i := range o.members {
			m := &o.members[i]
			if holds := holders[m.name]; holds == none || (holds == definitions) != defs {
				continue
			}
			if s.below(m, refs) && !defs {
				below[m.name], looser = true, true
			}
		}
	}
	if below["not"] {
		o.drop("not")
	}
	if below["if"] {
		o.drop("if", "then", "else")
	}
	if below["contains"] {
		o.drop("maxContains")
	}
	if below["oneOf"] { // more than one form can fit now
		forms, _ := o.get("oneOf")
		if o.has("anyOf") {
			o.drop("oneOf")
		} else {
			o.rename("oneOf", "anyOf", forms)
		}
	}
	if looser { // these two are about whatever the other keywords have not seen
		o.drop("unevaluatedProperties", "unevaluatedItems")
	}
	return looser
}

// below goes on with the schemas in the value of a keyword.
func (s *shaper) below(m *member, refs int) (looser bool) {
	one := func(v *any) {
		var l bool
		*v, l = s.schema(*v, refs)
		looser = looser || l
	}
	switch holders[m.name] {
	case single:
		one(&m.value)
	case list:
		all, _ := m.value.([]any)
		for i := range all {
			one(&all[i])
		}
	case named, definitions:
		all, _ := m.value.(*object)
		for i := range all.members {
			one(&all.members[i].value)
		}
	}
	return looser
}

// modern writes what older drafts say in another way as 2020-12 does.
func (s *shaper) modern(o *object) {
	if s.old && o.has("$ref") { // there, everything beside a reference means nothing
		o.dropIf(func(m member) bool {
			return !slices.Contains([]string{"$ref", "$defs", "definitions", "title", "description", "default", "examples", mirrorWord}, m.name)
		})
	}
	if tuple, _ := o.get("items"); tuple != nil {
		if tuple, ok := tuple.([]any); ok {
			o.rename("items", "prefixItems", tuple)
			if more, there := o.get("additionalItems"); there {
				o.rename("additionalItems", "items", more)
			}
		}
	}
	for limit, exclusive := range map[string]string{"minimum": "exclusiveMinimum", "maximum": "exclusiveMaximum"} {
		if v, _ := o.get(exclusive); v == true {
			n, _ := o.get(limit)
			o.drop(exclusive)
			if n != nil {
				o.rename(limit, exclusive, n)
			}
		} else if v == false {
			o.drop(exclusive)
		}
	}
}

var errElsewhere = errors.New("its schema refers to another document, and Gatehouse fetches none")

// reference looks where "$ref" leads. A schema that contains itself is spelled out once, and then anything is allowed: checking a value against such a
// schema can take a time that nobody knows before.
func (s *shaper) reference(o *object, refs int) (looser bool) {
	for _, name := range []string{"$dynamicRef", "$recursiveRef"} {
		looser = looser || o.has(name)
		o.drop(name)
	}
	v, there := o.get("$ref")
	if !there {
		return looser
	}
	ref, _ := v.(string)
	if !strings.HasPrefix(ref, "#") && ref != "" {
		s.err = errElsewhere // the specification wants a clear refusal and no guess
	}
	target, plain := s.lookup(ref)
	if target == nil || s.open[target] || refs >= s.refs {
		o.drop("$ref")
		return true
	}
	o.set("$ref", plain)
	_, l := s.schema(target, refs+1)
	return looser || l
}

// lookup follows a reference inside of the document, and returns it without percent escapes, which internal/schema does not read.
func (s *shaper) lookup(ref string) (*object, string) {
	if strings.Contains(ref, "%") {
		ref = unescape(ref)
	}
	path, ok := strings.CutPrefix(ref, "#")
	if !ok || path != "" && path[0] != '/' || strings.Contains(path, "%") {
		return nil, ""
	}
	var at any = s.root
	for _, part := range strings.Split(path, "/")[1:] {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		switch v := at.(type) {
		case *object:
			at, _ = v.get(part)
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(v) {
				return nil, ""
			}
			at = v[i]
		default:
			return nil, ""
		}
	}
	o, _ := at.(*object)
	return o, ref
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Where schemas can be in a schema. Everything else is data.
const (
	none = iota
	single
	list
	named
	definitions
)

var holders = map[string]int{
	"additionalProperties": single, "contains": single, "contentSchema": single, "else": single, "if": single, "items": single, "not": single,
	"propertyNames": single, "then": single, "unevaluatedItems": single, "unevaluatedProperties": single,
	"allOf": list, "anyOf": list, "oneOf": list, "prefixItems": list,
	"dependentSchemas": named, "patternProperties": named, "properties": named,
	"$defs": definitions, "definitions": definitions,
}

// within returns the schemas in the value of a keyword, also in the forms of older drafts, and whatever else stands in their place.
func within(name string, v any) []any {
	holds := holders[name]
	switch v := v.(type) {
	case []any:
		if holds == list || name == "items" {
			return v
		}
	case *object:
		switch {
		case holds == single || name == "additionalItems":
			return []any{v}
		case holds == named || holds == definitions || name == "dependencies":
			out := make([]any, len(v.members))
			for i, m := range v.members {
				out[i] = m.value
			}
			return out
		}
	}
	return nil
}

var kinds = []string{"string", "number", "integer", "boolean", "object", "array", "null"}

// keyword decides whether one stays. costs: the schema allows more without it.
func (s *shaper) keyword(o *object, m member) (keep, costs bool) {
	str, isText := m.value.(string)
	switch holders[m.name] {
	case none:
		if !numbersFit(m.value) {
			return false, true
		}
	case single:
		return true, true // whatever is no schema becomes one that allows everything
	case list:
		all, ok := m.value.([]any)
		return ok && len(all) > 0, true
	case definitions:
		_, ok := m.value.(*object)
		return ok && s.refs > 0, false
	case named:
		all, ok := m.value.(*object)
		if ok && m.name == "patternProperties" && slices.ContainsFunc(all.members, func(p member) bool { return s.bare || !s.matches(p.name) }) {
			o.drop("additionalProperties") // it would now be about the names that the patterns have allowed
			return false, true
		}
		return ok, true
	}
	switch m.name {
	case "id", "$id", "$anchor", "$dynamicAnchor", "$recursiveAnchor", "$vocabulary", "$comment":
		return false, false
	case "dependencies", "additionalItems":
		return false, true
	case "title", "description":
		if isText {
			str = visible(str)
			if s.bare {
				str = cut(str, shortNote)
			}
			o.set(m.name, str)
		}
		return isText && (!s.bare || m.name != "title"), false
	case "contentEncoding", "contentMediaType":
		return isText, false
	case "format":
		return isText && !s.bare, false
	case "examples":
		_, ok := m.value.([]any)
		return ok && !s.bare, false
	case "deprecated", "readOnly", "writeOnly":
		_, ok := m.value.(bool)
		return ok, false
	case "default":
		return s.defaults && (m.value != nil || nullable(o)), false
	case "type":
		types, ok := m.value.([]any)
		if !ok {
			return slices.Contains(kinds, str), true
		}
		var known []any
		for _, t := range types {
			if t, _ := t.(string); slices.Contains(kinds, t) && !slices.Contains(known, any(t)) {
				known = append(known, t)
			}
		}
		o.set("type", known)
		return len(known) > 0 && len(known) == len(types), true
	case "enum":
		all, ok := m.value.([]any)
		return ok && len(all) > 0 && (!s.bare || len(all) <= 200), true
	case "required":
		names, ok := unique(m.value)
		o.set("required", names)
		return ok, true
	case "dependentRequired":
		all, ok := m.value.(*object)
		if !ok {
			return false, true
		}
		for i := range all.members {
			names, ok := unique(all.members[i].value)
			if !ok {
				return false, true
			}
			all.members[i].value = names
		}
		return true, true
	case "uniqueItems":
		_, ok := m.value.(bool)
		return ok, true
	case "pattern":
		return isText && !s.bare && s.matches(str), true
	case "minLength", "maxLength":
		return whole(m.value) && !s.bare, true
	case "minItems", "maxItems", "minProperties", "maxProperties", "minContains", "maxContains":
		return whole(m.value), true
	case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
		_, ok := m.value.(number)
		return ok, true
	case "multipleOf":
		n, _ := m.value.(number)
		f, err := strconv.ParseFloat(string(n), 64)
		return err == nil && f > 0, true
	}
	return true, false
}

// nullable reports whether a schema may allow null. A default of null is often written where "none" is meant, and then no call would be good.
func nullable(o *object) bool {
	switch t, _ := o.get("type"); t := t.(type) {
	case string:
		return t == "null"
	case []any:
		return slices.Contains(t, any("null"))
	}
	return true
}

// unique reads a list of names, each once. Anything else in it makes it unusable.
func unique(v any) (names []any, ok bool) {
	all, ok := v.([]any)
	names = []any{}
	seen := map[string]bool{}
	for _, n := range all {
		s, isText := n.(string)
		if !isText {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			names = append(names, s)
		}
	}
	return names, ok
}

// matches reports whether a pattern is one that Gatehouse runs, and is cheap. Servers send the patterns of JavaScript or Python, which can do more.
func (s *shaper) matches(p string) bool {
	if len(p) > maxPattern || slow(p) || !s.spend(len(p)+setWork*(strings.Count(p, `\p`)+strings.Count(p, `\P`))) {
		return false
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return false
	}
	if n := steps(re); n > 10*maxSteps || !s.spend(n) { // the real number is known only after it has been written out, which can take megabytes
		return false
	}
	prog, err := syntax.Compile(re.Simplify())
	return err == nil && len(prog.Inst) <= maxSteps
}

func (s *shaper) spend(work int) bool {
	if work > s.work {
		return false
	}
	s.work -= work
	return true
}

var anyCase = regexp.MustCompile(`\(\?[a-zA-Z-]*i`)

// slow reports a pattern in which upper and lower case are the same, with a range that can go beyond ASCII. Reading it looks up each character of the range,
// and there can be a hundred thousand.
func slow(p string) bool {
	return anyCase.MatchString(p) && strings.Contains(p, "-") &&
		(strings.Contains(p, `\x{`) || strings.ContainsFunc(p, func(r rune) bool { return r >= utf8.RuneSelf }))
}

// steps guesses how long an expression is when its repetitions are written out.
func steps(re *syntax.Regexp) int {
	n := 1 + len(re.Rune)
	for _, sub := range re.Sub {
		n = min(n+steps(sub), 1<<20)
	}
	if re.Op == syntax.OpRepeat {
		n *= max(re.Min, re.Max, 1)
	}
	return min(n, 1<<20)
}

func whole(v any) bool {
	n, _ := v.(number)
	_, err := strconv.ParseUint(string(n), 10, 53)
	return err == nil
}

// numbersFit reports whether internal/schema can hold all numbers in a value. One that it cannot hold would cost the whole schema.
func numbersFit(v any) bool {
	switch v := v.(type) {
	case number:
		s := string(v)
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true
		}
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return true
		}
		_, err := strconv.ParseFloat(s, 64)
		return err == nil && strings.ContainsAny(s, ".eE") && len(s) <= 40
	case []any:
		return !slices.ContainsFunc(v, func(x any) bool { return !numbersFit(x) })
	case *object:
		return !slices.ContainsFunc(v.members, func(m member) bool { return !numbersFit(m.value) })
	}
	return true
}

// ---- JSON with the order of its names ----

type number string

type member struct {
	name  string
	value any
}

// object keeps its names in order. The other values are []any, string, number, bool and nil.
type object struct {
	members []member
	places  map[string]int // where each name is, of an object with many. nil: nobody has asked since names went away
}

// manyMembers: an object with more is not searched from its beginning. A server can send one with thousands and refer to all of them.
const manyMembers = 32

func (o *object) at(name string) int {
	if len(o.members) <= manyMembers {
		return slices.IndexFunc(o.members, func(m member) bool { return m.name == name })
	}
	if o.places == nil {
		o.places = make(map[string]int, len(o.members))
		for i, m := range o.members {
			o.places[m.name] = i
		}
	}
	if i, ok := o.places[name]; ok {
		return i
	}
	return -1
}

func (o *object) has(name string) bool { return o.at(name) >= 0 }

func (o *object) get(name string) (any, bool) {
	if i := o.at(name); i >= 0 {
		return o.members[i].value, true
	}
	return nil, false
}

func (o *object) set(name string, v any) {
	if i := o.at(name); i >= 0 {
		o.members[i].value = v
		return
	}
	if o.places != nil {
		o.places[name] = len(o.members)
	}
	o.members = append(o.members, member{name, v})
}

func (o *object) drop(names ...string) {
	o.dropIf(func(m member) bool { return slices.Contains(names, m.name) })
}

func (o *object) dropIf(f func(member) bool) {
	before := len(o.members)
	if o.members = slices.DeleteFunc(o.members, f); len(o.members) != before {
		o.places = nil
	}
}

// rename puts a member with another name in the place of one.
func (o *object) rename(from, to string, v any) {
	if from != to {
		o.drop(to)
	}
	if i := o.at(from); i >= 0 {
		o.members[i], o.places = member{to, v}, nil
	}
}

var errUnreadable = errors.New("its schema is not valid JSON, or a name appears twice in it")

func parse(b []byte) (any, error) {
	if len(b) > maxSchema {
		return nil, fmt.Errorf("its schema is larger than %d bytes", maxSchema)
	}
	d := &reader{Decoder: jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowInvalidUTF8(true)), left: maxValues}
	v, err := d.value()
	if err != nil {
		return nil, err
	}
	if _, err := d.ReadToken(); err == nil {
		return nil, errUnreadable
	}
	return v, nil
}

// reader stops at a schema with more in it than could be left at the end.
type reader struct {
	*jsontext.Decoder
	left int
}

func (d *reader) value() (any, error) {
	t, err := d.ReadToken()
	if err != nil {
		return nil, errUnreadable
	}
	if d.left--; d.left < 0 {
		return nil, fmt.Errorf("its schema has more than %d parts", maxValues)
	}
	if d.StackDepth() > maxLevels {
		return nil, fmt.Errorf("its schema has more than %d levels", maxLevels)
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
		out := []any{}
		for d.PeekKind() != ']' {
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		_, err = d.ReadToken()
		return out, err
	}
	out := &object{}
	for d.PeekKind() != '}' {
		name, err := d.ReadToken()
		if err != nil {
			return nil, errUnreadable
		}
		n := name.String()
		d.left--
		v, err := d.value()
		if err != nil {
			return nil, err
		}
		out.members = append(out.members, member{n, v})
	}
	_, err = d.ReadToken()
	return out, err
}

func write(b []byte, v any) []byte {
	switch v := v.(type) {
	case bool:
		return strconv.AppendBool(b, v)
	case string:
		return quote(b, v)
	case number:
		return append(b, v...)
	case []any:
		b = append(b, '[')
		for i, x := range v {
			if i > 0 {
				b = append(b, ',')
			}
			b = write(b, x)
		}
		return append(b, ']')
	case *object:
		b = append(b, '{')
		for i, m := range v.members {
			if i > 0 {
				b = append(b, ',')
			}
			b = append(quote(b, m.name), ':')
			b = write(b, m.value)
		}
		return append(b, '}')
	}
	return append(b, "null"...)
}

// quote writes a string. Characters that a person does not see are written as numbers: somebody reads the schema before a model does, and has to see what
// the model will see.
func quote(b []byte, s string) []byte {
	q, _ := jsontext.AppendQuote(nil, strings.ToValidUTF8(s, "\ufffd"))
	for _, r := range string(q) {
		switch {
		case !Hidden(r):
			b = utf8.AppendRune(b, r)
		case r > 0xffff:
			r -= 0x10000
			b = fmt.Appendf(b, `\u%04x\u%04x`, 0xd800+r>>10, 0xdc00+r&0x3ff)
		default:
			b = fmt.Appendf(b, `\u%04x`, r)
		}
	}
	return b
}

// Hidden reports characters that a person does not see on a page. Somebody could hide instructions for a model in them.
func Hidden(r rune) bool {
	return r == '\u2800' || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// visible takes hidden characters out of a text for people and models. The two joiners are needed to write some languages.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && r != '\u200c' && r != '\u200d' && Hidden(r) {
			return -1
		}
		return r
	}, s)
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}
