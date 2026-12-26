package openapi

import (
	"fmt"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"example.com/gatehouse/internal/schema"
)

const (
	maxInput  = 32 << 10 // bytes of the schema of the arguments: each model that has the tool pays for it with every request
	maxOutput = 8 << 10
	maxNodes  = 5_000 // schemas in one schema, also while it is made
	maxEnum   = 200   // values
	maxNote   = 400   // bytes of a description inside of a schema
)

// The levels that a schema is tried with, until it is small enough. What lies deeper is only named.
var (
	inputLevels  = []int{10, 6, 4, 3, 2}
	outputLevels = []int{4, 3, 2, 1}
)

// shaper turns schemas of a document into JSON Schema of 2020-12 without references, as clients and models understand it best. OpenAPI 3.0 has a
// dialect of its own, 3.1 has all of JSON Schema, and real documents are often a little wrong.
//
// The result may allow more than the document and never less, because the API checks its input itself, and a call that is refused here for a mistake in
// the document could never be made. So whatever has no clear meaning is left out, and only what is known is copied.
type shaper struct {
	d      *document
	answer bool // the schema is for what the API returns
	bare   bool // the last try: without patterns and formats, which cost the most when a value is checked, and with short texts
	levels int  // below which nothing is spelled out
	nodes  int
	open   map[*object]bool // schemas that are being spelled out, to find those that contain themselves
}

var errLarge = refuse("its schema is too large for a tool")

// shape converts one schema. The result is an *object that nobody else has, or a bool.
func (s *shaper) shape(v any, level int) (any, error) {
	if s.nodes++; s.nodes > maxNodes {
		return nil, errLarge
	}
	if b, ok := v.(bool); ok {
		return b, nil
	}
	outer, ok := v.(*object)
	if !ok {
		return &object{}, nil
	}
	o, at := outer, ""
	if outer.has("$ref") {
		target, ref, err := s.d.follow(outer)
		if err != nil {
			return nil, err
		}
		if o, ok = target.(*object); !ok {
			return &object{}, nil
		}
		at = ref
	}
	if s.open[o] || level > s.levels {
		return s.stub(o, at, s.open[o]), nil
	}
	s.open[o] = true
	defer delete(s.open, o)

	out, err := s.spell(o, level)
	if err != nil {
		return nil, err
	}
	if note := outer.text("description"); at != "" && note != "" { // beside a reference it is about this use
		out.drop("description")
		s.describe(out, note)
	}
	return out, nil
}

// stub stands for a schema that is not spelled out.
func (s *shaper) stub(o *object, at string, again bool) *object {
	out := &object{}
	types, null := s.types(o)
	if len(types) == 0 && (o.has("properties") || o.has("allOf")) {
		types = []string{"object"}
	}
	s.setType(out, types, null)
	name := at[strings.LastIndexByte(at, '/')+1:]
	switch {
	case again && name != "":
		describe(out, "Another "+name+", in the form that is described above.")
	case again:
		describe(out, "In the form that is described above.")
	default:
		s.describe(out, o.text("description"))
	}
	return out
}

func (s *shaper) spell(o *object, level int) (*object, error) {
	out := &object{}
	types, null := s.types(o)
	enum, listed := s.enum(o, types, &null)
	s.setType(out, types, null)
	s.describe(out, o.text("description"))
	if enum != nil {
		out.set("enum", enum)
	}
	describe(out, listed)
	if c := o.get("const"); simple(c) && !s.answer {
		out.set("const", c)
	}
	if !s.bare && slices.Contains([]string{"date", "date-time", "time", "duration", "email", "hostname", "ipv4", "ipv6", "uri", "uuid"}, o.text("format")) {
		out.set("format", o.text("format"))
	}
	if err := s.members(out, o, level); err != nil {
		return nil, err
	}
	if !s.answer {
		s.ranges(out, o)
		if def := o.get("default"); def != nil && def != "" {
			// Not as "default": then Gatehouse would send it, and an API can treat what was sent differently from what was left out.
			if b, err := write(nil, def); err == nil && len(b) <= 60 {
				describe(out, "Default: "+string(b)+".")
			}
		}
		for _, e := range append([]any{o.get("example")}, o.list("examples")...) {
			if _, trivial := e.(bool); !trivial && simple(e) {
				out.set("examples", []any{e})
				break
			}
		}
	}
	return s.combine(out, o, level)
}

// types reads the type in every form that documents use. Unknown ones are left out, which allows everything.
func (s *shaper) types(o *object) (types []string, null bool) {
	add := func(v any) {
		switch t, _ := v.(string); t {
		case "null":
			null = true
		case "string", "number", "integer", "boolean", "object", "array":
			if !slices.Contains(types, t) {
				types = append(types, t)
			}
		}
	}
	add(o.get("type"))
	for _, t := range o.list("type") {
		add(t)
	}
	null = null || o.is("nullable") || o.is("x-nullable")
	if len(types) == 0 && !o.has("type") {
		switch {
		case o.object("properties") != nil || o.has("additionalProperties") && !o.has("items"):
			types = []string{"object"}
		case o.has("items"):
			types = []string{"array"}
		}
	}
	if slices.Contains(types, "number") { // every integer is a number
		types = slices.DeleteFunc(types, func(t string) bool { return t == "integer" })
	}
	return types, null
}

// setType writes the types. In an answer everything can be null: APIs send null for what they do not have, whatever their document says.
func (s *shaper) setType(out *object, types []string, null bool) {
	if len(types) == 0 {
		return
	}
	if len(types) == 1 && !null && !s.answer {
		out.set("type", types[0])
	} else {
		var list []any
		for _, t := range types {
			list = append(list, t)
		}
		if null || s.answer {
			list = append(list, "null")
		}
		out.set("type", list)
	}
	if slices.Contains(types, "array") {
		out.set("items", &object{}) // some models refuse a list without it
	}
}

// enum reads the allowed values. A long list becomes a sentence.
func (s *shaper) enum(o *object, types []string, null *bool) (enum []any, listed string) {
	all := o.list("enum")
	if len(all) == 0 || s.answer { // an API gets new values, and its answers are still good
		return nil, ""
	}
	texts := slices.Equal(types, []string{"string"})
	seen := map[any]bool{}
	for _, v := range all {
		switch x := v.(type) {
		case nil:
			*null = *null || o.has("nullable")
		case string:
			if !plain(x) || len(x) > 200 {
				return nil, ""
			}
		case number, bool:
			if texts { // YAML reads "no" and 1.0 as something else than what was meant
				b, _ := write(nil, x)
				v = string(b)
			} else if n, ok := x.(number); ok && !fits(n) {
				return nil, ""
			}
		default:
			return nil, ""
		}
		if !seen[v] {
			seen[v] = true
			enum = append(enum, v)
		}
	}
	if *null && !seen[nil] {
		enum = append(enum, nil)
	}
	if len(enum) > maxEnum {
		var some []string
		for _, v := range enum[:5] {
			b, _ := write(nil, v)
			some = append(some, string(b))
		}
		return nil, fmt.Sprintf("One of %d values, for example %s.", len(enum), strings.Join(some, ", "))
	}
	return enum, ""
}

// members converts what an object or a list holds.
func (s *shaper) members(out, o *object, level int) error {
	if from := o.object("properties"); from != nil {
		to := &object{}
		for _, name := range from.names {
			hide := "readOnly"
			if s.answer {
				hide = "writeOnly"
			}
			at, _, err := s.d.follow(from.values[name])
			if err != nil {
				return err
			}
			if p, ok := at.(*object); !plain(name) || ok && p.is(hide) {
				continue
			}
			p, err := s.shape(from.values[name], level+1)
			if err != nil {
				return err
			}
			to.set(name, p)
		}
		out.set("properties", to)
	}
	if !s.answer {
		var required []any
		for _, r := range o.list("required") {
			if name, ok := r.(string); ok && plain(name) && !slices.Contains(required, r) && len(required) < maxNodes {
				required = append(required, r)
			}
		}
		if len(required) > 0 {
			out.set("required", required) // the properties can stand in another part of allOf, so prune looks at them at the end
		}
	}
	switch more := o.get("additionalProperties").(type) {
	case bool:
		// Together with keywords that are left out below, "false" would forbid what they allow.
		if !more && !s.answer && !o.has("patternProperties") && !o.has("allOf") && !o.has("anyOf") && !o.has("oneOf") && !o.has("$dynamicRef") {
			out.set("additionalProperties", false)
		}
	case *object:
		if !o.has("patternProperties") {
			p, err := s.shape(more, level+1)
			if err != nil {
				return err
			}
			if x, ok := p.(*object); !ok || len(x.names) > 0 {
				out.set("additionalProperties", p)
			}
		}
	}
	if items := o.get("items"); items != nil && !o.has("prefixItems") {
		p, err := s.shape(items, level+1)
		if err != nil {
			return err
		}
		out.set("items", p)
	}
	return nil
}

// prune takes names out of "required" that no property has: those that only the API sets, and mistakes.
func prune(v any) {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			prune(e)
		}
	case *object:
		props := v.object("properties")
		if required := v.list("required"); props != nil && required != nil {
			required = slices.DeleteFunc(slices.Clone(required), func(r any) bool { name, _ := r.(string); return !props.has(name) })
			if v.set("required", required); len(required) == 0 {
				v.drop("required")
			}
		}
		if props != nil {
			for _, p := range props.values {
				prune(p)
			}
		}
		for _, name := range []string{"items", "additionalProperties", "anyOf"} {
			prune(v.get(name))
		}
	}
}

// ranges copies the limits that have a meaning.
func (s *shaper) ranges(out, o *object) {
	for _, name := range []string{"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"} {
		if n, ok := o.get(name).(number); ok {
			if _, err := strconv.ParseUint(string(n), 10, 31); err == nil {
				out.set(name, n)
			}
		}
	}
	for _, name := range []string{"minimum", "maximum"} {
		exclusive := "exclusive" + strings.ToUpper(name[:1]) + name[1:]
		limit, ok := o.get(name).(number)
		ok = ok && fits(limit)
		switch x := o.get(exclusive).(type) {
		case bool: // 3.0: it is about the limit beside it
			if ok && x {
				name = exclusive
			}
		case number:
			if fits(x) {
				out.set(exclusive, x)
			}
		}
		if ok {
			out.set(name, limit)
		}
	}
	if n, ok := o.get("multipleOf").(number); ok && fits(n) {
		if f, _ := strconv.ParseFloat(string(n), 64); f > 0 {
			out.set("multipleOf", n)
		}
	}
	if o.is("uniqueItems") {
		out.set("uniqueItems", true)
	}
	if p := o.text("pattern"); p != "" && !s.bare {
		if matches(p) {
			out.set("pattern", p)
		} else if len(p) <= 100 && plain(p) {
			describe(out, "Pattern: "+p)
		}
	}
}

// fits reports whether the validator can hold a number exactly enough: see number in internal/schema.
func fits(n number) bool {
	s := string(n)
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return true
	}
	if _, err := strconv.ParseUint(s, 10, 64); err == nil {
		return true
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil && strings.ContainsAny(s, ".eE") && len(s) <= 40
}

// matches reports whether a pattern is one that the validator runs, and is cheap. Documents use the patterns of JavaScript, which can do more.
func matches(p string) bool {
	if len(p) > 256 || !plain(p) {
		return false
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return false
	}
	prog, err := syntax.Compile(re.Simplify())
	return err == nil && len(prog.Inst) <= 500
}

func simple(v any) bool {
	switch v := v.(type) {
	case string:
		return v != "" && len(v) <= 100 && plain(v)
	case number:
		return fits(v)
	case bool:
		return true
	}
	return false
}

func (s *shaper) describe(out *object, text string) {
	if s.bare {
		text = clean(text, 80)
	}
	describe(out, text)
}

// describe adds a sentence to the description.
func describe(out *object, more string) {
	if more = clean(more, maxNote); more == "" {
		return
	}
	if s := out.text("description"); s != "" {
		if more = s + " " + more; len(more) > maxNote+150 {
			return
		}
	}
	out.set("description", more)
}

// combine adds allOf, anyOf and oneOf to what the schema says itself.
func (s *shaper) combine(out, o *object, level int) (*object, error) {
	for _, v := range o.list("allOf") {
		p, err := s.shape(v, level)
		if err != nil {
			return nil, err
		}
		if part, ok := p.(*object); ok {
			merge(out, part)
		}
	}
	// oneOf becomes anyOf. Documents often use it for alternatives that overlap, and then a good value would match two of them and be refused.
	for _, word := range []string{"anyOf", "oneOf"} {
		if len(o.list(word)) == 0 || out.has("anyOf") {
			continue
		}
		var forms []any
		null, all := false, false
		for _, v := range o.list(word) {
			p, err := s.shape(v, level+1)
			if err != nil {
				return nil, err
			}
			form, ok := p.(*object)
			switch {
			case !ok:
				all = all || p == true
			case form.text("type") == "null" || s.onlyNull(v):
				null = true
			case len(form.names) == 0:
				all = true // anything goes, so the other forms say nothing
			default:
				forms = append(forms, form)
			}
		}
		switch {
		case all || len(forms) == 0:
		case len(forms) == 1:
			form, _ := forms[0].(*object)
			if null {
				addNull(form)
			}
			merge(out, form)
		case s.answer: // it would be refused when the API invents another form
		default:
			if null {
				forms = append(forms, &object{names: []string{"type"}, values: map[string]any{"type": "null"}})
			}
			out.set("anyOf", forms)
		}
	}
	return out, nil
}

func (s *shaper) onlyNull(v any) bool {
	target, _, err := s.d.follow(v)
	o, ok := target.(*object)
	if err != nil || !ok {
		return false
	}
	types, null := s.types(o)
	return null && len(types) == 0 && o.has("type")
}

func addNull(o *object) {
	switch t := o.get("type").(type) {
	case string:
		o.set("type", []any{t, "null"})
	case []any:
		if !slices.Contains(t, any("null")) {
			o.set("type", append(slices.Clone(t), "null"))
		}
	}
	if e := o.list("enum"); e != nil && !slices.Contains(e, nil) {
		o.set("enum", append(slices.Clone(e), nil))
	}
}

// merge makes a schema demand what another one demands as well. Where two demands cannot be said as one, the first stays, which allows more than both.
func merge(out, more *object) {
	for _, name := range more.names {
		b := more.values[name]
		if !out.has(name) {
			if name != "additionalProperties" { // "false" is about the properties of one part, and not about those of the other parts
				out.set(name, b)
			}
			continue
		}
		switch name {
		case "properties":
			to, from := out.object(name), more.object(name)
			if to == nil || from == nil {
				continue
			}
			for _, p := range from.names {
				one, isOne := to.get(p).(*object)
				two, isTwo := from.get(p).(*object)
				switch {
				case !to.has(p):
					to.set(p, from.get(p))
				case isOne && isTwo:
					merge(one, two)
				}
			}
		case "required":
			list := out.list(name)
			for _, r := range more.list(name) {
				if !slices.Contains(list, r) {
					list = append(list, r)
				}
			}
			out.set(name, list)
		case "items":
			if one, ok := out.get(name).(*object); ok && len(one.names) == 0 {
				out.set(name, b)
			}
		}
	}
	if out.has("additionalProperties") {
		out.drop("additionalProperties")
	}
}

// fit makes a schema of at most n bytes that internal/schema accepts, with as many levels as possible.
func (d *document) fit(levels []int, n int, answer bool, build func(*shaper) (*object, error)) ([]byte, error) {
	var last error
	for i := range len(levels) + 1 {
		level := levels[min(i, len(levels)-1)]
		o, err := build(&shaper{d: d, answer: answer, bare: i == len(levels), levels: level, open: map[*object]bool{}})
		if err == errLarge { //nolint:errorlint // it is this very error
			last = err
			continue
		}
		if err != nil {
			return nil, err
		}
		prune(o)
		b, err := write(nil, o)
		if err != nil {
			return nil, err
		}
		if len(b) > n {
			last = errLarge
			continue
		}
		if _, err := schema.Compile(b); err != nil {
			last = refuse("%s", err)
			continue
		}
		return b, nil
	}
	return nil, last
}
