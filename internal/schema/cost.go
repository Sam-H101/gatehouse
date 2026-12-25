package schema

import (
	"errors"
	"fmt"
	"net/url"
	"regexp/syntax"
	"strconv"
	"strings"
	"time"
)

const (
	maxSchemaBytes = 64 << 10
	maxNodes       = 5_000 // subschemas, with every reference expanded; names in "required" and values in "enum" count too
	maxText        = 5_000 // regular expression instructions and other checks of a whole text, expanded in the same way
	maxPattern     = 512   // bytes of one pattern

	maxCallSteps = 500_000    // subschemas x JSON tokens in one call: about 0.3 s and 100 MB at worst
	maxCallText  = 50_000_000 // text work x bytes in one call
	formatWork   = 10         // a format check compared with one step of a pattern

	maxUniqueContainers = 1_000 // objects and arrays in one array, when the schema has "uniqueItems"

	heavySteps = 50_000 // a call above this waits for one of the places in heavy
	heavyWait  = 2 * time.Second
)

// heavy limits how many expensive validations run at once in the process. A value that is wrong in every place makes the
// validator collect an error for each of them, which is where the memory goes.
var heavy = make(chan struct{}, 4)

// load is what one value can cost: how many subschemas look at it, and how much work each byte of a text is.
type load struct{ nodes, text int }

// Where a subschema can sit. Everything else is data ("properties": {"enum": ...} is a schema, "enum": ... is not).
var (
	single = set("additionalItems", "additionalProperties", "contains", "contentSchema", "else", "if", "items", "not",
		"propertyNames", "then", "unevaluatedItems", "unevaluatedProperties")
	lists   = set("allOf", "anyOf", "items", "oneOf", "prefixItems")
	maps    = set("$defs", "definitions", "dependencies", "dependentSchemas", "patternProperties", "properties")
	refused = set("$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveAnchor", "$recursiveRef", "$vocabulary", "id")
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// walker refuses schemas whose validation can take exponential time. Recursion is refused: with two references per
// level it is 2^depth of the data. A nested $id is refused, because it changes what "#/..." points to.
type walker struct {
	root     map[string]any
	memo     map[string]load
	open     map[string]bool
	oldDraft bool
	found    *found
	inRef    bool
}

// found is what the walk noticed besides the cost.
type found struct {
	defaults map[string]any // by JSON pointer
	unique   bool
}

// oldDraft reports whether "format" is an assertion, as it is before draft 2019-09.
func oldDraft(root map[string]any) bool {
	s, ok := root["$schema"].(string)
	return ok && !strings.Contains(s, "/2019-09/") && !strings.Contains(s, "/2020-12/")
}

func (w *walker) schema(v any, ptr string, depth int) (load, error) {
	sum := load{nodes: 1}
	m, ok := v.(map[string]any)
	if _, isBool := v.(bool); isBool {
		return sum, nil
	}
	if !ok {
		return sum, fmt.Errorf("%s: a schema must be an object or a boolean", ptr)
	}
	if depth > 4*maxDepth {
		return sum, errors.New("it is too deep")
	}
	add := func(l load, err error) error {
		sum.nodes += l.nodes
		sum.text += l.text
		if err == nil && (sum.nodes > maxNodes || sum.text > maxText) {
			err = errors.New("it is too complex")
		}
		return err
	}
	for k, e := range m {
		at := ptr + "/" + escape(k)
		if refused[k] || (k == "$id" && ptr != "") {
			return sum, fmt.Errorf("%s: %s is not supported", at, k)
		}
		list, isList := e.([]any)
		sub, isMap := e.(map[string]any)
		var err error
		switch {
		case k == "$ref":
			err = add(w.ref(e, depth))
		case k == "enum" || k == "required":
			err = add(load{nodes: len(list)}, nil)
		case k == "dependentRequired":
			for _, names := range sub {
				names, _ := names.([]any)
				err = errors.Join(err, add(load{nodes: 1 + len(names)}, nil))
			}
		case k == "default":
			if !w.inRef { // the target of a reference is part of the document, so its defaults are found there
				w.found.defaults[ptr] = e
			}
		case k == "uniqueItems":
			w.found.unique = true
		case k == "minLength" || k == "maxLength":
			err = add(load{text: 1}, nil)
		case k == "format":
			if e == "regex" && w.oldDraft { // the validator would compile an expression that the caller wrote
				return sum, fmt.Errorf("%s: format regex is not supported in this draft", at)
			}
			err = add(load{text: formatWork}, nil)
		case k == "pattern":
			if err = add(pattern(e)); err != nil {
				err = fmt.Errorf("%s: %w", at, err)
			}
		case lists[k] && isList:
			for i, s := range list {
				if err = add(w.schema(s, at+"/"+strconv.Itoa(i), depth+1)); err != nil {
					break
				}
			}
		case single[k]:
			err = add(w.schema(e, at, depth+1))
		case maps[k] && isMap:
			for name, s := range sub {
				if k == "patternProperties" {
					if err = add(pattern(name)); err != nil {
						err = fmt.Errorf("%s: %w", at, err)
						break
					}
				}
				if names, isNames := s.([]any); isNames && k == "dependencies" {
					err = add(load{nodes: 1 + len(names)}, nil)
				} else {
					err = add(w.schema(s, at+"/"+escape(name), depth+1))
				}
				if err != nil {
					break
				}
			}
		}
		if err != nil {
			return sum, err
		}
	}
	return sum, nil
}

func (w *walker) ref(v any, depth int) (load, error) {
	ref, _ := v.(string)
	if l, ok := w.memo[ref]; ok {
		return l, nil
	}
	if w.open[ref] {
		return load{}, fmt.Errorf("recursive $ref %q is not supported", ref)
	}
	target, err := lookup(w.root, ref)
	if err != nil {
		return load{}, err
	}
	w.open[ref] = true
	inside := *w
	inside.inRef = true
	l, err := inside.schema(target, strings.TrimPrefix(ref, "#"), depth+1)
	w.open[ref] = false
	if err != nil {
		return load{}, err
	}
	w.memo[ref] = l
	return l, nil
}

func escape(s string) string {
	return url.PathEscape(strings.NewReplacer("~", "~0", "/", "~1").Replace(s))
}

// pattern counts the instructions of the compiled expression: matching takes instructions x bytes, and
// "(?:a?){1000}" is 12 bytes that compile to thousands of instructions.
func pattern(v any) (load, error) {
	s, _ := v.(string)
	if len(s) > maxPattern {
		return load{}, fmt.Errorf("the pattern is longer than %d bytes", maxPattern)
	}
	re, err := syntax.Parse(s, syntax.Perl)
	if err != nil {
		return load{}, err
	}
	p, err := syntax.Compile(re.Simplify())
	if err != nil {
		return load{}, err
	}
	return load{text: len(p.Inst)}, nil
}

// lookup follows a JSON pointer inside the document. Anchors, percent escapes and other documents are refused.
func lookup(root any, ref string) (any, error) {
	ptr, ok := strings.CutPrefix(ref, "#")
	if !ok || (ptr != "" && ptr[0] != '/') || strings.Contains(ref, "%") {
		return nil, fmt.Errorf("$ref %q: only references of the form #/... are supported", ref)
	}
	v := root
	for _, p := range strings.Split(ptr, "/")[1:] {
		p = strings.NewReplacer("~1", "/", "~0", "~").Replace(p)
		switch x := v.(type) {
		case map[string]any:
			v, ok = x[p]
		case []any:
			i, err := strconv.Atoi(p)
			if ok = err == nil && i >= 0 && i < len(x); ok {
				v = x[i]
			}
		default:
			ok = false
		}
		if !ok {
			return nil, fmt.Errorf("$ref %q points to nothing", ref)
		}
	}
	return v, nil
}
