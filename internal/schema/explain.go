package schema

import (
	"cmp"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"example.com/gatehouse/internal/core"
)

const (
	maxProblems = 3   // told to the caller
	maxVisited  = 100 // looked at; a call can be wrong in a million places
)

type problem struct{ field, text string }

// explain says which argument is wrong and what the schema wants there. It shows what the schema says and the names of
// arguments, but never a value: that can be long or secret, and the caller knows it.
func explain(err error) error {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return core.Errorf(core.Invalid, "the arguments do not match the input schema of this tool")
	}
	var all []problem
	collect(ve, &all)
	// The validator walks maps, so its order is random. The same mistake should get the same answer.
	slices.SortFunc(all, func(a, b problem) int {
		return cmp.Or(cmp.Compare(a.field, b.field), cmp.Compare(a.text, b.text))
	})
	all = slices.Compact(all)
	var texts []string
	for _, p := range all[:min(len(all), maxProblems)] {
		if p.field == "" {
			texts = append(texts, "they "+p.text)
		} else {
			texts = append(texts, fmt.Sprintf("%q %s", p.field, p.text))
		}
	}
	if len(all) > maxProblems {
		texts = append(texts, "and more")
	}
	e := core.Errorf(core.Invalid, "the arguments do not match the input schema of this tool: %s", strings.Join(texts, "; "))
	if len(all) > 0 {
		e.Field = all[0].field
	}
	return e
}

func collect(e *jsonschema.ValidationError, all *[]problem) {
	if len(*all) >= maxVisited {
		return
	}
	switch e.ErrorKind.(type) {
	case *kind.AnyOf, *kind.OneOf:
		// Why each alternative failed is noise, except when one of them got further into the value than the others.
		if best := deepest(e); best != nil {
			collect(best, all)
			return
		}
	default:
		if len(e.Causes) > 0 {
			for _, c := range e.Causes {
				collect(c, all)
			}
			return
		}
	}
	at := where(e.InstanceLocation)
	add := func(field, format string, args ...any) {
		*all = append(*all, problem{field, fmt.Sprintf(format, args...)})
	}
	switch k := e.ErrorKind.(type) {
	case *kind.Required:
		for _, name := range k.Missing[:min(len(k.Missing), maxProblems+1)] {
			add(join(at, name), "is missing")
		}
	case *kind.Dependency:
		for _, name := range k.Missing[:min(len(k.Missing), maxProblems+1)] {
			add(join(at, name), "is missing, it is needed together with %q", cut(k.Prop, 64))
		}
	case *kind.DependentRequired:
		for _, name := range k.Missing[:min(len(k.Missing), maxProblems+1)] {
			add(join(at, name), "is missing, it is needed together with %q", cut(k.Prop, 64))
		}
	case *kind.AdditionalProperties:
		slices.Sort(k.Properties)
		for _, name := range k.Properties[:min(len(k.Properties), maxProblems+1)] {
			add(join(at, name), "is not known")
		}
	default:
		add(at, "%s", demand(k))
	}
}

// deepest returns the alternative whose first problem lies below the place of e, if only one does.
func deepest(e *jsonschema.ValidationError) *jsonschema.ValidationError {
	var deep []*jsonschema.ValidationError
	for _, c := range e.Causes[:min(len(e.Causes), maxVisited)] {
		if depth(c) > len(e.InstanceLocation) {
			deep = append(deep, c)
		}
	}
	if len(deep) == 1 {
		return deep[0]
	}
	return nil
}

func depth(e *jsonschema.ValidationError) int {
	for len(e.Causes) == 1 {
		e = e.Causes[0]
	}
	return len(e.InstanceLocation)
}

func demand(k jsonschema.ErrorKind) string {
	switch k := k.(type) {
	case *kind.Type:
		return fmt.Sprintf("must be %s, not %s", strings.Join(k.Want, " or "), k.Got)
	case *kind.Enum:
		return "must be one of " + values(k.Want)
	case *kind.Const:
		return "must be " + values([]any{k.Want})
	case *kind.Format:
		return fmt.Sprintf("is not a valid %s", cut(k.Want, 64))
	case *kind.Pattern:
		return "does not match the pattern " + cut(k.Want, 200)
	case *kind.MinLength:
		return fmt.Sprintf("must have at least %d characters, it has %d", k.Want, k.Got)
	case *kind.MaxLength:
		return fmt.Sprintf("must have at most %d characters, it has %d", k.Want, k.Got)
	case *kind.MinItems:
		return fmt.Sprintf("must have at least %d items, it has %d", k.Want, k.Got)
	case *kind.MaxItems:
		return fmt.Sprintf("must have at most %d items, it has %d", k.Want, k.Got)
	case *kind.AdditionalItems:
		return fmt.Sprintf("has %d items too many", k.Count)
	case *kind.UniqueItems:
		return fmt.Sprintf("has two equal items, %d and %d", k.Duplicates[0], k.Duplicates[1])
	case *kind.MinProperties:
		return fmt.Sprintf("must have at least %d entries, it has %d", k.Want, k.Got)
	case *kind.MaxProperties:
		return fmt.Sprintf("must have at most %d entries, it has %d", k.Want, k.Got)
	case *kind.Minimum:
		return "must be at least " + rat(k.Want)
	case *kind.Maximum:
		return "must be at most " + rat(k.Want)
	case *kind.ExclusiveMinimum:
		return "must be greater than " + rat(k.Want)
	case *kind.ExclusiveMaximum:
		return "must be less than " + rat(k.Want)
	case *kind.MultipleOf:
		return "must be a multiple of " + rat(k.Want)
	case *kind.AnyOf:
		return "must match one of the allowed forms"
	case *kind.OneOf:
		if len(k.Subschemas) > 0 {
			return "must match only one of the allowed forms, it matches several"
		}
		return "must match one of the allowed forms"
	case *kind.Contains, *kind.MinContains:
		return "lacks a required item"
	case *kind.MaxContains:
		return "has too many items of one kind"
	case *kind.PropertyNames:
		return fmt.Sprintf("has a name that is not allowed: %q", cut(k.Property, 64))
	case *kind.FalseSchema:
		return "is not allowed"
	}
	return "does not match the schema"
}

func where(location []string) string {
	at := ""
	for i, name := range location {
		if i == 10 {
			return at + "..."
		}
		at = join(at, name)
	}
	return at
}

func join(at, name string) string {
	name = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, cut(name, 64))
	if at == "" {
		return name
	}
	return at + "." + name
}

// values lists what the schema allows.
func values(want []any) string {
	var texts []string
	for i, v := range want {
		if i == 10 {
			texts = append(texts, "...")
			break
		}
		b, err := jsonv2.Marshal(v, jsonv2.Deterministic(true), jsontext.AllowInvalidUTF8(true))
		if err != nil {
			return "the allowed values"
		}
		texts = append(texts, cut(string(b), 64))
	}
	return strings.Join(texts, ", ")
}

func rat(r *big.Rat) string {
	if f, ok := r.Float64(); ok || !r.IsInt() {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	return cut(r.Num().String(), 40)
}

// cut shortens s to at most n bytes without breaking a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}
