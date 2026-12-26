package codestore

import (
	"regexp"
	"slices"

	"example.com/gatehouse/internal/core"
)

// placeholder is where an argument of a prompt goes. Every other pair of braces is text, such as a piece of code in an example.
var placeholder = regexp.MustCompile(`\{\{ ?([a-z][a-z0-9_]{0,63}) ?\}\}`)

var argumentName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Placeholders are the names in a text, each once, in the order in which they come first.
func Placeholders(text string) []string {
	var out []string
	for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// Render puts the values into the text of a prompt. A value is never looked at again, so one with braces in it brings in no other argument. An
// argument that is not required and was left out becomes nothing.
func (m *Manifest) Render(text string, values map[string]string) (string, error) {
	for name := range values {
		if !slices.ContainsFunc(m.Arguments, func(a Argument) bool { return a.Name == name }) {
			return "", invalid(name, "the prompt has no argument with this name")
		}
	}
	for _, a := range m.Arguments {
		if _, given := values[a.Name]; a.Required && !given {
			return "", invalid(a.Name, "the argument %s is needed", a.Name)
		}
	}
	size := len(text)
	for _, name := range placeholder.FindAllStringSubmatch(text, -1) {
		size += len(values[name[1]])
	}
	if size > maxRendered {
		return "", core.Errorf(core.TooLarge, "the prompt has more than %d bytes with these arguments", maxRendered)
	}
	return placeholder.ReplaceAllStringFunc(text, func(s string) string { return values[placeholder.FindStringSubmatch(s)[1]] }), nil
}

const maxRendered = 1 << 20
