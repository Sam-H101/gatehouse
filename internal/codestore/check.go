package codestore

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"mime"
	"regexp"
	"slices"
	"strings"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/schema"
)

// Problem is something that an author has to look at.
type Problem struct {
	// Field is the part of the manifest that it is about, as Spec calls it in JSON. Empty: the code, at Line and Column.
	Field   string `json:"field,omitzero"`
	File    string `json:"file,omitzero"` // the module, as in load(). Empty: the code of the version itself
	Line    int    `json:"line,omitzero"` // from 1
	Column  int    `json:"column,omitzero"`
	Message string `json:"message"`
	// Warning: the version can be submitted all the same, and the reviewer sees it.
	Warning bool `json:"warning,omitzero"`
}

// Blocking reports whether a version with these problems cannot be submitted.
func Blocking(list []Problem) bool {
	return slices.ContainsFunc(list, func(p Problem) bool { return !p.Warning })
}

// problems collects them.
type problems []Problem

func (l *problems) add(field, format string, args ...any) {
	*l = append(*l, Problem{Field: field, Message: fmt.Sprintf(format, args...)})
}

func (l *problems) warn(field, format string, args ...any) {
	*l = append(*l, Problem{Field: field, Message: fmt.Sprintf(format, args...), Warning: true})
}

// Problems finds what can be seen in the version alone. Against has what the catalogue knows, and Runner.Check what is wrong with the program.
func (m *Manifest) Problems(code string) []Problem {
	var l problems
	if strings.TrimSpace(m.Description) == "" {
		l.add("description", "Say what this is and when to use it. For a tool, this is what a model goes by.")
	}
	if strings.TrimSpace(code) == "" && m.Runtime != Declarative {
		l.add("code", "There is no text yet.")
	}
	m.texts(&l, code)
	switch m.Kind {
	case Tool:
		m.tool(&l, code)
	case Prompt:
		m.prompt(&l, code)
	case Document:
		if t, _, err := mime.ParseMediaType(m.MIMEType); err != nil || !strings.HasPrefix(t, "text/") && t != "application/json" && t != "application/yaml" && t != "application/xml" {
			l.add("mime_type", "This has to be the type of a text, such as text/markdown.")
		}
	}
	for _, x := range m.Loads {
		switch _, _, ok := SplitPath(x.Module); {
		case !ok || x.Version < 1:
			l.add("loads", "A module is named by collection, slash and item, with the number of its version.")
		case x.Module == Path(m.Collection, m.Item):
			l.add("loads", "A module cannot load itself.")
		case m.Versions[x.Module] == 0:
			l.add("loads", "There is no published module %s with a version %d that you can read.", x.Module, x.Version)
		}
	}
	return l
}

func (m *Manifest) tool(l *problems, code string) {
	properties := map[string]json.RawMessage{}
	if len(m.Input) == 0 {
		l.add("input_schema", "A tool needs a schema of its arguments. One without arguments has no properties.")
	} else if _, err := schema.CompileInput(m.Input); err != nil {
		l.add("input_schema", "%s", sentence(err))
	} else {
		var top struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		_ = jsonv2.Unmarshal(m.Input, &top) // it was compiled
		properties = top.Properties
		m.arguments(l, properties)
	}
	if len(m.Output) > 0 {
		if _, err := schema.Compile(m.Output); err != nil {
			l.add("output_schema", "%s", sentence(err))
		}
	}
	if m.Destructive && !m.Mutates {
		l.add("mutates", "What destroys something changes something.")
	}
	x := m.Limits
	for _, limit := range []struct {
		field            string
		got, least, most int64
	}{
		{"timeout_ms", int64(x.TimeoutMS), 100, 600_000},
		{"memory_bytes", x.MemoryBytes, 16 << 20, 4 << 30},
		{"max_output", int64(x.MaxOutput), 1024, 2 << 20},
		{"max_calls", int64(x.MaxCalls), 1, 100_000},
	} {
		if limit.got != 0 && (limit.got < limit.least || limit.got > limit.most) {
			l.add("limits."+limit.field, "This has to be between %d and %d, or empty for the limit of the installation.", limit.least, limit.most)
		}
	}
	switch m.Runtime {
	case Starlark:
	case Declarative:
		m.fixed(l, code, properties)
	default:
		l.add("runtime", "There is %s for programs and %s for one call of another tool.", Starlark, Declarative)
	}
}

// property is a name that every app and every provider of models takes for an argument.
var property = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// arguments looks at what a schema may say and some apps do not understand.
func (m *Manifest) arguments(l *problems, properties map[string]json.RawMessage) {
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		if !property.MatchString(name) {
			l.add("input_schema", "The name of an argument has letters, digits, underscores, dots and hyphens only, and at most 64 of them.")
			continue
		}
		var form map[string]json.RawMessage
		_ = jsonv2.Unmarshal(properties[name], &form) // true and false are schemas as well, and have no type
		if !slices.ContainsFunc([]string{"type", "enum", "const", "$ref", "anyOf", "oneOf", "allOf"}, func(word string) bool { return form[word] != nil }) {
			l.warn("input_schema", "The argument %s has no type. Some apps leave out a tool with such an argument.", name)
		}
	}
}

// fixed checks the call of a declarative tool.
func (m *Manifest) fixed(l *problems, code string, properties map[string]json.RawMessage) {
	if code != "" {
		l.add("code", "A tool that only calls another one has no code.")
	}
	if m.Call == nil || m.Call.Tool == "" {
		l.add("call", "Choose the tool that is called.")
		return
	}
	used := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(m.Call.Args)) {
		v := m.Call.Args[name]
		field := "call.args." + name
		switch {
		case (v.From == "") == (len(v.Value) == 0):
			l.add(field, "This argument comes from the input or has a fixed value: one of the two.")
			continue
		case v.From != "" && properties[v.From] == nil:
			l.add(field, "The input schema has no property %s.", v.From)
		}
		used[v.From] = true
		// Which workspace is read is compared with the manifest at every call. A fixed one that is not there would fail each time.
		var slug string
		if jsonv2.Unmarshal(v.Value, &slug) == nil {
			if name == "workspace" && !slices.Contains(m.Capabilities.Workspaces, slug) {
				l.add("capabilities.workspaces", "The call names the workspace %s, so it has to be declared.", slug)
			}
			if name == "repo" && !slices.Contains(m.Capabilities.Repos, slug) {
				l.add("capabilities.repos", "The call names the repository %s, so it has to be declared.", slug)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		if !used[name] {
			l.warn("input_schema", "Nothing uses the argument %s.", name)
		}
	}
}

func (m *Manifest) prompt(l *problems, code string) {
	names := map[string]bool{}
	for _, a := range m.Arguments {
		switch {
		case !argumentName.MatchString(a.Name):
			l.add("arguments", "The name of an argument has small letters, digits and underscores, and begins with a letter.")
		case names[a.Name]:
			l.add("arguments", "Two arguments are called %s.", a.Name)
		}
		names[a.Name] = true
	}
	inText := Placeholders(code)
	for _, name := range inText {
		if !names[name] {
			l.add("arguments", "The text has {{%s}}, and there is no such argument.", name)
		}
	}
	for _, a := range m.Arguments {
		if !slices.Contains(inText, a.Name) {
			l.warn("arguments", "The text does not use the argument %s.", a.Name)
		}
	}
}

// Against compares what a tool or a module declares with the tools of now. find is catalog.Catalog.Get for the tools that the author can see, so nobody
// learns here which others there are. A tool that is gone later makes calls of the published version fail, and nothing else.
func (m *Manifest) Against(find func(name string) *catalog.Tool) []Problem {
	var l problems
	reads, files, repos := true, false, false
	for _, name := range m.Capabilities.Tools {
		t := find(name)
		switch {
		case t == nil:
			l.add("capabilities.tools", "There is no tool %s.", name)
			continue
		case t.Family != catalog.Files && t.Family != catalog.Repo && t.Family != catalog.API || t.Anywhere || t.Hidden:
			l.add("capabilities.tools", "The tool %s cannot be used by stored code.", name)
			continue
		}
		files, repos = files || t.Family == catalog.Files, repos || t.Family == catalog.Repo
		if m.Kind != Tool {
			continue
		}
		// The catalogue would raise the marks by itself. They have to be right here as well, because a reviewer goes by them.
		if t.Mutates && !m.Mutates && reads {
			l.add("mutates", "The tool %s changes something, so this one does.", name)
			reads = false
		}
		if t.Destructive && !m.Destructive {
			l.add("destructive", "The tool %s can destroy something, so this one can.", name)
		}
		if t.OpenWorld && !m.OpenWorld {
			l.add("open_world", "The tool %s reaches systems outside Gatehouse, so this one does.", name)
		}
	}
	for _, x := range [][2]string{{"files_search", "files_read"}, {"repo_search", "repo_read"}} {
		if slices.Contains(m.Capabilities.Tools, x[0]) && !slices.Contains(m.Capabilities.Tools, x[1]) {
			l.warn("capabilities.tools", "%s finds only what the caller may read with %s, and nothing for somebody without that right. Declare %s as well, so that everybody sees that it is needed.", x[0], x[1], x[1])
		}
	}
	if m.Call != nil && m.Runtime == Declarative {
		if t := find(m.Call.Tool); t != nil {
			m.accepted(&l, t)
		}
	}
	if files && len(m.Capabilities.Workspaces) == 0 {
		l.add("capabilities.workspaces", "Tools for files are declared, and no workspace.")
	}
	if repos && len(m.Capabilities.Repos) == 0 {
		l.add("capabilities.repos", "Tools for repositories are declared, and no repository.")
	}
	return l
}

// accepted compares the call of a declarative tool with the schema of the tool behind it, as far as that can be said before anybody calls it. Without this,
// a wrong name or value would fail for each caller, who could do nothing about it.
func (m *Manifest) accepted(l *problems, t *catalog.Tool) {
	type object struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
		Additional json.RawMessage            `json:"additionalProperties"`
		Defs       json.RawMessage            `json:"$defs"`
	}
	var inner, own object
	if jsonv2.Unmarshal(t.InputSchema, &inner) != nil || jsonv2.Unmarshal(m.Input, &own) != nil {
		return // the first was compiled, and the second has a problem of its own
	}
	for _, name := range slices.Sorted(maps.Keys(m.Call.Args)) {
		field, form := "call.args."+name, inner.Properties[name]
		if form == nil {
			if string(inner.Additional) == "false" {
				l.add(field, "The tool %s has no argument %s.", t.Name, name)
			}
			continue
		}
		if value := m.Call.Args[name].Value; len(value) > 0 {
			if err := fits(name, form, inner.Defs, value); err != nil {
				l.add(field, "The tool %s does not accept this value. %s", t.Name, sentence(err))
			}
		}
	}
	for _, name := range inner.Required {
		v, given := m.Call.Args[name]
		form := struct {
			Default json.RawMessage `json:"default"`
		}{}
		_ = jsonv2.Unmarshal(own.Properties[v.From], &form)
		switch {
		case !given:
			l.add("call", "The tool %s needs the argument %s.", t.Name, name)
		case v.From != "" && own.Properties[v.From] != nil && !slices.Contains(own.Required, v.From) && form.Default == nil:
			l.warn("call.args."+name, "The tool %s needs this argument, and the argument %s of this tool can be left out. Such a call fails.", t.Name, v.From)
		}
	}
}

// fits compares one value with the schema of the argument name. A schema that means nothing without the rest of it is left to the call.
func fits(name string, form, defs, value json.RawMessage) error {
	args, err := jsonv2.Marshal(map[string]json.RawMessage{name: value})
	if err != nil {
		return core.Errorf(core.Invalid, "it is not valid JSON")
	}
	whole := map[string]any{"type": "object", "properties": map[string]json.RawMessage{name: form}}
	if len(defs) > 0 {
		whole["$defs"] = defs
	}
	raw, _ := jsonv2.Marshal(whole) // of what was read a moment ago
	if s, _ := schema.Compile(raw); s != nil {
		_, err = s.Decode(args)
	}
	return err
}

// Above says which of these limits have no effect, because an executor has lower ones.
func (l Limits) Above(theirs Limits) []Problem {
	var out problems
	for _, x := range []struct {
		field      string
		own, holds int64
		text       string
	}{
		{"timeout_ms", int64(l.TimeoutMS), int64(theirs.TimeoutMS), "%d milliseconds"},
		{"memory_bytes", l.MemoryBytes, theirs.MemoryBytes, "%d bytes of memory"},
		{"max_output", int64(l.MaxOutput), int64(theirs.MaxOutput), "a result of %d bytes"},
		{"max_calls", int64(l.MaxCalls), int64(theirs.MaxCalls), "%d calls"},
	} {
		if x.holds > 0 && x.own > x.holds {
			out.warn("limits."+x.field, "This installation stops every run at "+x.text+", so the higher limit has no effect. An administrator can raise it.", x.holds)
		}
	}
	return out
}

// Lower are the limits that hold for a program with these on an executor with those.
func (l Limits) Lower(theirs Limits) Limits {
	return Limits{
		TimeoutMS: lower(l.TimeoutMS, theirs.TimeoutMS), MemoryBytes: lower(l.MemoryBytes, theirs.MemoryBytes),
		MaxOutput: lower(l.MaxOutput, theirs.MaxOutput), MaxCalls: lower(l.MaxCalls, theirs.MaxCalls),
	}
}

func lower[T int | int64](own, theirs T) T {
	if own == 0 {
		return theirs
	}
	return min(own, theirs)
}

// sentence is the message of an error that was made for people, as a sentence.
func sentence(err error) string {
	s := core.Public(err).Message
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}
