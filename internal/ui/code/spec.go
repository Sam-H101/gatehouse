package code

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/ui"
)

// This file turns what is in the editor into a codestore.Spec and back. Both ways together change nothing: whoever opens a draft and saves it has the
// same draft afterwards. What a form cannot show, it says so and shows JSON.

// ---- Schemas ----

// types are the ones that the simple form offers, by the word that the form sends.
var types = []struct{ Value, Text, Schema string }{
	{"text", "Text", `"type":"string"`},
	{"integer", "Whole number", `"type":"integer"`},
	{"number", "Number", `"type":"number"`},
	{"boolean", "Yes or no", `"type":"boolean"`},
	{"texts", "List of texts", `"type":"array","items":{"type":"string"}`},
}

func typeOptions() []ui.Option {
	var out []ui.Option
	for _, t := range types {
		out = append(out, ui.Option{Value: t.Value, Text: t.Text})
	}
	return out
}

// rows are the arguments of a tool, or the fields of its result, as the simple form has them: one slice for each column.
type rows struct{ Names, Types, About, Needed []string }

func at(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

// lines are the rows for the form.
func (x *rows) lines() [][]string {
	var out [][]string
	for i := range x.Names {
		if x.Names[i] == "" && at(x.About, i) == "" {
			continue
		}
		out = append(out, []string{x.Names[i], at(x.Types, i), at(x.About, i), at(x.Needed, i)})
	}
	return out
}

// schema writes the rows as a JSON Schema. field is for the message when that is not possible.
func (x *rows) schema(field string) (json.RawMessage, error) {
	var properties []string
	var needed []string
	seen := map[string]bool{}
	for _, row := range x.lines() {
		name, about := row[0], row[2]
		if name == "" {
			return nil, ui.Faults{{Field: field, Text: "A line has a description and no name."}}
		}
		if seen[name] {
			return nil, ui.Faults{{Field: field, Text: "Two lines have the name “" + ui.Visible(name) + "”."}}
		}
		seen[name] = true
		t := types[0]
		if i := slices.IndexFunc(types, func(t struct{ Value, Text, Schema string }) bool { return t.Value == row[1] }); i >= 0 {
			t = types[i]
		} else if row[1] != "" {
			return nil, ui.Faults{{Field: field, Text: "This type is not possible here."}}
		}
		p := quote(name) + ":{" + t.Schema
		if about != "" {
			p += `,"description":` + quote(about)
		}
		properties = append(properties, p+"}")
		if row[3] == "yes" {
			needed = append(needed, quote(name))
		}
	}
	out := `{"type":"object","properties":{` + strings.Join(properties, ",") + "}"
	if len(needed) > 0 {
		out += `,"required":[` + strings.Join(needed, ",") + "]"
	}
	return json.RawMessage(out + `,"additionalProperties":false}`), nil
}

func quote(s string) string {
	b, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		return `""` // Decode lets only valid UTF-8 through
	}
	return string(b)
}

// rowsOf reads a schema that the simple form can show without losing anything. ok is false for every other one.
func rowsOf(schema json.RawMessage) (x rows, ok bool) {
	var top struct {
		Properties jsontext.Value `json:"properties"`
		Required   []string       `json:"required"`
	}
	if json.Unmarshal(schema, &top) != nil {
		return x, false
	}
	d := jsontext.NewDecoder(bytes.NewReader(top.Properties))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return x, false
	}
	for d.PeekKind() == '"' {
		name, err := d.ReadToken()
		if err != nil {
			return x, false
		}
		key := name.String()
		value, err := d.ReadValue()
		if err != nil {
			return x, false
		}
		var about struct {
			Description string `json:"description"`
		}
		_ = json.Unmarshal(value, &about) // compared below
		kind := ""
		for _, t := range types {
			whole := "{" + t.Schema
			if about.Description != "" {
				whole += `,"description":` + quote(about.Description)
			}
			if equal(value, json.RawMessage(whole+"}")) {
				kind = t.Value
			}
		}
		if kind == "" || key == "" || key != strings.TrimSpace(key) || about.Description != strings.TrimSpace(about.Description) || strings.ContainsAny(key+about.Description, "\r\n") {
			return x, false
		}
		needed := "no"
		if slices.Contains(top.Required, key) {
			needed = "yes"
		}
		x.Names, x.Types, x.About, x.Needed = append(x.Names, key), append(x.Types, kind), append(x.About, about.Description), append(x.Needed, needed)
	}
	again, err := x.schema("")
	return x, err == nil && equal(schema, again)
}

// equal compares two JSON values, whatever the order of the names in them.
func equal(a, b json.RawMessage) bool {
	x, y := jsontext.Value(a).Clone(), jsontext.Value(b).Clone()
	return x.Canonicalize() == nil && y.Canonicalize() == nil && bytes.Equal(x, y)
}

// ---- The call of a declarative tool ----

// An argument is written as {name} when it comes from the input. Everything else is fixed: JSON when it is some, and else a text as it stands.
var fromInput = regexp.MustCompile(`^\{([^{}"]{1,200})\}$`)

func readValue(s string) codestore.Value {
	if m := fromInput.FindStringSubmatch(s); m != nil {
		return codestore.Value{From: m[1]}
	}
	if jsontext.Value(s).IsValid() {
		return codestore.Value{Value: json.RawMessage(s)}
	}
	return codestore.Value{Value: json.RawMessage(quote(s))}
}

func writeValue(v codestore.Value) string {
	if v.From != "" {
		return "{" + v.From + "}"
	}
	var text string
	if json.Unmarshal(v.Value, &text) == nil && string(v.Value) != "null" {
		if !strings.ContainsAny(text, "\r\n\t") && text == strings.TrimSpace(text) && text != "" && text == ui.Visible(text) && equal(readValue(text).Value, v.Value) {
			return text
		}
	}
	flat := jsontext.Value(v.Value).Clone()
	if flat.Compact() != nil {
		return string(v.Value)
	}
	return string(flat)
}

// ---- Numbers with a unit ----

type unit struct {
	name string
	size int64
}

var (
	spans = []unit{{"min", int64(time.Minute / time.Millisecond)}, {"s", 1000}, {"ms", 1}}
	sizes = []unit{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"bytes", 1}}
)

// amount writes a number with the largest unit that fits exactly. Zero is empty: the limit of the installation.
func amount(n int64, units []unit) string {
	if n == 0 {
		return ""
	}
	for _, u := range units {
		if n%u.size == 0 {
			return strconv.FormatInt(n/u.size, 10) + " " + u.name
		}
	}
	return strconv.FormatInt(n, 10)
}

var written = regexp.MustCompile(`^([0-9]{1,15})(?:[.,]([0-9]{1,6}))? ?([A-Za-z]*)$`)

// readAmount reads what somebody has entered. without is the unit of a number that has none.
func readAmount(s string, units []unit, without string) (int64, bool) {
	if s == "" {
		return 0, true
	}
	m := written.FindStringSubmatch(strings.ReplaceAll(s, "\u202f", ""))
	if m == nil {
		return 0, false
	}
	name := strings.ToLower(cmp.Or(m[3], without))
	for _, u := range units {
		if name != strings.ToLower(u.name) && name != strings.ToLower(strings.TrimSuffix(u.name, "iB")) && name != strings.ToLower(strings.Replace(u.name, "iB", "B", 1)) {
			continue
		}
		whole, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || whole > math.MaxInt64/2/u.size {
			return 0, false
		}
		n := whole * u.size
		if m[2] != "" {
			part, err := strconv.ParseFloat("0."+m[2], 64)
			if err != nil {
				return 0, false
			}
			n += int64(math.Round(part * float64(u.size)))
		}
		return n, n > 0
	}
	return 0, false
}

// ---- The form of the editor ----

// fields are everything about a version that its author writes. The editor and the form for a new item have them.
type fields struct {
	Title   string `form:"title"`
	About   string `form:"about"`
	Runtime string `form:"runtime"`
	Code    string `form:"code,raw"`

	Effect     string `form:"effect"` // reads, changes or destroys
	Idempotent bool   `form:"idempotent"`
	OpenWorld  bool   `form:"open_world"`

	InAs       string   `form:"in_as"` // form or json
	InNames    []string `form:"in,keep"`
	InTypes    []string `form:"in_type,keep"`
	InAbout    []string `form:"in_about,keep"`
	InNeeded   []string `form:"in_needed,keep"`
	Input      string   `form:"input_schema,raw"`
	OutAs      string   `form:"out_as"`
	OutNames   []string `form:"out,keep"`
	OutTypes   []string `form:"out_type,keep"`
	OutAbout   []string `form:"out_about,keep"`
	OutNeeded  []string `form:"out_needed,keep"`
	Output     string   `form:"output_schema,raw"`
	Tools      []string `form:"tool"`  // those with a box of their own
	Others     []string `form:"other"` // and those that are typed
	Workspaces []string `form:"workspace"`
	Repos      []string `form:"repo"`
	KV         bool     `form:"kv"`

	Timeout  string `form:"timeout"`
	Memory   string `form:"memory"`
	MaxOut   string `form:"output"`
	MaxCalls string `form:"calls"`

	Modules  []string `form:"load,keep"`
	Versions []string `form:"load_version,keep"`

	Call      string   `form:"call"`
	ArgNames  []string `form:"arg,keep"`
	ArgValues []string `form:"arg_value,keep"`

	Arguments      []string `form:"argument,keep"`
	ArgumentTitle  []string `form:"argument_title,keep"`
	ArgumentAbout  []string `form:"argument_about,keep"`
	ArgumentNeeded []string `form:"argument_needed,keep"`
	MIMEType       string   `form:"mime_type"`
}

const (
	asForm = "form"
	asJSON = "json"

	reads    = "reads"
	changes  = "changes"
	destroys = "destroys"
)

// fill puts a stored version into the form.
func (f *fields) fill(kind codestore.Kind, code string, x *codestore.Spec) {
	*f = fields{
		Title: x.Title, About: x.Description, Runtime: x.Runtime, Code: code, Idempotent: x.Idempotent, OpenWorld: x.OpenWorld, Effect: reads,
		Workspaces: x.Capabilities.Workspaces, Repos: x.Capabilities.Repos, KV: x.Capabilities.KV,
		Timeout: amount(int64(x.Limits.TimeoutMS), spans), Memory: amount(x.Limits.MemoryBytes, sizes), MaxOut: amount(int64(x.Limits.MaxOutput), sizes),
		MIMEType: x.MIMEType,
	}
	if x.Limits.MaxCalls != 0 {
		f.MaxCalls = strconv.Itoa(x.Limits.MaxCalls)
	}
	switch {
	case x.Destructive:
		f.Effect = destroys
	case x.Mutates:
		f.Effect = changes
	}
	if kind == codestore.Tool {
		f.InAs, f.Input, f.InNames, f.InTypes, f.InAbout, f.InNeeded = shown(x.Input)
		f.OutAs, f.Output, f.OutNames, f.OutTypes, f.OutAbout, f.OutNeeded = shown(x.Output)
	}
	if x.Call == nil {
		for _, name := range x.Capabilities.Tools {
			if boxed(name) {
				f.Tools = append(f.Tools, name)
			} else {
				f.Others = append(f.Others, name)
			}
		}
	} else {
		f.Call = x.Call.Tool
		for _, name := range slices.Sorted(maps.Keys(x.Call.Args)) {
			f.ArgNames, f.ArgValues = append(f.ArgNames, name), append(f.ArgValues, writeValue(x.Call.Args[name]))
		}
	}
	for _, l := range x.Loads {
		f.Modules, f.Versions = append(f.Modules, l.Module), append(f.Versions, strconv.Itoa(l.Version))
	}
	for _, a := range x.Arguments {
		f.Arguments, f.ArgumentTitle, f.ArgumentAbout = append(f.Arguments, a.Name), append(f.ArgumentTitle, a.Title), append(f.ArgumentAbout, a.Description)
		f.ArgumentNeeded = append(f.ArgumentNeeded, map[bool]string{true: "yes", false: "no"}[a.Required])
	}
}

// shown says how a schema is best shown.
func shown(schema json.RawMessage) (as, text string, names, kinds, about, needed []string) {
	if len(schema) == 0 {
		return asForm, "", nil, nil, nil, nil
	}
	if x, ok := rowsOf(schema); ok && len(x.Names) > 0 {
		return asForm, "", x.Names, x.Types, x.About, x.Needed
	} else if ok {
		return asForm, "", nil, nil, nil, nil
	}
	return asJSON, ui.Pretty(schema), nil, nil, nil, nil
}

func (f *fields) in() *rows  { return &rows{f.InNames, f.InTypes, f.InAbout, f.InNeeded} }
func (f *fields) out() *rows { return &rows{f.OutNames, f.OutTypes, f.OutAbout, f.OutNeeded} }

// spec makes a codestore.Spec for an item of this kind. What the form has of another kind, or of the other way to run, stays out. The faults are those
// of the form itself; whether the version is any good is for the check.
func (f *fields) spec(kind codestore.Kind) (x codestore.Spec, faults ui.Faults) {
	wrong := func(field, text string) { faults = append(faults, ui.Fault{Field: field, Text: text}) }
	x.Title, x.Description = f.Title, f.About
	switch kind {
	case codestore.Document:
		x.MIMEType = f.MIMEType
		return x, faults
	case codestore.Prompt:
		for i, name := range f.Arguments {
			a := codestore.Argument{Name: name, Title: at(f.ArgumentTitle, i), Description: at(f.ArgumentAbout, i), Required: at(f.ArgumentNeeded, i) == "yes"}
			if a.Name == "" && a.Title == "" && a.Description == "" {
				continue
			}
			if a.Name == "" {
				wrong("argument", "A line has no name.")
			}
			x.Arguments = append(x.Arguments, a)
		}
		return x, faults
	case codestore.Tool:
		x.Runtime = cmp.Or(f.Runtime, codestore.Starlark)
		var err error
		if x.Input, err = f.schema(f.InAs, f.in(), f.Input, "in", "input_schema"); err != nil {
			faults = append(faults, asFaults(err)...)
		}
		if len(x.Input) == 0 {
			x.Input, _ = (&rows{}).schema("in")
		}
		if f.OutAs == asJSON || len(f.out().lines()) > 0 {
			if x.Output, err = f.schema(f.OutAs, f.out(), f.Output, "out", "output_schema"); err != nil {
				faults = append(faults, asFaults(err)...)
			}
		}
		x.Mutates, x.Destructive = f.Effect == changes || f.Effect == destroys, f.Effect == destroys
		x.Idempotent, x.OpenWorld = f.Idempotent, f.OpenWorld
		f.limits(&x, wrong)
	}
	x.Capabilities.Workspaces, x.Capabilities.Repos = f.Workspaces, f.Repos
	if x.Runtime == codestore.Declarative {
		x.Call = &codestore.Fixed{Tool: f.Call, Args: map[string]codestore.Value{}}
		for i, name := range f.ArgNames {
			value := at(f.ArgValues, i)
			switch {
			case name == "" && value == "":
			case name == "":
				wrong("arg", "A line has a value and no name.")
			case value == "":
				wrong("arg", "Say where “"+ui.Visible(name)+"” comes from: {name} for an argument of this tool, or a value. An empty text is \"\".")
			default:
				if _, twice := x.Call.Args[name]; twice {
					wrong("arg", "“"+ui.Visible(name)+"” is there twice.")
				}
				x.Call.Args[name] = readValue(value)
			}
		}
		return x, faults
	}
	x.Capabilities.Tools, x.Capabilities.KV = slices.Concat(f.Tools, f.Others), f.KV
	for i, module := range f.Modules {
		n, err := strconv.Atoi(at(f.Versions, i))
		switch {
		case module == "" && at(f.Versions, i) == "":
		case module == "" || err != nil || n < 1:
			wrong("load", "Each line needs a module, such as ops/text, and the number of its version.")
		default:
			x.Loads = append(x.Loads, codestore.Load{Module: module, Version: n})
		}
	}
	return x, faults
}

func (f *fields) schema(as string, x *rows, text, field, textField string) (json.RawMessage, error) {
	if as != asJSON {
		return x.schema(field)
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	if err := validJSON(text); err != nil {
		return nil, ui.Faults{{Field: textField, Text: err.Error()}}
	}
	return json.RawMessage(text), nil
}

// validJSON says where a text stops being JSON. The error is a sentence.
func validJSON(text string) error {
	d := jsontext.NewDecoder(strings.NewReader(text))
	_, err := d.ReadValue()
	if err == nil {
		if rest := strings.TrimSpace(text[d.InputOffset():]); rest == "" {
			return nil
		}
	}
	offset := min(int(d.InputOffset()), len(text))
	if e, ok := err.(*jsontext.SyntacticError); ok { //nolint:errorlint // the decoder returns it as it is
		offset = min(int(e.ByteOffset), len(text))
	}
	before := text[:offset]
	return fmt.Errorf("This is not JSON. The mistake is in line %d.", strings.Count(before, "\n")+1) //nolint:revive,staticcheck // a sentence for the page
}

func (f *fields) limits(x *codestore.Spec, wrong func(field, text string)) {
	number := func(field, text string, units []unit, without, example string, most int64) int64 {
		n, ok := readAmount(text, units, without)
		if !ok || n > most {
			wrong(field, "This needs a number and a unit, such as "+example+", or nothing.")
			return 0
		}
		return n
	}
	x.Limits.TimeoutMS = int(number("timeout", f.Timeout, spans, "s", "30 s", math.MaxInt32))
	if x.Runtime == codestore.Declarative {
		return // the other limits are for programs
	}
	x.Limits.MemoryBytes = number("memory", f.Memory, sizes, "MiB", "128 MiB", 1<<40)
	x.Limits.MaxOutput = int(number("output", f.MaxOut, sizes, "KiB", "256 KiB", math.MaxInt32))
	if f.MaxCalls != "" {
		n, err := strconv.Atoi(f.MaxCalls)
		if err != nil || n < 1 || n > math.MaxInt32 {
			wrong("calls", "This has to be a whole number above zero, or nothing.")
			return
		}
		x.Limits.MaxCalls = n
	}
}

func asFaults(err error) ui.Faults {
	if f, ok := err.(ui.Faults); ok { //nolint:errorlint // schema returns no other
		return f
	}
	return ui.Faults{{Text: err.Error()}}
}

// ---- The tools with a box of their own ----

// boxes are the built-in tools that the capability API can use, in its order.
var boxes = func() []string {
	var out []string
	for _, f := range codestore.Functions {
		if f.Tool != "" && !slices.Contains(out, f.Tool) {
			out = append(out, f.Tool)
		}
	}
	return out
}()

func boxed(tool string) bool { return slices.Contains(boxes, tool) }

// boxOptions are the boxes of one family of tools: "files_" or "repo_".
func boxOptions(family string, chosen []string) []ui.Option {
	var out []ui.Option
	for i := range codestore.Functions {
		f := &codestore.Functions[i]
		if strings.HasPrefix(f.Tool, family) {
			text := f.Does
			if f.Changes {
				text += ". Changes something"
			}
			out = append(out, ui.Option{Value: f.Tool, Text: f.Name, Hint: strings.ReplaceAll(text, "`", ""), Chosen: slices.Contains(chosen, f.Tool)})
		}
	}
	return out
}
