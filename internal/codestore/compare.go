package codestore

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"znkr.io/diff"
)

// Side is one of the two versions that Compare looks at. A nil Manifest is the nothing before the first version.
type Side struct {
	*Manifest
	Code string
}

const (
	shortValue = 200    // characters; a longer value is compared by its lines
	manyLines  = 20_000 // of both texts together: from there on a good difference is enough, and the best one would take seconds
)

// Compare says what is different in to.
func Compare(from, to Side) *Diff {
	d := &Diff{Fields: []FieldChange{}, Code: []Hunk{}}
	a, b := &Manifest{}, &Manifest{}
	if from.Manifest != nil {
		a, d.From = from.Manifest, from.Version
	}
	if to.Manifest != nil {
		b, d.To = to.Manifest, to.Version
	}
	add := func(field, before, after string, weighty bool) {
		if before == after {
			return
		}
		c := FieldChange{Field: field, Before: before, After: after, Weighty: weighty}
		if long(before) || long(after) {
			c.Before, c.After = "", ""
			c.Hunks, _, _ = hunks(before, after)
		}
		d.Fields = append(d.Fields, c)
	}
	list := func(field string, before, after []string) {
		// Fewer capabilities let the version do less.
		more := slices.ContainsFunc(after, func(s string) bool { return !slices.Contains(before, s) })
		add(field, strings.Join(before, "\n"), strings.Join(after, "\n"), more)
	}
	// In a new item everything is new, and nothing of it stands out.
	news := from.Manifest == nil
	mark := func(field string, before, after bool) {
		switch {
		case !news:
			add(field, strconv.FormatBool(before), strconv.FormatBool(after), true)
		case after:
			add(field, "", "true", true)
		}
	}
	limit := func(field string, before, after int64) { // zero is the limit of the installation, the widest one
		add("limits."+field, number(before), number(after), before != 0 && (after == 0 || after > before))
	}

	add("title", a.Title, b.Title, false)
	add("description", a.Description, b.Description, false)
	add("runtime", a.Runtime, b.Runtime, !news)
	add("input_schema", pretty(a.Input), pretty(b.Input), false)
	add("output_schema", pretty(a.Output), pretty(b.Output), false)
	mark("mutates", a.Mutates, b.Mutates)
	mark("destructive", a.Destructive, b.Destructive)
	mark("idempotent", a.Idempotent, b.Idempotent)
	mark("open_world", a.OpenWorld, b.OpenWorld)
	limit("timeout_ms", int64(a.Limits.TimeoutMS), int64(b.Limits.TimeoutMS))
	limit("memory_bytes", a.Limits.MemoryBytes, b.Limits.MemoryBytes)
	limit("max_output", int64(a.Limits.MaxOutput), int64(b.Limits.MaxOutput))
	limit("max_calls", int64(a.Limits.MaxCalls), int64(b.Limits.MaxCalls))
	add("call", written(a.Call), written(b.Call), true)
	list("capabilities.tools", a.Capabilities.Tools, b.Capabilities.Tools)
	list("capabilities.workspaces", a.Capabilities.Workspaces, b.Capabilities.Workspaces)
	list("capabilities.repos", a.Capabilities.Repos, b.Capabilities.Repos)
	mark("capabilities.kv", a.Capabilities.KV, b.Capabilities.KV)
	add("loads", loads(a.Loads), loads(b.Loads), false) // modules has the same and more
	add("arguments", written(a.Arguments), written(b.Arguments), false)
	add("mime_type", a.MIMEType, b.MIMEType, false)
	add("modules", versions(a), versions(b), true)

	d.Code, d.Gone, d.Added = hunks(from.Code, to.Code)
	return d
}

func long(s string) bool { return len(s) > shortValue || strings.Contains(s, "\n") }

func number(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

// pretty writes JSON on many lines with its names sorted, so that only what means something else is a difference.
func pretty(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	v := jsontext.Value(slices.Clone(raw))
	if v.Format(jsontext.ReorderRawObjects(true), jsontext.Multiline(true), jsontext.WithIndent("  ")) != nil {
		return string(raw) // no JSON; a stored manifest has none of that
	}
	return string(v)
}

func written[T any](v T) string {
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil || string(raw) == "null" || string(raw) == "[]" {
		return ""
	}
	return pretty(raw)
}

func loads(list []Load) string {
	out := make([]string, len(list))
	for i, l := range list {
		out[i] = fmt.Sprintf("%s version %d", l.Module, l.Version)
	}
	return strings.Join(out, "\n")
}

// versions has the hash as well: a number stands for a text only as long as nobody has touched the database.
func versions(m *Manifest) string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(m.Versions)) {
		out = append(out, fmt.Sprintf("%s version %d (%.12s)", name, m.Versions[name], m.Modules[name]))
	}
	return strings.Join(out, "\n")
}

// hunks compares two texts by their lines.
func hunks(before, after string) (out []Hunk, gone, added int) {
	out = []Hunk{}
	if before == after {
		return out, 0, 0
	}
	a, b := lines(before), lines(after)
	var options []diff.Option
	if len(a)+len(b) > manyLines {
		options = append(options, diff.Fast())
	}
	for _, h := range diff.Hunks(a, b, options...) {
		x := Hunk{FromLine: h.PosX + 1, ToLine: h.PosY + 1, Lines: make([]DiffLine, len(h.Edits))}
		for i, e := range h.Edits {
			switch e.Op {
			case diff.Delete:
				x.Lines[i] = DiffLine{LineGone, e.X}
				gone++
			case diff.Insert:
				x.Lines[i] = DiffLine{LineNew, e.Y}
				added++
			default:
				x.Lines[i] = DiffLine{LineSame, e.X}
			}
		}
		out = append(out, x)
	}
	if len(out) == 0 { // only the line end of the last line is another one
		out = append(out, Hunk{FromLine: len(a), ToLine: len(b), Lines: []DiffLine{{LineGone, last(a)}, {LineNew, last(b)}}})
		gone, added = 1, 1
	}
	return out, gone, added
}

func lines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func last(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[len(list)-1]
}
