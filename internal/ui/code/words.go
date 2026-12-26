package code

import (
	"slices"
	"strings"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/ui"
)

// kindWords says what an item is, and what it is for.
var kindWords = map[codestore.Kind]struct{ Name, Icon, For string }{
	codestore.Tool:     {"Tool", "tool", "Apps can call it. It is a program, or one call of another tool with arguments that are fixed."},
	codestore.Module:   {"Module", "module", "Functions that several programs share. Apps do not see it."},
	codestore.Prompt:   {"Prompt", "prompt", "A text with named arguments, which people choose in their app."},
	codestore.Document: {"Document", "document", "A text that apps can read."},
}

func kindName(k codestore.Kind) string {
	if w, ok := kindWords[k]; ok {
		return w.Name
	}
	return ui.Visible(string(k))
}

func kindOptions(all string) []ui.Option {
	out := []ui.Option{{Text: all}}
	for _, k := range codestore.Kinds {
		out = append(out, ui.Option{Value: string(k), Text: kindName(k)})
	}
	return out
}

// statusWords are the states of a version. Means is a sentence for its page.
var statusWords = map[codestore.Status]struct {
	Tone        ui.Tone
	Name, Means string
}{
	codestore.Draft:      {ui.Plain, "Draft", "Nobody uses it yet. It can be changed."},
	codestore.Review:     {ui.Wait, "In review", "It waits for a decision and cannot be changed."},
	codestore.Published:  {ui.Good, "Published", ""},
	codestore.Deprecated: {ui.Warn, "Deprecated", "It still works. Apps are told that it will go away."},
	codestore.Revoked:    {ui.Bad, "Revoked", "It works nowhere any more."},
	codestore.Rejected:   {ui.Off, "Rejected", "It was refused in the review. A new draft can begin with it."},
}

func statusOf(s codestore.Status) (ui.Tone, string) {
	if w, ok := statusWords[s]; ok {
		return w.Tone, w.Name
	}
	return ui.Plain, ui.Visible(string(s))
}

func statusOptions() []ui.Option {
	out := []ui.Option{{Text: "All"}}
	for _, s := range codestore.Statuses {
		_, name := statusOf(s)
		out = append(out, ui.Option{Value: string(s), Text: name})
	}
	return out
}

// deeds are the steps as something that somebody has done.
var deeds = map[codestore.Step]string{
	codestore.Save: "saved it", codestore.Submit: "submitted it for review", codestore.Withdraw: "took it back from the review", codestore.Comment: "wrote",
	codestore.Approve: "approved it", codestore.Reject: "rejected it", codestore.Publish: "published it", codestore.MakeCurrent: "made it the current version",
	codestore.Deprecate: "marked it as deprecated", codestore.Undeprecate: "took back that it is deprecated", codestore.Revoke: "revoked it",
	codestore.SignAgain: "signed it with the new key", codestore.Delete: "deleted it",
}

func deedTone(s codestore.Step) ui.Tone {
	switch s {
	case codestore.Approve, codestore.Publish:
		return ui.Good
	case codestore.Reject, codestore.Revoke:
		return ui.Bad
	case codestore.Deprecate:
		return ui.Warn
	}
	return ui.Plain
}

// use is one thing that a version may do, in plain words: "Reads files in the workspace handbook".
type use struct {
	Tone   ui.Tone
	Before string
	Names  []name
	After  string
}

// name is a thing that somebody else has named. Where the reader cannot open it, there is no address, and Note says so.
type name struct{ Text, Path, Note string }

// fileWords and repoWords say what a tool of the family does. Several with the same words are one line.
var toolWords = map[string]struct {
	tone ui.Tone
	does string
}{
	"files_list": {ui.Plain, "Reads files"}, "files_stat": {ui.Plain, "Reads files"}, "files_search": {ui.Plain, "Reads files"}, "files_read": {ui.Plain, "Reads files"},
	"files_write": {ui.Warn, "Writes and overwrites files"}, "files_patch": {ui.Warn, "Changes text in files"}, "files_make_directory": {ui.Warn, "Makes folders"},
	"files_move": {ui.Warn, "Moves and renames files"}, "files_delete": {ui.Bad, "Deletes files"},
	"repo_refs": {ui.Plain, "Reads code"}, "repo_tree": {ui.Plain, "Reads code"}, "repo_read": {ui.Plain, "Reads code"}, "repo_search": {ui.Plain, "Reads code"},
	"repo_log": {ui.Plain, "Reads the history"}, "repo_diff": {ui.Plain, "Reads the history"}, "repo_blame": {ui.Plain, "Reads the history"},
}

// usesOf puts the capabilities of a version into sentences, what does the most harm first.
func usesOf(collection string, spec *codestore.Spec, k *known) []use {
	var out []use
	c := &spec.Capabilities
	files := places("workspace", "workspaces", c.Workspaces, k.workspaces, ui.WorkspacePath)
	repos := places("repository", "repositories", c.Repos, k.repositories, ui.RepositoryPath)
	for _, tool := range c.Tools {
		w, ok := toolWords[tool]
		where := files
		if strings.HasPrefix(tool, "repo_") {
			where = repos
		}
		if ok {
			u := use{Tone: w.tone, Before: w.does + " in " + where.before, Names: where.names, After: where.after}
			if !slices.ContainsFunc(out, func(x use) bool { return x.Before == u.Before }) {
				out = append(out, u)
			}
			continue
		}
		// An operation of a connector, or a tool that this page does not know: its name, and what the catalogue says about it.
		u := use{Tone: ui.Warn, Before: "Calls ", Names: []name{{Text: tool}}, After: ", which you cannot see"}
		if t := k.tool(tool); t != nil {
			u.Tone, u.After, u.Names[0].Path = ui.Plain, ", which only reads", ui.ToolPath(tool)
			switch {
			case t.Destructive:
				u.Tone, u.After = ui.Bad, ", which can delete or overwrite"
			case !t.ReadOnly:
				u.Tone, u.After = ui.Warn, ", which adds or changes something"
			}
			if t.OpenWorld {
				u.After += " and reaches a system outside Gatehouse"
			}
		}
		out = append(out, u)
	}
	if c.KV {
		u := use{Tone: ui.Plain, Before: "Reads values in the store that all tools of ", Names: []name{{Text: collection, Path: ui.CollectionPath(collection)}}, After: " share"}
		if spec.Mutates {
			u.Tone, u.Before = ui.Warn, "Reads and changes values in the store that all tools of "
		}
		out = append(out, u)
	}
	rank := map[ui.Tone]int{ui.Bad: 0, ui.Warn: 1, ui.Plain: 2}
	slices.SortStableFunc(out, func(a, b use) int { return rank[a.Tone] - rank[b.Tone] })
	return out
}

type place struct {
	before string
	names  []name
	after  string
}

// places names workspaces or repositories. seen are those that the reader can open.
func places(one, many string, slugs, seen []string, path func(string) string) place {
	if len(slugs) == 0 {
		return place{before: "no " + one + " that is named here"}
	}
	p := place{before: "the " + one + " "}
	if len(slugs) > 1 {
		p.before = "the " + many + " "
	}
	for _, s := range slugs {
		if slices.Contains(seen, s) {
			p.names = append(p.names, name{Text: s, Path: path(s)})
		} else {
			p.names = append(p.names, name{Text: s, Note: "which you cannot open"})
		}
	}
	return p
}

// effects says what the marks of a tool mean, in the words of the list of tools.
func effects(spec *codestore.Spec) (ui.Tone, string) {
	switch {
	case spec.Destructive:
		return ui.Bad, "Can delete or overwrite"
	case spec.Mutates:
		return ui.Warn, "Adds or changes"
	}
	return ui.Plain, "Only reads"
}

// fieldWords are the fields of a manifest, for the page with the changes.
var fieldWords = map[string]string{
	"title": "Title", "description": "Description", "runtime": "How it runs", "input_schema": "Arguments", "output_schema": "Result", "mutates": "Changes something",
	"destructive": "Can delete or overwrite", "idempotent": "Can be repeated without harm", "open_world": "Reaches systems outside Gatehouse", "limits": "Limits",
	"limits.timeout_ms": "Most time for a run, in milliseconds", "limits.memory_bytes": "Most memory, in bytes", "limits.max_output": "Largest result, in bytes",
	"limits.max_calls": "Most calls in a run", "call": "The call that it makes", "capabilities": "What it may use", "capabilities.tools": "Tools that it may use",
	"capabilities.workspaces": "Workspaces that it may use", "capabilities.repos": "Repositories that it may use", "capabilities.kv": "Store of the collection",
	"tests": "Test cases", "loads": "Modules that it loads", "modules": "Versions of all modules, also of those that modules load", "arguments": "Arguments", "mime_type": "Type of the text",
}

func fieldName(field string) string {
	if w := fieldWords[field]; w != "" {
		return w
	}
	if rest, ok := strings.CutPrefix(field, "call.args."); ok {
		return "The call: " + ui.Visible(rest)
	}
	if strings.HasPrefix(field, aTestCase) {
		return fieldWords["tests"]
	}
	return ui.Visible(field)
}

// aTestCase begins the field of a problem that belongs to a test case. Its id follows.
const aTestCase = "tests."

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

// plain takes the marks of code out of a sentence of codestore.
func plain(s string) string { return strings.ReplaceAll(s, "`", "") }
