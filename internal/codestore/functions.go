package codestore

import (
	"slices"
	"strings"
)

// Function is one that a program can call: the capability API of Starlark. Behind each stands a tool, called in the name of the caller through
// invoke.Engine, so policy, limits and audit log see it like a call from outside; or the store of the collection.
type Function struct {
	Name string // "files.read"
	// Tool is what it calls, and what the manifest has to declare. Empty for http.call, whose tool is api_<connector>_<operation>, and for kv.
	Tool string
	// Need and Can are the arguments: those that every call has, and those that can be left out. They have the names that the tool gives them, and can
	// also be given without a name, in this order.
	Need, Can []string
	Changes   bool // only a tool whose manifest says that it changes something has it
	Does      string
}

const apiTools = "api_" // connector.ToolName begins with it

// Functions are all that there are. docs/architecture.md has this table, and a test compares the two; another one compares it with the tools.
var Functions = []Function{
	{Name: "http.call", Need: []string{"connector", "operation"}, Can: []string{"args"}, Does: "Calls an operation of a connector with a dict of its arguments. There is no way to call an address. Returns the decoded JSON of the answer, or a string"},

	{Name: "files.list", Tool: "files_list", Need: []string{"workspace"}, Can: []string{"path", "recursive", "name_pattern", "limit", "cursor"}, Does: "One page of the entries of a folder"},
	{Name: "files.stat", Tool: "files_stat", Need: []string{"workspace", "path"}, Does: "Size, time and, for a file, `sha256` of a file or folder"},
	{Name: "files.search", Tool: "files_search", Need: []string{"workspace", "query"}, Can: []string{"path", "regex", "ignore_case", "name_pattern", "limit"}, Does: "Lines that match, in the files that the caller may read: a dict with `matches`, and `limited` when those are not all"},
	{Name: "files.read", Tool: "files_read", Need: []string{"workspace", "path"}, Can: []string{"offset", "limit"}, Does: "A file or, with `offset` in bytes, a part of it: a dict with `content`, `sha256` and, when there is more, `next_offset`"},
	{Name: "files.write", Tool: "files_write", Need: []string{"workspace", "path", "content"}, Can: []string{"encoding", "if_match", "overwrite"}, Changes: true, Does: "Writes a whole file"},
	{Name: "files.patch", Tool: "files_patch", Need: []string{"workspace", "path", "replacements"}, Can: []string{"if_match"}, Changes: true, Does: "Replaces pieces of a text file: a list of dicts with `old_text`, `new_text` and `count`"},
	{Name: "files.make_directory", Tool: "files_make_directory", Need: []string{"workspace", "path"}, Changes: true, Does: "Makes a folder"},
	{Name: "files.move", Tool: "files_move", Need: []string{"workspace", "path", "to"}, Changes: true, Does: "Moves or renames within the workspace"},
	{Name: "files.delete", Tool: "files_delete", Need: []string{"workspace", "path"}, Can: []string{"recursive", "if_match"}, Changes: true, Does: "Moves something to the trash of the workspace"},

	{Name: "repo.refs", Tool: "repo_refs", Need: []string{"repo"}, Can: []string{"prefix", "limit", "cursor"}, Does: "Branches and tags"},
	{Name: "repo.tree", Tool: "repo_tree", Need: []string{"repo"}, Can: []string{"ref", "path", "recursive", "name_pattern", "limit", "cursor"}, Does: "One page of the entries of a folder at a commit"},
	{Name: "repo.read", Tool: "repo_read", Need: []string{"repo", "path"}, Can: []string{"ref", "offset", "limit"}, Does: "Lines of a file at a commit"},
	{Name: "repo.search", Tool: "repo_search", Need: []string{"repo", "query"}, Can: []string{"ref", "path", "regex", "ignore_case", "name_pattern", "context_lines", "limit"}, Does: "Lines that match at a commit, in the files that the caller may read: a dict with `matches`, and `limited` when those are not all"},
	{Name: "repo.log", Tool: "repo_log", Need: []string{"repo"}, Can: []string{"ref", "path", "limit", "cursor"}, Does: "Commits, the newest first"},
	{Name: "repo.diff", Tool: "repo_diff", Need: []string{"repo", "to"}, Can: []string{"from", "path"}, Does: "What is different between two commits"},
	{Name: "repo.blame", Tool: "repo_blame", Need: []string{"repo", "path"}, Can: []string{"ref", "from_line", "to_line"}, Does: "Who changed which line last"},

	{Name: "kv.get", Need: []string{"key"}, Can: []string{"default"}, Does: "The value of a key, or `default` (None) when there is none"},
	{Name: "kv.list", Can: []string{"prefix", "after", "limit"}, Does: "Keys in the order of their bytes, 100 or up to `limit` (1000): a dict with `keys` and, when there are more, `next` for `after`"},
	{Name: "kv.set", Need: []string{"key", "value"}, Can: []string{"ttl"}, Changes: true, Does: "Stores a value, for `ttl` seconds or for ever. Returns None"},
	{Name: "kv.delete", Need: []string{"key"}, Changes: true, Does: "Removes a key. Returns whether it was there"},
}

// FunctionsOf are the names of the functions that a program gets for its capabilities, sorted. The executor gives it these and no others. mutates is
// what the manifest says about the whole tool.
func FunctionsOf(c Capabilities, mutates bool) []string {
	out := []string{}
	for _, f := range Functions {
		var has bool
		switch {
		case f.Tool != "":
			has = slices.Contains(c.Tools, f.Tool)
		case f.Name == "http.call":
			has = slices.ContainsFunc(c.Tools, func(name string) bool { return strings.HasPrefix(name, apiTools) })
		default:
			has = c.KV
		}
		if has && (mutates || !f.Changes) {
			out = append(out, f.Name)
		}
	}
	slices.Sort(out)
	return out
}

// SearchOf gives for a tool that reads the function that searches with the same right: it shows nothing that its caller could not read with that tool.
var SearchOf = map[string]string{"files_read": "files.search", "repo_read": "repo.search"}

// IsModule reports whether programs find functions under this name, as in files.read.
func IsModule(name string) bool {
	return slices.ContainsFunc(Functions, func(f Function) bool { return strings.HasPrefix(f.Name, name+".") })
}

// FunctionOf finds a function by its name.
func FunctionOf(name string) *Function {
	i := slices.IndexFunc(Functions, func(f Function) bool { return f.Name == name })
	if i < 0 {
		return nil
	}
	return &Functions[i]
}

// Signature shows how it is called: "files.read(workspace, path, offset=None, limit=None)". None is the same as leaving the argument out.
func (f *Function) Signature() string {
	args := slices.Clone(f.Need)
	for _, a := range f.Can {
		args = append(args, a+"=None")
	}
	return f.Name + "(" + strings.Join(args, ", ") + ")"
}
