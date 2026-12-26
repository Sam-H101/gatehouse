// Package codestore holds the rules of stored code: what a version is, who may do what with it in which state, what its manifest says and how that
// becomes a tool. Pages, REST API, tools and the runtime all go by these rules, so each of them stands here once.
//
// It must never run code, and it must never decide who may do something: rights are a question for the policy, which admin.Guard and invoke.Engine ask.
package codestore

import (
	"regexp"
	"slices"
	"strings"

	"example.com/gatehouse/internal/core"
)

// Kind is what an item is.
type Kind string

const (
	Tool     Kind = "tool"     // apps call it as <collection>_<item>
	Module   Kind = "module"   // code that others load as "<collection>/<item>"
	Prompt   Kind = "prompt"   // a text with named arguments, offered as an MCP prompt
	Document Kind = "document" // a text to read, offered as an MCP resource
)

// Kinds are all of them.
var Kinds = []Kind{Tool, Module, Prompt, Document}

// The runtimes of a tool.
const (
	Starlark    = "starlark/1"    // a program that the executor runs, and only with a signature
	Declarative = "declarative/1" // one call of another tool with arguments that are mapped or fixed. No code; the gateway makes the call
)

// Sizes. The database and the executor keep the first two as well.
const (
	MaxSource  = 256 << 10 // bytes of code, with all modules that it loads
	MaxModules = 100       // that a program loads, directly or through others
	MaxFields  = 256 << 10 // bytes of a manifest. The executor takes twice that
	MaxTitle   = 200       // characters
	MaxText    = 4000      // characters of a description
	MaxNames   = 200       // tools, workspaces or repositories that a manifest declares, of each
	MaxLoads   = 20        // modules that a manifest names itself
	MaxInputs  = 32        // arguments of a prompt
)

var (
	collectionSlug = regexp.MustCompile(`^[a-z][a-z0-9]{0,23}$`)
	itemSlug       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,37}$`)
	reserved       = []string{"api", "code", "files", "repo", "tool", "whoami"} // the names of built-in tools begin with these
)

// ValidCollection reports whether a collection can have this slug. The database has the same rule.
func ValidCollection(slug string) bool {
	return collectionSlug.MatchString(slug) && !slices.Contains(reserved, slug)
}

// ValidItem reports whether an item can have this slug.
func ValidItem(slug string) bool { return itemSlug.MatchString(slug) }

// ToolName is what apps call a tool. No collection has an underscore in its slug, so no two items share a name.
func ToolName(collection, item string) string { return collection + "_" + item }

// Path names an item in load(), in addresses and in messages.
func Path(collection, item string) string { return collection + "/" + item }

// SplitPath is the way back from Path.
func SplitPath(path string) (collection, item string, ok bool) {
	collection, item, _ = strings.Cut(path, "/")
	if !ValidCollection(collection) || !ValidItem(item) {
		return "", "", false
	}
	return collection, item, true
}

const uriStart = "gatehouse://code/"

// URI is the address of an item for resources of MCP: the text of its current version.
func URI(collection, item string) string { return uriStart + Path(collection, item) }

// SplitURI is the way back from URI. It accepts that one spelling only.
func SplitURI(uri string) (collection, item string, ok bool) {
	rest, ours := strings.CutPrefix(uri, uriStart)
	if !ours {
		return "", "", false
	}
	return SplitPath(rest)
}

// Resource is what the policy is asked about for core.CodeRead, CodeWrite, CodeReview and CodePublish. Without an item it is the collection, for
// core.AdminTools. The project of the question is that of the collection. core/policy writes such names in the same way.
func Resource(collection, item string) string {
	if item == "" {
		return "code/" + collection
	}
	return "code/" + collection + "/" + item
}

func invalid(field, format string, args ...any) error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}
