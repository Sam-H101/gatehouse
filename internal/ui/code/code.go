// Package code holds the screens of stored code: collections of tools, modules, prompts and documents that people write in Gatehouse, others review, and
// apps use. Somebody writes a draft here, checks it, tries it out with invented answers and hands it in; somebody else reads what is different and decides.
//
// What stands on these pages was written by people who may want to deceive the reader: names, descriptions, code, what a program prints. So everything
// goes through ui.Visible, ui.Marked, ui.Source or ui.Differences, which show characters that hide, and the review page puts what decides about the
// behaviour of a model (description, schemas, capabilities) above the code.
package code

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// Projects are those to choose from for a new collection: where the caller can make one under any name, by slug and at most 500.
type Projects interface {
	CollectionProjects(ctx context.Context, p *core.Principal) ([]admin.Ref, error)
}

// Tools, Workspaces and Repositories are what a program can be allowed to use, as far as its author sees them. admin.System, admin.Workspaces and
// admin.Repositories fit.
type (
	Tools interface {
		Tools(ctx context.Context, p *core.Principal, l admin.Listing) (admin.Page[admin.Tool], error)
		// ToolsNamed returns those of some tools that the reader can see.
		ToolsNamed(ctx context.Context, p *core.Principal, names []string) ([]admin.Tool, error)
	}
	Workspaces interface {
		Workspaces(ctx context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Workspace], error)
	}
	Repositories interface {
		Repositories(ctx context.Context, p *core.Principal, f admin.ResourceFilter) (admin.Page[admin.Repository], error)
	}
	// Places says which of the workspaces and repositories that somebody else has named the reader can open. The service of both fits.
	Places interface {
		Visible(ctx context.Context, p *core.Principal, workspaces, repositories []string) (seenWorkspaces, seenRepositories []string, err error)
	}
)

// Options are the parts that the screens work with. Those up to Tools are required.
type Options struct {
	UI       *ui.UI
	Code     admin.Code
	Projects Projects
	Tools    Tools
	// Without these two, an author has to know the names.
	Workspaces   Workspaces
	Repositories Repositories
	// Without it, the workspaces and repositories of a version are names and no links.
	Places Places
	// Runs says that there is an executor, which checks and runs programs. Without it the pages say why programs cannot be submitted.
	Runs bool
	// Fresh goes around the pages with forms that need a recent sign-in, so that it is asked for before somebody fills them in:
	// authn.Sessions.RequireFresh. Without it people learn it afterwards, and what they entered comes back.
	Fresh func(http.Handler) http.Handler
}

// Screens is the package's part of the web interface.
type Screens struct {
	Options
	ui *ui.UI
}

// New checks the options.
func New(o Options) (*Screens, error) {
	if o.UI == nil || o.Code == nil || o.Projects == nil || o.Tools == nil {
		return nil, errors.New("ui/code: a part is missing in the options")
	}
	if o.Fresh == nil {
		o.Fresh = func(h http.Handler) http.Handler { return h }
	}
	return &Screens{Options: o, ui: o.UI}, nil
}

// see are the actions of which one opens a page here.
var see = []core.Action{core.CodeRead, core.CodeWrite, core.CodeReview, core.CodePublish, core.AdminTools, core.AdminRead}

// Menu is what these screens bring to the navigation. Whoever only calls the tools finds them among the tools.
var Menu = []ui.Entry{
	{Area: ui.AreaWork, Text: "Code", Path: ui.CollectionsPath, Icon: "code", Needs: see},
	{Area: ui.AreaWork, Text: "Reviews", Path: ui.ReviewsPath, Icon: "review", Needs: []core.Action{core.CodeWrite, core.CodeReview, core.CodePublish}},
}

// The addresses that only these screens know.
const (
	pickProjects = "collection-projects"
	aCollection  = ui.CollectionsPath + "/{collection}"
	anItem       = aCollection + "/items/{item}"
	aVersion     = anItem + "/versions/{number}"
	aTest        = anItem + "/tests/{id}"
)

func newItemPath(collection string, kind codestore.Kind) string {
	return ui.With(ui.NewPath("item")+"/"+collection, map[string][]string{"kind": {string(kind)}})
}

func newTestPath(collection, item string) string {
	return ui.NewPath("test") + "/" + collection + "/" + item
}

func testPath(collection, item, id string) string { return ui.TestsPath(collection, item) + "/" + id }

func versionPath(r admin.VersionRef) string { return ui.VersionPath(r.Collection, r.Item, r.Number) }
func tryPath(r admin.VersionRef) string     { return versionPath(r) + "/try" }
func stepPath(r admin.VersionRef, s codestore.Step) string {
	return versionPath(r) + "/steps/" + strings.ReplaceAll(string(s), "_", "-")
}

// beginPath opens the editor with the content of a version, for a new draft.
func beginPath(r admin.VersionRef) string {
	return ui.With(ui.EditorPath(r.Collection, r.Item), map[string][]string{"from": {strconv.Itoa(r.Number)}})
}

// Routes registers every address. All of them need a session.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	page := func(path string, h ui.Handler) { handle("GET "+path, s.ui.Handle(h)) }
	// The service decides about each item, so these forms are shown to whoever has the right for any.
	form := func(path string, show, send ui.Handler, need ...core.Action) {
		handle("GET "+path, s.ui.For(s.ui.Handle(show), nil, need...))
		handle("POST "+path, s.ui.HandleCode(send))
	}
	fresh := func(path string, show, send ui.Handler, need ...core.Action) {
		handle("GET "+path, s.ui.For(s.Fresh(s.ui.Handle(show)), nil, need...))
		handle("POST "+path, s.ui.Handle(send))
	}

	page(ui.CollectionsPath, s.collections)
	fresh(ui.NewPath("collection"), s.newCollection, s.createCollection, core.AdminTools)
	page(aCollection, s.collection)
	fresh(aCollection+"/edit", s.editCollection, s.updateCollection, core.AdminTools)
	fresh(aCollection+"/delete", s.askDeleteCollection, s.askDeleteCollection, core.AdminTools)
	handle("GET "+ui.PickPath(pickProjects), s.ui.Choices(ui.Projects(s.Projects.CollectionProjects)))

	form(ui.NewPath("item")+"/{collection}", s.newItem, s.createItem, core.CodeWrite)
	page(anItem, s.item)
	form(anItem+"/draft", s.editor, s.saveDraft, core.CodeWrite)

	page(aVersion, s.version)
	page(aVersion+"/changes", s.changes)
	handle("POST "+aVersion+"/changes", s.ui.Handle(s.decide))
	handle("GET "+aVersion+"/steps/{step}", s.ui.For(s.freshStep(s.ui.Handle(s.askStep)), nil, core.CodeWrite, core.CodeReview, core.CodePublish))
	handle("POST "+aVersion+"/steps/{step}", s.ui.Handle(s.askStep))
	form(aVersion+"/try", s.try, s.sendTry, core.CodeWrite)

	form(anItem+"/tests", s.tests, s.runTests, core.CodeWrite, core.CodeReview, core.CodePublish)
	form(ui.NewPath("test")+"/{collection}/{item}", s.newTest, s.saveTest, core.CodeWrite)
	form(aTest, s.editTest, s.saveTest, core.CodeWrite)
	form(aTest+"/delete", s.askDeleteTest, s.askDeleteTest, core.CodeWrite)

	page(ui.ReviewsPath, s.reviews)
	fresh(ui.SignaturesPath, s.signatures, s.signAgain, core.AdminMaintenance)
}

// freshStep asks for the sign-in before the question, for the steps that need it.
func (s *Screens) freshStep(h http.Handler) http.Handler {
	first := s.Fresh(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rule := codestore.RuleOf(stepOf(r)); rule != nil && rule.Fresh {
			first.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func stepOf(r *http.Request) codestore.Step {
	return codestore.Step(strings.ReplaceAll(r.PathValue("step"), "-", "_"))
}

// refOf reads the version from the address. A number that is none is a version that is not there.
func refOf(r *http.Request) (admin.VersionRef, error) {
	n, err := strconv.Atoi(r.PathValue("number"))
	if err != nil || n < 1 {
		return admin.VersionRef{}, core.Missing("version")
	}
	return admin.VersionRef{Collection: r.PathValue("collection"), Item: r.PathValue("item"), Number: n}, nil
}

func refTo(v *admin.Version) admin.VersionRef {
	return admin.VersionRef{Collection: v.Collection, Item: v.Item, Number: v.Number}
}

// partOf is the page of a long text that somebody wants.
func partOf(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("part"))
	return n
}

func crumbs(more ...ui.Link) []ui.Link {
	return append([]ui.Link{{Text: "Code", Path: ui.CollectionsPath}}, more...)
}

func inCollection(slug string, more ...ui.Link) []ui.Link {
	return crumbs(append([]ui.Link{{Text: slug, Path: ui.CollectionPath(slug)}}, more...)...)
}

func inItem(collection, item string, more ...ui.Link) []ui.Link {
	return inCollection(collection, append([]ui.Link{{Text: item, Path: ui.ItemPath(collection, item)}}, more...)...)
}

func inVersion(r admin.VersionRef) []ui.Link {
	return inItem(r.Collection, r.Item, ui.Link{Text: versionName(r.Number), Path: versionPath(r)})
}

func versionName(n int) string { return "Version " + strconv.Itoa(n) }

// things are how the sentences about the fields begin. The service says what is wrong and leaves the name out, because a script knows the field by
// another one: "is needed".
var things = map[string]string{
	"slug": "The short name", "name": "The name", "description": "The description", "project": "The project", "title": "The title", "code": "The code",
	"input_schema": "The schema of the arguments", "output_schema": "The schema of the result", "capabilities": "What it may use", "loads": "The list of modules",
	"arguments": "The list of arguments", "manifest": "The version", "mime_type": "The type", "comment": "The text", "expect": "The expected output",
	"input": "The input", "answers": "The list of answers", "store": "The store",
}

var verbs = []string{"is", "has", "needs", "can", "must", "names", "means", "says", "cannot"}

// renamed are the fields that the forms call differently.
var renamed = map[string]string{
	"description": "about", "input_schema": "in", "output_schema": "out", "capabilities": "tool", "capabilities.tools": "tool", "capabilities.workspaces": "workspace",
	"capabilities.repos": "repo", "limits.timeout_ms": "timeout", "limits.memory_bytes": "memory", "limits.max_output": "output", "limits.max_calls": "calls",
	"loads": "load", "arguments": "argument", "mutates": "effect", "destructive": "effect", "answers": "answer_function", "manifest": "",
}

// fieldOf is what the editor calls a field of the manifest.
func fieldOf(name string) string {
	if strings.HasPrefix(name, "call.args") {
		return "arg"
	}
	if other, ok := renamed[name]; ok {
		return other
	}
	return name
}

// explained puts the name of the field before what the service says about it, for the forms of code.
func explained(err error) error { return named(err, fieldOf) }

// named does the same for a form whose fields have the names of the service.
func named(err error, field func(string) string) error {
	if _, ok := errors.AsType[ui.Faults](err); ok { // of the form, with all that is wrong
		return err
	}
	e, ok := errors.AsType[*core.Error](err)
	if !ok || e.Kind != core.Invalid || e.Field == "" {
		return err
	}
	verb, _, _ := strings.Cut(e.Message, " ")
	text := e.Message
	if thing := things[e.Field]; thing != "" && slices.Contains(verbs, strings.TrimSuffix(verb, ":")) {
		text = thing + " " + text
	}
	return ui.Faults{{Field: field(e.Field), Text: sentence(text)}}
}

func same(name string) string { return name }

func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	s = string(unicode.ToUpper(r)) + s[n:]
	if last, _ := utf8.DecodeLastRuneInString(s); last != '.' && last != '?' && last != '!' {
		s += "."
	}
	return s
}

// count writes a number with its word: "1 item", "12 items".
func count[T ~int | ~int64](n T, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return ui.Number(n) + " " + many
}

// first is the beginning of a text of an author, for a list.
func first(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return ui.Visible(s)
}

// and joins names: "a, b and c".
func and(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func nameOf(r *admin.Ref) string {
	if r == nil {
		return "Somebody who is gone"
	}
	return ui.Visible(r.Name)
}

func namesOf(list []admin.Ref) string {
	out := make([]string, len(list))
	for i := range list {
		out[i] = nameOf(&list[i])
	}
	if len(out) == 0 {
		return "Nobody who is still here"
	}
	return and(out)
}

func parseID(text, what string) (uuid.UUID, error) {
	id, err := uuid.Parse(text)
	if err != nil {
		return id, core.Missing(what)
	}
	return id, nil
}
