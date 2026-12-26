package code_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/code"
)

func TestNewWantsItsParts(t *testing.T) {
	a := newApp(t)
	whole := code.Options{UI: a.ui, Code: a.store, Projects: a.store, Tools: a.store}
	for name, drop := range map[string]func(*code.Options){
		"UI":       func(o *code.Options) { o.UI = nil },
		"Code":     func(o *code.Options) { o.Code = nil },
		"Projects": func(o *code.Options) { o.Projects = nil },
		"Tools":    func(o *code.Options) { o.Tools = nil },
	} {
		o := whole
		drop(&o)
		if _, err := code.New(o); err == nil {
			t.Errorf("without %s there is no error", name)
		}
	}
	if _, err := code.New(whole); err != nil {
		t.Error(err)
	}
}

// addresses are all that the screens register, with something behind each name in them.
func addresses(t *testing.T, a *app) (methods map[string][]string) {
	a.fill(t)
	v := a.visitor(t, alice)
	v.post("/new/test/ops/handbook_summary", "do", "save", "name", "one", "input", "{}")
	a.mu.Lock()
	x, _ := a.itemOf("ops", "handbook_summary")
	id := x.tests[0].ID.String()
	a.mu.Unlock()
	methods = map[string][]string{}
	a.screens.Routes(func(pattern string, _ http.Handler) {
		method, path, _ := strings.Cut(pattern, " ")
		for name, value := range map[string]string{"{collection}": "ops", "{item}": "handbook_summary", "{number}": "2", "{id}": id, "{step}": "withdraw"} {
			path = strings.ReplaceAll(path, name, value)
		}
		methods[path] = append(methods[path], method)
	})
	return methods
}

// Every address wants a session, and every form the token of our own forms. An address that takes a form has a page as well.
func TestAddresses(t *testing.T) {
	a := newApp(t)
	all := addresses(t, a)
	if len(all) < 18 {
		t.Fatalf("only %d addresses", len(all))
	}
	a.collect(empty, alice)
	stranger := &visitor{t, a, ""}
	v := a.visitor(t, alice)
	a.made()
	for path, methods := range all {
		if !slices.Contains(methods, "GET") {
			t.Errorf("%s has no page", path)
		} else if got := v.get(path); got.status != http.StatusOK {
			t.Errorf("GET %s answers %d\n%s", path, got.status, main(got.body))
		}
		if got := stranger.get(path); got.status != http.StatusUnauthorized {
			t.Errorf("GET %s without a session: %d", path, got.status)
		}
		if !slices.Contains(methods, "POST") {
			continue
		}
		if got := v.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader("name=x")); got.status != http.StatusForbidden {
			t.Errorf("POST %s without a token: %d", path, got.status)
		}
		if got := stranger.post(path, "name", "x"); got.status != http.StatusUnauthorized && got.status != http.StatusForbidden {
			t.Errorf("POST %s without a session: %d", path, got.status)
		}
	}
	if made := a.made(); made != nil {
		t.Errorf("something was done: %q", made)
	}
}

// What is not there, and what somebody makes up, is a page that says so, and never an error of ours.
func TestAddressesOfNothing(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	v := a.visitor(t, alice)
	for _, path := range []string{
		"/code/none", "/code/none/edit", "/code/none/delete", "/code/ops/items/none", "/code/ops/items/none/draft", "/code/ops/items/none/tests",
		"/code/ops/items/handbook_summary/versions/9", "/code/ops/items/handbook_summary/versions/0", "/code/ops/items/handbook_summary/versions/-1",
		"/code/ops/items/handbook_summary/versions/x", "/code/ops/items/handbook_summary/versions/99999999999999999999", "/code/ops/items/handbook_summary/versions/9/changes",
		"/code/ops/items/handbook_summary/versions/2/changes?from=7", "/code/ops/items/handbook_summary/versions/2/steps/none", "/code/ops/items/handbook_summary/versions/2/steps/sign-again",
		"/code/ops/items/handbook_summary/versions/2/steps/save", "/code/ops/items/handbook_summary/versions/2/steps/approve",
		"/code/ops/items/handbook_summary/tests/x", "/code/ops/items/handbook_summary/tests/01890000-0000-7000-8000-000000000009/delete",
		"/new/item/none", "/new/test/ops/none", "/code/ops/items/text/versions/1/try", "/code/ops/items/house_style/tests",
	} {
		if got := v.get(path); got.status != http.StatusNotFound {
			t.Errorf("%s: %d\n%s", path, got.status, main(got.body))
		}
	}
	for path, want := range map[string]int{
		"/new/item/ops?kind=nothing": 200, "/code?kind=nothing": 200, "/code/ops?status=nothing": 200, "/code/ops/items/handbook_summary/versions/2?part=99": 200,
		"/code/ops/items/handbook_summary/versions/2?part=-4": 200, "/code/ops/items/handbook_summary/versions/2/changes?part=99&from=-1": 200, "/code/ops/items/handbook_summary/draft?from=8": 200,
		"/code/ops/items/close_ticket/versions/1/steps/publish": 409, "/code/ops/items/handbook_summary/versions/2/changes?from=x": 400,
	} {
		if got := v.get(path); got.status != want {
			t.Errorf("%s: %d, want %d\n%s", path, got.status, want, main(got.body))
		}
	}
}

// Somebody who only reads sees what is published, and no button that they cannot use.
func TestWhoSeesWhat(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	reader, author := a.visitor(t, carol), a.visitor(t, alice)
	item, version := "/code/ops/items/handbook_summary", "/code/ops/items/handbook_summary/versions/1"
	reader.get("/code/ops").is(t, 200).hasNot(t, "New item", "/code/ops/edit", "2 <span class=\"badge")
	reader.get(item).is(t, 200).has(t, "Version 1", "So apps call it.", "ops_handbook_summary").hasNot(t, "Version 2", "New version", "Test cases", "waits for a decision")
	reader.get(version).is(t, 200).hasNot(t, "New draft from this", "/steps/", "Try it")
	reader.get("/code/ops/items/handbook_summary/versions/2").is(t, 404)
	reader.get("/code/ops/items/handbook_summary/versions/2/changes").is(t, 404)
	reader.get(item+"/draft").is(t, 403)
	reader.get(item+"/tests").is(t, 403)
	reader.get(version+"/try").is(t, 403)
	reader.get("/new/item/ops").is(t, 403)
	reader.get("/new/collection").is(t, 403)
	reader.get("/code/ops/edit").is(t, 403)
	reader.get("/system/signatures").is(t, 403)
	reader.post(item+"/draft", "do", "save").is(t, 403)

	author.get("/code/ops").has(t, "New item", "/code/ops/edit", "2 <span class=\"badge").hasNot(t, "Delete collection") // it is not empty
	author.get("/code/lab").has(t, "Delete collection", "Nothing in here yet")
	author.get(item).has(t, "Version 2 waits for a decision", "Test cases").hasNot(t, "New version")
	author.get(version).has(t, "/steps/deprecate", "/steps/revoke", "Try it").hasNot(t, "New draft from this", "/steps/make-current")
	author.get("/code/ops/items/handbook_summary/versions/2").has(t, "/steps/withdraw").hasNot(t, "/steps/approve", "/steps/publish")

	a.may[alice.ID] = []core.Action{core.CodeReview}
	author.get("/new/item/ops").is(t, 403)
	a.may[alice.ID], a.closed = []core.Action{core.CodeReview, core.CodeWrite}, true // the menu has the forms, and the items refuse
	author.get(item+"/draft").is(t, 403)
	author.get(item+"/tests").is(t, 200).hasNot(t, "New test case", "Try version") // whoever reviews reads them
	author.get("/new/test/ops/handbook_summary").is(t, 403)
	author.get(version+"/try").is(t, 403)
	author.post(version+"/try", "do", "run").is(t, 403)
	author.post("/new/test/ops/handbook_summary", "do", "save").is(t, 403)
	a.may[alice.ID], a.closed = []core.Action{core.CodeReview}, false
	author.get("/code/ops/items/handbook_summary/versions/2").is(t, 200).hasNot(t, "/steps/withdraw", "Edit")
	author.get("/reviews").has(t, "Summary of a page")
}

func TestCollections(t *testing.T) {
	a := newApp(t)
	v := a.visitor(t, alice)
	v.get("/code").has(t, "No collections yet", "New collection")
	v.get("/new/collection").has(t, `type="checkbox" checked`, "It never changes.")

	field := []string{"name", "Operations", "slug", "ops", "project", support.ID.String(), "require_review", "true"}
	v.post("/new/collection", field...).leads(t, "/code/ops", "The collection Operations was created. It is empty.")
	v.post("/new/collection", field...).is(t, 400).has(t, "The short name is taken by another collection.")
	v.post("/new/collection", "name", "", "slug", "x_y", "description", "keep me").is(t, 400).has(t, "keep me")
	v.post("/new/collection", "name", "Files", "slug", "files", "project", support.ID.String()).is(t, 400).has(t, "The short name needs 1 to 24 small letters")
	v.post("/new/collection", "name", "X", "slug", "x").is(t, 400).has(t, "Choose the project")

	v.post("/code/ops/edit", "name", "Operations 2", "revision", "1").leads(t, "/code/ops", "The collection Operations 2 was changed.")
	v.post("/code/ops/edit", "name", "Late", "revision", "1", "require_review", "true").is(t, 409).has(t, "Somebody else has changed this collection", `value="Late"`)
	v.get("/code/ops").has(t, "Not needed", "One person can write a tool and publish it.")
	v.post("/code/ops/delete", "typed", "oops").is(t, 400).has(t, "Delete the collection Operations 2?")
	v.post("/code/ops/delete", "typed", "ops").leads(t, "/code", "The collection Operations 2 was deleted.")
	if made := a.made(); !slices.Equal(made, []string{"CreateCollection ops true", "UpdateCollection ops false", "UpdateCollection ops true", "DeleteCollection ops"}) {
		t.Errorf("%q", made)
	}
}

func TestListsAndSearch(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	v := a.visitor(t, alice)
	v.get("/code").has(t, "Operations", "Laboratory", "What the people in operations use every day.")
	v.get("/code?kind=module").has(t, "ops/text", "Functions for texts.").hasNot(t, "handbook_summary")
	v.get("/code?kind=document&q=nothing-like-that").has(t, "Nothing fits")
	v.get("/code?q=files.read").has(t, "Summary of a page", `href="/code/ops/items/handbook_summary/versions/1#L4"`, "Line 4").hasNot(t, "House style")
	v.get("/code?q=x").is(t, 400).has(t, "Write at least two letters.", `value="x"`)
	v.get("/code/ops?q=ticket").has(t, "Close a ticket").hasNot(t, "House style")
	v.get("/code/ops?status=review").has(t, "Summary of a page").hasNot(t, "House style", "Close a ticket")
	v.get("/code/ops?kind=prompt&status=revoked").has(t, "Nothing fits")
	v.get("/code/ops?limit=2").has(t, "after=2")
}

// What a version may do stands on its page in words that somebody can judge who has never seen a tool.
func TestWhatItMayUse(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	v := a.visitor(t, alice)
	one, two, call := text(v.get("/code/ops/items/handbook_summary/versions/1").body), text(v.get("/code/ops/items/handbook_summary/versions/2").body), text(v.get("/code/ops/items/close_ticket/versions/1").body)
	for want, page := range map[string]string{
		"Only reads": one, "Reads files in the workspace handbook": one, "Loads the module ops/text, version 1": one,
		"Adds or changes": two, "Reads files in the workspaces drafts and handbook": two, "Reads and changes values in the store that all tools of ops share": two,
		"Can delete or overwrite": call, "Reaches systems outside Gatehouse": call, "Calls api_tickets_delete_ticket, which can delete or overwrite and reaches a system outside Gatehouse": call,
		"id The argument number of this tool": call, "reason Always \"done\"": call,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("without %q:\n%s", want, page)
		}
	}
	if text := text(v.get("/code/ops/items/text").body); !strings.Contains(text, "It uses nothing. It only works with what it is given.") {
		t.Error(text)
	}
}

// A long program comes in pages, and a link to a line finds the page that has it.
func TestLongProgram(t *testing.T) {
	a := newApp(t)
	a.fill(t)
	program := strings.Repeat("x = 1\n", ui.LinesAtOnce) + "needle = 2\n"
	a.create(t, "lab", "long", codestore.Module, program, codestore.Spec{Description: "Long."})
	a.publish2(t, at("lab", "long", 1))
	v := a.visitor(t, alice)
	path := "/code/lab/items/long/versions/1"
	v.get(path).has(t, `id="L1"`).hasNot(t, "needle")
	v.get(path+"?part=2").has(t, `id="L2001"`, "needle")
	v.get("/code?q=needle").has(t, path+"?part=2#L2001")

	// A form writes most of these characters as three. The limit is that of the code, and not that of the form.
	quotes := strings.Repeat("\"\"\n", 80<<10)
	v.post("/new/item/lab?kind=module", "do", "save", "slug", "quotes", "about", "Large.", "code", quotes).leads(t, "/code/lab/items/quotes/draft", "Version 1 was saved. Nobody uses it before it is published.")
	if got := a.version(t, at("lab", "quotes", 1)).Code; got != quotes {
		t.Errorf("%d bytes instead of %d", len(got), len(quotes))
	}
}
