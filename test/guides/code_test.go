package guides

import (
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/testutil/testexecutor"
	"example.com/gatehouse/test/browser"
)

// block is a piece of code of a step, the first one that has the text.
func (g *guide) block(heading, language, has string) string {
	g.t.Helper()
	for _, m := range regexp.MustCompile("(?ms)^```"+language+"\n(.*?)\n```$").FindAllStringSubmatch(g.section(heading), -1) {
		if strings.Contains(m[1], has) {
			return m[1]
		}
	}
	g.t.Fatalf("the step %q has no %s with %q", heading, language, has)
	return ""
}

// source fills in a field that has an editor. The editor is off: internal/ui/code has its tests.
func (g *guide) source(field, label, text string) {
	g.t.Helper()
	g.alice.In(".source:has(> #"+field+")").Fill(label, text)
}

// publicKey copies the line of the key that signs published code.
func (g *guide) publicKey() string {
	g.t.Helper()
	g.menu("System")
	g.follow("Signing keys")
	return browser.Get[string](g.alice, `[...document.querySelectorAll("section")].find((s) => s.querySelector("h2")?.textContent.trim() === "Published code")
		.querySelector("[data-copy*=':']").dataset.copy`)
}

// docs/code.md, from an empty collection to a call, and then to another key.
func TestCode(t *testing.T) {
	t.Parallel()
	const project = "Customer support"
	g := open(t, "code.md", project)
	bob := g.in.Tab()
	bob.SignIn("bob") // "He has to have signed in once, so that you find him."

	g.has("Open *System*, *Signing keys* and look for *Published code*. Copy the line below the ID.", "`executor.manifest_keys` of every executor, and restart them")
	first := g.publicKey()
	g.executor.lead(runExecutor(t, g.certs, first))

	g.has("open *Workspaces*, *New workspace*", "Press *Create workspace*, then *Open files* and *New text file*. Call it `onboarding/first-day.md`")
	g.menu("Workspaces")
	g.follow("New workspace")
	g.fill("2. Have something to read", nil)
	g.follow("Create workspace")
	g.follow("Open files")
	g.follow("New text file")
	g.alice.Fill("Name", "onboarding/first-day.md")
	g.alice.Fill("Content", g.block("2. Have something to read", "markdown", "badge"))
	g.follow("Create file")

	g.has("Open *Code*, *New collection*", "press *Create collection*")
	g.menu("Code")
	g.alice.In(".head").Follow("New collection")
	g.look()
	g.fill("3. Create the collection", nil)
	g.follow("Create collection")

	const write = "4. Write the tool"
	g.has("Press *New item*, choose *Tool*")
	g.first("items", "New item")
	g.follow("Tool")
	for _, m := range row.FindAllStringSubmatch(g.section(write), -1) {
		switch label, value := m[1], strings.TrimSpace(m[2]+m[3]); label {
		case "Short name", "Title":
			g.alice.Fill(label, value)
		case "Description": // the arguments below have one as well
			g.alice.In(".field:has(> #f-about)").Fill(label, value)
		}
	}
	g.alice.In(".source:has(> #f-code)").Click("Use a plain text field") // it stays like this, on every page
	g.source("f-code", "Program", g.block(write, "python", "def main"))
	argument := regexp.MustCompile("(?m)^\\| `([a-z]+)` \\| ([A-Za-z]+) \\| `([^`]+)` \\| (Yes|No) \\|$").FindStringSubmatch(g.section(write))
	if argument == nil {
		t.Fatal("the guide has no argument")
	}
	line := g.alice.In("#f-in > .joined:has(+ .joined)")
	for i, label := range []string{"Name", "Type", "Description", "Needed"} {
		line.Fill(label, argument[i+1])
	}
	g.has("tick `files.read` and write `handbook` into *Workspaces*")
	g.alice.Click("files.read")
	g.alice.In("#f-workspace").Eval(`{ const i = document.querySelector("#f-workspace input"); i.value = "handbook"; i.dispatchEvent(new Event("input", { bubbles: true })) }`)
	g.has("Press *Create as a draft*", "Then press *Check*", "*Save and try it*")
	g.follow("Create as a draft")
	g.follow("Check")
	g.alice.See("The check has found no problem")
	g.follow("Save and try it")

	const try = "5. Try it without touching anything"
	g.source("f-input", "Arguments", g.block(try, "json", "path"))
	g.follow("Run")
	g.alice.See("No answer fits this call.", "files.read")
	g.has("Press *Add an answer for this call*, and write as its *Result*")
	g.follow("Add an answer for this call")
	g.alice.Fill("Result", g.block(try, "json", "content"))
	g.follow("Run")
	g.alice.See("It finished", "The first day", "Get your badge at the front desk.")
	g.has("Open *Keep this as a test case*, call it `A page with a title`, and press *Keep it*")
	g.alice.Click("Keep this as a test case")
	g.alice.Fill("Name of the test case", "A page with a title")
	g.follow("Keep it")

	g.makeRole("6. Let somebody review it", "code-reviewer")
	g.assign("code-reviewer", project, "bob")
	version := func() {
		t.Helper()
		g.menu("Code")
		g.alice.In("main").Follow("Support tools")
		g.alice.In("main").Follow("Summary of a page")
		g.alice.In("#versions").Follow("Version 1")
		g.look()
	}
	g.has("Go to the tool, open its version 1, and press *Submit for review*")
	version()
	g.follow("Submit for review")
	g.alice.Decide("Submit for review")
	g.alice.See("Version 1 is in review.", "Take it back")
	g.look()

	bob.Open("/")
	bob.Follow("Reviews")
	bob.Follow("Summary of a page, version 1")
	bob.See("Written by alice", "The check has found no problem", "Use it to find out whether a page is the right one", "Reads files in the workspace handbook", "def main(input):")
	g.seen.WriteString(strings.Join(strings.Fields(bob.Text()), " ") + "\n")
	bob.Decide("Approve")
	bob.See("Version 1 is approved.")
	bob.Miss("Publish")

	g.has("Open the version again and press *Publish*")
	version()
	g.follow("Publish")
	g.alice.Decide("Publish")
	g.alice.See("Version 1 is published.")

	g.has("needs the scopes `code:run` and `files:read`")
	app := g.connect(g.role("8. Allow it", "page-reader", project, "Run stored tools", "Read files in workspaces"), "support_page_summary", "files_read")
	page := map[string]any{"path": "onboarding/first-day.md"}
	g.answer(app, "support_page_summary", page, "The first day", "Get your badge at the front desk.")
	g.names()

	// "To change it by the rules", but at once, because the other way takes some minutes.
	b, err := os.ReadFile("../../docs/code.md")
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "\n## The signing key\n")
	g.steps, _, _ = strings.Cut(text, "\n## ")
	g.publicKey()
	g.alice.In("section:has([data-copy^='" + strings.SplitN(first, ":", 2)[0] + "'])").Click("Replace at once")
	g.alice.Fill("Type replace to confirm", "replace")
	g.alice.In("dialog[open]").Follow("Replace at once")
	g.look()
	second := g.publicKey()
	if first == second {
		t.Fatal("there is no new key")
	}
	g.executor.lead(runExecutor(t, g.certs, first, second))
	g.follow("Which key has signed how many versions")
	g.has("**beside the old one**", "press *Sign again* beside the old key, and then *Sign them with the new key*", "take its line out of the settings of the executors")
	g.alice.Click("Sign again what " + strings.SplitN(first, ":", 2)[0] + " has signed")
	g.alice.Decide("Sign them with the new key")
	g.alice.See("1 version was signed with the new key")
	g.executor.lead(runExecutor(t, g.certs, second))
	g.answer(app, "support_page_summary", page, "The first day")
	g.names()

	g.walk([]string{"/code", "/reviews", "/new/collection", "/new/item", "/new/test", "/system/signatures"}, false,
		"/reviews", "/new/collection", "/new/item/*", "/new/test/*/*", "/code/*/edit", "/code/*/items/*/draft", "/code/*/items/*/tests/*", "/code/*", "/code/*/items/*", "/code/*/items/*/versions/*", "/code/*/items/*/versions/*/changes", "/code/*/items/*/versions/*/try", "/code/*/items/*/tests", "/new/item/*?kind")
}

// The short part of docs/getting-started.md, by one person alone.
func TestFirstTool(t *testing.T) {
	t.Parallel()
	const project = "Customer support"
	g := open(t, "code.md", project)
	b, err := os.ReadFile("../../docs/getting-started.md")
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "\n### A tool of your own\n")
	text, _, ok := strings.Cut(text, "\n## ")
	if !ok {
		t.Fatal("docs/getting-started.md has no part about a tool of your own")
	}
	const heading = "A tool of your own"
	g.steps = "\n### " + heading + "\n" + strings.Join(strings.Split(text, "\n   "), "\n") // without the indent of the list
	g.executor.lead(runExecutor(t, g.certs, g.publicKey()))
	g.menu("Agents")
	g.first("agents", "New agent")
	g.alice.Fill("Name", "My assistant")
	g.alice.Fill("Short name", "my-assistant")
	g.follow("Create agent")

	g.has("the name `Desk`, the short name `desk`", "write `Small tools` as the description", "*Publishing needs a review* off")
	g.menu("Code")
	g.alice.In(".head").Follow("New collection")
	g.look()
	g.alice.Fill("Name", "Desk")
	g.alice.Fill("Short name", "desk")
	g.pick("Project", project)
	g.alice.Fill("Description", "Small tools")
	g.alice.Click("Publishing needs a review")
	g.follow("Create collection")

	about := regexp.MustCompile("the description\\s+`([^`]+)`").FindStringSubmatch(g.steps)
	if about == nil {
		t.Fatal("the tool of the guide has no description")
	}
	g.has("the short name `greet`, the title `Greeting`", "Leave the program and its argument")
	g.first("items", "New item")
	g.follow("Tool")
	g.alice.Fill("Short name", "greet")
	g.alice.Fill("Title", "Greeting")
	g.alice.In(".field:has(> #f-about)").Fill("Description", about[1])
	g.follow("Create as a draft")
	g.menu("Code")
	g.alice.In("main").Follow("Desk")
	g.alice.In("main").Follow("Greeting")
	g.alice.In("#versions").Follow("Version 1")
	g.look()
	for _, step := range []string{"Submit for review", "Publish"} {
		g.follow(step)
		g.alice.Decide(step)
		g.look()
	}
	g.alice.See("Version 1 is published.")

	g.makeRole(heading, "greeter")
	g.assign("greeter", project, "My assistant")
	g.has("choose `My assistant` and the tool `desk_greet`, write a name and press *Run the tool*")
	g.menu("Tool console")
	g.alice.In("main").Follow("desk_greet")
	g.look()
	g.alice.Fill("name", "Ada")
	g.follow("Run the tool")
	g.alice.See("Hello, Ada")
	g.menu("Audit log")
	g.alice.See("desk_greet")
	g.names()
}

// What docs/code.md says about the functions, the kinds of errors and the roles is what there is, and its programs are programs.
func TestCodeReference(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../docs/code.md")
	if err != nil {
		t.Fatal(err)
	}
	guide := string(b)

	told := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^\\| `((?:files|repo|http|kv)\\.[a-z_]+)(\\([^`]*\\))` \\| (.*) \\|$").FindAllStringSubmatch(guide, -1) {
		told[m[1]] = m[1] + m[2]
		f := codestore.FunctionOf(m[1])
		if f == nil {
			t.Errorf("there is no function %s", m[1])
			continue
		}
		if says := strings.HasPrefix(m[3], "Changes something."); says != f.Changes {
			t.Errorf("%s changes something: %v, and the guide says %v", f.Name, f.Changes, says)
		}
	}
	for _, f := range codestore.Functions {
		if told[f.Name] != f.Signature() {
			t.Errorf("the guide has %q instead of %q", told[f.Name], f.Signature())
		}
	}

	var kinds []string
	_, errors, _ := strings.Cut(guide, "| `kind` | Meaning |")
	errors, _, _ = strings.Cut(errors, "\n\n")
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|").FindAllStringSubmatch(errors, -1) {
		kinds = append(kinds, m[1])
	}
	want := []string{"failed"}
	for _, k := range []core.Kind{core.Invalid, core.NotFound, core.Forbidden, core.Conflict, core.Limited, core.TooLarge, core.Timeout, core.Unavailable, core.Upstream} {
		want = append(want, string(k))
	}
	if slices.Sort(kinds); !slices.Equal(kinds, slices.Sorted(slices.Values(want))) {
		t.Errorf("the guide has the kinds %q", kinds)
	}

	roles := 0
	for _, m := range regexp.MustCompile("(?ms)^```json\n(\\[.*?)\n```$").FindAllStringSubmatch(guide, -1) {
		roles++
		if _, err := authz.ParseGrants([]byte(m[1])); err != nil {
			t.Errorf("%v in the role\n%s", err, m[1])
		}
	}
	if roles != 4 {
		t.Errorf("%d roles were read", roles)
	}

	run := testexecutor.Start(t, executor.Options{Worker: worker})
	programs := regexp.MustCompile("(?ms)^```python\n(.*?)^```$").FindAllStringSubmatch(guide, -1)
	modules := map[string]string{"support/text": "def shorten(s):\n    return s[:200]\n"}
	for _, m := range programs {
		text := m[1]
		if !strings.Contains(text, "def main") {
			text += "\ndef main(input):\n    pass\n"
		}
		p := executorv1.Program_builder{Source: &text, Modules: modules}.Build()
		found, err := run.Check(t.Context(), p)
		if err != nil || len(found.GetProblems()) > 0 {
			t.Errorf("%v %v in\n%s", err, found.GetProblems(), text)
		}
		for _, f := range found.GetFunctionsUsed() {
			if codestore.FunctionOf(f) == nil {
				t.Errorf("there is no function %s", f)
			}
		}
	}
	if len(programs) != 4 {
		t.Errorf("%d programs were read", len(programs))
	}

	limits := map[string]bool{"256 KiB, and 100 modules": codestore.MaxSource == 256<<10 && codestore.MaxModules == 100, "4,000 characters": codestore.MaxText == 4000, "200 of each": codestore.MaxNames == 200}
	for _, text := range slices.Sorted(maps.Keys(limits)) {
		if !limits[text] || !strings.Contains(guide, "| "+text+" |") {
			t.Errorf("the limit is not %s", text)
		}
	}
	for _, m := range regexp.MustCompile("(?ms)^```json\n(\\{.*?)\n```$").FindAllStringSubmatch(guide, -1) {
		if !json.Valid([]byte(m[1])) {
			t.Errorf("this is no JSON:\n%s", m[1])
		}
	}
}
