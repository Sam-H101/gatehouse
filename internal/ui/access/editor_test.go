package access_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// editing is somebody at the editor of a role: each step sends what is on the page, like a browser.
type editing struct {
	*visitor
	path string
	page answer
}

func (v *visitor) edit(path string) *editing {
	v.t.Helper()
	e := &editing{v, path, v.get(path)}
	if e.page.status != http.StatusOK {
		v.t.Fatalf("%s: %d\n%s", path, e.page.status, e.page.text())
	}
	e.path, _, _ = strings.Cut(path, "?")
	return e
}

func (e *editing) step(do string, status int, pairs ...string) answer {
	e.t.Helper()
	a := e.change(e.page, e.path, append([]string{"do", do}, pairs...)...)
	if a.status != status {
		e.t.Fatalf("%s: %d, not %d\n%s", do, a.status, status, a.text())
	}
	if status != http.StatusSeeOther {
		e.page = a
	}
	return a
}

func grantsOf(t *testing.T, r *admin.Role) string {
	t.Helper()
	b, err := authz.FormatGrants(r.Grants)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	ok       = http.StatusOK
	wrong    = http.StatusBadRequest
	conflict = http.StatusConflict
	left     = http.StatusSeeOther
)

func TestEditorMakesARole(t *testing.T) {
	w := small()
	e := newApp(t, w).visitor(t).edit(ui.NewPath("role"))
	e.step("add", ok, "name", "docs-writer", "description", "Writes documents.").has("New grant", "Fill in the fields", `id="grant-resources"`, `value="tool/files_*"`)
	e.step("close", ok,
		"resource", "files_write", "arg", "path", "pattern", "docs/**", "arg", "path", "pattern", "notes/**", "arg", "", "pattern", "", "networks", "192.0.2.7",
		"from", "8", "to", "6 pm", "zone", "Europe/Berlin", "days", "mon", "days", "tue", "confirm", "user", "remember_days", "30", "per_day", "1 000",
	).has("Can use the tool files_write", "Only when path fits docs/** or notes/**", "Only from 192.0.2.7/32", "Only on Monday and Tuesday from 08:00 to 18:00 (Europe/Berlin)",
		"The person has to confirm each call, but can switch that off for up to 30 days", "At most 1\u202f000 calls a day", `value="docs-writer"`, "Writes documents.")
	e.step("add", ok)
	e.step("close", ok, "effect", "deny", "action", "workspace:read", "resource", "secret/**").has("Can never see the workspace secret")
	if c := w.changes(); len(c) > 0 {
		t.Fatalf("stored before the end: %q", c)
	}
	e.step("save", left).done(ui.RolePath(w.named("docs-writer").ID), "The role docs-writer was created. Give it to somebody next.")
	want := `[{"action":"tool:call","resource":"tool/files_write","where":{"path":["docs/**","notes/**"]},"networks":["192.0.2.7/32"],` +
		`"hours":{"from":"08:00","to":"18:00","days":["mon","tue"],"zone":"Europe/Berlin"},"confirm":"user","remember_days":30,"limits":{"per_day":1000}},{"effect":"deny","action":"workspace:read","resource":"workspace/secret/**"}]`
	parsed, err := authz.ParseGrants([]byte(want))
	if err != nil {
		t.Fatal(err)
	}
	if got := grantsOf(t, w.named("docs-writer")); got != grantsOf(t, &admin.Role{Grants: parsed}) {
		t.Errorf("%s\nnot %s", got, want)
	}
}

// What is wrong with a grant is said at its fields, and nothing around it is lost.
func TestEditorKeepsWhatIsWrong(t *testing.T) {
	w := small()
	role := w.named("draft-writer")
	e := newApp(t, w).visitor(t).edit(ui.RolePath(role.ID) + "/edit")
	e.step("edit-0", ok).has(`value="tool/files_write"`, `value="drafts/**"`, `value="Europe/Berlin"`, `value="200"`)
	for _, do := range []string{"close", "add", "review", "text", "copy-0"} { // every way out of the open grant
		a := e.step(do, wrong, "description", "Kept.", "resource", "", "to", "late", "per_minute", "-3", "arg", "", "pattern", "x/**")
		a.has("Check what you entered", "Kept.", `value="late"`, `value="-3"`, `value="x/**"`, `href="#f-resource"`, `href="#f-to"`, `href="#f-per-minute"`, `href="#f-arg"`, "Grant 1")
	}
	e.step("cancel", ok).has("Only when path fits drafts/** or notes/*.md", "Kept.")
	e.step("add", ok)
	e.step("cancel", ok).hasNot("New grant")
	e.step("add", ok)
	e.step("review", ok).has("The new description: Kept.")
	e.page.hasNot("Added", "Removed") // an empty new grant is not a change
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
}

func TestEditorSteps(t *testing.T) {
	w := small()
	role := w.named("file-reader")
	e := newApp(t, w).visitor(t).edit(ui.RolePath(role.ID) + "/edit")
	e.step("copy-1", ok).has("Grant 3") // the copy is open, below the one that it comes from
	e.step("close", ok, "resource", "whoami").has("Edit grant 4")
	e.step("remove-3", ok).has("Can use the tool whoami")
	e.page.hasNot("Can never")
	e.step("text", ok).has(`"resource": "tool/whoami"`, "Back to the fields")
	e.step("fields", wrong, "json", `[{"action":"tool:call"`).has(`[{"action":"tool:call"`, `href="#f-json"`)
	e.step("fields", wrong, "json", `[{"action":"tool:call","resource":"tool/a","wherever":1}]`)
	e.step("fields", ok, "json", `[{"action":"tool:call","resource":"tool/a"},{"action":"tool:call","resource":"tool/b"}]`).has("Can use the tool a", "Can use the tool b")
	e.step("edit-1", ok, "name", "reader")
	e.step("edit-0", ok, "resource", "tool/c").has("Can use the tool c", `value="tool/a"`) // going to another grant takes the first one over
	e.step("remove-0", ok).hasNot("Can use the tool a")
	e.step("review", ok).has("The name file-reader becomes reader.", "Removed Can use the tool files_read", "Added Can use the tool c", "Who is affected", "1 person, 1 group with 2 members and 1 agent",
		"You have this role yourself")
	if c := w.changes(); len(c) > 0 {
		t.Fatalf("stored before the end: %q", c)
	}
	e.step("back", ok).has("Review the changes", `value="reader"`)
	e.step("review", ok)
	e.step("save", left).done(ui.RolePath(role.ID), "The role reader was changed. It counts for everybody within seconds.")
	if role.Name != "reader" || grantsOf(t, role) != `[{"action":"tool:call","resource":"tool/c"}]` {
		t.Errorf("%s %s", role.Name, grantsOf(t, role))
	}
}

func TestNothingToSave(t *testing.T) {
	w := small()
	e := newApp(t, w).visitor(t).edit(ui.RolePath(w.named("file-reader").ID) + "/edit")
	e.step("review", ok).has("Nothing has changed", "Back to the editor")
	e.page.hasNot("Save role")
}

// A grant that the fields cannot hold is not changed behind anybody's back: it opens as text.
func TestEditorShowsWhatItCannotHoldAsText(t *testing.T) {
	w := small()
	// A condition with a space at its end is something that a field would lose.
	odd := w.role("odd", "", authz.Grant{Action: "tool:call", Resource: "tool/files_read", Where: map[string]authz.OneOrMany{"path": {"a "}}}, authz.Grant{Action: "tool:call", Resource: "tool/whoami"})
	e := newApp(t, w).visitor(t).edit(ui.RolePath(odd.ID) + "/edit")
	e.step("edit-0", ok).has("The fields cannot show grant 1 as it is", `"a "`)
	e.step("review", ok).has("Nothing has changed")
	e.step("back", ok)
	e.step("edit-1", ok).has("Grant 2", `value="tool/whoami"`)
}

func TestRoleThatCannotBeRead(t *testing.T) {
	w := small()
	r := w.role("broken", "", authz.Grant{Action: "tool:call", Resource: "tool/whoami"}, authz.Grant{Action: "teleport:now", Resource: "x"})
	r.Broken = "grant 2: the action is not known"
	v := newApp(t, w).visitor(t)
	v.get(ui.RolesPath).has("Cannot be read")
	v.get(ui.RolePath(r.ID)).has("This role cannot be read", "Everybody who has it is refused everything", "Grant 2: the action is not known.")
	e := v.edit(ui.RolePath(r.ID) + "/edit")
	e.page.has("A part of this role could not be read and is not in the form", "teleport:now", "Can use the tool whoami")
	e.step("review", ok).has("Removed")
	e.step("save", left)
	if len(r.Grants) != 1 {
		t.Errorf("%+v", r.Grants)
	}
}

// Somebody else saves the same role in the meantime. Nothing of either is lost without a question.
func TestConflict(t *testing.T) {
	theirs := func(r *admin.Role) {
		r.Description = "Their words."
		r.Grants = append(r.Grants[:1:1], append(slices.Clone(r.Grants[2:]), authz.Grant{Action: "tool:call", Resource: "tool/whoami"})...) // without files_list
	}
	start := func(t *testing.T) (*world, *editing, *admin.Role) {
		t.Helper()
		w := small()
		r := w.named("file-reader")
		e := newApp(t, w).visitor(t).edit(ui.RolePath(r.ID) + "/edit")
		e.step("remove-2", ok, "name", "reader") // the one that forbids
		return w, e, r
	}
	what := func(e *editing) {
		e.t.Helper()
		e.page.has("Somebody else changed this role", "What they changed The new description: Their words.", "Removed Can use the tool files_list", "Added Can use the tool whoami",
			"What you changed The name file-reader becomes reader.", "Removed Can never use any tool", "Add my changes to theirs", "Replace theirs with mine", "Discard my changes")
	}
	t.Run("merge", func(t *testing.T) {
		w, e, r := start(t)
		w.change("file-reader", theirs)
		e.step("review", conflict)
		what(e)
		e.step("merge", ok).has("Review the changes", "Removed Can never use any tool", "The name file-reader becomes reader.")
		e.page.hasNot("Added", "The new description", "You both changed the same grant")
		e.step("save", left)
		if r.Name != "reader" || r.Description != "Their words." || grantsOf(t, r) != `[{"action":"tool:call","resource":"tool/files_read"},{"action":"tool:call","resource":"tool/whoami"}]` {
			t.Errorf("%s %s", r.Description, grantsOf(t, r))
		}
	})
	t.Run("replace", func(t *testing.T) {
		w, e, r := start(t)
		w.change("file-reader", theirs)
		e.step("review", conflict)
		e.step("mine", ok).has("The new description: Reads files, and nothing else.", "Added Can use the tool files_list", "Removed Can use the tool whoami")
		e.step("save", left)
		if r.Description != "Reads files, and nothing else." || grantsOf(t, r) != `[{"action":"tool:call","resource":"tool/files_read"},{"action":"tool:call","resource":"tool/files_list"}]` {
			t.Errorf("%s %s", r.Description, grantsOf(t, r))
		}
	})
	t.Run("between the review and the button", func(t *testing.T) {
		w, e, r := start(t)
		e.step("review", ok)
		w.change("file-reader", theirs)
		before := grantsOf(t, r)
		e.step("save", conflict)
		what(e)
		if grantsOf(t, r) != before || r.Name != "file-reader" {
			t.Error("it was stored")
		}
	})
	t.Run("the same grant", func(t *testing.T) {
		w := small()
		r := w.named("file-reader")
		e := newApp(t, w).visitor(t).edit(ui.RolePath(r.ID) + "/edit")
		e.step("edit-0", ok)
		e.step("close", ok, "resource", "tool/files_write")
		w.change("file-reader", func(r *admin.Role) { r.Grants = slices.Clone(r.Grants); r.Grants[0].Resource = "tool/files_delete" })
		e.step("review", conflict)
		e.step("merge", ok).has("You both changed the same grant", "Look through all grants before you save", "Added Can use the tool files_write")
	})
	t.Run("a third person", func(t *testing.T) {
		w, e, _ := start(t)
		w.change("file-reader", theirs)
		e.step("review", conflict)
		e.step("merge", ok)
		w.change("file-reader", func(r *admin.Role) { r.Description = "Once more." })
		e.step("save", conflict).has("The new description: Once more.")
		w.change("file-reader", func(r *admin.Role) { r.Name = "taken-over" })
		if c := w.changes(); slices.ContainsFunc(c, func(s string) bool { return strings.HasPrefix(s, "UpdateRole") }) {
			t.Errorf("%q", c)
		}
	})
	t.Run("in the moment of the change", func(t *testing.T) {
		w, e, r := start(t)
		e.step("review", ok)
		w.before = func() { w.change("file-reader", theirs) }
		e.step("save", conflict)
		what(e)
		e.step("merge", ok)
		e.step("save", left)
		if r.Name != "reader" || r.Description != "Their words." {
			t.Errorf("%s: %s", r.Name, r.Description)
		}
	})
	t.Run("not about the revision", func(t *testing.T) {
		w, e, _ := start(t)
		e.step("review", ok)
		w.failing("UpdateRole reader 1", core.Errorf(core.Conflict, "without this role nobody could administer the installation"))
		a := e.step("save", conflict)
		a.has("Without this role nobody could administer the installation", `value="reader"`)
		a.hasNot("Somebody else changed this role")
	})
}

// What the service layer says about grant 2 leads to grant 2.
func TestFaultsInGrantsLeadThere(t *testing.T) {
	w := small()
	e := newApp(t, w).visitor(t).edit(ui.RolePath(w.named("file-reader").ID) + "/edit")
	e.step("remove-0", ok)
	e.step("review", ok)
	w.failing("UpdateRole file-reader 1", invalid("grants/1/resource", "you cannot give more than you have"))
	a := e.step("save", wrong)
	a.has("You cannot give more than you have", `href="#f-grant-1"`, `id="f-grant-1"`)
	if !strings.Contains(a.body, "block bad") {
		t.Errorf("the grant is not marked:\n%s", a.body)
	}
	w.failing("UpdateRole file-reader 1", invalid("grants", "there are too many"))
	e.step("save", wrong).has("There are too many")
}

func TestBuiltInRolesCannotBeChanged(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	r := w.named("member")
	for _, a := range []answer{v.get(ui.RolePath(r.ID) + "/edit"), v.post(ui.RolePath(r.ID)+"/edit", "do", "save", "name", "x"), v.get(ui.RolePath(r.ID) + "/delete"), v.post(ui.RolePath(r.ID)+"/delete", "typed", "member")} {
		if a.status != http.StatusForbidden {
			t.Errorf("%d\n%s", a.status, a.text())
		}
	}
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
	e := v.edit(ui.NewPath("role") + "?from=" + r.ID.String())
	a := e.step("save", left)
	a.done(ui.RolePath(w.named("member-copy").ID), "The role member-copy was created. Give it to somebody next.")
}

// A form that was changed by hand gets an answer, not a crash, and stores nothing.
func TestGarbledForms(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	path := ui.RolePath(w.named("file-reader").ID) + "/edit"
	for _, change := range [][]string{
		{"draft", "%%%"},
		{"draft", "bnVsbA=="},
		{"draft", "eyJ4IjoxfQ"},
		{"base", "x"},
		{"base", "eyJ4IjoxfQ"},
		{"open", "7"},
		{"open", "-1"},
		{"open", "x"},
		{"do", "edit-9"},
		{"do", "edit--1"},
		{"do", "edit"},
		{"do", "copy"},
		{"do", "remove"},
		{"do", "remove-x"},
		{"do", "explode"},
		{"do", ""},
		{"draft", ""},
		{"unknown", "1"},
		{"view", "map"},
	} {
		e := v.edit(path)
		a := e.change(e.page, path, append([]string{"do", "review"}, change...)...)
		if change[0] == "do" {
			a = e.change(e.page, path, change...)
		}
		if a.status != http.StatusBadRequest && a.status != http.StatusOK {
			t.Errorf("%q: %d\n%s", change, a.status, a.text())
		}
		if strings.HasPrefix(change[0], "d") && change[1] != "" && a.status == http.StatusOK {
			t.Errorf("%q: %d\n%s", change, a.status, a.text())
		}
	}
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
}

// After a sign-in the browser puts the fields back and asks for the page with them, however wrong they are.
func TestRestoredDraft(t *testing.T) {
	w := small()
	e := newApp(t, w).visitor(t).edit(ui.RolePath(w.named("file-reader").ID) + "/edit")
	e.step("edit-0", ok)
	e.step(ui.StepRestored, ok, "name", "reader", "resource", "", "from", "late").has("What you entered is back. Nothing was saved yet.", `value="reader"`, `value="late"`, "Grant 1")
	e.step("text", wrong)
	e = e.edit(e.path)
	e.step("text", ok)
	e.step(ui.StepRestored, ok, "json", "[{").has("What you entered is back", "[{")
}

func TestRolesAtTheLimits(t *testing.T) {
	w := small()
	full := w.role("full", "")
	for i := range authz.MaxGrants {
		full.Grants = append(full.Grants, authz.Grant{Action: "tool:call", Resource: fmt.Sprintf("tool/t%03d", i)})
	}
	v := newApp(t, w).visitor(t)
	e := v.edit(ui.RolePath(full.ID) + "/edit")
	e.step("copy-0", wrong).has("at most 200 grants")
	e.step("add", ok)
	e.step("close", wrong, "resource", "one_more").has("at most 200 grants", `value="one_more"`)
	e.step("cancel", ok)
	e.step("remove-199", ok)
	e.step("review", ok).has("Removed Can use the tool t199", "199 grants stay as before")
	e.step("save", left)

	// The largest that can be stored can also be edited, in the fields and as text.
	large := w.role("large", strings.Repeat("ü", 1000))
	for {
		more := append(slices.Clone(large.Grants), authz.Grant{Action: "tool:call", Resource: "tool/x", Where: map[string]authz.OneOrMany{"path": {strings.Repeat("ä", 480) + fmt.Sprint(len(large.Grants))}}})
		if _, err := authz.FormatGrants(more); err != nil {
			break
		}
		large.Grants = more
	}
	if len(large.Grants) < 40 {
		t.Fatalf("it is not large: %d", len(large.Grants))
	}
	e = v.edit(ui.RolePath(large.ID) + "/edit")
	e.step("text", ok, "description", "Smaller.")
	e.step("review", ok).has("The new description: Smaller.")
	e.step("save", left)
}

func (a answer) noMarkup() {
	a.t.Helper()
	if strings.Contains(a.body, "<img") {
		a.t.Errorf("what somebody typed became markup:\n%s", a.body)
	}
}

// The checks that run while somebody types.
func TestLiveChecks(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	grant := func(pairs ...string) answer {
		q := url.Values{}
		for i := 0; i < len(pairs); i += 2 {
			q.Add(pairs[i], pairs[i+1])
		}
		a := v.get(ui.With("/check/grant", q))
		if a.status != ok || strings.Contains(a.body, "<main") {
			t.Fatalf("%q: %d, or more than a part of a page:\n%s", pairs, a.status, a.body)
		}
		return a
	}
	grant("effect", "allow", "action", "tool:call", "resource", "files_*").has("Can use any tool whose name begins with files_", "Now 4 tools: files_list, files_read, files_write, files_delete", `id="grant-resources"`)
	grant("effect", "allow", "action", "tool:call", "resource", "files_*", "arg", "content", "pattern", "x").has("Some of these tools have no argument content, so this never allows them.")
	grant("effect", "deny", "action", "tool:call", "resource", "files_*", "arg", "content", "pattern", "x").has("Some of these tools have no argument content, so they are always forbidden.")
	grant("effect", "allow", "action", "tool:call", "resource", "nothing").has("No tool has such a name at the moment.")
	grant("effect", "allow", "action", "tool:call", "resource", "").has("Say what this is about")
	grant("effect", "allow", "action", "code:read", "resource", "docs").has("but nothing that is in it", "code/drafts/**")
	seen := grant("effect", "allow", "action", "workspace:read", "resource", "docs")
	seen.has("Can see the workspace docs", "workspace/drafts")
	seen.hasNot("in it")
	grant("effect", "allow", "action", "tool:call", "resource", "<img src=x>").noMarkup()
	grant("resource", "a", "resource", "b").hasNot("Can use")
	check := func(text string) answer { return v.get(ui.With("/check/grants", url.Values{"json": {text}})) }
	check(`[{"action":"tool:call","resource":"tool/whoami"}]`).has("Can use the tool whoami")
	check(`[]`).has("This allows nothing.")
	check(`[{"action":"tool:call","resource":"tool/<img src=x>"}]`).noMarkup()
	check(`[{`).hasNot("Can use", "This allows nothing.")
	w.failing("read tools", core.Errorf(core.Forbidden, "no")) // suggestions are a help, and nothing depends on them
	grant("effect", "allow", "action", "tool:call", "resource", "files_*").has("Can use any tool whose name begins with files_")
}
