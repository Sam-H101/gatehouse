package access_test

import (
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

func open(t *testing.T, a *app) *browser.Tab {
	t.Helper()
	tab := browser.Serve(t, a).Tab()
	tab.Open("/")
	tab.Follow("Continue with Example")
	return tab
}

// The pictures of every page, with nothing in it, with some and with what does not want to fit.
func TestScreens(t *testing.T) {
	w := small()
	denied := w.event(bob, w.agents[0].ID, "files_write", audit.Deny, 6)
	for _, x := range []struct{ name, path string }{
		{"people", ui.PeoplePath},
		{"person", ui.PersonPath(bob)},
		{"person-disabled", ui.PersonPath(carol)},
		{"groups", ui.GroupsPath},
		{"group", ui.GroupPath(w.groups[1].ID)},
		{"group-of-provider", ui.GroupPath(w.groups[0].ID)},
		{"agents", ui.AgentsPath},
		{"agent", ui.AgentPath("nightly")},
		{"agent-edit", ui.AgentPath("nightly") + "/edit"},
		{"agent-new", ui.NewPath("agent")},
		{"projects", ui.ProjectsPath},
		{"project", ui.ProjectPath("web-shop")},
		{"project-new", ui.NewPath("project")},
		{"roles", ui.RolesPath},
		{"role", ui.RolePath(w.named("draft-writer").ID)},
		{"role-json", ui.RolePath(w.named("draft-writer").ID) + "?view=json"},
		{"role-edit", ui.RolePath(w.named("file-reader").ID) + "/edit"},
		{"role-new", ui.NewPath("role")},
		{"bindings", ui.BindingsPath},
		{"binding-new", ui.NewPath("binding") + "?who=agent:nightly"},
		{"tokens", ui.TokensPath + "?ended=true"},
		{"token-new", ui.NewPath("token") + "?agent=nightly"},
		{"matrix", ui.MatrixPath},
		{"simulator", ui.SimulatorPath},
		{"why", ui.WhyPath(denied)},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, newApp(t, w))
			tab.Open(x.path)
			tab.Screens("access-" + x.name)
			tab.Walk()
		})
	}
}

// The pages that only exist after somebody has done something.
func TestStates(t *testing.T) {
	edit := func(role string) func(w *world) string {
		return func(w *world) string { return ui.RolePath(w.named(role).ID) + "/edit" }
	}
	at := func(path string) func(*world) string { return func(*world) string { return path } }
	for _, x := range []struct {
		name string
		path func(*world) string
		do   func(tab *browser.Tab, w *world)
	}{
		{"editor-open", edit("draft-writer"), func(tab *browser.Tab, _ *world) {
			tab.Follow("Edit grant 1")
			tab.See("In plain words", "At most 10 calls a minute")
		}},
		{"editor-days", edit("draft-writer"), func(tab *browser.Tab, _ *world) {
			tab.Follow("Edit grant 1")
			tab.Fill("The person can switch that off for up to so many days", "400")
			tab.See("“400” is not a number of days from 1 to 365.")
		}},
		{"editor-new-grant", edit("file-reader"), func(tab *browser.Tab, _ *world) {
			tab.Follow("Add a grant")
			tab.Fill("With what", "files_*")
			tab.See("Can use any tool whose name begins with files_")
		}},
		{"editor-fault", at(ui.NewPath("role")), func(tab *browser.Tab, _ *world) {
			tab.Follow("Add a grant")
			tab.Click("Only at certain hours")
			tab.Fill("From", "8 am")
			tab.Expect(400)
			tab.Follow("Done")
		}},
		{"editor-json", edit("draft-writer"), func(tab *browser.Tab, _ *world) {
			tab.Follow("Edit as JSON")
			tab.See("Grants as JSON")
		}},
		{"review", edit("file-reader"), func(tab *browser.Tab, _ *world) {
			tab.Fill("Description", "Reads files.")
			tab.Follow("Remove grant 3")
			tab.Follow("Review the changes")
			tab.See("Who is affected")
		}},
		{"conflict", edit("file-reader"), func(tab *browser.Tab, w *world) {
			tab.Follow("Remove grant 2")
			w.change("file-reader", func(r *admin.Role) { r.Description = "Changed by somebody else."; r.Grants = r.Grants[1:] })
			tab.Expect(409)
			tab.Follow("Review the changes")
			tab.See("What they changed", "What you changed")
		}},
		{"answer", at(ui.SimulatorPath), func(tab *browser.Tab, _ *world) {
			tab.Fill("Person", "Bob")
			tab.Click("Bob Example")
			tab.Fill("Agent", "Release")
			tab.Click("Release notes")
			tab.Fill("Tool", "files_read")
			tab.Click("files_read")
			tab.Fill("Argument", "path")
			tab.Fill("Value", "docs/plan.md")
			tab.Follow("Ask")
			tab.See("Yes, this is allowed")
		}},
		{"token-made", at(ui.NewPath("token") + "?agent=nightly"), func(tab *browser.Tab, _ *world) {
			tab.Fill("Name", "Build server")
			tab.Click("Read files")
			tab.Follow("Create token")
		}},
		{"token-fault", at(ui.NewPath("token")), func(tab *browser.Tab, _ *world) {
			tab.Fill("Name", "Build server")
			tab.Fill("Agent", "Nobody")
			tab.Click("Read files")
			tab.Fill("Only from these networks", "office")
			tab.Expect(400)
			tab.Follow("Create token")
		}},
		{"disable-person", at(ui.PersonPath(bob)), func(tab *browser.Tab, _ *world) {
			tab.Click("Disable")
			tab.See("Disable Bob Example?")
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			w := small()
			tab := open(t, newApp(t, w))
			tab.Show(browser.Desktop, false)
			tab.Open(x.path(w))
			x.do(tab, w)
			tab.Screens("access-state-" + x.name)
			if x.name == "disable-person" {
				return // a dialog keeps the keyboard to itself
			}
			tab.Eval(`document.body.tabIndex = -1; document.body.focus()`) // the page has put the focus on what is new
			tab.Walk()
		})
	}
}

// The same pages with nothing, with much and with names that break things.
func TestExtremes(t *testing.T) {
	pages := map[string]func(*world) string{
		"people":        func(*world) string { return ui.PeoplePath },
		"person":        func(w *world) string { return ui.PersonPath(w.users[len(w.users)-1].ID) },
		"groups":        func(*world) string { return ui.GroupsPath },
		"group":         func(w *world) string { return ui.GroupPath(w.groups[0].ID) },
		"agents":        func(*world) string { return ui.AgentsPath },
		"agent":         func(w *world) string { return ui.AgentPath(w.agents[0].Slug) },
		"roles":         func(*world) string { return ui.RolesPath },
		"role":          func(w *world) string { return ui.RolePath(w.roles[len(w.roles)-1].ID) },
		"role-edit":     func(w *world) string { return ui.RolePath(w.roles[len(w.roles)-1].ID) + "/edit" },
		"bindings":      func(*world) string { return ui.BindingsPath },
		"projects":      func(*world) string { return ui.ProjectsPath },
		"project":       func(w *world) string { return ui.ProjectPath(w.projects[0].Slug) },
		"tokens":        func(*world) string { return ui.TokensPath },
		"matrix":        func(*world) string { return ui.MatrixPath },
		"matrix-people": func(*world) string { return ui.MatrixPath + "?kind=user" },
	}
	for name, x := range map[string]struct {
		world func() *world
		pages string
	}{
		"empty":   {func() *world { w := newWorld(); w.user(alice, "Alice Example"); return w }, "person groups agents bindings projects tokens matrix"},
		"crowd":   {crowd, "people role role-edit matrix"},
		"awkward": {awkward, "people person groups group agents agent roles role role-edit bindings projects project tokens matrix matrix-people"},
	} {
		for _, page := range strings.Fields(x.pages) {
			t.Run(name+"/"+page, func(t *testing.T) {
				t.Parallel()
				w := x.world()
				tab := open(t, newApp(t, w))
				tab.Open(pages[page](w))
				tab.Screens("access-" + name + "-" + page)
			})
		}
	}
}
