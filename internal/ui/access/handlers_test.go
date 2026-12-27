package access_test

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/access"
)

// change sends the first form of a page after some of its fields were filled in: pairs of a name and a value. A name twice makes two values.
func (v *visitor) change(page answer, to string, pairs ...string) answer {
	v.t.Helper()
	form := filled(page.body)
	seen := map[string]bool{}
	for i := 0; i < len(pairs); i += 2 {
		if !seen[pairs[i]] {
			form.Del(pairs[i])
		}
		seen[pairs[i]] = true
		form.Add(pairs[i], pairs[i+1])
	}
	return v.send(http.MethodPost, to, form)
}

func picked(field string, id uuid.UUID, text string) []string {
	return []string{field, id.String(), field + "_text", text, field + "_for", text}
}

// Everything that can be opened is there, and says what it is.
func TestPages(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	denied := w.event(bob, w.agents[0].ID, "files_write", audit.Deny, 7)
	allowed := w.event(bob, uuid.UUID{}, "whoami", audit.Allow, 7)
	for path, want := range map[string][]string{
		ui.PeoplePath:                           {"Alice Example", "carol@example.com", "Disabled", "Not known"},
		ui.PeoplePath + "?q=bob":                {"Bob Example"},
		ui.PeoplePath + "?q=nobody":             {"Nobody"},
		ui.PersonPath(bob):                      {"Bob Example", "Engineering", "draft-writer", "Laptop", "Desk Assistant", "Sign out everywhere"},
		ui.PersonPath(alice):                    {"This is you."},
		ui.PersonPath(carol):                    {"This person is disabled", "Enable", "Not known", "No browser at the moment"},
		ui.GroupsPath:                           {"Engineering", "Support"},
		ui.GroupPath(w.groups[0].ID):            {"belongs to login.example.com", "file-reader", "Bob Example"},
		ui.GroupPath(w.groups[1].ID):            {"Add a person", "Remove"},
		ui.AgentsPath:                           {"Nightly report", "For people and on its own"},
		ui.AgentPath("nightly"):                 {"This agent changes things without a person", "Build server", "New API token"},
		ui.AgentPath("release-notes"):           {"Desk Assistant", "Laptop"},
		ui.ProjectsPath:                         {"Web shop"},
		ui.ProjectPath("web-shop"):              {"Who has a role here", "Bob Example"},
		ui.RolesPath:                            {"administrator", "Built in", "For the project"},
		ui.RolePath(w.named("draft-writer").ID): {"Can use the tool files_write", "Only when path fits drafts/** or notes/*.md", "1 person and 1 agent have this role"},
		ui.RolePath(w.named("shop-reader").ID):  {"For the project Web shop", "Nobody has this role"},
		ui.RolePath(w.named("draft-writer").ID) + "?view=json": {`"resource": "tool/files_write"`},
		ui.BindingsPath:                         {"Set in the configuration", "Web shop", "Ended"},
		ui.TokensPath:                           {"Build server", "Ends soon", "on its own", "for Bob Example"},
		ui.TokensPath + "?ended=true":           {"Old script", "Expired"},
		ui.MatrixPath:                           {"Release notes", "files_read: With conditions", "files_write: Asks a person"},
		ui.MatrixPath + "?kind=user&tools=repo": {"Bob Example", "repo_search: Not allowed"},
		ui.MatrixPath + "?kind=group":           {"Engineering"},
		ui.SimulatorPath:                        {"Ask what would happen"},
		ui.WhyPath(denied):                      {"Why was this denied?", "No, this is denied", "What the roles of the person say", "What the roles of the agent say"},
		ui.WhyPath(allowed):                     {"Why was this allowed?"},
		ui.NewPath("binding") + "?who=agent:nightly&role=" + w.named("file-reader").ID.String() + "&project=data": {"Nightly report", "file-reader", "Data platform"},
		ui.NewPath("token") + "?agent=nightly":                              {"Nightly report", "90 days"},
		ui.NewPath("role") + "?from=" + w.named("draft-writer").ID.String(): {"draft-writer-copy", "This is a copy of the role draft-writer"},
	} {
		a := v.get(path)
		if a.status != http.StatusOK {
			t.Errorf("%s: %d\n%s", path, a.status, a.text())
			continue
		}
		a.has(want...)
	}
	v.get(ui.TokensPath).hasNot("Old script")
	v.get(ui.PeoplePath + "?q=bob").hasNot("Alice Example alice")
	if c := v.app.changes(); len(c) > 0 {
		t.Errorf("looking at pages has changed something: %q", c)
	}
}

func TestWhatIsNotThere(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	group := w.groups[1].ID
	for _, path := range []string{
		ui.PersonPath(id(99)), ui.PeoplePath + "/bob", ui.PersonPath(id(99)) + "/disable", ui.GroupPath(id(99)), ui.GroupsPath + "/x/edit", ui.GroupPath(id(99)) + "/delete",
		ui.GroupPath(group) + "/remove/" + id(99).String(), ui.GroupPath(group) + "/remove/x", ui.AgentPath("nobody"), ui.AgentPath("nobody") + "/edit", ui.AgentPath("nobody") + "/delete",
		ui.ProjectPath("nothing"), ui.ProjectPath("web"), ui.ProjectPath("nothing") + "/delete", ui.RolePath(id(99)), ui.RolesPath + "/x/edit", ui.RolePath(id(99)) + "/delete",
		ui.NewPath("role") + "?from=" + id(99).String(), ui.NewPath("role") + "?from=x", ui.NewPath("binding") + "?who=user:x", ui.NewPath("binding") + "?who=robot:" + bob.String(),
		ui.NewPath("binding") + "?who=user:" + id(99).String(), ui.NewPath("binding") + "?who=group:" + id(99).String(), ui.NewPath("binding") + "?who=agent:nobody",
		ui.NewPath("binding") + "?role=" + id(99).String(), ui.NewPath("binding") + "?project=nothing", ui.NewPath("token") + "?agent=nobody",
		ui.BindingsPath + "/" + id(99).String() + "/remove", ui.BindingsPath + "/x/remove", ui.TokensPath + "/" + id(99).String() + "/revoke", ui.TokensPath + "/x/revoke",
		ui.WhyPath(id(99)), ui.SimulatorPath + "/event/x",
	} {
		if a := v.get(path); a.status != http.StatusNotFound {
			t.Errorf("%s: %d\n%s", path, a.status, a.text())
		}
	}
	for _, path := range []string{ui.BindingsPath + "?who=x&who_text=x&who_for=x", ui.TokensPath + "?agent=x&agent_text=x&agent_for=x", ui.TokensPath + "?ended=perhaps", ui.MatrixPath + "?kind=robot"} {
		if a := v.get(path); a.status != http.StatusBadRequest {
			t.Errorf("%s: %d\n%s", path, a.status, a.text())
		}
	}
}

// A name that somebody typed into a filter and did not choose from the list must not leave the list as it was.
func TestTypedNamesInFilters(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	for _, c := range []struct {
		path   string
		status int
		has    []string
		not    []string
	}{
		{ui.BindingsPath + "?who_text=nightly", 200, []string{"Nightly report", "draft-writer"}, []string{"Engineering", "administrator"}},
		{ui.BindingsPath + "?role_text=administrator", 200, []string{"Alice Example"}, []string{"Engineering"}},
		{ui.BindingsPath + "?project_text=web-shop", 200, []string{"draft-writer"}, []string{"Engineering"}},
		{ui.BindingsPath + "?who_text=Zoe", 400, []string{"Nothing was looked up", "Nothing fits “Zoe”.", "Clear"}, []string{"Engineering"}},
		{ui.BindingsPath + "?who_text=Example", 400, []string{"More than one fits.", "Alice Example", "Bob Example"}, []string{"Engineering"}},
		// A name that no longer belongs to the chosen id counts, and not the id.
		{ui.BindingsPath + "?who=user:" + alice.String() + "&who_for=Alice+Example&who_text=nightly", 200, []string{"Nightly report"}, []string{"administrator"}},
		{ui.TokensPath + "?agent_text=release-notes", 200, []string{"Laptop"}, []string{"Build server"}},
		{ui.TokensPath + "?user_text=Bob", 200, []string{"Laptop"}, []string{"Build server"}},
		{ui.TokensPath + "?user_text=Zoe", 400, []string{"Nothing was looked up", "Nothing fits “Zoe”."}, []string{"Laptop", "Build server"}},
	} {
		a := v.get(c.path)
		if a.status != c.status {
			t.Errorf("%s: %d", c.path, a.status)
		}
		text := a.text()
		for _, x := range c.has {
			if !strings.Contains(text, x) {
				t.Errorf("%s does not say %q:\n%s", c.path, x, text)
			}
		}
		_, rows, _ := strings.Cut(a.body, `class="list"`)
		for _, x := range c.not {
			if strings.Contains(rows, x) {
				t.Errorf("%s shows %q", c.path, x)
			}
		}
	}
}

// What the service layer refuses is refused on every page, whatever the page shows.
func TestRefusals(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	no := core.Errorf(core.Forbidden, "you may not do this")
	for _, x := range []struct{ call, path string }{
		{"read users", ui.PeoplePath},
		{"read user", ui.PersonPath(bob)},
		{"read groups", ui.GroupsPath},
		{"read group", ui.GroupPath(w.groups[0].ID)},
		{"read agents", ui.AgentsPath},
		{"read agent", ui.AgentPath("nightly")},
		{"read projects", ui.ProjectsPath},
		{"read projects", ui.ProjectPath("web-shop")},
		{"read roles", ui.RolesPath},
		{"read role", ui.RolePath(w.roles[2].ID)},
		{"read bindings", ui.BindingsPath},
		{"read tokens", ui.TokensPath},
		{"read matrix", ui.MatrixPath},
		{"read event", ui.WhyPath(w.event(bob, uuid.UUID{}, "whoami", audit.Deny, 7))},
	} {
		w.failing(x.call, no)
		if a := v.get(x.path); a.status != http.StatusForbidden || strings.Contains(a.text(), "Bob Example") {
			t.Errorf("%s: %d\n%s", x.path, a.status, a.text())
		}
		w.failing(x.call, nil)
	}
	if a := v.send(http.MethodGet, ui.PeoplePath, nil); a.status != http.StatusOK {
		t.Errorf("%d", a.status)
	}
	v.token = "nobody"
	if a := v.get(ui.PersonPath(bob)); a.status != http.StatusUnauthorized || strings.Contains(a.body, "Bob Example") {
		t.Errorf("without a sign-in: %d\n%s", a.status, a.text())
	}
	if a := v.post(ui.PersonPath(bob) + "/disable"); a.status < 400 {
		t.Errorf("without a sign-in: %d", a.status)
	}
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
}

// Whoever may see people but neither tokens nor consents gets the page without those parts. A failure is not the same as that.
func TestPartsThatNotEverybodySees(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	v.get(ui.PersonPath(bob)).has("API tokens Made by", "Connected apps Apps")
	w.failing("read tokens", core.Errorf(core.Forbidden, "no"))
	w.failing("read consents", core.Errorf(core.MissingScope, "no"))
	a := v.get(ui.PersonPath(bob))
	a.has("Bob Example", "Engineering")
	a.hasNot("Laptop", "Desk Assistant", "Made by this person")
	v.get(ui.AgentPath("nightly")).hasNot("Build server", "New API token")
	w.failing("read tokens", core.Errorf(core.Unavailable, "the database does not answer"))
	if a := v.get(ui.PersonPath(bob)); a.status != http.StatusServiceUnavailable {
		t.Errorf("%d: a failure looks like a page without tokens", a.status)
	}
}

// Nobody is offered a button that the service layer would refuse. That it refuses is tested there: this is about manners, not about security.
func TestButtonsFollowTheRights(t *testing.T) {
	w := small()
	a := newApp(t, w)
	v := a.visitor(t)
	pages := map[string][]string{
		ui.PeoplePath: nil, ui.PersonPath(bob): {"Assign a role", "/disable", "/end-sessions", "Remove"}, ui.GroupsPath: {"New group"},
		ui.GroupPath(w.groups[1].ID): {"Assign a role", "Edit", "Delete group", "Add to the group", "/remove/"}, ui.AgentsPath: {"New agent"},
		ui.AgentPath("nightly"): {"Assign a role", "/edit", "/disable", "Delete agent", "New API token", "Remove", "Revoke"}, ui.ProjectsPath: {"New project"},
		ui.ProjectPath("web-shop"): {"Assign a role here", "/edit", "Delete project"}, ui.RolesPath: {"New role"},
		ui.RolePath(w.named("file-reader").ID): {"Give it to somebody", "/edit", "Make a copy", "/delete", "Remove"}, ui.BindingsPath: {"Assign a role", "Remove"},
		ui.TokensPath: {"New token", "Revoke"},
	}
	for path, buttons := range pages {
		v.get(path).has(buttons...)
	}
	a.may = []string{string(core.AdminRead)}
	for path, buttons := range pages {
		if len(buttons) > 0 {
			v.get(path).hasNot(buttons...)
		}
	}
	v.get(ui.RolePath(w.roles[0].ID)).hasNot("/edit")
}

// Nobody fills in a form, or answers a question, only to hear that it was not meant for them. What is sent goes to the service layer in any
// case, because a refusal belongs into the audit log.
func TestFormsAreForThoseWhoMaySendThem(t *testing.T) {
	a := newApp(t, small())
	v := a.visitor(t)
	forms := map[string]bool{}
	a.screens.Routes(func(pattern string, _ http.Handler) {
		if path, ok := strings.CutPrefix(pattern, "POST "); ok && path != ui.SimulatorPath { // the simulator changes nothing
			forms[regexp.MustCompile(`\{\w+\}`).ReplaceAllString(path, "x")] = true
		}
	})
	if len(forms) < 20 {
		t.Fatalf("only %d forms", len(forms))
	}
	for path := range forms {
		if got := v.get(path); got.status == http.StatusForbidden {
			t.Errorf("%s refuses an administrator", path)
		}
	}
	a.may = []string{string(core.AdminRead)}
	for path := range forms {
		got := v.get(path)
		if path == ui.NewPath("token") { // everybody can make one for themselves
			if got.status != http.StatusSeeOther || got.header.Get("Location") != ui.MyNewTokenPath {
				t.Errorf("%s: %d to %q", path, got.status, got.header.Get("Location"))
			}
		} else if got.status != http.StatusForbidden || strings.Contains(got.text(), "Cancel") {
			t.Errorf("%s opens for somebody who may only look: %d", path, got.status)
		}
	}
}

// A form that is wrong comes back with the fault at its field, and with everything that was entered.
func TestFaultsKeepTheInput(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	reader, night, notes := w.named("file-reader"), w.agents[1], w.agents[0]
	join := func(lists ...[]string) []string { return slices.Concat(lists...) }
	toBob := []string{"who", "user:" + bob.String(), "who_text", "Bob Example", "who_for", "Bob Example"}
	for _, x := range []struct {
		name, path string
		send       []string
		field      string // the id of the field
		fault      string
		kept       []string
	}{
		{"a group without a name", ui.NewPath("group"), []string{"name", " ", "description", "All who help."}, "f-name", "", []string{"All who help."}},
		{"a group that exists", ui.NewPath("group"), []string{"name", "Support", "description", "All who help."}, "f-name", "", []string{"All who help.", "Support"}},
		{"another name for a group", ui.GroupPath(w.groups[1].ID) + "/edit", []string{"name", "", "description", "Other words."}, "f-name", "", []string{"Other words."}},
		{"nobody to add", ui.GroupPath(w.groups[1].ID) + "/add", []string{"person", "", "person_text", "Zoe", "person_for", ""}, "f-person", "", []string{"Zoe"}},
		{"a member already", ui.GroupPath(w.groups[1].ID) + "/add", picked("person", bob, "Bob Example"), "f-person", "Bob Example is in this group already.", []string{"Bob Example"}},
		{"an agent without a name", ui.NewPath("agent"), []string{"name", "", "slug", "helper", "acts", "alone", "description", "Helps."}, "f-name", "", []string{"helper", "Helps."}},
		{"a short name that is taken", ui.NewPath("agent"), []string{"name", "Helper", "slug", "nightly", "acts", "people"}, "f-slug", "", []string{`value="Helper"`}},
		{"a project that exists", ui.NewPath("project"), []string{"name", "Shop", "slug", "web-shop", "description", "Again."}, "f-slug", "", []string{"Again."}},
		{"a project without a name", ui.ProjectPath("web-shop") + "/edit", []string{"name", "", "description", "Again."}, "f-name", "", []string{"Again."}},
		{"a role for nobody", ui.NewPath("binding"), []string{"who", "", "who_text", "Zoe", "who_for", "", "role", reader.ID.String(), "role_text", reader.Name, "role_for", reader.Name, "where", "everywhere"}, "f-who", "", []string{"Zoe", "file-reader"}},
		{"a role that nobody chose", ui.NewPath("binding"), join(toBob, []string{"where", "everywhere"}), "f-role", "", []string{"Bob Example"}},
		{"a project that nobody chose", ui.NewPath("binding"), join(toBob, picked("role", reader.ID, reader.Name), []string{"where", "project"}), "f-project", "Choose the project.", []string{"Bob Example"}},
		{"nowhere", ui.NewPath("binding"), join(toBob, picked("role", reader.ID, reader.Name), []string{"where", "elsewhere"}), "f-where", "Choose where the role counts.", nil},
		{"a role of a project, everywhere", ui.NewPath("binding"), join(toBob, picked("role", w.named("shop-reader").ID, "shop-reader"), []string{"where", "everywhere"}), "f-where", "belongs to a project", nil},
		{"in the past", ui.NewPath("binding"), join(toBob, picked("role", reader.ID, reader.Name), []string{"where", "everywhere", "until", "2020-01-01T00:00"}), "f-until", "Must be in the future.", []string{"2020-01-01T00:00"}},
		{"a token for an agent of people", ui.NewPath("token"), join([]string{"name", "CI", "scopes", core.ScopeMCP, "life", "week"}, picked("agent", notes.ID, notes.Name)), "f-agent", "", []string{`value="CI"`, "Release notes"}},
		{"a token from the office", ui.NewPath("token"), join([]string{"name", "CI", "scopes", core.ScopeMCP, "life", "week", "networks", "office", "networks", "192.0.2.0/24"}, picked("agent", night.ID, night.Name)), "f-networks", "“office” is neither a network", []string{`value="office"`, `value="192.0.2.0/24"`}},
		{"a token until some day", ui.NewPath("token"), join([]string{"name", "CI", "scopes", core.ScopeMCP, "life", "until"}, picked("agent", night.ID, night.Name)), "f-expires-at", "Enter the day", []string{`value="CI"`}},
		{"a token for ever", ui.NewPath("token"), join([]string{"name", "CI", "scopes", core.ScopeMCP, "life", "ever"}, picked("agent", night.ID, night.Name)), "f-life", "Choose how long", nil},
		{"a role without a name", ui.NewPath("role"), []string{"do", "save", "name", "", "description", "Reads."}, "f-name", "Give the role a name.", []string{"Reads."}},
		{"a role that exists", ui.NewPath("role"), []string{"do", "save", "name", "file-reader", "description", "Reads."}, "f-name", "", []string{"Reads."}},
		{"a question about nobody", ui.SimulatorPath, picked("tool", uuid.UUID{}, "files_read"), "f-tool", "", []string{"files_read"}},
		{"a question without people", ui.SimulatorPath, []string{"tool", "files_read", "tool_text", "files_read", "tool_for", "files_read", "arg", "path", "value", "a.md"}, "f-person", "Choose a person, an agent or both.", []string{`value="path"`, `value="a.md"`}},
		{"an argument twice", ui.SimulatorPath, join([]string{"tool", "files_read", "tool_text", "files_read", "tool_for", "files_read", "arg", "path", "value", "a", "arg", "path", "value", "b"}, picked("person", bob, "Bob Example")), "f-arg", "is there twice", []string{`value="a"`, `value="b"`}},
		{"from nowhere", ui.SimulatorPath, join([]string{"tool", "files_read", "tool_text", "files_read", "tool_for", "files_read", "from", "home"}, picked("person", bob, "Bob Example")), "f-from", "“home” is not an address", []string{`value="home"`}},
	} {
		w.changes()
		a := v.post(x.path, x.send...)
		if a.status != http.StatusBadRequest && a.status != http.StatusConflict {
			t.Errorf("%s: %d to %q\n%s", x.name, a.status, a.header.Get("Location"), a.text())
			continue
		}
		if !strings.Contains(a.body, `href="#`+x.field+`"`) || !strings.Contains(a.body, `id="`+x.field+`"`) || !strings.Contains(a.body, `id="`+x.field+`-fault"`) {
			t.Errorf("%s: the fault does not lead to %s:\n%s", x.name, x.field, a.text())
		}
		a.has(append(x.kept, x.fault, "Check what you entered")...)
	}
}

// Each change does what its button says, once, and the next page says that it was done.
func TestChanges(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	reader, support := w.named("file-reader"), w.groups[1]
	hers, his := w.binding("draft-writer", "Bob Example"), w.tokens[1]
	for _, x := range []struct {
		path    string
		send    []string
		to      string
		message string
		calls   []string
	}{
		{ui.PersonPath(bob) + "/disable", nil, ui.PersonPath(bob), "Bob Example is disabled and signed out everywhere.", []string{"SetUserActive false"}},
		{ui.PersonPath(bob) + "/enable", nil, ui.PersonPath(bob), "Bob Example can sign in again.", []string{"SetUserActive true"}},
		{ui.PersonPath(bob) + "/end-sessions", nil, ui.PersonPath(bob), "", []string{"EndSessions"}},
		{ui.GroupPath(support.ID) + "/edit", []string{"name", "Helpdesk", "description", ""}, ui.GroupPath(support.ID), "The group was changed.", []string{"UpdateGroup Helpdesk"}},
		{ui.GroupPath(support.ID) + "/add", picked("person", carol, "Carol Example"), ui.GroupPath(support.ID), "Carol Example is now in the group Helpdesk.", nil},
		{ui.GroupPath(support.ID) + "/remove/" + bob.String(), nil, ui.GroupPath(support.ID), "Bob Example is no longer in the group Helpdesk.", nil},
		{ui.GroupPath(support.ID) + "/delete", nil, ui.GroupsPath, "The group Helpdesk was deleted.", []string{"DeleteGroup"}},
		{ui.NewPath("agent"), []string{"name", "Helper", "slug", "helper", "acts", "alone"}, ui.AgentPath("helper"), "The agent Helper was created. Give it a role next.", nil},
		{ui.AgentPath("helper") + "/disable", nil, ui.AgentPath("helper"), "The agent Helper is disabled.", nil},
		{ui.AgentPath("helper") + "/enable", nil, ui.AgentPath("helper"), "The agent Helper works again.", nil},
		{ui.AgentPath("helper") + "/delete", []string{"typed", "helper"}, ui.AgentsPath, "The agent Helper was deleted.", []string{"DeleteAgent helper"}},
		{ui.NewPath("project"), []string{"name", "New", "slug", "new"}, ui.ProjectPath("new"), "The project New was created.", []string{"CreateProject new"}},
		{ui.ProjectPath("new") + "/edit", []string{"name", "Newer"}, ui.ProjectPath("new"), "The project was changed.", []string{"UpdateProject new"}},
		{ui.ProjectPath("new") + "/delete", []string{"typed", "new"}, ui.ProjectsPath, "The project Newer was deleted.", []string{"DeleteProject new"}},
		{ui.BindingsPath + "/" + hers.ID.String() + "/remove?to=" + ui.BindingsPath, nil, ui.BindingsPath, "Bob Example no longer has the role draft-writer in the project Web shop.", []string{"Unbind"}},
		{ui.TokensPath + "/" + his.ID.String() + "/revoke", nil, ui.TokensPath, "The token Build server was revoked.", []string{"RevokeToken"}},
		{ui.RolePath(reader.ID) + "/delete", []string{"typed", "file-reader"}, ui.RolesPath, "The role file-reader was deleted.", []string{"DeleteRole"}},
	} {
		w.changes()
		if len(x.send) == 0 { // the same address asks before
			before := v.get(x.path)
			if before.status != http.StatusOK || !strings.Contains(before.body, `method="post"`) {
				t.Errorf("%s: the question is not there: %d\n%s", x.path, before.status, before.text())
			}
			if c := w.changes(); len(c) > 0 {
				t.Errorf("%s: asking has changed something: %q", x.path, c)
			}
		}
		a := v.post(x.path, x.send...)
		if x.message == "" {
			if a.status != http.StatusSeeOther {
				t.Errorf("%s: %d\n%s", x.path, a.status, a.text())
			}
		} else {
			a.done(x.to, x.message)
		}
		if c := w.changes(); len(c) != 1 || x.calls != nil && !slices.Equal(c, x.calls) {
			t.Errorf("%s: %q, not %q", x.path, c, x.calls)
		}
	}
}

// Somebody else can save the same thing while a form is open. Their change is not written over by somebody who did not see it.
func TestEditOfSomethingThatHasChanged(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	group, agent, project := w.groups[1], w.agents[1], w.projects[0]
	for name, x := range map[string]struct {
		path     string
		revision *int
		saved    *string
		send     []string
	}{
		"group":   {ui.GroupPath(group.ID), &group.Revision, &group.Name, nil},
		"agent":   {ui.AgentPath(agent.Slug), &agent.Revision, &agent.Name, []string{"acts", "alone"}},
		"project": {ui.ProjectPath(project.Slug), &project.Revision, &project.Name, nil},
	} {
		*x.revision = 7
		mine := append([]string{"name", "Mine"}, x.send...)
		if a := v.get(x.path + "/edit"); !strings.Contains(a.body, `name="revision" value="7"`) {
			t.Fatalf("%s: the form does not say what it was drawn from\n%s", name, a.body)
		}
		*x.revision, *x.saved = 8, "Theirs" // meanwhile
		w.changes()
		for _, old := range [][]string{nil, {"revision", "7"}} {
			a := v.post(x.path+"/edit", append(old, mine...)...)
			if a.status != http.StatusBadRequest || *x.saved != "Theirs" || !strings.Contains(a.body, `value="Mine"`) || !strings.Contains(a.body, `name="revision" value="8"`) {
				t.Errorf("%s: %d, it is called %q now\n%s", name, a.status, *x.saved, a.text())
			}
			a.has("Somebody else has changed this " + name)
		}
		if c := w.changes(); len(c) > 0 {
			t.Errorf("%s: %q", name, c)
		}
		if a := v.post(x.path+"/edit", append([]string{"revision", "8"}, mine...)...); a.status != http.StatusSeeOther || *x.saved != "Mine" {
			t.Errorf("%s: whoever has read that and saves again: %d\n%s", name, a.status, a.text())
		}
	}
}

// Whether apps search for the tools of an agent is a choice on its form, and nothing else changes it.
func TestAgentToolsAreListedOrSearched(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	checked := func(path, value string) {
		t.Helper()
		if a := v.get(path); !regexp.MustCompile(`<input[^>]*name="tools"[^>]*value="` + value + `"[^>]*checked`).MatchString(a.body) {
			t.Errorf("%s: %s is not chosen\n%s", path, value, a.text())
		}
	}
	checked(ui.NewPath("agent"), "list")
	agent := w.agents[1]
	path := ui.AgentPath(agent.Slug)
	a := v.get(path)
	a.has("The whole list")
	a.hasNot("a search for the others")
	save := func(want bool, more ...string) {
		t.Helper()
		form := append([]string{"revision", strconv.Itoa(agent.Revision), "name", "Nightly 2", "acts", "alone"}, more...)
		if a := v.post(path+"/edit", form...); a.status != http.StatusSeeOther || agent.Name != "Nightly 2" || agent.Discovery != want || !agent.Active || !agent.Headless {
			t.Errorf("%q: %d, %+v", more, a.status, agent.Agent)
		}
	}
	save(true, "tools", "search")
	checked(path+"/edit", "search")
	v.get(path).has("A short list and a search for the others")
	save(true) // a form without the choice leaves it
	if a = v.post(path + "/disable"); a.status != http.StatusSeeOther || agent.Active || !agent.Discovery {
		t.Errorf("%d, %+v", a.status, agent.Agent)
	}
	v.post(path + "/enable")
	save(false, "tools", "list")
	if a := v.post(ui.NewPath("agent"), "name", "Finder", "slug", "finder", "acts", "people", "tools", "search"); a.status != http.StatusSeeOther {
		t.Fatalf("%d\n%s", a.status, a.text())
	}
	if x := w.agents[len(w.agents)-1]; x.Slug != "finder" || !x.Discovery {
		t.Errorf("%+v", x.Agent)
	}
}

// Somebody who has a role in several ways is one person.
func TestBearersAreCountedOnce(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	role := w.role("counted", "")
	group := func(name string, members ...uuid.UUID) {
		g := w.group(name, "", members...)
		w.bind(role, authz.GroupSubject, admin.Ref{ID: g.ID, Name: g.Name}, nil)
	}
	for i, x := range []struct {
		give func()
		says string
	}{
		{func() {}, "Nobody has this role yet."},
		{func() { group("c1", carol) }, "1 group with 1 member has this role."},
		{func() { group("c2", carol) }, "2 groups with 1 member in all have this role."},
		{func() { w.bind(role, authz.UserSubject, admin.Ref{ID: carol, Name: "Carol Example"}, nil) }, "1 person and 2 groups with 1 member in all have this role. It is the same person each time."},
		{func() { group("c3", bob, alice) }, "1 person and 3 groups with 3 members in all have this role. Some of them are the same: that is 3 people in all."},
	} {
		x.give()
		for _, path := range []string{ui.RolePath(role.ID), ui.RolePath(role.ID) + "/delete"} {
			if a := v.get(path); !strings.Contains(a.text(), x.says) {
				t.Errorf("step %d: %s does not say %q:\n%s", i, path, x.says, a.text())
			}
		}
	}
}

// Deleting says what it deletes and looks like what it is, whether the question comes in a dialog or on a page of its own.
func TestDeletingLooksTheSameEverywhere(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	button := regexp.MustCompile(`<(?:a|button)\b([^>]*)>\s*(Delete[^<]*?)\s*</(?:a|button)>`)
	for path, text := range map[string]string{
		ui.GroupPath(w.groups[1].ID): "Delete group", ui.AgentPath("nightly"): "Delete agent", ui.ProjectPath("web-shop"): "Delete project",
		ui.RolePath(w.named("file-reader").ID): "Delete role",
	} {
		page := v.get(path)
		found := button.FindAllStringSubmatch(page.body, -1)
		if len(found) == 0 {
			t.Errorf("%s has no button that deletes", path)
		}
		for i, m := range found {
			if m[2] != text {
				t.Errorf("%s: the button says %q, not %q", path, m[2], text)
			}
			if i == 0 && (!strings.Contains(m[1], "quiet") || !strings.Contains(m[1], "danger")) { // the second one is in the dialog
				t.Errorf("%s: %q does not look like deleting: %s", path, m[2], m[1])
			}
		}
	}
}

// Things that take much with them ask for the name.
func TestDeletingAsksForTheName(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	for path, name := range map[string]string{ui.AgentPath("nightly"): "nightly", ui.ProjectPath("web-shop"): "web-shop", ui.RolePath(w.named("file-reader").ID): "file-reader"} {
		for _, typed := range []string{"", "x", strings.ToUpper(name)} {
			if a := v.post(path+"/delete", "typed", typed); a.status != http.StatusBadRequest {
				t.Errorf("%s with %q: %d", path, typed, a.status)
			}
		}
	}
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
}

// Without the token of the form, or from another site, nothing happens.
func TestOtherSitesCannotChangeAnything(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	for _, path := range []string{
		ui.PersonPath(bob) + "/disable", ui.PersonPath(bob) + "/end-sessions", ui.NewPath("group"), ui.NewPath("agent"), ui.AgentPath("nightly") + "/delete", ui.NewPath("project"),
		ui.NewPath("role"), ui.NewPath("binding"), ui.NewPath("token"), ui.TokensPath + "/" + w.tokens[0].ID.String() + "/revoke", ui.SimulatorPath,
	} {
		if a := v.send(http.MethodPost, path, url.Values{httpx.FormTokenField: {"x"}, "name": {"N"}, "typed": {"nightly"}}); a.status < 400 {
			t.Errorf("%s: %d", path, a.status)
		}
	}
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
}

// A link can fill in a form or ask the simulator. It must not be able to say one name and mean another.
func TestLinksCannotLie(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	ask := func(person uuid.UUID, name string) answer {
		return v.get(ui.With(ui.SimulatorPath, url.Values{
			"person": {person.String()}, "person_text": {name}, "person_for": {name}, "tool": {"files_read"}, "tool_text": {"files_read"}, "tool_for": {"files_read"},
		}))
	}
	ask(bob, "Bob Example").has("Bob Example uses files_read.")
	ask(alice, "alice@example.com").hasNot("uses files_read") // finds her, and is not her name
	a := ask(alice, "Bob Example")                            // Alice is an administrator, and Bob is not
	a.hasNot("uses files_read", "Yes, this is allowed", `value="Bob Example"`)

	// Where a question leads back to stays here.
	b := w.binding("file-reader", "Release notes")
	for _, to := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`, "javascript:alert(1)", ""} {
		path := ui.With(ui.BindingsPath+"/"+b.ID.String()+"/remove", url.Values{"to": {to}})
		a := v.get(path)
		a.has("Remove the role file-reader from Release notes?")
		if strings.Contains(a.body, `href="`+to) && to != "" {
			t.Errorf("%q is in the page", to)
		}
	}
	v.post(ui.With(ui.BindingsPath+"/"+b.ID.String()+"/remove", url.Values{"to": {"https://evil.example/"}})).
		done(ui.AgentPath("release-notes"), "Release notes no longer has the role file-reader.")
}

func TestGivingARole(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	reader := w.named("file-reader")
	who := []string{"who", "group:" + w.groups[1].ID.String(), "who_text", "Support", "who_for", "Support"}
	a := v.post(ui.NewPath("binding"), slices.Concat(who, picked("role", reader.ID, reader.Name), picked("project", w.projects[1].ID, "Data platform"), []string{"where", "project", "until", "2099-05-04T12:30"})...)
	a.done(ui.GroupPath(w.groups[1].ID), "Support now has the role file-reader in the project Data platform.")
	b := w.bindings[len(w.bindings)-1]
	if b.Project.Name != "Data platform" || b.Kind != authz.GroupSubject || b.ExpiresAt.IsZero() {
		t.Errorf("%+v", b)
	}
	// "Everywhere" counts, also when a project was chosen before in the field that is then hidden.
	v.post(ui.NewPath("binding"), slices.Concat(who, picked("role", reader.ID, reader.Name), picked("project", w.projects[1].ID, "Data platform"), []string{"where", "everywhere"})...).
		done(ui.GroupPath(w.groups[1].ID), "Support now has the role file-reader.")
	if b = w.bindings[len(w.bindings)-1]; b.Project != nil {
		t.Errorf("%+v", b)
	}
	// Without a script, a name that fits only one is enough.
	v.post(ui.NewPath("binding"), "who", "", "who_text", "Dan Sample", "who_for", "", "role", "", "role_text", "draft-writer", "role_for", "", "where", "everywhere").
		done(ui.PersonPath(id(4)), "Dan Sample now has the role draft-writer.")
}

// Without our script the first button of a page on which one click decides leads to the question once more, whatever the page is about.
func TestWithoutScriptsEverythingIsAskedTwice(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	nightly := w.agents[1]
	for path, x := range map[string]struct {
		title string
		form  []string
	}{
		ui.NewPath("binding"):                                         {"Assign a role", slices.Concat([]string{"who", "user:" + bob.String(), "who_text", "Bob Example", "who_for", "Bob Example", "where", "everywhere"}, picked("role", w.roles[0].ID, "administrator"))},
		ui.PersonPath(bob) + "/disable":                               {"Disable Bob Example?", nil},
		ui.PersonPath(carol) + "/enable":                              {"Enable Carol Example again?", nil},
		ui.PersonPath(bob) + "/end-sessions":                          {"Sign Bob Example out everywhere?", nil},
		ui.AgentPath(nightly.Slug) + "/disable":                       {"Disable", nil},
		ui.BindingsPath + "/" + w.bindings[1].ID.String() + "/remove": {"Remove the role", nil},
		ui.TokensPath + "/" + w.tokens[0].ID.String() + "/revoke":     {"Revoke", nil},
	} {
		w.calls = nil
		a := v.post(path, append(x.form, httpx.AgainField, "1")...)
		c := w.changes()
		if a.has("Press the button once more", x.title); a.status != http.StatusOK || len(c) > 0 || !strings.Contains(a.body, `method="post"`) || strings.Contains(a.body, "<noscript>") {
			t.Errorf("%s: %d, and it did %q", path, a.status, c)
		}
	}
	// What was entered is still there, and the second button does it.
	form := slices.Concat([]string{"who", "user:" + bob.String(), "who_text", "Bob Example", "who_for", "Bob Example", "where", "everywhere"}, picked("role", w.roles[0].ID, "administrator"))
	v.post(ui.NewPath("binding"), append(form, httpx.AgainField, "1")...).has(`value="user:`+bob.String()+`"`, `value="`+w.roles[0].ID.String()+`"`)
	v.post(ui.NewPath("binding"), form...).done(ui.PersonPath(bob), "Bob Example now has the role administrator.")
}

func TestNewToken(t *testing.T) {
	w := small()
	v := newApp(t, w, func(o *access.Options) { o.TokenMax = 40 * 24 * time.Hour }).visitor(t)
	night := w.agents[1]
	page := v.get(ui.NewPath("token") + "?agent=nightly")
	page.has("30 days")
	page.hasNot("90 days", "1 year")
	a := v.change(page, ui.NewPath("token"), "name", "CI", "networks", "192.0.2.7", "networks", "2001:db8::/32")
	if a.status != http.StatusOK || !strings.Contains(a.body, "ght_Ab3x") {
		t.Fatalf("%d\n%s", a.status, a.text())
	}
	if cc := a.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("a page with a secret may be kept: %q", cc)
	}
	if c := w.changes(); !slices.Equal(c, []string{"CreateToken CI [mcp] [192.0.2.7/32 2001:db8::/32] 720h0m0s"}) {
		t.Errorf("%q", c)
	}
	for _, path := range []string{ui.TokensPath, ui.AgentPath("nightly"), ui.NewPath("token")} {
		v.get(path).hasNot("ght_Ab3x")
	}
	// Only an agent that works on its own can have one. The list does not offer the others, and the service layer refuses them.
	for _, x := range w.agents {
		a := v.post(ui.NewPath("token"), slices.Concat(picked("agent", x.ID, x.Name), []string{"name", "CI", "scopes", "mcp", "life", "day"})...)
		if made := strings.Contains(a.body, "ght_"); made != (x.ID == night.ID) {
			t.Errorf("%s: %v", x.Name, made)
		}
	}
}

func TestSimulator(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	page := v.get(ui.SimulatorPath)
	tool := func(name string) []string { return []string{"tool", name, "tool_text", name, "tool_for", name} }
	him, notes, night := picked("person", bob, "Bob Example"), picked("agent", w.agents[0].ID, "Release notes"), picked("agent", w.agents[1].ID, "Nightly report")
	a := v.change(page, ui.SimulatorPath, slices.Concat(him, notes, tool("files_read"), []string{"arg", "path", "value", "docs/a.md"})...)
	a.has("Yes, this is allowed", "Bob Example uses files_read with the agent Release notes.", "Role file-reader, through the group Engineering", "This grant counts for the call.",
		"the binding has expired", "Ask again", `value="docs/a.md"`)
	if strings.Contains(a.header.Get("Location"), "docs") {
		t.Error("the arguments are in an address")
	}
	v.change(page, ui.SimulatorPath, slices.Concat(him, tool("files_read"), []string{"arg", "path", "value", "private/a.md"})...).has("No, this is denied", "Bob Example uses files_read.")
	v.change(page, ui.SimulatorPath, slices.Concat(night, tool("files_write"), []string{"arg", "path", "value", "drafts/a", "arg", "workspace", "value", "docs", "from", "192.0.2.9", "at", "2026-12-21T10:00"})...).
		has("The agent Nightly report uses files_write on its own.")
	v.change(page, ui.SimulatorPath, slices.Concat(him, tool("jira_create"))...).has("No role of the person says anything about it.")
	// Somebody who may not read the roles of the agent is not told that it has none.
	w.hideAgents = true
	a = v.change(page, ui.SimulatorPath, slices.Concat(him, notes, tool("files_read"), []string{"arg", "path", "value", "docs/a.md"})...)
	a.has("Yes, this is allowed", "Only administrators see the roles of an agent.")
	a.hasNot("No role of the agent")
	w.hideAgents = false
	// An object that is not there or not for them: the page does not say that they have no role.
	w.notThere = true
	a = v.change(page, ui.SimulatorPath, slices.Concat(him, notes, tool("files_read"), []string{"arg", "workspace", "value", "merger-with-acme"})...)
	a.has("No, this is denied", "This is the sentence of the service.", "Only administrators see which of the two it is. Ask without arguments", "Only administrators see the roles of an agent.")
	a.hasNot("No role of the person")
	w.notThere = false
	// What counts is above what does not.
	text := v.change(page, ui.SimulatorPath, slices.Concat(him, tool("files_read"), []string{"arg", "path", "value", "docs/a.md"})...).text()
	if strings.Index(text, "This grant counts") > strings.Index(text, "It does not count") {
		t.Errorf("the order is wrong:\n%s", text)
	}
	// A token that may do nothing is not the same as one that may do everything.
	v.post(ui.SimulatorPath, slices.Concat(him, tool("files_read"), []string{"arg", "path", "value", "docs/a.md"})...).has("No, this is denied", "The token would have to allow: Connect.")
	if c := w.changes(); len(c) > 0 {
		t.Errorf("%q", c)
	}
}

func TestWhy(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	old := w.event(bob, w.agents[0].ID, "files_write", audit.Deny, 6)
	v.get(ui.WhyPath(old)).has("The roles have changed since", "Try it in the simulator", "Release notes")
	now := w.event(bob, w.agents[0].ID, "files_write", audit.Deny, 7)
	v.get(ui.WhyPath(now)).hasNot("The roles have changed since")
	// The link to the simulator asks the same question.
	body := v.get(ui.WhyPath(now)).body
	from := strings.Index(body, `href="`+ui.SimulatorPath+"?")
	if from < 0 {
		t.Fatal("no link to the simulator")
	}
	link, _, _ := strings.Cut(body[from+len(`href="`):], `"`)
	v.get(strings.ReplaceAll(link, "&amp;", "&")).has("Bob Example uses files_write with the agent Release notes.")
}

// The forms that need a recent sign-in ask for it before anybody fills them in. Pages and actions do not go through this.
func TestFreshIsAskedFirst(t *testing.T) {
	w := small()
	asked := map[string]bool{}
	v := newApp(t, w, func(o *access.Options) {
		o.Fresh = func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked[r.Method+" "+r.URL.Path] = true; h.ServeHTTP(w, r) })
		}
	}).visitor(t)
	for _, name := range []string{"group", "agent", "project", "role", "binding", "token"} {
		v.get(ui.NewPath(name))
		if !asked["GET "+ui.NewPath(name)] {
			t.Errorf("%s is not asked for", name)
		}
	}
	clear(asked)
	v.get(ui.PeoplePath)
	v.post(ui.NewPath("group"), "name", "N")
	if len(asked) > 0 {
		t.Errorf("%v", asked)
	}
}

// Whoever's sign-in is too old when the form arrives signs in, and loses nothing.
func TestTheServiceAsksForASignIn(t *testing.T) {
	w := small()
	v := newApp(t, w).visitor(t)
	w.failing("CreateGroup Helpers", core.Errorf(core.NeedsSignIn, "sign in again to do this"))
	a := v.post(ui.NewPath("group"), "name", "Helpers")
	a.has("Sign in again")
	if a.status != http.StatusForbidden || !strings.Contains(a.body, "/auth/login") {
		t.Errorf("%d\n%s", a.status, a.body)
	}
}

func TestHostileNamesStayText(t *testing.T) {
	w := awkward()
	v := newApp(t, w).visitor(t)
	for _, path := range []string{
		ui.PeoplePath, ui.PersonPath(alice), ui.PersonPath(bob), ui.PersonPath(alice) + "/disable", ui.GroupsPath, ui.GroupPath(w.groups[0].ID), ui.GroupPath(w.groups[0].ID) + "/remove/" + alice.String(),
		ui.AgentsPath, ui.AgentPath(w.agents[0].Slug), ui.AgentPath(w.agents[0].Slug) + "/edit", ui.ProjectsPath, ui.ProjectPath(w.projects[0].Slug), ui.RolesPath, ui.RolePath(w.roles[2].ID),
		ui.RolePath(w.roles[2].ID) + "/edit", ui.BindingsPath, ui.TokensPath, ui.MatrixPath + "?kind=user", ui.SimulatorPath, ui.NewPath("token") + "?agent=" + w.agents[0].Slug,
	} {
		a := v.get(path)
		if a.status != http.StatusOK || strings.Contains(a.body, "<img") {
			t.Errorf("%s: %d, or the name became markup", path, a.status)
		}
	}
}

// entered is what fields hold and what is copied: the text itself, character for character.
var entered = regexp.MustCompile(`(?s) (value|data-long|data-text|data-copy)="[^"]*"|<textarea.*?</textarea>`)

var hidden = regexp.MustCompile("(?s).{0,80}[\u202e\u200b].{0,20}")

// nothingHides reports whether an escape of a hidden character is on the page. The character itself must not be there, except in a field.
func (a answer) nothingHides() bool {
	a.t.Helper()
	if a.status >= http.StatusInternalServerError || a.status == http.StatusNotFound {
		a.t.Errorf("%d\n%s", a.status, a.text())
	}
	text := entered.ReplaceAllString(a.body, "")
	for _, m := range hidden.FindAllString(text, 3) {
		a.t.Errorf("%q", m)
	}
	return strings.Contains(text, `\u20`)
}

// A character that turns the text around is written as an escape, wherever somebody decides something. So is one that nobody sees.
func TestNothingHidesInNames(t *testing.T) {
	w := awkward()
	v := newApp(t, w).visitor(t)
	last := w.roles[len(w.roles)-1]
	paths := []string{
		ui.PeoplePath, ui.PersonPath(alice), ui.PersonPath(bob), ui.PersonPath(alice) + "/disable", ui.PersonPath(alice) + "/end-sessions",
		ui.GroupsPath, ui.GroupPath(w.groups[0].ID), ui.GroupPath(w.groups[0].ID) + "/remove/" + alice.String(), ui.GroupPath(w.groups[0].ID) + "/edit", ui.GroupPath(w.groups[0].ID) + "/delete",
		ui.GroupPath(w.groups[1].ID), ui.GroupPath(w.groups[1].ID) + "/remove/" + alice.String(),
		ui.AgentsPath, ui.AgentPath(w.agents[0].Slug), ui.AgentPath(w.agents[0].Slug) + "/edit", ui.AgentPath(w.agents[0].Slug) + "/disable", ui.AgentPath(w.agents[0].Slug) + "/delete",
		ui.ProjectsPath, ui.ProjectPath(w.projects[0].Slug), ui.ProjectPath(w.projects[0].Slug) + "/edit", ui.ProjectPath(w.projects[0].Slug) + "/delete",
		ui.RolesPath, ui.RolePath(last.ID), ui.RolePath(last.ID) + "/edit", ui.RolePath(last.ID) + "/delete", ui.RolesPath + "?view=json",
		ui.BindingsPath, ui.TokensPath, ui.MatrixPath + "?kind=user", ui.MatrixPath, ui.SimulatorPath, ui.NewPath("token"),
	}
	for _, b := range w.bindings {
		paths = append(paths, ui.BindingsPath+"/"+b.ID.String()+"/remove")
	}
	for _, x := range w.tokens {
		paths = append(paths, ui.TokensPath+"/"+x.ID.String()+"/revoke")
	}
	shown := 0
	for _, path := range paths {
		if a := v.get(path); a.nothingHides() {
			shown++
		}
	}
	if shown < len(paths)/2 {
		t.Errorf("only %d of %d pages show the character", shown, len(paths))
	}
	edit := ui.RolePath(last.ID) + "/edit"
	e := v.edit(edit)
	e.step("edit-0", ok).nothingHides() // with suggestions
	name := ui.Visible(hostile)
	v.post(ui.PersonPath(alice)+"/end-sessions").done(ui.PersonPath(alice), name+" was signed out of 1 browser.")
	v.post(ui.AgentPath(w.agents[0].Slug)+"/disable").done(ui.AgentPath(w.agents[0].Slug), "The agent "+name+" is disabled.")
	v.post(ui.TokensPath+"/"+w.tokens[0].ID.String()+"/revoke").done(ui.TokensPath, "The token "+name+" was revoked.")
}

// The same for what comes after a button, and for what only some pages have.
func TestNothingHidesInAnswers(t *testing.T) {
	const sly = "a\u200bb"
	name := ui.Visible(sly)
	w := newWorld()
	she, group, agent, project := w.user(alice, sly), w.group(sly, "", alice), w.agent("helper", sly, true), w.project("shop", sly)
	she.Email, group.Description = sly+"@example.com", sly
	w.tool("files_read", sly, "path")
	reader := w.role("reader", sly, authz.Grant{Action: "tool:call", Resource: "tool/files_read"})
	reader.Project = &admin.Ref{ID: project.ID, Name: sly}
	by := w.bind(reader, authz.GroupSubject, admin.Ref{ID: group.ID, Name: sly}, project)
	for range 4 { // enough for a link to all of them
		w.token(sly, agent, she, time.Hour)
	}
	w.token(sly, agent, nil, time.Hour)
	w.consents[alice] = []admin.Consent{{ClientID: "x", Client: sly, Agent: refOf(&agent.Agent), Scopes: []string{sly}, UsedAt: time.Now()}}
	event := w.event(alice, agent.ID, "files_read", audit.Deny, 6)
	x := w.events[event]
	x.UserName, x.AgentName, x.Action, x.Resource, x.Reason = sly, sly, sly, sly, sly
	v := newApp(t, w).visitor(t)

	shows := func(what string, a answer) {
		t.Helper()
		if !a.nothingHides() {
			t.Errorf("%s: the name is not there\n%s", what, a.text())
		}
	}
	for _, path := range []string{
		ui.PeoplePath, ui.PersonPath(alice), ui.PersonPath(alice) + "/enable", ui.GroupPath(group.ID), ui.AgentPath("helper"), ui.AgentPath("helper") + "/enable", ui.TokensPath, ui.RolesPath, ui.RolePath(reader.ID), ui.WhyPath(event),
		ui.PickPath("people"), ui.PickPath("agents"), ui.PickPath("headless-agents"), ui.PickPath("subjects"), ui.PickPath("roles"), ui.PickPath("projects"), ui.PickPath("tools"),
	} {
		shows(path, v.get(path))
	}

	person, helper := picked("person", alice, sly), picked("agent", agent.ID, sly)
	tool := []string{"tool", "files_read", "tool_text", "files_read", "tool_for", "files_read"}
	for _, who := range [][]string{person, helper, slices.Concat(person, helper)} {
		shows("simulator", v.change(v.get(ui.SimulatorPath), ui.SimulatorPath, slices.Concat(who, tool)...))
	}

	edit := ui.RolePath(reader.ID) + "/edit"
	shows("a new description", v.edit(edit).step("review", ok, "description", "new "+sly))
	shows("no description", v.edit(edit).step("review", ok, "description", ""))
	shows("a new token", v.change(v.get(ui.NewPath("token")), ui.NewPath("token"), append(helper, "name", sly)...))

	member, at := ui.GroupPath(group.ID), ui.AgentPath("helper")
	v.post(member+"/remove/"+alice.String()).done(member, name+" is no longer in the group "+name+".")
	v.post(member+"/add", person...).done(member, name+" is now in the group "+name+".")
	v.post(ui.BindingsPath+"/"+by.ID.String()+"/remove").done(member, name+" no longer has the role reader in the project "+name+".")
	who := []string{"who", "user:" + alice.String(), "who_text", sly, "who_for", sly, "where", "project"}
	v.post(ui.NewPath("binding"), slices.Concat(who, picked("role", reader.ID, "reader"), picked("project", project.ID, sly))...).
		done(ui.PersonPath(alice), name+" now has the role reader in the project "+name+".")
	v.post(member+"/delete", "typed", sly).done(ui.GroupsPath, "The group "+name+" was deleted.")
	made := v.post(ui.NewPath("group"), "name", sly+"2")
	made.done(made.header.Get("Location"), "The group "+name+"2 was created. Add its members next.")
	v.post(ui.PersonPath(alice)+"/end-sessions").done(ui.PersonPath(alice), name+" was signed out of 1 browser.")
	v.post(ui.PersonPath(alice)+"/end-sessions").done(ui.PersonPath(alice), name+" was not signed in anywhere.")
	v.post(ui.PersonPath(alice)+"/disable").done(ui.PersonPath(alice), name+" is disabled and signed out everywhere.")
	v.post(ui.PersonPath(alice)+"/enable").done(ui.PersonPath(alice), name+" can sign in again.")
	v.post(at+"/enable").done(at, "The agent "+name+" works again.")
	v.post(at+"/delete", "typed", "helper").done(ui.AgentsPath, "The agent "+name+" was deleted.")
	v.post(ui.ProjectPath("shop")+"/delete", "typed", "shop").done(ui.ProjectsPath, "The project "+name+" was deleted.")
}

func TestOptionsAreChecked(t *testing.T) {
	if _, err := access.New(access.Options{}); err == nil {
		t.Error("screens without anything to show")
	}
}

// The menu leads only to pages that exist, and each has an icon.
func TestMenu(t *testing.T) {
	v := newApp(t, small()).visitor(t)
	for _, e := range access.Menu {
		if a := v.get(e.Path); a.status != http.StatusOK || !strings.Contains(a.body, `<h1>`+e.Text) {
			t.Errorf("%s: %d, or another heading", e.Path, a.status)
		}
		if e.Icon == "" || len(e.Needs) == 0 {
			t.Errorf("%+v", e)
		}
	}
}
