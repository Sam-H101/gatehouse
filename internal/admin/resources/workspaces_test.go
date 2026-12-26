package resources_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources"
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/calls"
)

var docs, finance = resourcestest.Docs, resourcestest.Finance

// Roles of the tests: somebody who manages the things of one project, who may look at the administration, who may see one thing, and who only uses tools.
var (
	manager = calls.Role{Who: "manager", Project: docs, Grants: `[{"action":"admin:tools","resource":"workspace/*"},{"action":"admin:tools","resource":"repo/*"}]`}
	auditor = calls.Role{Who: "auditor", Grants: `[{"action":"admin:read","resource":"**"}]`}
	viewer  = calls.Role{Who: "viewer", Project: docs, Grants: `[{"action":"workspace:read","resource":"workspace/drafts"},{"action":"repo:read","resource":"repo/web"}]`}
	user    = calls.Role{Who: "user", Project: docs, Grants: `[{"action":"tool:call","resource":"tool/files_*","where":{"workspace":"drafts","path":"open/**"}},{"action":"tool:call","resource":"tool/repo_*","where":{"repo":"web"}}]`}
	nobody  = calls.Role{Who: "nobody", Project: docs, Grants: `[{"action":"tool:call","resource":"tool/other_*"}]`}
)

func newWorld(t *testing.T) *resourcestest.World {
	t.Helper()
	return resourcestest.New(t, manager, auditor, viewer, user, nobody)
}

func slugs[T any](list []T, slug func(T) string) string {
	out := []string{}
	for _, x := range list {
		out = append(out, slug(x))
	}
	return strings.Join(out, " ")
}

func workspaceSlug(w admin.Workspace) string   { return w.Slug }
func repositorySlug(r admin.Repository) string { return r.Slug }

// kindOf fails the test unless err has the kind, and the field if one is given.
func kindOf(t *testing.T, what string, err error, want core.Kind, field ...string) {
	t.Helper()
	if !core.Is(err, want) || len(field) > 0 && core.Public(err).Field != field[0] {
		t.Errorf("%s: %v (field %q), want %s %v", what, err, core.Public(err).Field, want, field)
	}
}

// The values that a form shows for a new thing are those of the tables.
func TestDefaultsAreThoseOfTheDatabase(t *testing.T) {
	w := newWorld(t)
	w.Exec(t, `INSERT INTO tools.workspaces (project_id, slug, name) VALUES ($1, 'raw', 'Raw')`, docs)
	w.Exec(t, `INSERT INTO tools.repositories (project_id, slug, name, url) VALUES ($1, 'raw', 'Raw', 'https://git.example.com/raw.git')`, docs)
	raw, err := w.Service.Workspace(t.Context(), w.As(t, "root"), "raw")
	if err != nil {
		t.Fatal(err)
	}
	usual := admin.NewWorkspace()
	if raw.MaxBytes != usual.MaxBytes || raw.MaxFiles != usual.MaxFiles || raw.MaxFileSize != usual.MaxFileSize || raw.TrashDays != usual.TrashDays ||
		!reflect.DeepEqual(raw.Deny, usual.Deny) {
		t.Errorf("%+v, want %+v", raw.Workspace, usual)
	}
	r, err := w.Service.Repository(t.Context(), w.As(t, "root"), "raw")
	if err != nil {
		t.Fatal(err)
	}
	if u := admin.NewRepository(); r.Auth != u.Auth || r.SyncMinutes != u.SyncMinutes || r.MaxBytes != u.MaxBytes {
		t.Errorf("%+v, want %+v", r, u)
	}
	if r.Sync.State != admin.SyncNever {
		t.Errorf("without a line in repository_sync: %+v", r.Sync)
	}
}

func TestWorkspaceLife(t *testing.T) {
	w := newWorld(t)
	p := w.As(t, "manager")
	w.Events()
	made, err := w.CreateWorkspace(t.Context(), p, admin.WorkspaceEdit{Slug: "drafts", Name: " Drafts ", Description: "For texts", Project: docs, MaxFiles: 5, Deny: []string{" *.pem ", "", "*.pem"}})
	if err != nil {
		t.Fatal(err)
	}
	if made.Name != "Drafts" || made.MaxFiles != 5 || made.MaxBytes != 1<<30 || made.Revision != 1 || fmt.Sprint(made.Deny) != "[*.pem]" || made.UpdatedBy.Name != "manager" || made.Project.Slug != "docs" {
		t.Errorf("%+v", made)
	}
	events := w.Events()
	if len(events) != 2 || events[1].Status != audit.OK || events[1].Action != admin.EventWorkspaceCreate || events[1].Resource != "workspace/drafts" || events[1].Project != docs ||
		!strings.Contains(string(events[1].Detail), `"slug":"drafts"`) {
		t.Errorf("%+v", events)
	}

	w.Node.Put(made.ID, map[string]string{"a.txt": "12345"})
	d, err := w.Service.Workspace(t.Context(), p, "drafts")
	if err != nil || d.Usage == nil || d.Usage.Files != 1 || d.Usage.Bytes != 5 || d.Problem != "" || !d.May.Manage || !d.May.Settings || d.May.Browse || d.May.Write {
		t.Errorf("%+v, %v", d, err)
	}
	e := admin.WorkspaceEdit{Slug: "other", Project: finance, Mount: "share", Name: "Drafts", MaxBytes: 1 << 30, MaxFiles: 6, MaxFileSize: 1 << 20, TrashDays: 3, Deny: []string{}, ReadOnly: true, Revision: 1}
	now, err := w.UpdateWorkspace(t.Context(), p, "drafts", e)
	if err != nil {
		t.Fatal(err)
	}
	if now.Slug != "drafts" || now.Project.ID != docs || now.Mount != "" || now.MaxFiles != 6 || len(now.Deny) != 0 || now.Revision != 2 || !now.ReadOnly {
		t.Errorf("%+v", now)
	}
	events = w.Events()
	if s := string(events[1].Detail); !strings.Contains(s, `"before":{`) || !strings.Contains(s, `"max_files":5`) || !strings.Contains(s, `"deny":["*.pem"]`) || strings.Contains(s, `"before":{"name"`) {
		t.Errorf("the outcome does not say what it was before: %s", s)
	}
	_, err = w.UpdateWorkspace(t.Context(), p, "drafts", e)
	kindOf(t, "an old revision", err, core.Conflict)
	e.Revision, e.MaxFiles = 2, 0
	_, err = w.UpdateWorkspace(t.Context(), p, "drafts", e)
	kindOf(t, "a limit of zero in a change", err, core.Invalid, "max_files")

	w.Node.Fail("Usage", core.Errorf(core.Unavailable, "the share is not there"))
	if d, err = w.Service.Workspace(t.Context(), p, "drafts"); err != nil || d.Usage != nil || !strings.Contains(d.Problem, "the share is not there") {
		t.Errorf("without a datanode: %+v, %v", d, err)
	}

	old := *p
	old.SignedInAt = old.SignedInAt.Add(-time.Hour)
	kindOf(t, "an old sign-in", w.DeleteWorkspace(t.Context(), &old, "drafts"), core.NeedsSignIn)
	w.Events()
	if err := w.DeleteWorkspace(t.Context(), p, "drafts"); err != nil {
		t.Fatal(err)
	}
	if e := w.Events(); len(e) != 2 || !strings.Contains(string(e[1].Detail), `"was":{"slug":"drafts","name":"Drafts"`) || !strings.Contains(string(e[1].Detail), `"max_files":6`) {
		t.Errorf("the audit log does not say what was deleted: %+v", e)
	}
	_, err = w.Service.Workspace(t.Context(), p, "drafts")
	kindOf(t, "deleted", err, core.NotFound)
	kindOf(t, "deleted twice", w.DeleteWorkspace(t.Context(), p, "drafts"), core.NotFound)

	// The datanode deletes the files a little later, and as often as it takes.
	if n, err := w.Keeper.Remove(t.Context()); n != 0 || err != nil || w.Node.Dropped(made.ID) {
		t.Errorf("at once: %d, %v", n, err)
	}
	due := func() { w.Exec(t, `UPDATE tools.removals SET next_at = now()`) }
	due()
	w.Node.Fail("Drop", core.Errorf(core.Unavailable, "the disk is away"))
	if n, err := w.Keeper.Remove(t.Context()); n != 0 || err == nil {
		t.Errorf("without a disk: %d, %v", n, err)
	}
	if n, err := w.Keeper.Remove(t.Context()); n != 0 || err != nil {
		t.Errorf("before the wait is over: %d, %v", n, err)
	}
	w.Node.Fail("Drop", nil)
	due()
	if n, err := w.Keeper.Remove(t.Context()); n != 1 || err != nil || !w.Node.Dropped(made.ID) {
		t.Errorf("with a disk: %d, %v", n, err)
	}
	if n, err := w.Keeper.Remove(t.Context()); n != 0 || err != nil {
		t.Errorf("done: %d, %v", n, err)
	}
}

// The files on a share belong to whoever put them there.
func TestSharesAreNotDeleted(t *testing.T) {
	w := newWorld(t)
	w.Node.SetMounts("team", "scans")
	if got, err := w.Mounts(t.Context(), w.As(t, "manager")); err != nil || strings.Join(got, " ") != "scans team" {
		t.Errorf("%v, %v", got, err)
	}
	for _, who := range []string{"auditor", "viewer", "user", "nobody"} {
		_, err := w.Mounts(t.Context(), w.As(t, who))
		kindOf(t, who, err, core.Forbidden)
	}
	_, err := w.CreateWorkspace(t.Context(), w.As(t, "manager"), admin.WorkspaceEdit{Slug: "scans", Name: "Scans", Project: docs, Mount: "nowhere"})
	kindOf(t, "a share that is not there", err, core.Invalid, "mount")
	x := w.Workspace(t, "scans", docs, func(e *admin.WorkspaceEdit) { e.Mount = "scans" })
	w.Node.Put(x.ID, map[string]string{"a.txt": "x"})
	if err := w.DeleteWorkspace(t.Context(), w.As(t, "manager"), "scans"); err != nil {
		t.Fatal(err)
	}
	w.Exec(t, `UPDATE tools.removals SET next_at = now()`)
	if n, err := w.Keeper.Remove(t.Context()); n != 0 || err != nil || w.Node.Dropped(x.ID) {
		t.Errorf("the files of a share were deleted: %d, %v", n, err)
	}
}

func TestWhoSeesWhat(t *testing.T) {
	w := newWorld(t)
	for _, x := range []struct {
		slug    string
		project uuid.UUID
	}{{"drafts", docs}, {"archive", docs}, {"ledger", finance}} {
		w.Workspace(t, x.slug, x.project)
	}
	for _, x := range []struct {
		slug    string
		project uuid.UUID
	}{{"web", docs}, {"tools", docs}, {"bank", finance}} {
		w.Repository(t, x.slug, x.project, func(e *admin.RepositoryEdit) { e.Networks = nil; e.Description = "about" })
	}
	for _, c := range []struct{ who, workspaces, repositories, settings string }{
		{"root", "archive drafts ledger", "bank tools web", "yes"},
		{"auditor", "archive drafts ledger", "bank tools web", "yes"},
		{"manager", "archive drafts", "tools web", "yes"},
		{"viewer", "drafts", "web", "yes"},
		{"user", "drafts", "web", "no"},
		{"nobody", "", "", ""},
	} {
		p := w.As(t, c.who)
		ws, err := w.Workspaces(t.Context(), p, admin.ResourceFilter{})
		if got := slugs(ws.Items, workspaceSlug); err != nil || got != c.workspaces {
			t.Errorf("%s sees the workspaces %q, %v", c.who, got, err)
		}
		rs, err := w.Repositories(t.Context(), p, admin.ResourceFilter{})
		if got := slugs(rs.Items, repositorySlug); err != nil || got != c.repositories {
			t.Errorf("%s sees the repositories %q, %v", c.who, got, err)
		}
		seenWorkspaces, seenRepositories, err := w.Visible(t.Context(), p, []string{"ledger", "drafts", "archive", "nowhere"}, []string{"web", "nowhere", "tools", "bank"})
		if err != nil || strings.Join(seenWorkspaces, " ") != c.workspaces || strings.Join(seenRepositories, " ") != c.repositories {
			t.Errorf("%s: of some names, %q and %q can be opened, %v", c.who, seenWorkspaces, seenRepositories, err)
		}
		for _, x := range ws.Items {
			if (x.MaxBytes > 0) != (c.settings == "yes") || (len(x.Deny) > 0) != (c.settings == "yes") {
				t.Errorf("%s: %+v", c.who, x)
			}
		}
		for _, x := range rs.Items {
			if (x.URL != "") != (c.settings == "yes") || (x.Auth != "") != (c.settings == "yes") || x.May.Settings != (c.settings == "yes") {
				t.Errorf("%s: %+v", c.who, x)
			}
		}
		for _, slug := range []string{"drafts", "archive", "ledger"} {
			_, err := w.Service.Workspace(t.Context(), p, slug)
			if sees := strings.Contains(" "+c.workspaces+" ", " "+slug+" "); sees != (err == nil) {
				t.Errorf("%s and the workspace %s: %v", c.who, slug, err)
			} else if !sees {
				_, missing := w.Service.Workspace(t.Context(), p, "nowhere")
				if err.Error() != missing.Error() {
					t.Errorf("%s hears %q for a hidden one and %q for a missing one", c.who, err, missing)
				}
			}
		}
		for _, slug := range []string{"web", "tools", "bank"} {
			_, err := w.Service.Repository(t.Context(), p, slug)
			if sees := strings.Contains(" "+c.repositories+" ", " "+slug+" "); sees != (err == nil) {
				t.Errorf("%s and the repository %s: %v", c.who, slug, err)
			}
		}
	}
	// Changing needs more than seeing, and the answer to somebody who sees nothing is that there is nothing.
	for who, want := range map[string]map[string]core.Kind{
		"manager": {"drafts": "", "ledger": core.NotFound}, "auditor": {"drafts": core.Forbidden, "ledger": core.Forbidden}, "viewer": {"drafts": core.Forbidden, "archive": core.NotFound},
		"user": {"drafts": core.Forbidden, "archive": core.NotFound}, "nobody": {"drafts": core.NotFound},
	} {
		for slug, kind := range want {
			e := admin.NewWorkspace()
			e.Name, e.Revision = "New", 1
			_, err := w.UpdateWorkspace(t.Context(), w.As(t, who), slug, e)
			if kind == "" && err != nil || kind != "" && !core.Is(err, kind) {
				t.Errorf("%s changes %s: %v, want %q", who, slug, err, kind)
			}
			if kind != "" && !core.Is(w.DeleteWorkspace(t.Context(), w.As(t, who), slug), kind) {
				t.Errorf("%s deletes %s", who, slug)
			}
		}
	}
	_, err := w.CreateWorkspace(t.Context(), w.As(t, "manager"), admin.WorkspaceEdit{Slug: "mine", Name: "Mine", Project: finance})
	kindOf(t, "a workspace in the project of somebody else", err, core.Forbidden)
	for who, want := range map[string]string{"root": "docs finance", "manager": "docs", "auditor": "", "user": ""} {
		got, err := w.WorkspaceProjects(t.Context(), w.As(t, who))
		if s := slugs(got, func(r admin.Ref) string { return r.Slug }); err != nil || s != want {
			t.Errorf("%s can make workspaces in %q, %v", who, s, err)
		}
	}
	d, err := w.Service.Workspace(t.Context(), w.As(t, "user"), "drafts")
	if err != nil || d.Usage != nil || !d.May.Browse || !d.May.Write || fmt.Sprint(d.May.Paths) != "[open/**]" || fmt.Sprint(d.May.WritePaths) != "[open/**]" || d.May.Manage {
		t.Errorf("%+v, %v", d, err)
	}
	if !d.May.On.Write.Covers("open/a") || d.May.On.Write.Covers("other/a") || !d.May.On.Move.Reaches("open") || d.May.On.Move.Reaches("other") {
		t.Errorf("the rights on paths: %+v", d.May.On)
	}
	b, err := json.Marshal(d)
	if err != nil || strings.Contains(string(b), ".pem") {
		t.Errorf("the settings show: %s", b)
	}
	// A token has the rights of its scopes only.
	token := w.As(t, "root", core.ScopeMCP, core.ScopeFilesRead)
	if page, err := w.Workspaces(t.Context(), token, admin.ResourceFilter{}); err != nil || len(page.Items) != 3 {
		t.Errorf("%+v, %v", page, err)
	}
	_, err = w.CreateWorkspace(t.Context(), token, admin.WorkspaceEdit{Slug: "mine", Name: "Mine", Project: finance})
	kindOf(t, "without the scope admin", err, core.MissingScope)
}

func TestListsHavePages(t *testing.T) {
	w := newWorld(t)
	w.Exec(t, `INSERT INTO tools.workspaces (project_id, slug, name) SELECT CASE WHEN n % 100 = 0 THEN $1::uuid ELSE $2::uuid END, 'w' || lpad(n::text, 4, '0'), 'Number ' || n FROM generate_series(1, 700) n`, docs, finance)
	p := w.As(t, "manager")
	seen, after := []string{}, ""
	for range 10 {
		page, err := w.Workspaces(t.Context(), p, admin.ResourceFilter{Listing: admin.Listing{Limit: 3, After: after}})
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, slugs(page.Items, workspaceSlug))
		if after = page.Next; after == "" {
			break
		}
		if !strings.HasSuffix(after, "00") {
			t.Errorf("the place %q names what the caller does not see", after)
		}
	}
	if got := strings.Join(seen, "|"); got != "w0100 w0200 w0300|w0400 w0500 w0600|w0700" {
		t.Error(got)
	}
	page, err := w.Workspaces(t.Context(), w.As(t, "root"), admin.ResourceFilter{Listing: admin.Listing{Search: "NUMBER 70"}, Project: docs})
	if got := slugs(page.Items, workspaceSlug); err != nil || got != "w0700" {
		t.Errorf("%q, %v", got, err)
	}
	_, err = w.Workspaces(t.Context(), p, admin.ResourceFilter{Listing: admin.Listing{After: "'; --"}})
	kindOf(t, "a place that is none", err, core.Invalid, "after")
}

func TestWhatAWorkspaceCanBe(t *testing.T) {
	w := newWorld(t)
	w.Workspace(t, "taken", finance)
	for name, c := range map[string]struct {
		change func(*admin.WorkspaceEdit)
		kind   core.Kind
		field  string
	}{
		"short name":           {func(e *admin.WorkspaceEdit) { e.Slug = "Drafts" }, core.Invalid, "slug"},
		"a path as short name": {func(e *admin.WorkspaceEdit) { e.Slug = "a/../b" }, core.Invalid, "slug"},
		"taken":                {func(e *admin.WorkspaceEdit) { e.Slug = "taken" }, core.Conflict, "slug"},
		"no name":              {func(e *admin.WorkspaceEdit) { e.Name = " " }, core.Invalid, "name"},
		"hidden text":          {func(e *admin.WorkspaceEdit) { e.Name = "a\u202eb" }, core.Invalid, "name"},
		"hidden description":   {func(e *admin.WorkspaceEdit) { e.Description = "a\U000e0041b" }, core.Invalid, "description"},
		"long description":     {func(e *admin.WorkspaceEdit) { e.Description = strings.Repeat("a", 2001) }, core.Invalid, "description"},
		"no project":           {func(e *admin.WorkspaceEdit) { e.Project = core.NoProject }, core.Invalid, "project"},
		"unknown project":      {func(e *admin.WorkspaceEdit) { e.Project = calls.ID(0xff) }, core.Invalid, "project"},
		"negative":             {func(e *admin.WorkspaceEdit) { e.MaxBytes = -1 }, core.Invalid, "max_bytes"},
		"too many files":       {func(e *admin.WorkspaceEdit) { e.MaxFiles = 1 << 40 }, core.Invalid, "max_files"},
		"file above all":       {func(e *admin.WorkspaceEdit) { e.MaxBytes, e.MaxFileSize = 1<<20, 1<<21 }, core.Invalid, "max_file_size"},
		"trash":                {func(e *admin.WorkspaceEdit) { e.TrashDays = 4000 }, core.Invalid, "trash_days"},
		"a bad pattern":        {func(e *admin.WorkspaceEdit) { e.Deny = []string{"../x"} }, core.Invalid, "deny/0"},
	} {
		e := admin.WorkspaceEdit{Slug: "fine", Name: "Fine", Project: docs}
		c.change(&e)
		_, err := w.CreateWorkspace(t.Context(), w.As(t, "root"), e)
		kindOf(t, name, err, c.kind, c.field)
	}
}

// Without a datanode, the settings can be managed, and everything else says why it does not work.
func TestWithoutADatanode(t *testing.T) {
	w := newWorld(t)
	w.Workspace(t, "drafts", docs)
	w.Repository(t, "web", docs)
	s, err := resources.New(w.Guard, resources.Options{Box: w.Box, Invoker: w.Engine})
	if err != nil {
		t.Fatal(err)
	}
	p := w.As(t, "root")
	d, err := s.Workspace(t.Context(), p, "drafts")
	if err != nil || d.Problem == "" || d.May.Browse || !d.May.Manage {
		t.Errorf("%+v, %v", d, err)
	}
	for what, f := range map[string]func() error{
		"files":  func() error { _, err := s.Files(t.Context(), p, "drafts", admin.FileListing{}); return err },
		"shares": func() error { _, err := s.Mounts(t.Context(), p); return err },
		"upload": func() error {
			_, err := s.Upload(t.Context(), p, "drafts", admin.Upload{Path: "a", Content: strings.NewReader(""), Size: 0})
			return err
		},
		"sync": func() error { return s.SyncRepository(t.Context(), p, "web") },
		"refs": func() error { _, err := s.GitRefs(t.Context(), p, "web", admin.Listing{}); return err },
	} {
		err := f()
		kindOf(t, what, err, core.Unavailable)
		if err != nil && !strings.Contains(err.Error(), "datanode") {
			t.Errorf("%s: %v", what, err)
		}
	}
}
