package files_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/internal/ui/files"
)

func TestNewWantsItsParts(t *testing.T) {
	a := newApp(t)
	whole := files.Options{UI: a.ui, Workspaces: a.Service, Files: a.Service, Repositories: a.Service, Content: a.Service, Projects: a.Service}
	for name, drop := range map[string]func(*files.Options){
		"UI":           func(o *files.Options) { o.UI = nil },
		"Workspaces":   func(o *files.Options) { o.Workspaces = nil },
		"Files":        func(o *files.Options) { o.Files = nil },
		"Repositories": func(o *files.Options) { o.Repositories = nil },
		"Content":      func(o *files.Options) { o.Content = nil },
		"Projects":     func(o *files.Options) { o.Projects = nil },
	} {
		o := whole
		drop(&o)
		if _, err := files.New(o); err == nil {
			t.Errorf("without %s there is no error", name)
		}
	}
}

// addresses are all that the screens register, with something behind each name in them.
func addresses(a *app) (methods map[string][]string) {
	a.reports()
	a.shop()
	methods = map[string][]string{}
	a.screens.Routes(func(pattern string, _ http.Handler) {
		method, path, _ := strings.Cut(pattern, " ")
		slug, query := "reports", "?path=summary.md"
		switch {
		case strings.HasPrefix(path, ui.RepositoriesPath):
			slug, query = "shop", "?path=README.md"
		case strings.HasSuffix(path, "/files"), strings.HasSuffix(path, "/upload"), strings.HasSuffix(path, "/new-file"), strings.HasSuffix(path, "/new-folder"):
			query = "?path=2026"
		case strings.Contains(path, "/trash/"):
			query = "?path=summary.md&id=1"
		}
		if strings.HasSuffix(path, "/tree") {
			query = "?path=open"
		}
		path = strings.Replace(path, "{slug}", slug, 1) + query
		methods[path] = append(methods[path], method)
	})
	return methods
}

// Every address wants a session, and every form the token of our own forms. An address that takes a form has a page as well.
func TestAddresses(t *testing.T) {
	a := newApp(t)
	all := addresses(a)
	if len(all) < 25 {
		t.Fatalf("only %d addresses", len(all))
	}
	stranger, v := &visitor{t, a, ""}, a.visitor("root")
	for path, methods := range all {
		if !slices.Contains(methods, "GET") {
			t.Errorf("%s has no page", path)
		} else if got := v.get(path); got.status != http.StatusOK {
			t.Errorf("GET %s answers %d\n%s", path, got.status, content(got.body))
		}
		if got := stranger.get(path); got.status != http.StatusUnauthorized {
			t.Errorf("GET %s without a session: %d", path, got.status)
		}
		if !slices.Contains(methods, "POST") {
			continue
		}
		if got := v.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader("name=x&path=summary.md")); got.status != http.StatusForbidden {
			t.Errorf("POST %s without a token: %d", path, got.status)
		}
		if got := v.raw(path, "name", "x", "path", "summary.md", "content=x.md", "x"); got.status != http.StatusForbidden && got.status != http.StatusUnsupportedMediaType {
			t.Errorf("POST %s with parts and without a token: %d", path, got.status)
		}
		if got := v.raw(path, httpx.FormTokenField, "wrong", "name", "x", "content=x.md", "x"); got.status != http.StatusForbidden && got.status != http.StatusUnsupportedMediaType {
			t.Errorf("POST %s with a wrong token: %d", path, got.status)
		}
		if got := stranger.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader("")); got.status < 400 {
			t.Errorf("POST %s without a session: %d", path, got.status)
		}
	}
}

// What somebody cannot see answers like what does not exist, on every address.
func TestStrangersSeeNothing(t *testing.T) {
	a := newApp(t)
	all := addresses(a)
	v := a.visitor("stranger")
	for path, methods := range all {
		if !strings.Contains(path, "/reports") && !strings.Contains(path, "/shop") {
			continue
		}
		missing := strings.NewReplacer("/reports", "/nothing", "/shop", "/nothing").Replace(path)
		for _, m := range methods {
			ask := func(path string) answer {
				switch {
				case m == "GET":
					return v.get(path)
				case strings.Contains(path, "/upload"), strings.Contains(path, "-file?") && !strings.Contains(path, "delete"):
					return v.bring(path, "name", "x.md", "sha256", "x", "content=x.md", "x")
				}
				switch {
				case strings.Contains(path, "/restore"), strings.Contains(path, "/purge"):
					return v.post(path, "path", "summary.md", "id", "1")
				case strings.Contains(path, "delete-file"):
					return v.post(path, "path", "summary.md")
				}
				return v.post(path, "name", "x")
			}
			got, want := ask(path), ask(missing)
			same := func(s string) string {
				s, _, _ = strings.Cut(content(s), "Request ")
				return s
			}
			expect := http.StatusNotFound
			if strings.Contains(path, "/edit?") && m == "GET" { // whoever cannot edit any learns that before the name is looked at
				expect = http.StatusForbidden
			}
			if got.status != expect || want.status != expect {
				t.Errorf("%s %s answers %d, and %d for one that does not exist\n%s", m, path, got.status, want.status, content(got.body))
			} else if g, w := same(got.body), strings.ReplaceAll(same(want.body), "nothing", "reports"); g != w && g != strings.ReplaceAll(same(want.body), "nothing", "shop") {
				t.Errorf("%s %s:\n%s\nand for one that does not exist:\n%s", m, path, g, w)
			}
		}
	}
	for _, path := range []string{ui.WorkspacesPath, ui.RepositoriesPath} {
		v.get(path).is(200).hasNot("Monthly", "reports", "Web shop", "/shop").has("for you yet")
	}
	if got := a.Node.Files(a.workspaceID("reports")); len(got) != 8 {
		t.Errorf("the files are %q", got)
	}
}

// good is a whole form for a workspace.
var good = []string{
	"slug", "drafts", "name", "Drafts", "description", "Texts that nobody has read yet.", "project", resourcestest.Docs.String(), "project_text", "Documents",
	"max_bytes", "2 GiB", "max_files", "500", "max_file_size", "10MB", "trash_days", "7", "deny", "**/*.pem", "deny", "private/**",
}

func TestWorkspaceFromBeginningToEnd(t *testing.T) {
	a := newApp(t)
	v := a.visitor("root")
	v.get("/workspaces").is(200).has("No workspaces yet", "New workspace")

	// The form begins with limits that people can read.
	v.get("/new/workspace").is(200).has(`value="1 GiB"`, `value="10 MiB"`, "**/*.pem", "Small letters, digits and hyphens")

	with := func(pairs ...string) []string {
		out := slices.Clone(good)
		for i := 0; i < len(pairs); i += 2 {
			out[slices.Index(out, pairs[i])+1] = pairs[i+1]
		}
		return out
	}
	for name, x := range map[string]struct {
		change []string
		want   string
	}{
		"a size without a unit": {[]string{"max_bytes", "500"}, "The space for all files needs a number and a unit: 500 MiB or 2 GiB."},
		"a word as a size":      {[]string{"max_file_size", "much"}, "The size of one file needs a number and a unit"},
		"nothing":               {[]string{"max_bytes", "0 GiB"}, "The limits have to be larger than zero."},
		"no files":              {[]string{"max_files", "0"}, "Number of files"},
		"too much":              {[]string{"max_bytes", "2000 TiB"}, "The space for all files has to be from 1 MiB to"},
		"a bad short name":      {[]string{"slug", "My Drafts"}, "The short name "},
		"a bad pattern":         {[]string{"deny", "../x"}, "Files that are closed to everybody"},
		"no project":            {[]string{"project", "", "project_text", ""}, "project"},
	} {
		t.Run(name, func(t *testing.T) {
			got := v.post("/new/workspace", with(x.change...)...)
			got.t = t
			got.is(http.StatusBadRequest).has(x.want, "Texts that nobody has read yet.")
		})
	}
	v.post("/new/workspace", good...).leads("/workspaces/drafts", "The workspace Drafts was created. No agent can use it before a role allows it.")
	v.post("/new/workspace", good...).is(http.StatusBadRequest).has("This short name is in use already.", "Texts that nobody has read yet.")

	got := v.get("/workspaces/drafts").is(200)
	got.has("Drafts", "Texts that nobody has read yet.", "2 GiB", "10 MiB", "7 days", "<code>**/*.pem</code>", "<code>private/**</code>", "In a folder of its own", "Can be changed", "0 files")
	v.get("/workspaces").is(200).has(`href="/workspaces/drafts"`, "Documents")

	// A change, and one on top of a version that is gone.
	v.get("/workspaces/drafts/edit").is(200).has(`value="2 GiB"`, `value="10 MiB"`, "private/**").hasNot(`name="slug"`, `name="project"`)
	change := []string{"revision", "1", "name", "Drafts of 2026", "max_bytes", "3 GiB", "max_files", "500", "max_file_size", "10 MiB", "trash_days", "7", "deny", "", "read_only", "on"}
	v.post("/workspaces/drafts/edit", change...).leads("/workspaces/drafts", "The workspace Drafts of 2026 was changed.")
	v.get("/workspaces/drafts").has("Drafts of 2026", "3 GiB", "Read only", "Nothing. Whoever has a role").hasNot("private/**", "Upload")
	v.post("/workspaces/drafts/edit", change...).is(http.StatusConflict).has(`value="Drafts of 2026"`)

	// Only somebody who writes the name deletes it.
	v.get("/workspaces/drafts/delete").is(200).has("Its files are deleted for good")
	v.post("/workspaces/drafts/delete").is(http.StatusBadRequest)
	v.post("/workspaces/drafts/delete", ui.TypedField, "reports").is(http.StatusBadRequest)
	v.get("/workspaces/drafts").is(200)
	v.post("/workspaces/drafts/delete", ui.TypedField, "drafts").leads("/workspaces", "The workspace Drafts of 2026 was deleted.")
	v.get("/workspaces/drafts").is(404)
}

func (a *app) workspaceID(slug string) (id [16]byte) {
	a.t.Helper()
	if err := a.DB.Pool.QueryRow(a.t.Context(), `SELECT id FROM tools.workspaces WHERE slug = $1`, slug).Scan(&id); err != nil {
		a.t.Fatal(err)
	}
	return id
}

func TestSharesOfWorkspaces(t *testing.T) {
	a := newApp(t)
	v := a.visitor("root")
	v.get("/new/workspace").hasNot(`name="mount"`)
	a.Node.SetMounts("team", "archive")
	v.get("/new/workspace").has(`name="mount"`, "On the share team", "On the share archive")
	a.Workspace(t, "old", resourcestest.Docs, func(e *admin.WorkspaceEdit) { e.Mount = "archive" })
	v.get("/workspaces/old").is(200).has("On the share <code>archive</code>")
	v.get("/workspaces/old/delete").has("The files stay on the share archive.").hasNot("deleted for good")
	v.get("/workspaces/old/edit").hasNot(`name="mount"`)
}

func TestFilesThroughForms(t *testing.T) {
	a := newApp(t)
	id := a.reports().ID
	v := a.visitor("writer")

	v.get("/workspaces/reports/files").is(200).has(`href="/workspaces/reports/files?path=2026"`, "summary.md", "Upload", "New text file").hasNot("Rename or move this folder")
	v.get("/workspaces/reports/files?path=2026").is(200).has("may</bdi>/", "june</bdi>/", "Rename or move this folder", "Delete folder")
	v.get("/workspaces/reports/files?q=costs").is(200).has("2026/may/costs.csv", "2026/june/costs.csv").hasNot("summary.md")
	v.get("/workspaces/reports/files?q=absent").is(200).has("No file fits")
	v.get("/workspaces/reports/files?path=absent").is(404)
	if got := v.get("/workspaces/reports/files?path=summary.md"); got.status != http.StatusSeeOther || got.header.Get("Location") != "/workspaces/reports/file?path=summary.md" {
		t.Errorf("a folder that is a file: %d to %q", got.status, got.header.Get("Location"))
	}

	// An upload keeps every byte, and replaces nothing unless somebody says so.
	png := "\x89PNG\r\n\x00\xff" + strings.Repeat("\r\n--x\x00", 1000)
	v.bring("/workspaces/reports/upload?path=2026/may", "content=chart.png", png).leads("/workspaces/reports/files?path=2026%2Fmay", "The file chart.png was uploaded.")
	if got := a.Node.Files(id)["2026/may/chart.png"]; got != png {
		t.Errorf("the upload has %d bytes and not %d", len(got), len(png))
	}
	v.bring("/workspaces/reports/upload?path=2026/may", "content=chart.png", "other").is(http.StatusConflict).has("There is already something at 2026/may/chart.png.", "Replace a file with the same name").hasNot("if_match", "files_")
	v.bring("/workspaces/reports/upload?path=2026/may", "replace", "on", "content=chart.png", "other").leads("/workspaces/reports/files?path=2026%2Fmay", "The file chart.png was uploaded.")
	if got := a.Node.Files(id)["2026/may/chart.png"]; got != "other" {
		t.Errorf("replaced by %q", got)
	}
	v.bring("/workspaces/reports/upload", "content=", "").is(http.StatusBadRequest).has("Choose a file.")
	v.bring("/workspaces/reports/upload", "content=key.pem", "x").is(http.StatusForbidden)
	v.bring("/workspaces/reports/upload", "content", "a field and no file").is(http.StatusBadRequest)
	v.bring("/workspaces/reports/upload", "replace", "on").is(http.StatusBadRequest)
	v.post("/workspaces/reports/upload", "content", "x").is(http.StatusBadRequest)

	// A new text file.
	v.bring("/workspaces/reports/new-file?path=notes", "name", "2026/today.md", "content", "one\r\ntwo\r\n").leads("/workspaces/reports/file?path=notes%2F2026%2Ftoday.md", "The file was created.")
	if got := a.Node.Files(id)["notes/2026/today.md"]; got != "one\ntwo\n" {
		t.Errorf("the new file has %q", got)
	}
	v.bring("/workspaces/reports/new-file?path=notes", "name", "a.md", "content", "mine").is(http.StatusConflict).has("mine", "There is already something at notes/a.md.")
	v.bring("/workspaces/reports/new-file", "name", "", "content", "mine").is(http.StatusBadRequest).has("Enter a name for the file.", "mine")
	v.bring("/workspaces/reports/new-file", "name", "../x", "content", "mine").is(http.StatusBadRequest).has("mine")
	v.bring("/workspaces/reports/new-file", "name", "bad.md", "content", "\xff\xfe").is(http.StatusBadRequest).has("not valid UTF-8")
	v.bring("/workspaces/reports/new-file", "name", "big.md", "content", strings.Repeat("x", 513<<10)).is(http.StatusRequestEntityTooLarge).has("upload it as a file")

	// Edited, and edited by two at once: nothing is lost, neither in the file nor in the form.
	page := v.get("/workspaces/reports/edit-file?path=summary.md").is(200).has("# Summary\n\nAll is well.")
	sum := field(page.body, "sha256")
	v.bring("/workspaces/reports/edit-file?path=summary.md", "sha256", sum, "content", "# Summary\r\n\r\nBetter.\r\n").leads("/workspaces/reports/file?path=summary.md", "The file was saved.")
	if got := a.Node.Files(id)["summary.md"]; got != "# Summary\n\nBetter.\n" {
		t.Errorf("saved %q", got)
	}
	v.bring("/workspaces/reports/edit-file?path=summary.md", "sha256", sum, "content", "Mine.\r\n").is(http.StatusConflict).has("The file summary.md was changed in the meantime.", "Your text is still here", "Mine.\n</textarea>")
	v.bring("/workspaces/reports/edit-file?path=summary.md", "content", "Mine.\r\n").is(http.StatusBadRequest)
	if got := a.Node.Files(id)["summary.md"]; got != "# Summary\n\nBetter.\n" {
		t.Errorf("the other text is lost: %q", got)
	}

	// A file with the line ends of another system keeps them.
	page = v.get("/workspaces/reports/edit-file?path=windows.txt").is(200).has(`name="lines"`)
	v.bring("/workspaces/reports/edit-file?path=windows.txt", "sha256", field(page.body, "sha256"), "lines", "crlf", "content", "one\r\nthree\r\n").leads("/workspaces/reports/file?path=windows.txt", "The file was saved.")
	if got := a.Node.Files(id)["windows.txt"]; got != "one\r\nthree\r\n" {
		t.Errorf("the line ends are %q", got)
	}

	v.post("/workspaces/reports/new-folder?path=2026", "name", "july").leads("/workspaces/reports/files?path=2026%2Fjuly", "The folder was made.")
	v.get("/workspaces/reports/files?path=2026/july").is(200).has("Nothing here yet", "Upload a file, or write a text file here.")
	v.post("/workspaces/reports/new-folder", "name", "").is(http.StatusBadRequest)
	v.post("/workspaces/reports/new-folder", "name", "a/../../b").is(http.StatusBadRequest)

	v.post("/workspaces/reports/move?path=notes/b.txt", "to", "open/b.txt").leads("/workspaces/reports/file?path=open%2Fb.txt", "It is at open/b.txt now.")
	v.post("/workspaces/reports/move?path=open", "to", "public").leads("/workspaces/reports/files?path=public", "It is at public now.")
	v.post("/workspaces/reports/move?path=public/b.txt", "to", "public/plan.md").is(http.StatusConflict).has("public/plan.md")
	v.post("/workspaces/reports/move?path=public/b.txt", "to", "/etc/passwd").leads("/workspaces/reports/file?path=etc%2Fpasswd", "It is at etc/passwd now.") // below the workspace, as every path
}

// field reads the value of a hidden field from a page.
func field(page, name string) string {
	_, rest, _ := strings.Cut(page, `name="`+name+`" value="`)
	value, _, _ := strings.Cut(rest, `"`)
	return value
}

func TestTrash(t *testing.T) {
	a := newApp(t)
	id := a.reports().ID
	v, root := a.visitor("writer"), a.visitor("root")
	v.get("/workspaces/reports/trash").is(200).has("The trash is empty")

	sum := field(v.get("/workspaces/reports/file?path=summary.md").body, "sha256")
	if len(sum) != 64 {
		t.Fatalf("the question has the sum %q", sum)
	}
	v.get("/workspaces/reports/delete-file?path=summary.md&sha256="+sum).is(200).has("It goes to the trash of the workspace.", sum)
	root.get("/workspaces/reports/delete-file?path=summary.md&sha256=" + sum).is(200).has("can be brought back for 30 days.")
	v.post("/workspaces/reports/delete-file", "path", "summary.md", "sha256", strings.Repeat("0", 64)).is(http.StatusConflict)
	v.post("/workspaces/reports/delete-file", "path", "summary.md", "sha256", sum).leads("/workspaces/reports/files", "summary.md is in the trash now.")
	v.post("/workspaces/reports/delete-file", "path", "2026/may").leads("/workspaces/reports/files?path=2026", "may is in the trash now.")
	if got := a.Node.Files(id); got["summary.md"] != "" || got["2026/may/costs.csv"] != "" {
		t.Errorf("the files are still there: %q", got)
	}

	page := v.get("/workspaces/reports/trash").is(200).has("summary.md", "may", "The top", "Bring back", "Delete for good")
	entry := entries(page.body)
	if len(entry) != 2 {
		t.Fatalf("the trash has %q", entry)
	}
	v.post("/workspaces/reports/trash/restore", "id", entry["2026/may"], "path", "2026/may").leads("/workspaces/reports/files?path=2026%2Fmay", "It is back at 2026/may.")

	// Something else is at its place: the page asks for another one.
	a.Node.Put(id, map[string]string{"summary.md": "new"})
	v.post("/workspaces/reports/trash/restore", "id", entry["summary.md"], "path", "summary.md").is(http.StatusConflict).has("Something else is at summary.md now; restore it to another path.", `name="to"`, `value="summary.md"`)
	v.post("/workspaces/reports/trash/restore", "id", entry["summary.md"], "path", "summary.md", "to", "old/summary.md").leads("/workspaces/reports/file?path=old%2Fsummary.md", "It is back at old/summary.md.")
	if got := a.Node.Files(id); got["summary.md"] != "new" || got["old/summary.md"] != "# Summary\n\nAll is well.\n" {
		t.Errorf("the files are %q", got)
	}

	v.post("/workspaces/reports/delete-file", "path", "notes/a.md").leads("/workspaces/reports/files?path=notes", "a.md is in the trash now.")
	entry = entries(v.get("/workspaces/reports/trash").body)
	v.get("/workspaces/reports/trash/purge?path=notes/a.md&id=" + url.QueryEscape(entry["notes/a.md"])).is(200).has("Nothing brings it back.")
	v.post("/workspaces/reports/trash/purge", "id", entry["notes/a.md"], "path", "open/plan.md").is(http.StatusNotFound)
	v.post("/workspaces/reports/trash/purge", "id", entry["notes/a.md"], "path", "notes/a.md").leads("/workspaces/reports/trash", "It is gone.")
	v.get("/workspaces/reports/trash").has("The trash is empty")
}

// entries reads the ids of the trash from its page, by their paths.
func entries(page string) map[string]string {
	out := map[string]string{}
	for _, form := range strings.Split(page, `name="id" value="`)[1:] {
		id, rest, _ := strings.Cut(form, `"`)
		out[field(rest, "path")] = id
	}
	return out
}

func TestDownload(t *testing.T) {
	a := newApp(t)
	id := a.reports().ID
	big := strings.Repeat("0123456789abcdef", 200<<10) // more than one call brings
	a.Node.Put(id, map[string]string{"page.html": "<script>alert(1)</script>", "big.bin": big, "empty.txt": "", "käse \"1\".txt": "x"})
	v := a.visitor("reader")
	for file, want := range map[string]string{"page.html": "<script>alert(1)</script>", "big.bin": big, "empty.txt": "", "käse \"1\".txt": "x", "2026/may/logo.png": "\x89PNG\x00\x01"} {
		got := v.get("/workspaces/reports/download?" + url.Values{"path": {file}}.Encode())
		if got.status != 200 || strings.ReplaceAll(want, "<wbr>", "") != got.body {
			t.Errorf("%s: %d with %d bytes, want %d", file, got.status, len(got.body), len(want))
		}
		if h := got.header; !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || h.Get("X-Content-Type-Options") != "nosniff" || strings.Contains(h.Get("Content-Type"), "html") {
			t.Errorf("%s: a browser would show it: %v", file, h)
		}
	}
	v.get("/workspaces/reports/download?path=absent").is(404).has("<main")
	v.get("/workspaces/reports/download?path=key.pem").is(403)
}

// What the roles do not allow has no button, and the address behind the button refuses as well.
func TestWhatOthersCanDo(t *testing.T) {
	a := newApp(t)
	id := a.reports().ID
	before := fmt.Sprint(a.Node.Files(id))

	reader := a.visitor("reader")
	reader.get("/workspaces").is(200).has("Monthly reports").hasNot("New workspace")
	reader.get("/workspaces/reports").is(200).has("You can read files and bring files back from the trash.").hasNot("Largest file", "Closed to everybody", "Edit", "Delete workspace", "Who can use it")
	reader.get("/workspaces/reports/files").is(200).hasNot("Upload", "New text file")
	reader.get("/workspaces/reports/file?path=summary.md").is(200).has("All is well.", "Download").hasNot(">Edit", "Rename", "Delete file")
	for _, path := range []string{"new-file", "edit-file?path=summary.md", "upload", "new-folder", "move?path=summary.md", "delete-file?path=summary.md", "trash/purge?id=1", "edit", "delete"} {
		reader.get("/workspaces/reports/" + path).is(403)
	}
	reader.bring("/workspaces/reports/upload", "content=x.md", "x").is(403)
	reader.bring("/workspaces/reports/new-file", "name", "x.md", "content", "x").is(403)
	reader.bring("/workspaces/reports/edit-file?path=summary.md", "sha256", "x", "content", "x").is(403)
	reader.post("/workspaces/reports/new-folder", "name", "x").is(403)
	reader.post("/workspaces/reports/move?path=summary.md", "to", "x").is(403)
	reader.post("/workspaces/reports/delete-file", "path", "summary.md").is(403)
	reader.post("/workspaces/reports/trash/purge", "id", "1", "path", "x").is(403)
	reader.post("/workspaces/reports/edit", "name", "Mine").is(403)
	reader.post("/workspaces/reports/delete", ui.TypedField, "reports").is(403)
	reader.get("/new/workspace").is(403)
	reader.post("/new/workspace", good...).is(400).has("Nothing fits") // they see no project to put it in

	// Whoever may use some paths begins at their folders, and learns nothing about the others.
	limited := a.visitor("limited")
	limited.get("/workspaces/reports").is(200).has("Your roles name these paths:", "<code>open/**</code>", "<code>notes/*.md</code>")
	limited.get("/workspaces/reports/files").is(200).has(`href="/workspaces/reports/files?path=open"`, "Open a file by its path").hasNot("files?path=notes", "summary.md", "2026")
	limited.get("/workspaces/reports/files?path=open").is(200).has("plan.md")
	limited.get("/workspaces/reports/file?path=notes/a.md").is(200)
	limited.get("/workspaces/reports/files?path=notes").is(404)
	limited.get("/workspaces/reports/file?path=open/plan.md").is(200).has("# Plan")
	limited.get("/workspaces/reports/file?path=summary.md").is(404).hasNot("All is well")
	limited.get("/workspaces/reports/file?path=absent.md").is(404)
	limited.get("/workspaces/reports/file?path=open/../summary.md").is(400)
	limited.get("/workspaces/reports/trash").is(200).has(`href="/workspaces/reports/trash?path=open"`)
	limited.bring("/workspaces/reports/upload?path=2026", "content=x.md", "x").is(403).has("None of your roles allows you to write files at 2026/x.md. You can write here: open/**, notes/*.md")
	limited.post("/workspaces/reports/move?path=open/plan.md", "to", "plan.md").is(403).has("None of your roles allows you to move or rename anything at plan.md")

	// A role that opens everything and lets somebody change a part: a page has the buttons that can work there, and no others.
	drafter := a.visitor("drafter")
	drafter.get("/workspaces/reports").is(200).has("You can read files, write files, delete files and bring files back from the trash.", "You can write here:", "<code>open/**</code>").hasNot("Your roles name")
	drafter.get("/workspaces/reports/files").is(200).has("summary.md", "Upload").hasNot("New folder")
	drafter.get("/workspaces/reports/files?path=2026").is(200).has("You can write here:", "<code>open/**</code>").hasNot("Upload", "New text file", "New folder", "Rename or move", "Delete folder")
	drafter.get("/workspaces/reports/files?path=open").is(200).has("Upload", "New text file", "Delete folder").hasNot("You can write here", "New folder", "Rename or move")
	drafter.get("/workspaces/reports/file?path=summary.md").is(200).has("Download").hasNot("reports/edit-file?", "Rename or move", "Delete file")
	drafter.get("/workspaces/reports/file?path=open/plan.md").is(200).has("reports/edit-file?", "Delete file").hasNot("Rename or move")
	drafter.get("/workspaces/reports/new-folder?path=open").is(403).has("None of your roles allows you to make folders in the workspace Monthly reports")
	drafter.get("/workspaces/reports/move?path=open/plan.md").is(403).has("None of your roles allows you to move or rename anything")
	drafter.bring("/workspaces/reports/new-file?path=2026", "name", "x.md", "content", "x").is(403).has("None of your roles allows you to write files at 2026/x.md. You can write here: open/**")
	drafter.post("/workspaces/reports/delete-file", "path", "summary.md").is(403).has("None of your roles allows you to delete anything at summary.md")

	// Settings are for whoever reads the administration, and the files are not.
	auditor := a.visitor("auditor")
	auditor.get("/workspaces/reports").is(200).has("Largest file", "Closed to everybody").hasNot(">Edit", "Open files", "Delete workspace")
	auditor.get("/workspaces/reports/files").is(403)
	auditor.get("/workspaces/reports/file?path=summary.md").is(403)

	if after := fmt.Sprint(a.Node.Files(id)); after != before {
		t.Errorf("the files are %s", after)
	}

	// The same in the trash: drafter sees all of it and can bring back what was in one folder.
	writer := a.visitor("writer")
	writer.post("/workspaces/reports/delete-file", "path", "summary.md").leads("/workspaces/reports/files", "summary.md is in the trash now.")
	drafter.get("/workspaces/reports/trash").is(200).has("summary.md").hasNot("Bring back", "Delete for good")
	writer.post("/workspaces/reports/delete-file", "path", "open/plan.md").leads("/workspaces/reports/files?path=open", "plan.md is in the trash now.")
	if n := strings.Count(drafter.get("/workspaces/reports/trash").is(200).has("summary.md", "plan.md").hasNot("Delete for good").body, "Bring back"); n != 1 {
		t.Errorf("%d files can be brought back, want the one of open", n)
	}
	writer.get("/workspaces/reports/trash").is(200).has("Bring back", "Delete for good")
}

// The menu leads to the files with a role for tools alone, which most people have. There is no administrator among them.
func TestMenuForPeopleWithTools(t *testing.T) {
	a := newApp(t)
	a.reports()
	const workspaces, repositories = `<a href="/workspaces"`, `<a href="/repositories"`
	for who, want := range map[string][2]bool{"writer": {true, true}, "drafter": {true, false}, "auditor": {true, true}, "coder": {false, true}, "guest": {false, false}} {
		page := a.visitor(who).get("/").is(200)
		for i, link := range []string{workspaces, repositories} {
			if strings.Contains(page.body, link) != want[i] {
				t.Errorf("%s sees %s: %v, want %v", who, link, !want[i], want[i])
			}
		}
	}
}

type noProjects struct{}

func (noProjects) WorkspaceProjects(context.Context, *core.Principal) ([]admin.Ref, error) {
	return nil, nil
}

func (noProjects) RepositoryProjects(context.Context, *core.Principal) ([]admin.Ref, error) {
	return nil, nil
}

// Everything belongs to a project. In a new installation there is none, and the form says where they come from, also when somebody has sent it without one.
func TestWithoutAProject(t *testing.T) {
	for name, a := range map[string]*app{"none": newApp(t, func(o *files.Options) { o.Projects = noProjects{} }), "some": newApp(t)} {
		v := a.visitor("root")
		for _, path := range []string{ui.NewPath("workspace"), ui.NewPath("repository")} {
			for _, page := range []answer{v.get(path).is(200), v.post(path, "name", "X", "slug", "x", "url", "https://git.example.com/x.git").is(400)} {
				if got := strings.Contains(page.body, "There is no project yet") && strings.Contains(page.body, `<a href="/new/project">New project</a>`); got != (name == "none") {
					t.Errorf("%s projects, %s: it says so: %v", name, path, got)
				}
			}
		}
	}
}

// "Almost full" is about nine tenths, with small limits as well. Folders count.
func TestAlmostFull(t *testing.T) {
	a := newApp(t)
	v := a.visitor("root")
	for name, x := range map[string]struct {
		files, most int
		want        bool
	}{"empty": {0, 5, false}, "half": {4, 8, false}, "nearly": {9, 10, true}, "full": {5, 5, true}} {
		w := a.Workspace(t, name, resourcestest.Docs, func(e *admin.WorkspaceEdit) { e.MaxFiles = x.most })
		in := map[string]string{}
		for i := range x.files {
			in[fmt.Sprintf("%d.md", i)] = ""
		}
		a.Node.Put(w.ID, in)
		page := v.get("/workspaces/" + name).is(200).has(fmt.Sprintf("of at most %d", x.most))
		if strings.Contains(page.body, "almost full") != x.want {
			t.Errorf("%s: %d of %d", name, x.files, x.most)
		}
	}
	v.get("/workspaces/half").has("4 files and folders of at most 8")
}

func TestReadOnlyWorkspace(t *testing.T) {
	a := newApp(t)
	w := a.Workspace(t, "fixed", resourcestest.Docs, func(e *admin.WorkspaceEdit) { e.ReadOnly = true })
	a.Node.Put(w.ID, map[string]string{"a.md": "a"})
	v := a.visitor("root")
	v.get("/workspaces/fixed/files").is(200).hasNot("Upload")
	v.get("/workspaces/fixed/file?path=a.md").is(200).hasNot(">Edit", "Delete file")
	v.get("/workspaces/fixed/upload").is(403).has("Nobody can change the files")
	v.bring("/workspaces/fixed/upload", "content=x.md", "x").is(403)
}

const hostileName = "\u202eevil <b>name</b> \u2066\"quoted\" "

// Names and texts of files are those of strangers. They reach the page as text, and what hides in them is shown.
func TestHostileFiles(t *testing.T) {
	a := newApp(t)
	w := a.Workspace(t, "odd", resourcestest.Docs, func(e *admin.WorkspaceEdit) { e.Name = "<b>name</b> \"quoted\"" })
	a.Exec(t, `UPDATE tools.workspaces SET name = $1, description = $1`, hostileName) // the service refuses it, and an import from elsewhere may not
	file := "a <b>x<b> \"1\".md"
	a.Node.Put(w.ID, map[string]string{"\u202efdp.exe\u2066": "", file: "\u202eevil\u2066 <script>alert(1)</script>\n\tkept\x1b[31m\n</textarea><img src=x>"})
	v := a.visitor("root")
	q := "?" + url.Values{"path": {file}}.Encode()
	for _, path := range []string{"/workspaces", "/workspaces/odd", "/workspaces/odd/edit", "/workspaces/odd/files", "/workspaces/odd/file" + q, "/workspaces/odd/move" + q, "/workspaces/odd/delete-file" + q} {
		got := v.get(path).is(200).hasNot("<b>", "<script>alert", "<img src=x", "\x1b")
		if path != "/workspaces/odd/edit" && path != "/workspaces/odd/move"+q { // a field has the value as it is
			got.hasNot("\u202e", "\u2066")
		}
	}
	v.get("/workspaces/odd/file"+q).has("&lt;script&gt;alert(1)", "\n\tkept")
	v.get("/workspaces/odd/files").has(`\u202efdp.exe\u2066</bdi>`)
	v.get("/workspaces/odd/edit-file"+q).is(200).hasNot("</textarea><img", "<script>alert").has("&lt;/textarea&gt;")
}

// A form gives back only what it was given in full: a part that is missing would be deleted by saving.
func TestNotEditable(t *testing.T) {
	a := newApp(t)
	token := "ghp_" + strings.Repeat("a1B2", 9)
	a.Node.Put(a.reports().ID, map[string]string{
		"config.txt": "url: example.com\ntoken: " + token + "\n", "mixed.txt": "a\r\nb\nc\r\n", "old.txt": "a\rb\r", "large.txt": strings.Repeat("line\n", 60<<10), "real.txt": "[masked: nothing]\n",
	})
	v := a.visitor("writer")
	for file, why := range map[string]string{
		"config.txt": "a part of it is not shown", "mixed.txt": "its lines do not all end in the same way", "old.txt": "its lines do not all end in the same way",
		"large.txt": "it is larger than 256 KiB", "2026/may/logo.png": "it is not a text",
	} {
		v.get("/workspaces/reports/edit-file?path=" + file).is(http.StatusBadRequest).has(why)
		page := v.get("/workspaces/reports/file?path="+file).is(200).hasNot(token, ">Edit<", "edit-file")
		if file != "2026/may/logo.png" && file != "config.txt" {
			page.has("This file cannot be edited here: " + why)
		}
	}
	v.get("/workspaces/reports/file?path=config.txt").has("Something in this file looks like a credential", "[masked: ")
	v.get("/workspaces/reports/file?path=2026/may/logo.png").has("No text")
	v.get("/workspaces/reports/edit-file?path=real.txt").is(200).has("[masked: nothing]")
	v.get("/workspaces/reports/file?path=real.txt").is(200).hasNot("looks like a credential")
}

// A role can demand that a person decides first. The page says so and leads there, and the same form goes through afterwards.
func TestDecisionFirst(t *testing.T) {
	a := newApp(t)
	id := a.reports().ID
	a.Roles(t, calls.Role{Who: "careful", Project: resourcestest.Docs, Grants: join(allow("", "files_list", "files_workspaces"), allow(`,"confirm":"user"`, "files_*"))},
		calls.Role{Who: "asking", Project: resourcestest.Docs, Grants: join(allow("", "files_list", "files_read"), allow(`,"confirm":"approval"`, "files_*"))})
	careful, asking := a.visitor("careful"), a.visitor("asking")

	form := []string{"name", "x.md", "content", "mine"}
	careful.bring("/workspaces/reports/new-file", form...).is(403).has("This needs your confirmation", "https://gatehouse.example.com/confirm/", "mine", "send this form again")
	careful.get("/workspaces/reports/file?path=summary.md").is(403).has("A decision is needed", "load this page again").hasNot("All is well")
	asking.bring("/workspaces/reports/new-file", form...).is(403).has("Somebody else has to approve this", "mine")
	asking.post("/workspaces/reports/delete-file", "path", "summary.md").is(403).has("Somebody else has to approve this", "Delete summary.md?")
	if got := a.Node.Files(id); got["x.md"] != "" || got["summary.md"] == "" {
		t.Errorf("it was done without a decision: %q", got)
	}
	a.Approve(true)
	careful.bring("/workspaces/reports/new-file", form...).leads("/workspaces/reports/file?path=x.md", "The file was created.")
	careful.get("/workspaces/reports/file?path=summary.md").is(200).has("All is well")
}

// Without the role that keeps the files, the pages say what is missing, and settings can be prepared.
func TestWithoutDatanode(t *testing.T) {
	a := newApp(t, func(o *files.Options) { o.Stores = false })
	v := a.visitor("root")
	for _, path := range []string{"/workspaces", "/repositories"} {
		v.get(path).is(200).has("This installation has no place for files", "internal.datanode_addr")
	}
}
