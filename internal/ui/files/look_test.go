package files_test

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/ui/files"
	"example.com/gatehouse/test/browser"
)

// open signs somebody in.
func open(t *testing.T, a *app, who string) *browser.Tab {
	t.Helper()
	tab := browser.Serve(t, a.of(who)).Tab()
	tab.Open("/")
	tab.Follow("Continue with Example")
	return tab
}

const long = "Donaudampfschiffahrtsgesellschaft"

// The pictures of every page, with nothing in it, with some and with what does not want to fit.
func TestScreens(t *testing.T) {
	a := newApp(t)
	// Every page has a tab of its own. They begin when this function has ended, so what they show has to be there for good by then.
	shoot := func(who, path, name string, then ...func(*browser.Tab)) {
		a := a
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, a, who)
			tab.Open(path)
			tab.Screens("files-" + name)
			tab.Walk()
			for _, f := range then {
				f(tab)
			}
		})
	}
	shoot("root", "/workspaces", "none")
	shoot("root", "/repositories", "repositories-none")
	shoot("reader", "/workspaces", "none-for-you")
	shoot("root", "/new/repository", "repository-new")
	shoot("root", "/new/repository?auth=ssh_key", "repository-new-key")
	shoot("root", "/new/repository?auth=none", "repository-new-public")

	a = newApp(t, func(o *files.Options) { o.Projects = noProjects{} })
	shoot("root", "/new/workspace", "new-no-project")
	shoot("root", "/new/repository", "repository-new-no-project")

	a = newApp(t)
	id := a.reports().ID
	a.Node.Put(id, map[string]string{
		"config.txt": "url: example.com\ntoken: ghp_" + strings.Repeat("a1B2", 9) + "\n", "large.txt": strings.Repeat("a line of a file that is long\n", 10<<10),
	})
	full := a.Workspace(t, "archive", resourcestest.Finance, func(e *admin.WorkspaceEdit) { e.MaxBytes, e.MaxFileSize, e.ReadOnly = 1<<20, 1<<20, true })
	a.Node.Put(full.ID, map[string]string{"a.bin": strings.Repeat("x", 1000<<10)})
	a.Node.SetMounts("team", "scans")
	writer := a.visitor("writer")
	for _, path := range []string{"notes/b.txt", "2026/june"} {
		writer.post("/workspaces/reports/delete-file", "path", path).is(303)
	}
	a.shop()
	failed := a.Repository(t, "website", resourcestest.Docs, func(e *admin.RepositoryEdit) { e.Name = "Website" })
	a.synced(failed, `requested_at = NULL, started_at = now(), finished_at = now(), next_at = now() + interval '8 minutes', failures = 4, error = 'the Git host does not know this repository, or the credential may not read it'`)
	stale := a.Repository(t, "tools", resourcestest.Finance, func(e *admin.RepositoryEdit) { e.Name = "Build tools" })
	a.Node.Commit(stale.ID, "Alice Example", "Begin", map[string]string{"a": "a"})
	a.synced(stale, `requested_at = NULL, started_at = now(), finished_at = now(), next_at = now() + interval '1 hour', failures = 9, error = 'the Git host does not answer', succeeded_at = now() - interval '2 days', default_ref = 'main', refs = 1, size_bytes = 4096`)
	a.Repository(t, "waiting", resourcestest.Docs)
	entry := entries(writer.get("/workspaces/reports/trash").body)["notes/b.txt"]

	shoot("root", "/workspaces", "some")
	shoot("root", "/new/workspace", "new")
	shoot("root", "/workspaces/reports", "one", func(tab *browser.Tab) {
		tab.Click("Delete workspace")
		tab.See("Delete Monthly reports?")
		tab.Screens("files-delete")
	})
	shoot("root", "/workspaces/archive", "one-full")
	shoot("limited", "/workspaces/reports", "one-limited")
	shoot("root", "/workspaces/reports/edit", "edit")
	shoot("root", "/workspaces/reports/files", "folder")
	shoot("root", "/workspaces/reports/files?path=2026", "folder-below", func(tab *browser.Tab) {
		tab.Click("Delete folder")
		tab.See("Delete 2026?")
		tab.Screens("files-folder-delete")
	})
	shoot("root", "/workspaces/reports/files?q=nothing", "folder-search")
	shoot("limited", "/workspaces/reports/files", "folder-limited")
	shoot("root", "/workspaces/reports/file?path=2026/may/costs.csv", "file")
	shoot("root", "/workspaces/reports/file?path=2026/may/logo.png", "file-binary")
	shoot("root", "/workspaces/reports/file?path=config.txt", "file-masked")
	shoot("root", "/workspaces/reports/file?path=large.txt", "file-large")
	shoot("root", "/workspaces/reports/edit-file?path=summary.md", "file-edit")
	shoot("root", "/workspaces/reports/new-file?path=2026", "file-new")
	shoot("root", "/workspaces/reports/upload?path=2026/may", "upload")
	shoot("root", "/workspaces/reports/new-folder", "folder-new")
	shoot("root", "/workspaces/reports/move?path=2026/may/costs.csv", "move")
	shoot("root", "/workspaces/reports/trash", "trash")
	shoot("root", "/workspaces/reports/trash/restore?"+url.Values{"id": {entry}, "path": {"notes/b.txt"}}.Encode(), "restore")
	shoot("root", "/workspaces/reports/trash/purge?"+url.Values{"id": {entry}, "path": {"notes/b.txt"}}.Encode(), "purge")
	shoot("root", "/repositories", "repositories-some")
	shoot("root", "/repositories/shop", "repository")
	shoot("reader", "/repositories/website", "repository-failed-reader")
	shoot("root", "/repositories/website", "repository-failed")
	shoot("root", "/repositories/tools", "repository-old")
	shoot("root", "/repositories/waiting", "repository-waiting")
	shoot("root", "/repositories/shop/edit", "repository-edit")
	shoot("root", "/repositories/shop/tree", "tree")
	shoot("limited", "/repositories/shop/tree", "tree-limited")
	shoot("root", "/repositories/waiting/tree", "tree-empty")
	shoot("root", "/repositories/shop/file?path=open/price.go", "tree-file")
	shoot("root", "/repositories/shop/branches", "branches")
	shoot("root", "/repositories/shop/search", "search")
	shoot("root", "/repositories/shop/search?path=&text=price", "search-found")
	shoot("limited", "/repositories/shop/search?path=open&text=price", "search-limited")

	a = newApp(t)
	w := a.Workspace(t, "odd", resourcestest.Docs, func(e *admin.WorkspaceEdit) {
		e.Name, e.Description = strings.Repeat(long, 5), strings.Repeat(long, 9)
		for i := range 20 {
			e.Deny = append(e.Deny, fmt.Sprintf("**/%s-%02d/*", strings.Repeat("folder", 20), i))
		}
	})
	deep := strings.Repeat(strings.Repeat("folder", 10)+"/", 8)
	many := map[string]string{deep + strings.Repeat("x", 190) + ".md": strings.Repeat(long, 40) + "\n" + strings.Repeat("a b ", 400) + "\x1b\u202e", "\u202efdp.exe\u2066": "x"}
	for i := range 130 {
		many[fmt.Sprintf("%s-%03d.txt", strings.Repeat("a long name ", 9), i)] = "x"
	}
	a.Node.Put(w.ID, many)
	a.visitor("root").post("/workspaces/odd/delete-file", "path", strings.TrimSuffix(deep, "/")+"/"+strings.Repeat("x", 190)+".md").is(303)
	a.Node.Put(w.ID, many)
	r := a.Repository(t, "odd", resourcestest.Docs, func(e *admin.RepositoryEdit) {
		e.Name, e.Description = strings.Repeat(long, 5), strings.Repeat(long, 9)
		e.URL = "https://" + strings.Repeat("very-long-name.", 12) + "example.com/" + strings.Repeat("path-without-end/", 20) + "x.git"
		for i := range 20 {
			e.Networks = append(e.Networks, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", 4096+i)))
		}
	})
	at := a.Node.Commit(r.ID, hostileName, hostileName, many)
	for i := range 60 {
		a.Node.Ref(r.ID, fmt.Sprintf("refs/heads/%s/%02d", strings.Repeat("feature-with-a-long-name", 6), i), at)
	}
	a.synced(r, `requested_at = NULL, finished_at = now(), next_at = now() + interval '1 hour', failures = 1, error = $2, succeeded_at = now(), default_ref = $2, refs = 61, size_bytes = 99999999999`, strings.Repeat(long, 12))
	a.Exec(t, `UPDATE tools.workspaces SET name = name || $1`, hostileName)
	a.Exec(t, `UPDATE tools.repositories SET name = name || $1`, hostileName)
	file := url.Values{"path": {deep + strings.Repeat("x", 190) + ".md"}}.Encode()
	shoot("root", "/workspaces", "hostile")
	shoot("root", "/workspaces/odd", "one-hostile")
	shoot("root", "/workspaces/odd/edit", "edit-hostile")
	shoot("root", "/workspaces/odd/files", "folder-hostile")
	shoot("root", "/workspaces/odd/file?"+file, "file-hostile")
	shoot("root", "/workspaces/odd/trash", "trash-hostile")
	shoot("root", "/workspaces/odd/move?"+file, "move-hostile")
	shoot("root", "/repositories", "repositories-hostile")
	shoot("root", "/repositories/odd", "repository-hostile")
	shoot("root", "/repositories/odd/tree", "tree-hostile")
	shoot("root", "/repositories/odd/file?"+file, "tree-file-hostile")
	shoot("root", "/repositories/odd/branches", "branches-hostile")
	shoot("root", "/repositories/odd/search?path=&text=Donau", "search-hostile")
}
