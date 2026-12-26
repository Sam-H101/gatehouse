package guides

import (
	"strings"
	"testing"

	"example.com/gatehouse/test/browser"
)

// docs/files.md, from the first page to the trash.
func TestWorkspaces(t *testing.T) {
	t.Parallel()
	const project = "Customer support"
	g := open(t, "files.md", project)
	g.has("open *Workspaces*, *New workspace*")
	g.menu("Workspaces")
	g.follow("New workspace")
	g.fill("1. Create the workspace", nil)
	for _, p := range []string{"*.pem", ".env"} { // "it names private keys and files with passwords from the beginning"
		if closed := browser.Get[string](g.alice, `[...document.querySelectorAll("[aria-label='Files that are closed to everybody']")].map((e) => e.value).join()`); !strings.Contains(closed, p) {
			t.Errorf("%s is not closed from the beginning: %q", p, closed)
		}
	}
	g.follow("Create workspace")

	g.has("*Open files*, *Upload*", "*New text file*: call it `reports/2026/may.md`")
	g.follow("Open files")
	g.look()
	g.follow("New text file")
	g.alice.Fill("Name", "reports/2026/may.md")
	g.alice.Fill("Content", "# May\n\n412 tickets, 9 of them open.\n")
	g.follow("Create file")
	g.alice.See("The file was created.", "412 tickets")

	g.has("needs the scopes `files:read` and `files:write`")
	app := g.connect(g.role("3. Allow it", "draft-writer", project, "Read files in workspaces", "Create, change and delete files in workspaces"),
		"files_workspaces", "files_list", "files_stat", "files_search", "files_read", "files_write", "files_patch", "files_delete")
	in := func(pairs ...any) map[string]any {
		args := map[string]any{"workspace": "support-drafts"}
		for i := 0; i < len(pairs); i += 2 {
			args[pairs[i].(string)] = pairs[i+1]
		}
		return args
	}
	// "Which reports do we have for 2026?" "There is one, for May."
	g.answer(app, "files_list", in("path", "reports/2026"), "reports/2026/may.md")
	g.answer(app, "files_read", in("path", "reports/2026/may.md"), "412 tickets")
	g.has("It is in `drafts/may-summary.md`")
	g.answer(app, "files_write", in("path", "drafts/may-summary.md", "content", "412 tickets in May.\n"), "drafts/may-summary.md")
	// "Delete the draft of April." "The page shows the tool, the workspace and the path. After you have allowed the call, the file is in the trash."
	used := g.used
	g.answer(app, "files_write", in("path", "drafts/april.md", "content", "old\n"))
	g.used = used
	g.confirmed(app, "files_delete", in("path", "drafts/april.md"), "support-drafts", "drafts/april.md")
	used = g.used

	// "Whoever has it can read everything, write in the folder drafts, and delete something there after a person has agreed."
	for tool, args := range map[string]map[string]any{
		"files_write":  in("path", "reports/2026/june.md", "content", "x"),
		"files_patch":  in("path", "reports/2026/may.md", "replacements", []map[string]any{{"old_text": "412", "new_text": "0"}}),
		"files_delete": in("path", "reports/2026/may.md"),
	} {
		if text, failed := g.call(app, tool, args); !failed || strings.Contains(text, "/confirm/") {
			t.Errorf("%s outside of drafts: %s", tool, text)
		}
	}
	g.used = used

	g.menu("Workspaces")
	g.alice.In("main").Follow("Support drafts")
	g.follow("Open files")
	g.follow("Trash")
	g.alice.See("april.md", "drafts", "Bring back")
	g.menu("Simulator")
	g.names()
	g.walk([]string{"/workspaces"}, true, "/workspaces/*", "/system", "/system/signatures", "/console", "/audit/*", "/code", "/reviews", "/tools/code_get")
}
