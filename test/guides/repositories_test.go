package guides

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/gitrun/gittest"
)

// docs/repositories.md, with the sample repository.
func TestRepositories(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "sh", "../fixtures/gitserver/seed.sh", filepath.Join(dir, "srv"), t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the sample repositories: %v %s", err, out)
	}
	host := gittest.Public(t, gittest.At(t, filepath.Join(dir, "srv", "public", "handbook.git")))

	const project = "Engineering"
	g := open(t, "repositories.md", project)
	g.has("open *Repositories*, *Add a repository*", "take *Public, no sign-in*", "`https://git:8443/public/handbook.git`")
	g.menu("Repositories")
	g.follow("Add a repository")
	g.follow("Public, no sign-in")
	g.alice.Click("Certificates of the Git host") // in the stack, the datanode knows the sample host
	g.alice.Fill("Certificates to trust", host.CA)
	g.fill("2. Add the repository", map[string]string{"Address": host.URL, "Private networks that it may reach": gittest.Networks[0]})
	g.follow("Add repository")
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) { // the page renews itself, and says each of the three for a moment
		g.look()
		if strings.Contains(g.alice.Text(), "Up to date") || time.Now().After(end) {
			break
		}
	}
	g.alice.See("Up to date")
	g.follow("Open files")
	g.alice.See("README.md", "docs")

	g.has("needs the scope `repo:read`")
	app := g.connect(g.role("4. Allow it", "code-reader", project, "Read and search repositories"),
		"repo_list", "repo_refs", "repo_tree", "repo_read", "repo_search", "repo_log", "repo_diff", "repo_blame")
	in := func(name, value string) map[string]any { return map[string]any{"repo": "handbook", name: value} }
	// "What does our handbook say about the first day?"
	g.answer(app, "repo_search", in("query", "first"), "docs/first-week.md")
	g.answer(app, "repo_read", in("path", "docs/first-week.md"), "Collect your laptop", "Sign in to Gatehouse", "Meet your team")
	// "Since when is the second point there?"
	g.has("Since 12 January 2026. Alice Example added it with the commit \"Mention Gatehouse in the first week\"")
	g.answer(app, "repo_blame", in("path", "docs/first-week.md"), "Alice Example", "2026-01-12", "Mention Gatehouse in the first week")
	g.names("Waiting for a sync", "Getting what is new") // they can be over before the browser looks; internal/ui/files has them
	g.walk([]string{"/repositories"}, false, "/repositories/*", "/repositories/*/file?path")
}
