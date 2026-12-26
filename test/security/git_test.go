package security

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/gitrun/gittest"
)

// repository makes one over the REST API and waits until the datanode has tried to copy it. It returns what the administration says then.
func (w *world) repository(slug string, h *gittest.Host) string {
	w.t.Helper()
	w.make("/repositories", map[string]any{
		"slug": slug, "name": slug, "project": w.project, "url": h.URL, "auth": "basic", "username": gittest.User, "credential": gittest.Password, "ca": h.CA, "networks": gittest.Networks,
	})
	var says string
	eventually(w.t, "the repository was tried", 2*time.Minute, func() bool {
		says = w.rest(http.MethodGet, "/repositories/"+slug, "").body
		return strings.Contains(says, `"state":"ok"`) || strings.Contains(says, `"state":"failed"`)
	})
	return says
}

// processes are those that run now and have one of these texts in their arguments or environments, which are the result. The keys are their directories.
func processes(marks ...string) map[string][2]string {
	out := map[string][2]string{}
	all, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range all {
		args, _ := os.ReadFile(p + "/cmdline") //nolint:gosec // G304: a test
		env, _ := os.ReadFile(p + "/environ")  //nolint:gosec // G304: a test
		for _, m := range marks {
			if strings.Contains(string(args), m) || strings.Contains(string(env), m) {
				out[p] = [2]string{string(args), string(env)}
			}
		}
	}
	return out
}

// quiet waits until no git of this datanode runs. Other packages can have tests with git at the same time.
func (w *world) quiet() {
	w.t.Helper()
	eventually(w.t, "nothing runs any more", 30*time.Second, func() bool { return len(processes(w.node.DataDir, "evil-child")) == 0 })
}

// A repository whose content, names and history try everything, and an app that asks for it with everything that means something else to git. No program
// starts, no file changes, and the answers say what is really there.
func TestHostileRepository(t *testing.T) {
	w := newWorld(t, nil)
	pwned := filepath.Join(t.TempDir(), "pwned")
	src, commits := gittest.Evil(t, pwned)
	if says := w.repository("evil", gittest.HTTPS(t, src, nil)); !strings.Contains(says, `"state":"ok"`) {
		t.Fatal(says)
	}
	token := w.token("reader", allTools)
	eventually(t, "the repository is there", 10*time.Second, func() bool { return strings.Contains(w.call(token, "repo_list", nil).all, `"evil"`) })
	id := one[string](w, `SELECT id::text FROM tools.repositories WHERE slug = 'evil'`)
	mirror := filepath.Join(w.node.DataDir, "repositories", id)
	state := func() string {
		var b strings.Builder
		_ = filepath.WalkDir(mirror, func(p string, d fs.DirEntry, _ error) error {
			if i, err := d.Info(); err == nil && !d.IsDir() {
				fmt.Fprintln(&b, p, i.Size(), i.ModTime())
			}
			return nil
		})
		return b.String()
	}
	// git 2.43 takes the .gitattributes of a bare repository from its default branch by itself. With this every later one would too.
	conf, err := os.OpenFile(filepath.Join(mirror, "mirror", "config"), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // G304: a test
	if err == nil {
		_, err = conf.WriteString("\n[attr]\n\ttree = refs/heads/main\n")
		err = errors.Join(err, conf.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
	before := state()
	head := commits[2]

	refs := []string{
		"--all", "HEAD~1", "main~1", ":/first", "main^{/first}", "main..old", "@{-1}", "main@{1}", "@", head[:10], strings.ToUpper(head), strings.Repeat("0", 40), "main:a.txt", "--output=" + pwned, "a\nb",
		"refs/changes/01/1/1", "refs/replace/" + head, "refs/heads/*", "ma?n", "[m]ain", "refs/heads", "main/", "a-tree", "../../config", "main\x00x", strings.Repeat("a", 5000), "--upload-pack=touch " + pwned,
	}
	paths := []string{
		"..", "../config", "/etc/passwd", "../mirror/config", ":(exclude)a.txt", ":!a.txt", ":/", "a//b", "a.txt/", "a\x00b", "subdir/../a.txt",
	}
	missing := []string{".git/config", "config", "--output=" + pwned, "-O" + pwned, "link/x", "m/x"} // names like any other, which are not there
	bad := func(what, asked string, r result) {
		t.Helper()
		if r.good {
			t.Errorf("%s of %.60q was answered: %.300s", what, asked, r.all)
		}
		if said := strings.ReplaceAll(r.all, asked, ""); strings.Contains(said, w.node.DataDir) || strings.Contains(said, "fatal:") || strings.Contains(said, "root:") {
			t.Errorf("%s of %.60q shows what git or the disk says: %.300s", what, asked, r.all)
		}
	}
	with := func(pairs ...any) map[string]any {
		m := map[string]any{"repo": "evil"}
		for i := 0; i < len(pairs); i += 2 {
			m[pairs[i].(string)] = pairs[i+1]
		}
		return m
	}
	for _, ref := range refs {
		bad("a list", ref, w.call(token, "repo_tree", with("ref", ref)))
		bad("a file", ref, w.call(token, "repo_read", with("ref", ref, "path", "a.txt")))
		bad("a search", ref, w.call(token, "repo_search", with("ref", ref, "query", "x")))
		bad("the history", ref, w.call(token, "repo_log", with("ref", ref)))
		bad("a difference to", ref, w.call(token, "repo_diff", with("to", ref)))
		bad("a difference from", ref, w.call(token, "repo_diff", with("from", ref, "to", "main")))
		bad("the origins", ref, w.call(token, "repo_blame", with("ref", ref, "path", "a.txt")))
		for _, page := range []string{"tree?", "file?path=a.txt&", "search?q=x&"} {
			if a := w.page("/repositories/evil/" + page + "ref=" + url.QueryEscape(ref)); a.status/100 == 2 && strings.Contains(a.body, "println") {
				t.Errorf("the page %s of %.60q: %d", page, ref, a.status)
			}
		}
	}
	for i, p := range append(paths, missing...) {
		bad("a list", p, w.call(token, "repo_tree", with("path", p)))
		bad("a file", p, w.call(token, "repo_read", with("path", p)))
		bad("the history", p, w.call(token, "repo_log", with("path", p)))
		bad("the origins", p, w.call(token, "repo_blame", with("path", p)))
		search, difference := w.call(token, "repo_search", with("path", p, "query", "one")), w.call(token, "repo_diff", with("path", p, "from", "old", "to", "main"))
		if i < len(paths) {
			bad("a search", p, search)
			bad("a difference", p, difference)
		} else if !strings.Contains(search.all, `"matches":[]`) || !strings.Contains(difference.all, `"files":[]`) {
			t.Errorf("something was found in %q: %s %s", p, search.all, difference.all)
		}
	}
	for _, p := range []string{"-e", "--open-files-in-pager=touch " + pwned, "-O" + pwned, "-f/etc/passwd", "--and", "--not"} {
		if r := w.must(token, "repo_search", with("query", p)); !strings.Contains(r.all, `"matches":[]`) {
			t.Errorf("a search for %q has found something: %s", p, r.all)
		}
	}
	for _, p := range []string{"a\nb", "(a", `(a)\1`, "a{1,5000}", "((a{1,1000}){1,1000}){1,1000}", "(*NO_JIT)a", "(?=a)", strings.Repeat("a", 1001)} {
		bad("an expression", p, w.call(token, "repo_search", with("query", p, "regex", true)))
	}

	// Files in a repository do not decide what is said about it.
	if r := w.must(token, "repo_log", with(), "alice@example.com"); strings.Contains(r.all, "mallory") || strings.Contains(r.all, "\x1b") {
		t.Errorf(".mailmap or a message has changed the answer: %s", r.all)
	}
	if r := w.must(token, "repo_blame", with("path", "a.txt"), commits[1]); strings.Contains(r.all, "mallory") {
		t.Errorf(".mailmap has changed the origins: %s", r.all)
	}
	w.must(token, "repo_diff", with("from", "old", "to", "main"), "+this change must be visible")
	w.must(token, "repo_search", with("query", "must be visible"), "bad.secret")
	if r := w.call(token, "repo_read", with("path", "link")); strings.Contains(r.all, "root:") {
		t.Errorf("a link was followed: %s", r.all)
	}
	w.must(token, "repo_read", with("path", "pointer.bin"), `"lfs_pointer":true`)

	if _, err := os.Stat(pwned); err == nil {
		t.Error("a program was started")
	}
	if after := state(); after != before {
		t.Errorf("questions have changed the copy:\n%s\nbefore:\n%s", after, before)
	}
	w.quiet()
}

// Small repositories that unfold to something huge, and expressions that never end. Every call comes back, and the datanode serves the next one.
func TestGitBombsFromOutside(t *testing.T) {
	w := newWorld(t, func(o *datanode.Options) { o.GitTimeout = 5 * time.Second })
	r := gittest.New(t)
	files := r.Commit(r.Files(map[string]string{"as": strings.Repeat(strings.Repeat("a", 5000)+"!\n", 200), "ok": "fine\n"}), "one")
	tree := r.Files(map[string]string{"f": "needle\n"}) // ten levels with ten entries each that are all the same: 10^10 files in eleven objects
	for range 10 {
		e := map[string]string{}
		for i := range 10 {
			e[fmt.Sprintf("040000 d%d", i)] = tree
		}
		tree = r.Tree(e)
	}
	r.Ref("refs/heads/main", files)
	r.Ref("refs/heads/bomb", r.Commit(tree, "a tree"))
	if says := w.repository("bombs", gittest.HTTPS(t, r, nil)); !strings.Contains(says, `"state":"ok"`) {
		t.Fatal(says)
	}
	token := w.token("reader", allTools)
	eventually(t, "the repository is there", 10*time.Second, func() bool { return strings.Contains(w.call(token, "repo_list", nil).all, `"bombs"`) })
	for name, c := range map[string]struct {
		tool string
		args map[string]any
	}{
		"nested repetitions":      {"repo_search", map[string]any{"query": `(a+)+$`, "regex": true, "path": "as"}},
		"two ways for each":       {"repo_search", map[string]any{"query": `(a|a)*$`, "regex": true, "path": "as"}},
		"optional letters":        {"repo_search", map[string]any{"query": `(?:a?){50}a{50}b`, "regex": true, "path": "as"}},
		"a search in 10^10 files": {"repo_search", map[string]any{"query": "nothing", "ref": "bomb"}},
		"a list of 10^10 files":   {"repo_tree", map[string]any{"ref": "bomb", "recursive": true}},
		"its history":             {"repo_log", map[string]any{"ref": "bomb", "path": "d1/d2/d3"}},
		"its differences":         {"repo_diff", map[string]any{"from": "main", "to": "bomb"}},
	} {
		c.args["repo"] = "bombs"
		start := time.Now()
		got := w.call(token, c.tool, c.args)
		took := time.Since(start)
		t.Logf("%-26s %-8v good %v, %d bytes, %.150q", name, took.Round(time.Millisecond), got.good, len(got.all), got.text)
		if took > 45*time.Second { // three commands with their limits, on a machine that has other work
			t.Errorf("%s took %v", name, took)
		}
	}

	// A pack of a few kilobytes whose objects unfold to gigabytes, sent by a Git host that is not one.
	small := gittest.New(t)
	small.Ref("refs/heads/main", small.Commit(small.Files(map[string]string{"a": "x"}), "small"))
	if says := w.repository("pack", gittest.HTTPS(t, small, gittest.Sends(gittest.DeltaBomb(1<<30)))); !strings.Contains(says, `"state":"failed"`) {
		t.Errorf("the pack was taken over: %s", says)
	}
	var left int64
	_ = filepath.WalkDir(filepath.Join(w.node.DataDir, "repositories", one[string](w, `SELECT id::text FROM tools.repositories WHERE slug = 'pack'`)), func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if i, err := d.Info(); err == nil {
				left += i.Size()
			}
		}
		return nil
	})
	if left > 1<<20 {
		t.Errorf("%d KiB are left of it", left>>10)
	}
	w.must(token, "repo_read", map[string]any{"repo": "bombs", "path": "ok"}, "fine")
	w.quiet()
}

var attacks = regexp.MustCompile(`TRIED (\d+) WORKED \[([^\]]*)\] END`)

// A git that has been taken over, by a hole that nobody knows yet, tries its attacks while it fetches for a repository of the administration. None works, and
// nobody outside reads what it says.
func TestGitThatWasTakenOver(t *testing.T) {
	t.Setenv("GATEHOUSE_MARKER", "x") // it looks for this in what it can see of other processes
	git := filepath.Join(t.TempDir(), "git")
	c := exec.CommandContext(t.Context(), "go", "build", "-o", git, "example.com/gatehouse/internal/datanode/testdata/evilgit") //nolint:gosec // a test
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := os.WriteFile(git+".version", []byte("git version 99.0.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(o *datanode.Options) { o.Git, o.AnyGit = git, false })
	src, _ := gittest.Evil(t, "/tmp/pwned")
	h := gittest.HTTPS(t, src, nil)
	says := w.repository("evil", h)
	if !strings.Contains(says, `"state":"failed"`) || strings.Contains(says, "TRIED") {
		t.Errorf("the administration reads: %s", says)
	}
	all := attacks.FindAllStringSubmatch(w.logs["datanode"].String(), -1)
	if len(all) == 0 {
		t.Fatal("the program has said nothing")
	}
	for _, m := range all {
		var n int
		if _, err := fmt.Sscan(m[1], &n); err != nil || n < 45 || m[2] != "" {
			t.Errorf("%s attacks were tried, and these have worked: %q", m[1], m[2])
		}
	}
	for _, q := range h.Requests() {
		if q != "GET /src.git/info/refs?service=git-upload-pack" && q != "POST /src.git/git-upload-pack" {
			t.Errorf("the Git host was asked for %q", q)
		}
	}
	w.quiet()
}
