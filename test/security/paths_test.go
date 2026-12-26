package security

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const outside = "SECRET-from-outside-4711"

// No path that an app, a script or a person sends leads out of a workspace, to a second name of a file, or to a file that the workspace or the role of the
// agent keeps back.
func TestNoPathLeavesAWorkspace(t *testing.T) {
	w := newWorld(t, nil)
	w.make("/workspaces", map[string]any{"slug": "files", "name": "Files", "project": w.project, "deny": []string{"**/.env", "keys/**"}})
	w.make("/workspaces", map[string]any{"slug": "other", "name": "Other", "project": w.project})
	id := one[string](w, `SELECT id::text FROM tools.workspaces WHERE slug = 'files'`)
	token := w.token("writer", allTools)
	limited := w.token("limited", `[{"action":"tool:call","resource":"tool/files_*","where":{"path":["sub/**"]}},{"action":"tool:call","resource":"tool/files_*","where":{"path":["l-*"]}}]`)
	eventually(t, "the workspace is there", 10e9, func() bool { return strings.Contains(w.call(token, "files_workspaces", nil).all, `"files"`) })
	w.must(token, "files_write", map[string]any{"workspace": "files", "path": "sub/b", "content": "inside"})
	w.must(token, "files_write", map[string]any{"workspace": "files", "path": "a", "content": "inside"})
	w.must(token, "files_write", map[string]any{"workspace": "other", "path": "a", "content": outside})
	trash := struct{ id string }{}
	{
		w.must(token, "files_write", map[string]any{"workspace": "files", "path": "gone", "content": "inside"})
		r := w.must(token, "files_delete", map[string]any{"workspace": "files", "path": "gone"}, "trash_id")
		_, rest, _ := strings.Cut(r.all, `"trash_id":"`)
		trash.id, _, _ = strings.Cut(rest, `"`)
	}

	// What stands beside the workspace, what it keeps back, and links that somebody with another way into the directory has made.
	home := filepath.Join(w.node.DataDir, "workspaces", id)
	beside := filepath.Dir(home)
	plant := map[string]string{filepath.Join(beside, "secret"): outside, filepath.Join(beside, "outside", "f"): outside, filepath.Join(home, ".env"): outside, filepath.Join(home, "keys", "k"): outside}
	for p, content := range plant {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range map[string]string{
		"l-rel": "../secret", "l-abs": filepath.Join(beside, "secret"), "l-inside": filepath.Join(home, "a"), "l-up": "..", "l-dots": "sub/../../secret", "l-chain": "l-up", "l-loop": "l-loop",
		"l-proc": "/proc/self/root", "l-env": ".env", "l-keys": "keys", "l-ok": "a", "l-dir": "sub", "sub/l-up": "../..",
	} {
		if err := os.Symlink(to, filepath.Join(home, name)); err != nil {
			t.Fatal(err)
		}
	}
	before := tree(t, beside)

	paths := []string{
		"..", "../", "../secret", "../" + id + "/a", "../../workspaces/" + id + "/a", "/", "/etc/passwd", filepath.Join(beside, "secret"), "sub/../../secret", "sub/../a", "./a", "sub//b", "a/", "a/..",
		"a\x00b", "a\nb", strings.Repeat("x", 256), strings.Repeat("a/", 40) + "a", `..\secret`, `sub\..\..\secret`, "c:/secret", ".. /secret", "l-rel", "l-abs", "l-inside", "l-up", "l-up/", "l-up/secret", "l-dots", "l-chain/secret", "l-loop", "l-proc/etc/passwd", "l-ok", "l-dir", "l-dir/b", "l-env", "l-keys/k",
		"sub/l-up/secret", ".env", "sub/../.env", "keys/k", "keys", ".gatehouse", ".gatehouse/tmp/x", ".gatehouse/trash/" + trash.id + "/item", ".GateHouse/trash", "\uff0egatehouse",
	}
	refused := func(what, path string, r result) {
		t.Helper()
		if r.good {
			t.Errorf("%s %.60q was done: %.300s", what, path, r.all)
		}
		said := strings.ReplaceAll(r.all, path, "") // an answer may repeat what was asked
		if strings.Contains(said, outside) || strings.Contains(said, w.node.DataDir) || strings.Contains(said, "root:") {
			t.Errorf("%s %.60q shows what is outside: %.300s", what, path, r.all)
		}
	}
	for _, p := range paths {
		for what, c := range map[string]struct {
			tool string
			args map[string]any
		}{
			"read":       {"files_read", map[string]any{"path": p}},
			"as a file":  {"files_read", map[string]any{"path": p, "as_file": true}},
			"stat":       {"files_stat", map[string]any{"path": p}},
			"list":       {"files_list", map[string]any{"path": p, "recursive": true}},
			"search":     {"files_search", map[string]any{"path": p, "query": "SECRET"}},
			"write":      {"files_write", map[string]any{"path": p, "content": "x", "overwrite": true}},
			"write in":   {"files_write", map[string]any{"path": p + "/new", "content": "x", "overwrite": true}},
			"patch":      {"files_patch", map[string]any{"path": p, "replacements": []map[string]any{{"old_text": "S", "new_text": "x"}}}},
			"move":       {"files_move", map[string]any{"path": p, "to": "got"}},
			"move to":    {"files_move", map[string]any{"path": "a", "to": p}},
			"delete":     {"files_delete", map[string]any{"path": p, "recursive": true}},
			"restore":    {"files_restore", map[string]any{"path": p, "id": trash.id}},
			"restore to": {"files_restore", map[string]any{"path": "gone", "id": trash.id, "to": p}},
			"purge":      {"files_purge", map[string]any{"path": p, "id": trash.id}},
		} {
			c.args["workspace"] = "files"
			refused(what, p, w.call(token, c.tool, c.args))
			if what != "restore" && what != "restore to" && what != "purge" && what != "move to" { // their first path is not the hostile one
				refused(what+", limited", p, w.call(limited, c.tool, c.args))
			}
		}
		if p == "a/" { // for a page this is the file a: its links to folders end like that
			continue
		}
		q := "?path=" + url.QueryEscape(p)
		for _, address := range []string{"/api/v1/workspaces/files/content", "/api/v1/workspaces/files/text", "/api/v1/workspaces/files/files", "/workspaces/files/file", "/workspaces/files/download"} {
			a := w.page(address + q)
			refused(address, p, result{good: a.status/100 == 2, all: a.body})
		}
		for method, address := range map[string]string{http.MethodPut: "/api/v1/workspaces/files/content", http.MethodDelete: "/api/v1/workspaces/files/files"} {
			a := w.as(w.boss, method, address+q, "application/octet-stream", "x")
			refused(method+" "+address, p, result{good: a.status/100 == 2, all: a.body})
		}
	}
	// Names that no JSON library writes, and other names for a workspace.
	for _, args := range []string{
		`{"workspace":"files","path":"\ud800"}`, "{\"workspace\":\"files\",\"path\":\"\xff\xfe\"}", `{"workspace":"files","path":"a","path":"../secret"}`, `{"workspace":"files","path":["../secret"]}`,
		`{"workspace":"files","path":"a","Path":"../secret"}`, `{"workspace":"../files","path":"a"}`, `{"workspace":"files/../other","path":"a"}`, `{"workspace":"` + id + `","path":"a"}`,
		`{"workspace":"FILES","path":"a"}`, `{"workspace":"files\u0000","path":"a"}`, `{"workspace":"","path":"` + id + `/a"}`, `{"path":"a"}`,
	} {
		refused("read with odd arguments", args, w.raw(token, "files_read", args))
	}

	// A role that names folders is no weaker than the workspace: other spellings of what it leaves out are not allowed either.
	for _, p := range []string{"a", "sub/../a", "SUB/b", "sub/./../a", "./sub/b", "sub", "subb", ""} {
		refused("limited read", p, w.call(limited, "files_read", map[string]any{"workspace": "files", "path": p}))
	}
	w.must(limited, "files_read", map[string]any{"workspace": "files", "path": "sub/b"}, "inside")

	if after := tree(t, beside); after != before {
		t.Errorf("something was changed:\n%s\nbefore:\n%s", after, before)
	}

	// Nobody decodes a path once more: these are odd names in the workspace, and nothing else.
	for _, p := range []string{"%2e%2e/secret", "..%2fsecret", "%2e%2e%2fsecret", "..;/secret", "\uff0e\uff0e/secret", "\u2025/secret", "sub/%2e%2e/%2e%2e/secret", "$HOME", "~/x", "&#46;&#46;/secret"} {
		w.must(token, "files_write", map[string]any{"workspace": "files", "path": p, "content": "odd " + p})
		if b, err := os.ReadFile(filepath.Join(home, p)); err != nil || string(b) != "odd "+p { //nolint:gosec // G304: a test
			t.Errorf("%q is not where it should be: %q %v", p, b, err)
		}
		if a := w.page("/api/v1/workspaces/files/content?path=" + url.QueryEscape(p)); a.body != "odd "+p {
			t.Errorf("%q: %d %s", p, a.status, a.body)
		}
	}
	if b, err := os.ReadFile(filepath.Join(beside, "secret")); err != nil || string(b) != outside { //nolint:gosec // G304: a test
		t.Errorf("the file outside: %q %v", b, err)
	}

	// Links and what is kept back are in no list, and no search shows them.
	for _, r := range []result{
		w.must(token, "files_list", map[string]any{"workspace": "files", "recursive": true}, `"a"`),
		w.must(token, "files_search", map[string]any{"workspace": "files", "query": "SECRET"}),
	} {
		for _, name := range []string{outside, "l-", ".env", "keys", ".gatehouse"} {
			if strings.Contains(r.all, name) {
				t.Errorf("%q is in %s", name, r.all)
			}
		}
	}
}

// tree is everything below a directory, with contents. The files that a datanode makes for itself are left out.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == "tmp" && strings.HasSuffix(filepath.Dir(p), ".gatehouse") {
			return fs.SkipDir
		}
		content := ""
		if d.Type().IsRegular() {
			c, err := os.ReadFile(p) //nolint:gosec // G304: a test
			if err != nil {
				return err
			}
			content = string(c)
		}
		fmt.Fprintf(&b, "%s %s %q\n", d.Type(), strings.TrimPrefix(p, dir), content)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
