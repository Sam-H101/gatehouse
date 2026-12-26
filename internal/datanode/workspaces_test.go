package datanode_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
)

func TestFiles(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})

	// Nothing was written yet: there is an empty top, and no directory on the disk.
	got, err := w.list(s, "", true, 0)
	want(t, "list of a new workspace", err, "")
	same(t, "list of a new workspace", got, nil)
	_, _, err = w.search(s, datanodev1.SearchRequest_builder{Text: new("x")})
	want(t, "search of a new workspace", err, "")
	_, err = w.read(s, "a.txt")
	want(t, "read of a new workspace", err, core.NotFound)
	if r, err := w.Workspaces.Stat(w.ctx, datanodev1.StatRequest_builder{Workspace: s}.Build()); err != nil || !r.GetEntry().GetDirectory() {
		t.Error("stat of the top:", r, err)
	}
	if bytes, files, trash := w.usage(s); bytes+files+trash != 0 {
		t.Error("usage of a new workspace:", bytes, files, trash)
	}
	if _, err := os.Stat(w.dir(s)); !errors.Is(err, fs.ErrNotExist) {
		t.Error("reading has made the directory of a workspace")
	}

	one, err := w.send(s, "docs/new/x.txt", strings.NewReader("one"), writing{})
	w.must(err)
	h1 := one.GetEntry().GetSha256()
	if !one.GetCreated() || h1 != "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed" || one.GetEntry().GetSize() != 3 || one.GetEntry().GetPath() != "docs/new/x.txt" {
		t.Errorf("write: %v", one)
	}
	_, err = w.write(s, "docs/new/x.txt", "two", writing{})
	want(t, "a second new file", err, core.Conflict)
	two, err := w.send(s, "docs/new/x.txt", strings.NewReader("two"), writing{match: h1})
	want(t, "a change with the right hash", err, "")
	if two.GetCreated() {
		t.Error("a change says that it has created the file")
	}
	_, err = w.write(s, "docs/new/x.txt", "three", writing{match: h1})
	want(t, "a change with an old hash", err, core.Conflict)
	_, err = w.write(s, "missing", "x", writing{match: h1})
	want(t, "a change of a file that is not there", err, core.Conflict)
	_, err = w.write(s, "docs", "x", writing{overwrite: true})
	want(t, "a file over a folder", err, core.Invalid)
	_, err = w.write(s, "docs/new/x.txt/y", "x", writing{})
	want(t, "a file below a file", err, core.Invalid)
	_, err = w.write(s, "no/such/folder", "x", writing{noParents: true})
	want(t, "a file without its folder", err, core.NotFound)
	_, err = w.write(s, "", "x", writing{overwrite: true})
	want(t, "a write to the top", err, core.Invalid)
	if fi, err := os.Stat(filepath.Join(w.dir(s), "docs/new/x.txt")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode(), err)
	}

	// Parts of a small and of a large file.
	large := strings.Repeat("0123456789abcdef", 200_000) // 3.2 MB
	_, err = w.write(s, "large", large, writing{})
	w.must(err)
	for _, c := range []struct {
		p             string
		offset, limit int64
		want          string
	}{
		{"docs/new/x.txt", 0, 0, "two"},
		{"docs/new/x.txt", 1, 1, "w"},
		{"docs/new/x.txt", 3, 0, ""},
		{"docs/new/x.txt", 1, 100, "wo"},
		{"large", 0, 0, large},
		{"large", 1<<20 + 1, 100_000, large[1<<20+1:][:100_000]},
		{"large", int64(len(large)) - 3, 100, "def"},
	} {
		e, got, err := w.part(s, c.p, c.offset, c.limit)
		if err != nil || got != c.want || len(e.GetSha256()) != 64 {
			t.Errorf("read %s from %d, %d bytes: got %d bytes, want %d, %v, %v", c.p, c.offset, c.limit, len(got), len(c.want), e, err)
		}
	}
	_, _, err = w.part(s, "large", int64(len(large))+1, 0)
	want(t, "a read behind the end", err, core.Invalid)
	_, _, err = w.part(s, "large", -1, 0)
	want(t, "a negative offset", err, core.Invalid)
	_, err = w.read(s, "docs")
	want(t, "a read of a folder", err, core.Invalid)
	small := space(limits{id: s.GetId(), file: 1000})
	_, err = w.read(small, "large")
	want(t, "a read of more than the limit", err, core.TooLarge)
	if _, got, err := w.part(small, "large", 16, 32); err != nil || got != large[:32] {
		t.Error("a part of a file that is over the limit:", got, err)
	}

	// Folders and names.
	want(t, "make a folder", w.mkdir(s, "a/b/c"), "")
	want(t, "make it again", w.mkdir(s, "a/b/c"), "")
	want(t, "make a folder where a file is", w.mkdir(s, "large"), core.Conflict)
	want(t, "move over something", w.move(s, "large", "docs/new/x.txt"), core.Conflict)
	want(t, "move into itself", w.move(s, "docs", "docs/new/docs"), core.Invalid)
	want(t, "move to the same name", w.move(s, "docs", "docs"), core.Invalid)
	want(t, "move the top", w.move(s, "", "docs/top"), core.Invalid)
	want(t, "move what is not there", w.move(s, "nope", "docs/top"), core.NotFound)
	want(t, "move a file", w.move(s, "large", "x/y/large"), "")
	want(t, "move a folder", w.move(s, "docs", "x/docs"), "")
	got, err = w.list(s, "", true, 0)
	want(t, "list", err, "")
	same(t, "list", got, []string{"a/", "a/b/", "a/b/c/", "x/", "x/docs/", "x/docs/new/", "x/docs/new/x.txt", "x/y/", "x/y/large"})
	got, err = w.list(s, "x", false, 0)
	want(t, "list of a folder", err, "")
	same(t, "list of a folder", got, []string{"x/docs/", "x/y/"})
	_, err = w.list(s, "x/y/large", false, 0)
	want(t, "list of a file", err, core.Invalid)
	_, err = w.list(s, "nope", false, 0)
	want(t, "list of nothing", err, core.NotFound)

	if e, err := os.ReadDir(filepath.Join(w.dir(s), ".gatehouse/tmp")); err != nil || len(e) != 0 {
		t.Error("temporary files are left:", e, err)
	}
}

func TestPatch(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	patch := func(match string, r ...datanodev1.Replacement_builder) (*datanodev1.PatchResponse, error) {
		b := datanodev1.PatchRequest_builder{Workspace: s, Path: new("f.txt"), IfMatch: &match}
		for _, x := range r {
			b.Replacements = append(b.Replacements, x.Build())
		}
		return w.Workspaces.Patch(w.ctx, b.Build())
	}
	change := func(from, to string, count int32) datanodev1.Replacement_builder {
		return datanodev1.Replacement_builder{OldText: &from, NewText: &to, Count: &count}
	}
	h, err := w.write(s, "f.txt", "one\ntwo\ntwo\nthree\n", writing{})
	w.must(err)

	for name, r := range map[string]datanodev1.Replacement_builder{
		"not there": change("four", "x", 0), "twice instead of once": change("two", "x", 0), "twice instead of three times": change("two", "x", 3),
	} {
		_, err := patch("", change("one", "1", 0), r)
		want(t, name, err, core.Conflict)
		if e, _ := errors.AsType[*core.Error](err); e == nil || e.Field != "replacements/1" {
			t.Errorf("%s: the error does not name the replacement: %v", name, err)
		}
	}
	_, err = patch("", change("", "x", 0))
	want(t, "an empty text", err, core.Invalid)
	_, err = patch("")
	want(t, "no replacement", err, core.Invalid)
	_, err = patch(strings.Repeat("0", 64), change("one", "1", 0))
	want(t, "the wrong hash", err, core.Conflict)
	_, err = patch("abc", change("one", "1", 0))
	want(t, "no hash at all", err, core.Invalid)
	if got, _ := w.read(s, "f.txt"); got != "one\ntwo\ntwo\nthree\n" {
		t.Fatalf("a refused patch has changed the file: %q", got)
	}

	res, err := patch(h, change("one", "zwei\ntwo", 0), change("two", "2", 3)) // the second one finds what the first one has written
	w.must(err)
	if got, _ := w.read(s, "f.txt"); got != "zwei\n2\n2\n2\nthree\n" {
		t.Errorf("after the patch: %q", got)
	}
	if d := res.GetDiff(); !strings.Contains(d, "--- a/f.txt\n+++ b/f.txt\n@@") || !strings.Contains(d, "-one\n") || !strings.Contains(d, "+zwei\n") || strings.Count(d, "+++") != 1 {
		t.Errorf("diff: %q", d)
	}

	_, err = w.write(s, "f.txt", "a\r\nb\r\n", writing{overwrite: true})
	w.must(err)
	if _, err = patch("", change("a\nb", "x", 0)); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), `\r\n`) {
		t.Error("the ends of lines are not explained:", err)
	}
	_, err = w.write(s, "f.txt", "a\x00b", writing{overwrite: true})
	w.must(err)
	_, err = patch("", change("a", "x", 0))
	want(t, "a file that is not text", err, core.Invalid)

	_, err = w.write(s, "f.txt", strings.Repeat("abcdefghij\n", 50_000), writing{overwrite: true})
	w.must(err)
	res, err = patch("", change("abcdefghij", "x", 50_000))
	want(t, "a large patch", err, "")
	if d := res.GetDiff(); len(d) > 65<<10 || !strings.HasSuffix(d, "[the rest of the diff is left out]\n") {
		t.Errorf("a diff of %d bytes that ends with %q", len(d), d[max(0, len(d)-50):])
	}

	// Many at once without a hash: none is lost.
	_, err = w.write(s, "f.txt", strings.Repeat("line\n", 3), writing{overwrite: true})
	w.must(err)
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Go(func() {
			for {
				_, err := patch("", datanodev1.Replacement_builder{OldText: new("line\nline\nline\n"), NewText: new(fmt.Sprintf("%d\nline\nline\nline\n", i))})
				if err == nil {
					return
				}
				if !core.Is(err, core.Conflict) {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	got, _ := w.read(s, "f.txt")
	if lines := strings.Fields(got); len(lines) != 6 {
		t.Errorf("a change was lost: %q", got)
	}
}

func TestListPages(t *testing.T) {
	w := start(t, nil)
	s := space(limits{deny: []string{"secret*"}})
	files := map[string]string{}
	var all []string
	for i := range 40 {
		files[fmt.Sprintf("d%02d/a", i)] = "x"
		files[fmt.Sprintf("d%02d/b/c", i)] = "x"
		files[fmt.Sprintf("d%02d.txt", i)] = "x" // a dot comes before a slash, and the folder still first
		files[fmt.Sprintf("secret%02d", i)] = "x"
		all = append(all, fmt.Sprintf("d%02d/", i), fmt.Sprintf("d%02d/a", i), fmt.Sprintf("d%02d/b/", i), fmt.Sprintf("d%02d/b/c", i), fmt.Sprintf("d%02d.txt", i))
	}
	w.put(w.dir(s), files)
	for _, page := range []int32{1, 2, 3, 7, 199, 200, 1000} {
		got, err := w.list(s, "", true, page)
		want(t, "list", err, "")
		same(t, fmt.Sprintf("everything in pages of %d", page), got, all)
		got, err = w.list(s, "d07", true, page)
		want(t, "list", err, "")
		same(t, fmt.Sprintf("a folder in pages of %d", page), got, []string{"d07/a", "d07/b/", "d07/b/c"})
	}
	top, err := w.list(s, "", false, 9)
	want(t, "list", err, "")
	if len(top) != 80 || !slices.IsSortedFunc(top, func(a, b string) int { return strings.Compare(strings.TrimSuffix(a, "/"), strings.TrimSuffix(b, "/")) }) {
		t.Errorf("the top in pages of 9: %q", top)
	}

	// Files that come and go between two pages neither repeat nor hide others.
	r, err := w.Workspaces.List(w.ctx, datanodev1.ListRequest_builder{Workspace: s, Recursive: new(true), Limit: new(int32(3))}.Build()) // the last is d00/b
	w.must(err)
	_, err = w.remove(s, "d00/b")
	w.must(err)
	_, err = w.remove(s, "d01/a")
	w.must(err)
	_, err = w.write(s, "d01/0", "x", writing{})
	w.must(err)
	r, err = w.Workspaces.List(w.ctx, datanodev1.ListRequest_builder{Workspace: s, Recursive: new(true), Limit: new(int32(4)), Cursor: new(r.GetNextCursor())}.Build())
	w.must(err)
	var got []string
	for _, e := range r.GetEntries() {
		got = append(got, e.GetPath())
	}
	same(t, "the page after a change", got, []string{"d00.txt", "d01", "d01/0", "d01/b"})

	for _, c := range []string{"!", "a", strings.Repeat("YWFh", 1000)} {
		_, err := w.Workspaces.List(w.ctx, datanodev1.ListRequest_builder{Workspace: s, Cursor: &c}.Build())
		want(t, "a cursor of our own", err, core.Invalid)
	}
}

func TestSearch(t *testing.T) {
	w := start(t, nil)
	s := space(limits{deny: []string{"*.key"}})
	long := strings.Repeat("x", 300_000)
	w.put(w.dir(s), map[string]string{
		"a.md": "Alpha\nbeta needle\r\ngamma\n", "b/c.md": "needle\nneedle needle\n", "b/d.txt": "no\nlast line with needle", "b/e.bin": "needle\x00\n", "id.key": "needle\n",
		"long.txt": "first\n" + long + "needle" + long + "\nneedle after\n", "umlaut.txt": strings.Repeat("ä", 400) + "needle" + strings.Repeat("ö", 400) + "\n", "empty": "", "odd\nname": "needle\n",
	})
	w.must(os.Symlink("a.md", filepath.Join(w.dir(s), "link.md")))

	lines := func(b datanodev1.SearchRequest_builder) (out []string) {
		t.Helper()
		r, _, err := w.search(s, b)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range r.GetMatches() {
			text := m.GetText()
			if m.GetTextCut() {
				if len(text) > 500 || !strings.Contains(text, "needle") && !strings.Contains(text, "NEEDLE") {
					t.Errorf("a cut line without the match: %d bytes %.80q", len(text), text)
				}
				text = "CUT"
			}
			out = append(out, fmt.Sprintf("%s:%d:%s", m.GetPath(), m.GetLine(), text))
		}
		return out
	}
	everywhere := []string{"a.md:2:beta needle", "b/c.md:1:needle", "b/c.md:2:needle needle", "b/d.txt:2:last line with needle", "long.txt:2:CUT", "long.txt:3:needle after", "umlaut.txt:1:CUT"}
	same(t, "a text", lines(datanodev1.SearchRequest_builder{Text: new("needle")}), everywhere)
	same(t, "a text in any case", lines(datanodev1.SearchRequest_builder{Text: new("NEEDLE"), IgnoreCase: new(true)}), everywhere)
	same(t, "an expression", lines(datanodev1.SearchRequest_builder{Text: new("ne{2}dle"), Regex: new(true)}), everywhere)
	same(t, "a text that looks like an expression", lines(datanodev1.SearchRequest_builder{Text: new("ne{2}dle")}), nil)
	same(t, "the end of a line", lines(datanodev1.SearchRequest_builder{Text: new("^beta needle$"), Regex: new(true)}), []string{"a.md:2:beta needle"})
	same(t, "an expression in any case", lines(datanodev1.SearchRequest_builder{Text: new("^ALPHA|^GAMMA"), Regex: new(true), IgnoreCase: new(true)}), []string{"a.md:1:Alpha", "a.md:3:gamma"})
	same(t, "a name", lines(datanodev1.SearchRequest_builder{Text: new("needle"), NamePattern: new("*.MD")}), everywhere[:3])
	same(t, "a path", lines(datanodev1.SearchRequest_builder{Text: new("needle"), Path: new("b")}), everywhere[1:4])
	same(t, "one file", lines(datanodev1.SearchRequest_builder{Text: new("needle"), Path: new("b/c.md")}), everywhere[1:3])
	same(t, "names only", lines(datanodev1.SearchRequest_builder{NamePattern: new("b/**/*.md")}), []string{"b/c.md:0:"})

	r, found, err := w.search(s, datanodev1.SearchRequest_builder{Text: new("needle"), Limit: new(int32(3))})
	if err != nil || len(found) != 3 || !r.GetTruncated() {
		t.Error("a limit:", found, r.GetTruncated(), err)
	}
	r, _, err = w.search(s, datanodev1.SearchRequest_builder{Text: new("needle"), Path: new("a.md")})
	if err != nil || r.GetTruncated() || r.GetBytesScanned() != 25 {
		t.Error("bytes:", r.GetBytesScanned(), r.GetTruncated(), err)
	}
	for name, b := range map[string]datanodev1.SearchRequest_builder{
		"nothing": {}, "two lines": {Text: new("a\nb")}, "a bracket": {Text: new("("), Regex: new(true)}, "a reference back": {Text: new(`(a)\1`), Regex: new(true)},
		"too many repetitions": {Text: new("((a{100}){100}){100}"), Regex: new(true)}, "a bad pattern": {NamePattern: new("[a")}, "a long text": {Text: new(strings.Repeat("a", 1001))},
	} {
		_, _, err := w.search(s, b)
		want(t, name, err, core.Invalid)
	}
	_, _, err = w.search(s, datanodev1.SearchRequest_builder{Text: new("needle"), Path: new("id.key")})
	want(t, "a denied file", err, core.Forbidden)
	_, _, err = w.search(s, datanodev1.SearchRequest_builder{Text: new("needle"), Path: new("nope")})
	want(t, "nothing there", err, core.NotFound)
}

// os.Root and the checks before it: no way leads out of a workspace, and no second name to a file in it.
func TestRootRefusesEscapes(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	dir := w.dir(s)
	w.put(dir, map[string]string{"a": "inside", "sub/b": "inside"})
	outside := filepath.Join(filepath.Dir(dir), "secret")
	w.must(os.WriteFile(outside, []byte("SECRET"), 0o600))
	w.must(os.Mkdir(filepath.Join(filepath.Dir(dir), "outside"), 0o700))
	for name, to := range map[string]string{
		"l-rel": "../secret", "l-abs": outside, "l-inside": filepath.Join(dir, "a"), "l-up": "..", "l-dots": "sub/../../secret", "l-chain": "l-up", "l-loop": "l-loop", "l-proc": "/proc/self/root",
		"l-ok": "a", "l-dir": "sub",
	} {
		w.must(os.Symlink(to, filepath.Join(dir, name)))
	}
	paths := []string{
		"..", "../", "../secret", "../" + s.GetId() + "/a", "/", "/etc/passwd", outside, "sub/../../secret", "sub/../a", "./a", "sub//b", "a/", "a/..", "a\x00b", strings.Repeat("x", 256),
		"l-rel", "l-abs", "l-inside", "l-up", "l-up/", "l-up/secret", "l-dots", "l-chain/secret", "l-loop", "l-proc/etc/passwd", "l-ok", "l-dir", "l-dir/b", ".gatehouse", ".gatehouse/tmp/x", ".GateHouse/trash", "\uff0egatehouse",
	}
	for _, p := range paths {
		for what, do := range map[string]func() error{
			"read": func() error { _, err := w.read(s, p); return err },
			"stat": func() error {
				_, err := w.Workspaces.Stat(w.ctx, datanodev1.StatRequest_builder{Workspace: s, Path: &p}.Build())
				return err
			},
			"list": func() error { _, err := w.list(s, p, true, 0); return err },
			"search": func() error {
				_, _, err := w.search(s, datanodev1.SearchRequest_builder{Path: &p, Text: new("S")})
				return err
			},
			"write":   func() error { _, err := w.write(s, p, "x", writing{overwrite: true}); return err },
			"below":   func() error { _, err := w.write(s, p+"/new", "x", writing{overwrite: true}); return err },
			"mkdir":   func() error { return w.mkdir(s, p) },
			"move":    func() error { return w.move(s, p, "got") },
			"move to": func() error { return w.move(s, "a", p) },
			"delete":  func() error { _, err := w.remove(s, p); return err },
			"patch it": func() error {
				_, err := w.Workspaces.Patch(w.ctx, datanodev1.PatchRequest_builder{Workspace: s, Path: &p, Replacements: []*datanodev1.Replacement{datanodev1.Replacement_builder{OldText: new("S"), NewText: new("x")}.Build()}}.Build())
				return err
			},
		} {
			if err := do(); !core.Is(err, core.Invalid) && !core.Is(err, core.Forbidden) {
				t.Errorf("%s %.40q: %v", what, p, err)
			}
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "SECRET" {
		t.Error("the file outside was changed:", string(b), err)
	}
	if e, _ := os.ReadDir(filepath.Dir(dir)); len(e) != 3 {
		t.Error("something was made outside:", e)
	}
	got, err := w.list(s, "", true, 0)
	want(t, "list", err, "")
	same(t, "links are not in a list", got, []string{"a", "sub/", "sub/b"})

	for _, id := range []string{"", "x", "..", "../secret", strings.ToUpper(s.GetId()), s.GetId() + "/", "{" + s.GetId() + "}"} {
		bad := space(limits{})
		bad.SetId(id)
		_, err := w.read(bad, "a")
		want(t, fmt.Sprintf("the id %q", id), err, core.Invalid)
	}
	_, err = w.read(space(limits{noLimits: true}), "a")
	want(t, "no limits", err, core.Invalid)
}

// Somebody with another way into the directory swaps names while we work. Whatever wins, nothing outside is read or changed.
func TestRootRaces(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	dir := w.dir(s)
	w.put(dir, map[string]string{"x/f": "inside", "y": "inside"})
	base := filepath.Dir(dir)
	w.put(base, map[string]string{"secret": "SECRET", "outside/f": "SECRET"})
	w.must(os.Symlink("../outside", filepath.Join(dir, "evil")))
	w.must(os.Symlink("../secret", filepath.Join(dir, "yevil")))
	stop := make(chan struct{})
	var swappers, callers sync.WaitGroup
	swaps := 0
	for _, pair := range [][2]string{{"x", "evil"}, {"y", "yevil"}} {
		swappers.Go(func() {
			n := 0
			for {
				select {
				case <-stop:
					if pair[0] == "x" {
						swaps = n
					}
					return
				default:
				}
				_ = unix.Renameat2(unix.AT_FDCWD, filepath.Join(dir, pair[0]), unix.AT_FDCWD, filepath.Join(dir, pair[1]), unix.RENAME_EXCHANGE)
				n++
			}
		})
	}
	var mu sync.Mutex
	inside, refused := 0, 0
	for c := range 6 {
		callers.Go(func() {
			for i := range 150 {
				for _, p := range []string{"x/f", "y", "evil/f"} {
					got, err := w.read(s, p)
					if err == nil && strings.Contains(got, "SECRET") {
						t.Errorf("read %s gave a file from outside", p)
					}
					mu.Lock()
					if err == nil {
						inside++
					} else {
						refused++
					}
					mu.Unlock()
				}
				_, _ = w.write(s, "x/f", "w-inside", writing{overwrite: true})
				_, _ = w.write(s, fmt.Sprintf("x/new%d", c), "w", writing{overwrite: true})
				_ = w.mkdir(s, fmt.Sprintf("x/d%d-%d/e", c, i))
				_ = w.move(s, fmt.Sprintf("x/new%d", c), fmt.Sprintf("x/moved%d-%d", c, i))
				if _, found, err := w.search(s, datanodev1.SearchRequest_builder{Text: new("SECRET")}); err == nil && len(found) > 0 {
					t.Error("a search went outside:", found)
				}
				if got, err := w.list(s, "x", true, 0); err == nil && slices.Contains(got, "x/only-outside") {
					t.Error("a list went outside")
				}
				_, _ = w.remove(s, fmt.Sprintf("x/moved%d-%d", c, i))
			}
		})
	}
	callers.Wait()
	close(stop)
	swappers.Wait()
	t.Logf("%d swaps, %d reads inside, %d refused", swaps, inside, refused)
	one, _ := os.ReadFile(filepath.Join(base, "secret"))
	two, _ := os.ReadFile(filepath.Join(base, "outside/f"))
	e, _ := os.ReadDir(filepath.Join(base, "outside"))
	if string(one) != "SECRET" || string(two) != "SECRET" || len(e) != 1 {
		t.Errorf("something outside was changed: %q %q %v", one, two, e)
	}
}

func TestPathSpelling(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	for _, p := range []string{"a", "b/b.txt", "Ünïcode/世界", "-rf", ".env", "a b/c", "...x", "~", "$HOME", "CON", "?"} {
		_, err := w.write(s, "ok/"+p, "x", writing{})
		want(t, fmt.Sprintf("write %q", p), err, "")
		_, err = w.read(s, "ok/"+p)
		want(t, fmt.Sprintf("read %q", p), err, "")
	}
	for _, p := range []string{
		"/a", "../a", "a/../b", "a/./b", "a//b", "a/", "./a", "a\x00", "a\n", "a\u007f", "a\u0085", "a\\b", "c:x", "a.", "a ", " a", "a/b.", "e\u0301", "*", "a*b",
		strings.Repeat("x", 201), strings.Repeat("a/", 32) + "a", strings.Repeat("abcdefghi/", 200) + "a",
	} {
		_, err := w.write(s, p, "x", writing{overwrite: true})
		want(t, fmt.Sprintf("write %.40q", p), err, core.Invalid)
		if e, _ := errors.AsType[*core.Error](err); e == nil || e.Field != "path" {
			t.Errorf("%.40q: the error does not name the field: %v", p, err)
		}
	}
	if got, err := w.list(s, "", false, 0); err != nil || !slices.Equal(got, []string{"ok/"}) {
		t.Error(got, err)
	}
}

// What nobody can see in a name is refused, and so is a file that somebody else has given such a name.
func TestInvisibleNames(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	names := []string{
		"a\ufe0f", "a\u034f", "\u3164", "a\u115f", "a\u00a0", "a\u2003", "a\u3000", "a\u180b", "a\u2800", "a\U000e0100", "\U000e0061", "\u202ea", "a\u200bb", "\ufeffa", "a\u2028", "\ufffd",
	}
	w.put(w.dir(s), map[string]string{"a": "x", "bad\nname": "needle", "e\u0301": "needle"})
	for _, n := range names {
		w.put(w.dir(s), map[string]string{n: "needle"})
		_, err := w.read(s, n)
		want(t, fmt.Sprintf("read %q", n), err, core.Invalid)
	}
	got, err := w.list(s, "", true, 0)
	want(t, "list", err, "")
	same(t, "only names that can be used are in a list", got, []string{"a"})
	_, found, err := w.search(s, datanodev1.SearchRequest_builder{Text: new("needle")})
	want(t, "search", err, "")
	same(t, "and in a search", found, nil)
}

func TestDenyPatterns(t *testing.T) {
	w := start(t, nil)
	for _, c := range []struct{ pattern, file string }{
		{"*.key", "a/b/x.key"},
		{"private/**", "private/a/b"},
		{".env", "a/.env"},
		{"**/*.pem", "x.pem"},
		{"**/*.pem", "a/b/c/x.pem"},
		{"config/**/secret.yaml", "config/a/b/secret.yaml"},
		{"proj*/secret/**", "projx/secret/a/b"},
		{"secrets/keys", "secrets/keys/id_rsa"},
		{"secrets/*", "secrets/a/b"},
		{"*.key", "ID2.KEY"},
		{"private", "PRIVATE/p"},
		{"*.key", "sub/ｘ.ｋｅｙ"},
	} {
		s := space(limits{deny: []string{c.pattern}})
		w.put(w.dir(s), map[string]string{c.file: "SECRET", "other": "x"})
		if _, err := w.read(s, c.file); !core.Is(err, core.Forbidden) {
			t.Errorf("%q does not protect %q from a read: %v", c.pattern, c.file, err)
		}
		if _, err := w.write(s, c.file, "x", writing{overwrite: true}); !core.Is(err, core.Forbidden) {
			t.Errorf("%q does not protect %q from a write: %v", c.pattern, c.file, err)
		}
		if got, err := w.list(s, "", true, 0); err != nil || slices.Contains(got, c.file) {
			t.Errorf("%q does not hide %q: %q %v", c.pattern, c.file, got, err)
		}
		if _, found, err := w.search(s, datanodev1.SearchRequest_builder{Text: new("SECRET")}); err != nil || len(found) > 0 {
			t.Errorf("a search looks into %q in spite of %q: %v", c.file, c.pattern, err)
		}
	}
	for _, p := range []string{"[a-", "/etc", "secret/", "a//b", "!x", "", "a**", "{a,b}"} {
		_, err := w.read(space(limits{deny: []string{p}}), "other")
		want(t, fmt.Sprintf("the pattern %q", p), err, core.Invalid)
	}
}

func TestDeleteAndMoveRespectDeny(t *testing.T) {
	w := start(t, nil)
	s := space(limits{deny: []string{"*.key", "vault/**"}})
	open := space(limits{id: s.GetId()}) // the same workspace before the rule
	w.put(w.dir(s), map[string]string{"sub/id.key": "KEY", "sub/x": "x", "docs/a": "a", "gone/late.key": "KEY", "loose": "KEY", "bad/a:b": "x"})
	want(t, "move a folder with a denied file", w.move(s, "sub", "sub2"), core.Forbidden)
	_, err := w.remove(s, "sub")
	want(t, "delete a folder with a denied file", err, core.Forbidden)
	want(t, "move to a denied name", w.move(s, "docs/a", "docs/a.key"), core.Forbidden)
	want(t, "move a folder to a denied name", w.move(s, "docs", "vault"), core.Forbidden)
	want(t, "move into a denied folder", w.move(s, "docs", "vault/docs"), core.Forbidden)
	_, err = w.remove(s, "bad")
	want(t, "delete a folder with a name that no rule can be about", err, core.Forbidden)
	want(t, "move so deep that a name gets too long", w.move(s, "docs", strings.Repeat("a/", 31)+"docs"), core.Forbidden)

	// What was deleted before the rule does not come back under another name.
	dir, err := w.remove(open, "gone")
	w.must(err)
	want(t, "move without the rule", w.move(open, "loose", "loose.key"), "")
	file, err := w.remove(open, "loose.key")
	w.must(err)
	want(t, "restore a denied file under another name", w.restore(s, file, "harmless"), core.NotFound)
	want(t, "restore a folder with a denied file", w.restore(s, dir, "harmless"), core.Forbidden)
	want(t, "restore a folder with a denied file to its place", w.restore(s, dir, ""), core.Forbidden)
	same(t, "the trash", w.trash(s), []string{"gone"})
	same(t, "the trash without the rule", w.trash(open), []string{"gone", "loose.key"})
	for p, content := range map[string]string{"sub/id.key": "KEY", "sub/x": "x", "docs/a": "a"} {
		if b, err := os.ReadFile(filepath.Join(w.dir(s), p)); err != nil || string(b) != content {
			t.Errorf("%s was touched: %q %v", p, b, err)
		}
	}
}

func TestSpecialFiles(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	w.put(w.dir(s), map[string]string{"d/a": "x"})
	w.must(syscall.Mkfifo(filepath.Join(w.dir(s), "d/pipe"), 0o600))
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second) // an open that waits for a writer would never return
	defer cancel()
	w.ctx = ctx
	for i := range 100 { // each would hold a thread
		_, err := w.read(s, "d/pipe")
		want(t, fmt.Sprintf("read %d of a pipe", i), err, core.Invalid)
	}
	_, err := w.write(s, "d/pipe", "x", writing{overwrite: true})
	want(t, "write to a pipe", err, core.Invalid)
	_, err = w.Workspaces.Stat(w.ctx, datanodev1.StatRequest_builder{Workspace: s, Path: new("d/pipe")}.Build())
	want(t, "stat of a pipe", err, core.Invalid)
	if _, found, err := w.search(s, datanodev1.SearchRequest_builder{Text: new("x")}); err != nil || !slices.Equal(found, []string{"d/a"}) {
		t.Error("search:", found, err)
	}
	if got, err := w.list(s, "", true, 0); err != nil || !slices.Equal(got, []string{"d/", "d/a"}) {
		t.Error("list:", got, err)
	}
}

func countDirs(root string) (n int64) {
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, _ error) error {
		if d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

func TestDirectoryQuota(t *testing.T) {
	w := start(t, nil)
	s := space(limits{files: 40})
	_, err := w.write(s, "a", "x", writing{})
	w.must(err)
	p := "a"
	for i := range 100 {
		q := fmt.Sprintf("m%d/", i) + strings.Repeat("d/", 20) + "f"
		if err = w.move(s, p, q); err != nil {
			break
		}
		p = q
	}
	want(t, "moves that leave folders behind", err, core.TooLarge)
	if n := countDirs(w.dir(s)); n > 45 {
		t.Errorf("%d folders in a workspace that may have 40 files", n)
	}
	want(t, "one more folder than there is room for", w.mkdir(s, strings.Repeat("z/", 25)+"z"), core.TooLarge)
	if _, err := os.Stat(filepath.Join(w.dir(s), "z")); err == nil {
		t.Error("a refused folder is there in part")
	}
	// A full workspace can still be emptied.
	for {
		got, err := w.list(s, "", false, 0)
		w.must(err)
		if len(got) == 0 {
			break
		}
		_, err = w.remove(s, strings.TrimSuffix(got[0], "/"))
		w.must(err)
	}
	_, err = w.Workspaces.Purge(w.ctx, datanodev1.PurgeRequest_builder{Workspace: s, OlderThan: timestamppb.New(time.Now().Add(time.Hour))}.Build())
	want(t, "purge", err, "")
	if bytes, files, trash := w.usage(s); bytes+files+trash != 0 {
		t.Error("after everything was deleted:", bytes, files, trash)
	}
}

func TestQuota(t *testing.T) {
	w := start(t, nil)
	s := space(limits{file: 1000, bytes: 2500, files: 7})
	_, err := w.write(s, "big", strings.Repeat("x", 1001), writing{})
	want(t, "a file over the limit", err, core.TooLarge)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 20 {
		wg.Go(func() {
			for {
				_, err := w.write(s, fmt.Sprintf("f%d", i), strings.Repeat("x", 900), writing{})
				if core.Is(err, core.Limited) {
					continue
				}
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					ok++
				} else if !core.Is(err, core.TooLarge) {
					t.Error(err)
				}
				return
			}
		})
	}
	wg.Wait()
	bytes, files, _ := w.usage(s)
	if ok == 0 || ok > 2 || bytes != int64(ok)*900 || files != int64(ok) { // two that arrive together with a third can be refused with it
		t.Errorf("%d files were written, and the usage is %d bytes and %d files", ok, bytes, files)
	}
	got, err := w.list(s, "", false, 0)
	w.must(err)
	_, err = w.write(s, got[0], strings.Repeat("y", 1000), writing{overwrite: true})
	want(t, "a file that takes the place of another", err, "")

	// The trash counts too, and the message says so.
	_, err = w.remove(s, got[0])
	w.must(err)
	for i := range 3 {
		if _, err = w.write(s, fmt.Sprintf("g%d", i), strings.Repeat("x", 900), writing{}); err != nil {
			break
		}
	}
	if !core.Is(err, core.TooLarge) || !strings.Contains(err.Error(), "1000 bytes in the trash") {
		t.Error("a full trash:", err)
	}
}

// slow is an upload that waits in the middle.
type slow struct {
	first io.Reader
	hold  chan struct{}
}

func (s *slow) Read(p []byte) (int, error) {
	n, err := s.first.Read(p)
	if n > 0 {
		return n, nil
	}
	select {
	case <-s.hold:
		return 0, err
	case <-time.After(20 * time.Millisecond): // whoever sends nothing does not learn that it was refused
		p[0] = 'x'
		return 1, nil
	}
}

func TestTemporaryFiles(t *testing.T) {
	w := start(t, nil)
	// Forty uploads that all wait in the middle. Those that are refused learn it while the others still hold their places.
	uploads := func(s *datanodev1.Workspace) (kinds map[core.Kind]int, files int, bytes int64) {
		hold := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		kinds = map[core.Kind]int{}
		for i := range 40 {
			wg.Go(func() {
				_, err := w.send(s, fmt.Sprint("t", i), &slow{strings.NewReader(strings.Repeat("x", 1<<20-8<<10)), hold}, writing{})
				kind := core.Kind("")
				if e, ok := errors.AsType[*core.Error](err); ok {
					kind = e.Kind
				}
				mu.Lock()
				defer mu.Unlock()
				kinds[kind]++
			})
		}
		deadline := time.Now().Add(time.Minute)
		for refused := 0; refused < 32 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			refused = kinds[core.Limited] + kinds[core.TooLarge]
			mu.Unlock()
		}
		e, err := os.ReadDir(filepath.Join(w.dir(s), ".gatehouse/tmp"))
		w.must(err)
		for _, e := range e {
			if fi, err := e.Info(); err == nil {
				bytes += fi.Size()
			}
		}
		close(hold)
		wg.Wait()
		return kinds, len(e), bytes
	}
	s := space(limits{file: 1 << 20, bytes: 1 << 30})
	if kinds, files, _ := uploads(s); files > 8 || kinds[""] < 8 || kinds[core.Limited] == 0 || kinds[""]+kinds[core.Limited] != 40 {
		t.Errorf("a workspace with room for everything: %d uploads at once, results %v", files, kinds)
	}
	s = space(limits{file: 1 << 20, bytes: 4 << 20})
	if kinds, files, bytes := uploads(s); files > 8 || bytes > 4<<20 || kinds[""] > 4 || kinds[core.TooLarge] == 0 {
		t.Errorf("a workspace of 4 MiB: %d uploads with %d KiB on their way, results %v", files, bytes>>10, kinds)
	}

	// An upload that breaks off leaves nothing, and what a crash has left goes with the next start.
	ctx, cancel := context.WithCancel(w.ctx)
	stream, err := w.Workspaces.Write(ctx)
	w.must(err)
	w.must(stream.Send(datanodev1.WriteRequest_builder{Start: datanodev1.WriteStart_builder{Workspace: s, Path: new("half"), Overwrite: new(true)}.Build()}.Build()))
	w.must(stream.Send(datanodev1.WriteRequest_builder{Data: []byte("half of it")}.Build()))
	cancel()
	deadline := time.Now().Add(time.Minute)
	for {
		if e, _ := os.ReadDir(filepath.Join(w.dir(s), ".gatehouse/tmp")); len(e) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the temporary file of an upload that broke off is still there")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, err = w.read(s, "half")
	want(t, "half a file", err, core.NotFound)
	w.put(w.dir(s), map[string]string{".gatehouse/tmp/left": "x"})
	w.put(filepath.Join(w.DataDir, "workspaces/.gone-x"), map[string]string{"left": "x"})
	w.Stop()
	w = start(t, func(o *datanode.Options) { o.DataDir = w.DataDir })
	for _, p := range []string{s.GetId() + "/.gatehouse/tmp/left", ".gone-x"} {
		if _, err := os.Stat(filepath.Join(w.DataDir, "workspaces", p)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there after a start: %v", p, err)
		}
	}
}

func TestUsageAfterRestart(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	for i := range 10 {
		n := fmt.Sprint("x", i)
		_, err := w.write(s, n, "1", writing{})
		w.must(err)
		_, err = w.remove(s, n)
		w.must(err)
	}
	for _, p := range []string{"a/b/c", "a/d", "e"} {
		_, err := w.write(s, p, "four", writing{})
		w.must(err)
	}
	id, err := w.remove(s, "a")
	w.must(err)
	b1, f1, t1 := w.usage(s)
	if b1 != 22 || f1 != 15 || t1 != 18 { // ten files, then a with b, c and d, and e
		t.Errorf("usage: %d bytes, %d files, %d in the trash", b1, f1, t1)
	}
	w.Stop()
	w = start(t, func(o *datanode.Options) { o.DataDir = w.DataDir })
	if b, f, tr := w.usage(s); b != b1 || f != f1 || tr != t1 {
		t.Errorf("usage before the restart %d/%d/%d, after it %d/%d/%d", b1, f1, t1, b, f, tr)
	}
	want(t, "restore after a restart", w.restore(s, id, "back/a"), "")
	if b, f, tr := w.usage(s); b != b1 || f != f1+1 || tr != 10 {
		t.Errorf("usage after restoring: %d/%d/%d", b, f, tr)
	}
	r, err := w.Workspaces.Purge(w.ctx, datanodev1.PurgeRequest_builder{Workspace: s, OlderThan: timestamppb.New(time.Now().Add(time.Hour))}.Build())
	if err != nil || r.GetEntries() != 10 || r.GetBytes() != 10 {
		t.Error("purge:", r, err)
	}
	if b, f, tr := w.usage(s); b != 12 || f != 6 || tr != 0 {
		t.Errorf("usage after purging: %d/%d/%d", b, f, tr)
	}
	full := space(limits{id: s.GetId(), bytes: 13})
	_, err = w.write(full, "more", "12", writing{})
	want(t, "a limit after a restart", err, core.TooLarge)
}

// Of many writers with the same hash exactly one wins, and a reader never sees half a file.
func TestOneWriterWins(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	h, err := w.write(s, "c", strings.Repeat("0", 5000), writing{})
	w.must(err)
	stop := make(chan struct{})
	var reader sync.WaitGroup
	reader.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			got, err := w.read(s, "c")
			if err != nil || len(got) != 5000 || strings.Count(got, got[:1]) != 5000 {
				t.Errorf("half a file: %d bytes, %v", len(got), err)
				return
			}
		}
	})
	for round := range 25 { // the content of a round never repeats that of the one before, or the hash would stay
		var mu sync.Mutex
		var wg sync.WaitGroup
		wins, next := 0, ""
		for i := range 8 {
			wg.Go(func() {
				content := strings.Repeat(string(rune('!'+(round%8)*8+i)), 5000)
				sum, err := w.write(s, "c", content, writing{match: h})
				for core.Is(err, core.Limited) {
					sum, err = w.write(s, "c", content, writing{match: h})
				}
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					wins, next = wins+1, sum
				} else if !core.Is(err, core.Conflict) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if wins != 1 {
			t.Fatalf("round %d has %d winners", round, wins)
		}
		h = next
	}
	close(stop)
	reader.Wait()

	// The same for new files and for names.
	var mu sync.Mutex
	var wg sync.WaitGroup
	wins := map[string]int{}
	for i := range 8 {
		p := fmt.Sprint("from", i)
		_, err := w.write(s, p, "x", writing{})
		w.must(err)
		wg.Go(func() {
			if w.move(s, p, "one-name") == nil {
				mu.Lock()
				defer mu.Unlock()
				wins["move"]++
			}
		})
		wg.Go(func() {
			if _, err := w.write(s, "new", p, writing{}); err == nil {
				mu.Lock()
				defer mu.Unlock()
				wins["create"]++
			}
		})
	}
	wg.Wait()
	if wins["move"] != 1 || wins["create"] != 1 {
		t.Error("winners:", wins)
	}
}

func TestTrash(t *testing.T) {
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	w := start(t, func(o *datanode.Options) { o.Now = func() time.Time { return now } })
	s := space(limits{})
	w.put(w.dir(s), map[string]string{"d/a": "aa", "d/e/b": "bbb", "f": "f", "g": "g"})
	del := func(p, match string, recursive bool) (string, error) {
		r, err := w.Workspaces.Delete(w.ctx, datanodev1.DeleteRequest_builder{Workspace: s, Path: &p, IfMatch: &match, Recursive: &recursive}.Build())
		return r.GetTrashId(), err
	}
	_, err := del("d", "", false)
	want(t, "a folder that is not empty", err, core.Conflict)
	if strings.ContainsAny(core.Public(err).Message, "0123456789") {
		t.Errorf("it says how much is in the folder, which the caller may not see: %v", err)
	}
	_, err = del("", "", true)
	want(t, "the top", err, core.Invalid)
	_, err = del("nope", "", true)
	want(t, "nothing", err, core.NotFound)
	_, err = del("f", strings.Repeat("0", 64), false)
	want(t, "a file that has changed", err, core.Conflict)
	if strings.Contains(err.Error(), "252f10c83610") {
		t.Errorf("it says the present hash, with which somebody could check guesses: %v", err)
	}
	want(t, "an empty folder", w.mkdir(s, "empty"), "")
	_, err = del("empty", "", false)
	want(t, "an empty folder", err, "")
	now = now.Add(time.Hour)
	id, err := del("d", "", true)
	want(t, "a folder with everything", err, "")
	if !strings.HasPrefix(id, "20260304T060607Z-") {
		t.Error("the id has another time:", id)
	}
	now = now.Add(time.Hour)
	f, err := del("f", "252f10c83610ebca1a059c0bae8255eba2f95be4d1d7bcfa89d7248a82d9f111", false)
	want(t, "a file with its hash", err, "")

	r, err := w.Workspaces.ListTrash(w.ctx, datanodev1.ListTrashRequest_builder{Workspace: s, Limit: new(int32(2))}.Build())
	w.must(err)
	if e := r.GetEntries(); len(e) != 2 || e[0].GetPath() != "f" || e[0].GetId() != f || e[1].GetPath() != "d" || !e[1].GetDirectory() || e[1].GetSize() != 5 || !e[1].GetDeletedAt().AsTime().Equal(now.Add(-time.Hour)) {
		t.Errorf("the first page of the trash: %v", r)
	}
	r, err = w.Workspaces.ListTrash(w.ctx, datanodev1.ListTrashRequest_builder{Workspace: s, Limit: new(int32(2)), Cursor: new(r.GetNextCursor())}.Build())
	if e := r.GetEntries(); err != nil || len(e) != 1 || e[0].GetPath() != "empty" || r.GetNextCursor() != "" {
		t.Errorf("the second page of the trash: %v %v", r, err)
	}

	for _, bad := range []string{"", "../../g", "x", id[:20], id + "/item"} {
		want(t, fmt.Sprintf("restore %q", bad), w.restore(s, bad, ""), core.Invalid)
	}
	want(t, "restore what is not there", w.restore(s, "20260304T060607Z-AAAAAAAAAAAA", ""), core.NotFound)
	_, err = w.write(s, "f", "new", writing{})
	w.must(err)
	want(t, "restore over a file", w.restore(s, f, ""), core.Conflict)
	want(t, "restore to another place", w.restore(s, f, "old/f"), "")
	want(t, "restore twice", w.restore(s, f, "old/f2"), core.NotFound)
	want(t, "restore a folder", w.restore(s, id, ""), "")
	if got, err := w.read(s, "d/e/b"); err != nil || got != "bbb" {
		t.Error("after restoring:", got, err)
	}
	same(t, "the trash", w.trash(s), []string{"empty"})

	purge := func(b datanodev1.PurgeRequest_builder) (*datanodev1.PurgeResponse, error) {
		b.Workspace = s
		return w.Workspaces.Purge(w.ctx, b.Build())
	}
	_, err = purge(datanodev1.PurgeRequest_builder{})
	want(t, "purge without anything", err, core.Invalid)
	old, err := del("g", "", false)
	w.must(err)
	p, err := purge(datanodev1.PurgeRequest_builder{OlderThan: timestamppb.New(now.Add(-time.Minute))})
	if err != nil || p.GetEntries() != 1 {
		t.Error("purge by age:", p, err)
	}
	same(t, "the trash after purging by age", w.trash(s), []string{"g"})
	p, err = purge(datanodev1.PurgeRequest_builder{Id: &old})
	if err != nil || p.GetEntries() != 1 || p.GetBytes() != 1 {
		t.Error("purge by id:", p, err)
	}
	_, err = purge(datanodev1.PurgeRequest_builder{Id: &old})
	want(t, "purge twice", err, core.NotFound)
	if e, _ := os.ReadDir(filepath.Join(w.dir(s), ".gatehouse/tmp")); len(e) != 0 {
		t.Error("something is left of what was purged:", e)
	}
}

func TestDrop(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	_, err := w.write(s, "a/b", "x", writing{})
	w.must(err)
	for i := range 2 {
		_, err = w.Workspaces.Drop(w.ctx, datanodev1.DropRequest_builder{WorkspaceId: new(s.GetId())}.Build()) // its limits are gone with the settings
		want(t, fmt.Sprint("drop ", i), err, "")
	}
	for _, id := range []string{"", ".", "../repositories", strings.ToUpper(s.GetId())} {
		_, err = w.Workspaces.Drop(w.ctx, datanodev1.DropRequest_builder{WorkspaceId: &id}.Build())
		want(t, fmt.Sprintf("drop %q", id), err, core.Invalid)
	}
	if e, _ := os.ReadDir(filepath.Join(w.DataDir, "workspaces")); len(e) != 0 {
		t.Error("still on the disk:", e)
	}
	_, err = w.read(s, "a/b")
	want(t, "read after the end", err, core.NotFound)
	_, err = w.write(s, "late", "x", writing{})
	want(t, "a write that comes late", err, core.NotFound)
	if e, _ := os.ReadDir(filepath.Join(w.DataDir, "workspaces")); len(e) != 0 {
		t.Error("a late write has brought the workspace back:", e)
	}
}

func TestReadOnly(t *testing.T) {
	w := start(t, nil)
	s := space(limits{})
	_, err := w.write(s, "a", "x", writing{})
	w.must(err)
	id, err := w.remove(s, "a")
	w.must(err)
	_, err = w.write(s, "a", "x", writing{})
	w.must(err)
	ro := space(limits{id: s.GetId(), readOnly: true})
	for what, do := range map[string]func() error{
		"write":   func() error { _, err := w.write(ro, "b", "x", writing{}); return err },
		"mkdir":   func() error { return w.mkdir(ro, "b") },
		"move":    func() error { return w.move(ro, "a", "b") },
		"delete":  func() error { _, err := w.remove(ro, "a"); return err },
		"restore": func() error { return w.restore(ro, id, "b") },
		"purge": func() error {
			_, err := w.Workspaces.Purge(w.ctx, datanodev1.PurgeRequest_builder{Workspace: ro, Id: &id}.Build())
			return err
		},
		"patch": func() error {
			_, err := w.Workspaces.Patch(w.ctx, datanodev1.PatchRequest_builder{Workspace: ro, Path: new("a"), Replacements: []*datanodev1.Replacement{datanodev1.Replacement_builder{OldText: new("x"), NewText: new("y")}.Build()}}.Build())
			return err
		},
	} {
		want(t, what, do(), core.Forbidden)
	}
	if got, err := w.read(ro, "a"); err != nil || got != "x" {
		t.Error(got, err)
	}
}

func TestErrorsNameNoServerPath(t *testing.T) {
	w := start(t, func(o *datanode.Options) {
		o.Mounts = map[string]string{"share": t.TempDir(), "gone": "/does/not/exist"}
	})
	s := space(limits{file: 1000, files: 20})
	w.put(w.dir(s), map[string]string{"a": "x", "closed/x": "x", "d/e": "x"})
	w.must(os.Symlink("/etc/passwd", filepath.Join(w.dir(s), "link")))
	var said []string
	note := func(err error) {
		if err == nil {
			t.Error("this should have failed")
			return
		}
		said = append(said, err.Error())
	}
	for _, p := range []string{"nope", "link", "../x", "d", "a/b", ".gatehouse/x"} {
		_, err := w.read(s, p)
		note(err)
		_, err = w.write(s, p+"/x", strings.Repeat("x", 1001), writing{})
		note(err)
		note(w.move(s, p, "a"))
	}
	// Failures of the file system itself, whose texts have the full path.
	w.must(os.RemoveAll(filepath.Join(w.dir(s), ".gatehouse")))
	w.must(os.WriteFile(filepath.Join(w.dir(s), ".gatehouse"), []byte("in the way"), 0o600))
	_, err := w.write(s, "new", "x", writing{})
	note(err)
	_, err = w.remove(s, "a")
	note(err)
	if os.Geteuid() != 0 {
		w.must(os.Chmod(filepath.Join(w.dir(s), "closed"), 0))
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(w.dir(s), "closed"), 0o700) }) //nolint:gosec // a directory needs it
		_, err = w.read(s, "closed/x")
		want(t, "a folder without permission", err, core.Forbidden)
		note(err)
	}
	_, err = w.read(space(limits{mount: "gone"}), "a")
	note(err)
	for _, text := range said {
		if strings.Contains(text, w.DataDir) || strings.Contains(text, s.GetId()) || strings.Contains(text, "/does/") || strings.Contains(text, "statat") || strings.Contains(text, "openat") {
			t.Errorf("an error shows how the server works: %s", text)
		}
	}
	if !strings.Contains(w.log.String(), ".gatehouse") {
		t.Error("the log does not have the cause either")
	}
}

func TestMountChecks(t *testing.T) {
	base := t.TempDir()
	for _, d := range []string{"share/sub", "other", "data"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("share", filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	in := func(p string) string { return filepath.Join(base, p) }
	for name, mounts := range map[string]map[string]string{
		"a relative path": {"a": "share"}, "the whole server": {"a": "/"}, "dots": {"a": base + "/share/../data"}, "the data": {"a": in("data")}, "above the data": {"a": base},
		"one in another": {"a": in("share"), "b": in("share/sub")}, "the same twice": {"a": in("share"), "b": in("share")}, "the same through a link": {"a": in("share"), "b": in("link")},
		"another file system inside": {"a": "/dev"}, // /dev/pts and /dev/shm in every container
	} {
		n, err := datanode.New(t.Context(), datanode.Options{DataDir: in("data"), Mounts: mounts, Git: "/bin/false", Worker: "/bin/false", GitTimeout: time.Second, Syncs: 1, Queries: 1, Transfers: 1, Log: discard})
		if err == nil {
			n.Close()
			t.Errorf("%s: accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}

	w := start(t, func(o *datanode.Options) {
		o.Mounts = map[string]string{"share": in("share"), "other": in("other"), "gone": in("nope"), "file": in("file")}
	})
	r, err := w.Workspaces.Mounts(w.ctx, &datanodev1.MountsRequest{})
	w.must(err)
	var names []string
	for _, m := range r.GetMounts() {
		names = append(names, fmt.Sprint(m.GetName(), m.GetReadOnly()))
	}
	same(t, "the shares", names, []string{"otherfalse", "sharefalse"})
	for name, kind := range map[string]core.Kind{"nope": core.NotFound, "gone": core.Unavailable, "file": core.Unavailable, "../data": core.NotFound, in("data"): core.NotFound} {
		_, err := w.read(space(limits{mount: name}), "a")
		want(t, "the share "+name, err, kind)
	}

	// Two workspaces on one share see the same files, and each has its own rules.
	w.put(in("share"), map[string]string{"theirs.txt": "x", "sub/id.key": "KEY"})
	w.must(os.Chmod(in("share/theirs.txt"), 0o664)) //nolint:gosec // files of a share are for others too
	one, two := space(limits{mount: "share"}), space(limits{mount: "share", deny: []string{"*.key"}})
	got, err := w.list(one, "", true, 0)
	want(t, "list", err, "")
	same(t, "the first one", got, []string{"sub/", "sub/id.key", "theirs.txt"})
	got, err = w.list(two, "", true, 0)
	want(t, "list", err, "")
	same(t, "the second one", got, []string{"sub/", "theirs.txt"})
	_, err = w.write(two, "theirs.txt", "changed", writing{overwrite: true})
	want(t, "write", err, "")
	if fi, err := os.Stat(in("share/theirs.txt")); err != nil || fi.Mode().Perm() != 0o664 {
		t.Error("a file of a share has other permissions after a change:", fi.Mode(), err)
	}
	if got, err := w.read(one, "theirs.txt"); err != nil || got != "changed" {
		t.Error(got, err)
	}
	if b, f, _ := w.usage(one); b != 10 || f != 3 {
		t.Error("usage:", b, f)
	}
	_, err = w.Workspaces.Drop(w.ctx, datanodev1.DropRequest_builder{WorkspaceId: new(one.GetId())}.Build())
	want(t, "drop a workspace on a share, which has no directory of ours", err, "")
	if _, err := os.Stat(in("share/theirs.txt")); err != nil {
		t.Error("the files of a share are gone:", err)
	}
	want(t, "other letter case is another name here", func() error { _, err := w.read(one, "THEIRS.txt"); return err }(), core.NotFound)
}

func TestLimitsOnWork(t *testing.T) {
	w := start(t, func(o *datanode.Options) { o.Transfers = 2 })
	s := space(limits{})
	_, err := w.write(s, "a", "x", writing{})
	w.must(err)
	hold := make(chan struct{})
	var wg sync.WaitGroup
	for i, in := range []*datanodev1.Workspace{s, space(limits{})} { // one alone does not get all places
		wg.Go(func() {
			_, err := w.send(in, fmt.Sprint("slow", i), &slow{strings.NewReader("x"), hold}, writing{})
			want(t, "a slow upload", err, "")
		})
	}
	deadline := time.Now().Add(time.Minute)
	for {
		_, err = w.read(s, "a")
		if err != nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	want(t, "a read without a place", err, core.Limited)
	if !rpcrole.IsBusy(err) {
		t.Error("the gateway does not learn that nothing was begun:", err)
	}
	_, err = w.list(s, "", false, 0)
	want(t, "a list meanwhile", err, "")
	close(hold)
	wg.Wait()
	_, err = w.read(s, "a")
	want(t, "a read afterwards", err, "")
}

func TestOneDatanodeForAVolume(t *testing.T) {
	w := start(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // instead of waiting for the first to stop
	_, err := datanode.New(ctx, datanode.Options{DataDir: w.DataDir, Log: discard, Syncs: 1, Queries: 1, Transfers: 1})
	if err == nil || !strings.Contains(err.Error(), "another datanode") {
		t.Error("two on the same volume:", err)
	}
	_, err = datanode.New(t.Context(), datanode.Options{DataDir: filepath.Join(w.DataDir, "nope"), Log: discard})
	if err == nil {
		t.Error("a volume that is not there")
	}
}

// The workspace is on a file system that ignores letter case, or one that has other odd rules for names. Tests have none of their own.
func TestShareThatIgnoresCase(t *testing.T) {
	dir := os.Getenv("GATEHOUSE_TEST_CASELESS")
	if dir == "" {
		t.Skip("GATEHOUSE_TEST_CASELESS does not name a directory on such a file system")
	}
	dir, err := os.MkdirTemp(dir, "gatehouse")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	w := start(t, func(o *datanode.Options) { o.Mounts = map[string]string{"share": dir} })
	s := space(limits{mount: "share", deny: []string{"*.pem"}})
	w.put(dir, map[string]string{"Docs/Plan.txt": "x", "Docs/key.PEM": "KEY"})
	if _, err := os.Stat(filepath.Join(dir, "docs/PLAN.TXT")); err != nil {
		t.Fatal("this file system does not ignore case:", err)
	}
	got, err := w.read(s, "Docs/Plan.txt")
	if err != nil || got != "x" {
		t.Error(got, err)
	}
	for _, p := range []string{"docs/Plan.txt", "Docs/plan.txt", "DOCS/PLAN.TXT"} {
		_, err := w.read(s, p)
		want(t, "read "+p, err, core.NotFound)
		_, err = w.write(s, p, "y", writing{overwrite: true})
		want(t, "write "+p, err, core.Conflict)
	}
	for _, p := range []string{"Docs/key.PEM", "Docs/key.pem", "DOCS/KEY.pem"} {
		_, err := w.read(s, p)
		want(t, "read "+p, err, core.Forbidden)
	}
	_, err = w.write(s, "Docs/new.txt", "y", writing{})
	want(t, "a new file", err, "")
	_, err = w.remove(s, "Docs/new.txt")
	want(t, "delete it", err, "")
	want(t, "move", w.move(s, "Docs/Plan.txt", "Docs/Other.txt"), "")
}
