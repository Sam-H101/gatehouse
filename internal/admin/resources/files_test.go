package resources_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/resourcestest"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/testutil/calls"
)

func callsRole(who, grants string) calls.Role {
	return calls.Role{Who: who, Project: docs, Grants: grants}
}

const allFiles = `[{"action":"tool:call","resource":"tool/files_*"},{"action":"tool:call","resource":"tool/repo_*"}]`

func filesWorld(t *testing.T) (*resourcestest.World, *core.Principal, *admin.Workspace) {
	t.Helper()
	w := resourcestest.New(t, callsRole("alice", allFiles), callsRole("bob", `[{"action":"tool:call","resource":"tool/files_*","where":{"path":"open/**"}}]`), nobody)
	x := w.Workspace(t, "drafts", docs)
	w.Events()
	return w, w.As(t, "alice"), x
}

func upload(path, content string) admin.Upload {
	return admin.Upload{Path: path, Content: strings.NewReader(content), Size: int64(len(content))}
}

func filePaths(p admin.Page[admin.File]) string {
	return slugs(p.Items, func(f admin.File) string { return f.Path })
}

// A person at a browser uses the tools, with the rights for them, and the audit log says that it was the browser.
func TestFilesInTheBrowser(t *testing.T) {
	w, p, x := filesWorld(t)
	ctx, request := t.Context(), uuid.NewV7()
	f, err := w.Upload(telemetry.WithRequestID(ctx, request), p, "drafts", upload("plans/may.md", "# May\n"))
	if err != nil || f.Path != "plans/may.md" || f.Size != 6 || len(f.SHA256) != 64 {
		t.Fatalf("%+v, %v", f, err)
	}
	if e := w.Events(); len(e) != 2 || e[0].Action != "tool:call" && !strings.Contains(e[0].Resource, "files_write") || !strings.Contains(string(e[0].Detail), `"via":"web"`) ||
		e[0].RequestID != request || e[1].RequestID != request { // it is in the answer, and somebody will look for it
		t.Errorf("%+v", e)
	}
	_, err = w.Upload(ctx, p, "drafts", upload("plans/may.md", "again"))
	kindOf(t, "a second one", err, core.Conflict)
	u := upload("plans/may.md", "# May 2\n")
	u.IfMatch = f.SHA256
	if f, err = w.Upload(ctx, p, "drafts", u); err != nil || f.Size != 8 {
		t.Errorf("%+v, %v", f, err)
	}
	u = upload("plans/may.md", "# May 3\n")
	u.Replace = true
	if _, err = w.Upload(ctx, p, "drafts", u); err != nil {
		t.Error(err)
	}
	if text, err := w.FileText(ctx, p, "drafts", "plans/may.md"); err != nil || text.Text != "# May 3\n" || text.Binary || text.Cut {
		t.Errorf("%+v, %v", text, err)
	}
	if d, err := w.MakeFolder(ctx, p, "drafts", "notes"); err != nil || !d.Directory {
		t.Errorf("%+v, %v", d, err)
	}
	if m, err := w.MoveFile(ctx, p, "drafts", "plans/may.md", "notes/May plan.md"); err != nil || m.Path != "notes/May plan.md" {
		t.Errorf("%+v, %v", m, err)
	}
	_, err = w.MoveFile(ctx, p, "drafts", "../x", "y")
	kindOf(t, "a bad path", err, core.Invalid, "from")
	for search, want := range map[string]string{"": "notes plans", "MAY": "notes/May plan.md", "*.md": "notes/May plan.md", "june": "", "notes/*": "notes/May plan.md"} {
		l := admin.FileListing{Listing: admin.Listing{Search: search}}
		if got, err := w.Files(ctx, p, "drafts", l); err != nil || filePaths(got) != want {
			t.Errorf("search %q: %q, %v", search, filePaths(got), err)
		}
	}
	_, err = w.Files(ctx, p, "drafts", admin.FileListing{Listing: admin.Listing{After: "x"}})
	kindOf(t, "a place that is none", err, core.Invalid, "after")
	if err := w.DeleteFile(ctx, p, "drafts", "notes", ""); err != nil {
		t.Error(err)
	}
	trash, err := w.Trash(ctx, p, "drafts", admin.FileListing{})
	if err != nil || len(trash.Items) != 1 || trash.Items[0].Path != "notes" || !trash.Items[0].Directory {
		t.Fatalf("%+v, %v", trash, err)
	}
	if f, err := w.RestoreFile(ctx, p, "drafts", trash.Items[0].ID, "", "back"); err != nil || f.Path != "back" {
		t.Errorf("%+v, %v", f, err)
	}
	if err := w.DeleteFile(ctx, p, "drafts", "back/May plan.md", ""); err != nil {
		t.Error(err)
	}
	if trash, err = w.Trash(ctx, p, "drafts", admin.FileListing{}); err != nil || len(trash.Items) != 1 {
		t.Fatalf("%+v, %v", trash, err)
	}
	if err := w.PurgeFile(ctx, p, "drafts", trash.Items[0].ID, ""); err != nil {
		t.Error(err)
	}
	if got := w.Node.Files(x.ID); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// Managing a workspace gives nobody the files in it.
func TestAdministratorsDoNotReadFiles(t *testing.T) {
	w, _, x := filesWorld(t)
	w.Roles(t, manager, auditor, callsRole("bob", `[{"action":"tool:call","resource":"tool/files_*","where":{"path":"open/**"}}]`))
	w.Node.Put(x.ID, map[string]string{"private/a.txt": "marker-4711", "open/b.txt": "fine"})
	w.Node.Calls()
	for _, who := range []string{"manager", "auditor", "bob"} {
		p := w.As(t, who)
		for what, f := range map[string]func() error{
			"list": func() error {
				_, err := w.Files(t.Context(), p, "drafts", admin.FileListing{Path: "private"})
				return err
			},
			"read": func() error { _, err := w.FileText(t.Context(), p, "drafts", "private/a.txt"); return err },
			"load": func() error {
				return w.Download(t.Context(), p, "drafts", "private/a.txt", func(admin.File) io.Writer { t.Error("it began"); return io.Discard })
			},
			"write":  func() error { _, err := w.Upload(t.Context(), p, "drafts", upload("private/c.txt", "x")); return err },
			"delete": func() error { return w.DeleteFile(t.Context(), p, "drafts", "private/a.txt", "") },
			"move": func() error {
				_, err := w.MoveFile(t.Context(), p, "drafts", "private/a.txt", "open/a.txt")
				return err
			},
			"trash": func() error { _, err := w.Trash(t.Context(), p, "drafts", admin.FileListing{}); return err },
		} {
			kindOf(t, who+": "+what, f(), core.NotFound)
		}
	}
	if got := w.Node.Calls(); len(got) > 0 {
		t.Errorf("the datanode was asked: %v", got)
	}
}

// A download has the bytes of the file, however many calls it takes, and it never mixes two versions.
func TestDownload(t *testing.T) {
	w, p, x := filesWorld(t)
	text := strings.Repeat("Zeile mit Umlauten äöü €\n", 120_000) // more than three answers
	binary := bytes.Repeat([]byte("\x00\xff\x80abc"), 400_000)
	w.Node.Put(x.ID, map[string]string{"text.txt": text, "binary.bin": string(binary), "empty.txt": ""})
	w.Node.Calls()
	for path, want := range map[string]string{"text.txt": text, "binary.bin": string(binary), "empty.txt": ""} {
		var got bytes.Buffer
		began := 0
		if err := w.Download(t.Context(), p, "drafts", path, func(f admin.File) io.Writer {
			if began++; f.Path != path || f.Size != int64(len(want)) {
				t.Errorf("%+v", f)
			}
			return &got
		}); err != nil || got.String() != want || began != 1 {
			t.Errorf("%s: %d bytes of %d, begun %d times, %v", path, got.Len(), len(want), began, err)
		}
	}

	changing := writer(func(b []byte) (int, error) {
		w.Node.Put(x.ID, map[string]string{"text.txt": text + "more"})
		return len(b), nil
	})
	err := w.Download(t.Context(), p, "drafts", "text.txt", func(admin.File) io.Writer { return changing })
	kindOf(t, "a file that changes", err, core.Conflict)

	// The limit of calls is reached in the middle.
	w.Node.Put(x.ID, map[string]string{"text.txt": text})
	var got bytes.Buffer
	var parts atomic.Int32
	slow := writer(func(b []byte) (int, error) {
		if parts.Add(1) == 1 {
			w.Limit(&core.Error{Kind: core.Limited, RetryAfter: time.Millisecond, Message: "too many calls"})
			time.AfterFunc(50*time.Millisecond, func() { w.Limit(nil) })
		}
		return got.Write(b)
	})
	if err := w.Download(t.Context(), p, "drafts", "text.txt", func(admin.File) io.Writer { return slow }); err != nil || got.String() != text {
		t.Errorf("%d bytes of %d, %v", got.Len(), len(text), err)
	}
	w.Limit(&core.Error{Kind: core.Limited, RetryAfter: time.Millisecond, Message: "too many calls"})
	err = w.Download(t.Context(), p, "drafts", "text.txt", func(admin.File) io.Writer { t.Error("it began"); return io.Discard })
	kindOf(t, "before it begins", err, core.Limited)
	w.Limit(nil)

	gone := writer(func([]byte) (int, error) { return 0, io.ErrClosedPipe })
	if err := w.Download(t.Context(), p, "drafts", "text.txt", func(admin.File) io.Writer { return gone }); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("a reader who has gone: %v", err)
	}
	// A credential in a file is masked here as everywhere.
	w.Node.Put(x.ID, map[string]string{"keys.txt": "token=ghp_" + strings.Repeat("a1B2", 9) + "\nrest\n"})
	got.Reset()
	if err := w.Download(t.Context(), p, "drafts", "keys.txt", func(admin.File) io.Writer { return &got }); err != nil || strings.Contains(got.String(), "a1B2a1B2") || !strings.HasSuffix(got.String(), "\nrest\n") {
		t.Errorf("%q, %v", got.String(), err)
	}
}

type writer func([]byte) (int, error)

func (f writer) Write(b []byte) (int, error) { return f(b) }

// counted says how much was read of it.
type counted struct {
	r io.Reader
	n int64
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestUploadHasLimits(t *testing.T) {
	w, p, x := filesWorld(t)
	w.Workspace(t, "small", docs, func(e *admin.WorkspaceEdit) { e.MaxFileSize = 1 << 20 })
	most := &counted{r: zeros{}}
	_, err := w.Upload(t.Context(), p, "small", admin.Upload{Path: "a", Content: most, Size: -1})
	kindOf(t, "an endless one", err, core.TooLarge)
	if most.n > 2<<20 {
		t.Errorf("%d bytes were read", most.n)
	}
	most.n = 0
	_, err = w.Upload(t.Context(), p, "small", admin.Upload{Path: "a", Content: most, Size: 1<<20 + 1})
	kindOf(t, "one that says so", err, core.TooLarge)
	if most.n > 0 {
		t.Errorf("%d bytes were read", most.n)
	}
	for size, announced := range map[int64]int64{5: 4, 3: 4} {
		_, err = w.Upload(t.Context(), p, "drafts", admin.Upload{Path: "a", Content: io.LimitReader(zeros{}, size), Size: announced})
		kindOf(t, fmt.Sprintf("%d bytes instead of %d", size, announced), err, core.Invalid)
	}
	broken := errors.New("the connection broke")
	if _, err = w.Upload(t.Context(), p, "drafts", admin.Upload{Path: "a", Content: io.MultiReader(strings.NewReader("abc"), readerOf(broken)), Size: -1}); !errors.Is(err, broken) {
		t.Error(err)
	}
	u := upload("a", "x")
	u.Replace, u.IfMatch = true, strings.Repeat("a", 64)
	_, err = w.Upload(t.Context(), p, "drafts", u)
	kindOf(t, "both conditions", err, core.Invalid, "replace")
	if got := w.Node.Files(x.ID); len(got) > 0 {
		t.Errorf("something was stored: %d", len(got))
	}
	// Who may not write there hears the same for every size, whether the workspace exists or not.
	for _, workspace := range []string{"small", "nowhere"} {
		_, err := w.Upload(t.Context(), w.As(t, "nobody"), workspace, admin.Upload{Path: "a", Content: io.LimitReader(zeros{}, 2<<20), Size: 2 << 20})
		kindOf(t, workspace, err, core.NotFound)
	}
}

func readerOf(err error) io.Reader { return failing{err} }

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

// Uploads are in memory, so only a few run at once, and whoever goes away frees no place that they did not have.
func TestUploadsWaitForAPlace(t *testing.T) {
	w, p, _ := filesWorld(t)
	release := make(chan struct{})
	reading := make(chan struct{}, 10)
	done := make(chan error, 10)
	for i := range 4 {
		go func() {
			r := blocked{reading, release}
			_, err := w.Upload(t.Context(), p, "drafts", admin.Upload{Path: fmt.Sprintf("f%d", i), Content: r, Size: -1})
			done <- err
		}()
	}
	for range 4 {
		<-reading
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	fifth := &counted{r: zeros{}}
	if _, err := w.Upload(ctx, p, "drafts", admin.Upload{Path: "fifth", Content: fifth, Size: -1}); err == nil || fifth.n > 0 {
		t.Errorf("a fifth one: %d bytes, %v", fifth.n, err)
	}
	close(release)
	for range 4 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if _, err := w.Upload(t.Context(), p, "drafts", upload("sixth", "x")); err != nil {
		t.Errorf("a sixth one: %v", err)
	}
}

type blocked struct{ reading, release chan struct{} }

func (b blocked) Read([]byte) (int, error) {
	b.reading <- struct{}{}
	<-b.release
	return 0, io.EOF
}

func TestAMirrorInTheBrowser(t *testing.T) {
	w, p, _ := filesWorld(t)
	r := w.Repository(t, "web", docs)
	first := w.Node.Commit(r.ID, "Alice", "Begin", map[string]string{"app/main.go": "package main\n", "readme.md": "# Web\n"})
	w.Node.Ref(r.ID, "refs/tags/v1.0", first)
	w.Node.Commit(r.ID, "Alice", "More", map[string]string{"app/util.go": "package main // Util\n"})
	ctx := t.Context()
	refs, err := w.GitRefs(ctx, p, "web", admin.Listing{})
	if err != nil || refs.Default != "main" || len(refs.Items) != 2 || refs.Items[0].Tag == refs.Items[1].Tag {
		t.Errorf("%+v, %v", refs, err)
	}
	tree, err := w.Tree(ctx, p, "web", admin.TreeListing{})
	if got := ""; err == nil {
		for _, e := range tree.Items {
			got += fmt.Sprint(e.Path, e.Directory, " ")
		}
		if got != "apptrue readme.mdfalse " && got != "app true readme.md false " {
			t.Error(got)
		}
	} else {
		t.Error(err)
	}
	if tree, err = w.Tree(ctx, p, "web", admin.TreeListing{Ref: "v1.0", FileListing: admin.FileListing{Listing: admin.Listing{Search: "go"}}}); err != nil || len(tree.Items) != 1 || tree.Commit != first {
		t.Errorf("%+v, %v", tree, err)
	}
	if text, err := w.TreeText(ctx, p, "web", "", "app/util.go"); err != nil || text.Text != "package main // Util\n" || text.Cut {
		t.Errorf("%+v, %v", text, err)
	}
	for q, want := range map[admin.CodeSearch]int{{Text: "UTIL"}: 1, {Text: "UTIL", Case: true}: 0, {Text: "pack.*main", Regex: true}: 2, {Text: "main", Ref: "v1.0"}: 1, {Text: "main", Path: "readme.md"}: 0} {
		if m, err := w.SearchCode(ctx, p, "web", q); err != nil || len(m.Matches) != want {
			t.Errorf("%+v: %+v, %v", q, m, err)
		}
	}
	_, err = w.SearchCode(ctx, p, "web", admin.CodeSearch{Text: "(", Regex: true})
	kindOf(t, "a bad expression", err, core.Invalid)
	_, err = w.Tree(ctx, w.As(t, "bob"), "web", admin.TreeListing{})
	kindOf(t, "somebody else", err, core.NotFound)
}
