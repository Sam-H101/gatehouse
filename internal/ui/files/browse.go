package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/pathspec"
	"example.com/gatehouse/internal/ui"
)

// here is a place in a workspace.
type here struct {
	*admin.WorkspaceDetail
	path string // of a folder or a file; empty: the top
}

func (h here) name() string {
	if h.path == "" {
		return "Files"
	}
	return ui.Visible(path.Base(h.path))
}

// above are the pages from the list of workspaces down to the folder that has this path.
func (h here) above() []ui.Link {
	out := aboveFiles(h.WorkspaceDetail)
	if h.path != "" {
		out = append(out, ui.Link{Text: "Files", Path: ui.FilesPath(h.Slug, "")})
	}
	return append(out, steps(h.path, func(folder string) string { return ui.FilesPath(h.Slug, folder) })...)
}

// need is a right that a page or a form is for.
type need struct {
	may  func(*admin.WorkspaceRights) bool
	what string // completes "none of your roles allows you to"
}

var (
	browses  = need{func(m *admin.WorkspaceRights) bool { return m.Browse }, "read files"}
	writes   = need{func(m *admin.WorkspaceRights) bool { return m.Write }, "write files"}
	makes    = need{func(m *admin.WorkspaceRights) bool { return m.MakeFolder }, "make folders"}
	relocate = need{func(m *admin.WorkspaceRights) bool { return m.Move }, "move or rename anything"}
	deletes  = need{func(m *admin.WorkspaceRights) bool { return m.Delete }, "delete anything"}
	trashes  = need{func(m *admin.WorkspaceRights) bool { return m.Trash }, "see the trash"}
	restores = need{func(m *admin.WorkspaceRights) bool { return m.Restore }, "bring anything back from the trash"}
	purges   = need{func(m *admin.WorkspaceRights) bool { return m.Purge }, "delete anything for good"}
)

// The buttons that a page about one path has. A role can allow something for a part of a workspace only.
func (h here) canEdit() bool   { return h.May.Write && h.May.On.Write.Covers(h.path) }
func (h here) canAdd() bool    { return h.May.Write && h.May.On.Write.Reaches(h.path) }
func (h here) canMake() bool   { return h.May.MakeFolder && h.May.On.MakeFolder.Reaches(h.path) }
func (h here) canMove() bool   { return h.May.Move && h.May.On.Move.Covers(h.path) }
func (h here) canDelete() bool { return h.May.Delete && h.May.On.Delete.Covers(h.path) }

// refused says which right is missing when the policy has refused a path. The tool itself says only that something is not there or not allowed.
func (h here) refused(err error, n need, on pathspec.Rules, paths ...string) error {
	if !core.Is(err, core.NotFound) && !core.Is(err, core.Forbidden) {
		return err
	}
	for _, at := range paths {
		if on.Covers(at) {
			continue
		}
		text := "none of your roles allows you to " + n.what + " at " + ui.Visible(at)
		if n.what == writes.what && len(h.May.WritePaths) > 0 {
			text += ". You can write here: " + ui.Visible(strings.Join(h.May.WritePaths, ", "))
		}
		return core.Errorf(core.Forbidden, "%s", text).Because(err)
	}
	return err
}

// place reads the workspace and the path that the address names.
func (s *Screens) place(r *http.Request, p *core.Principal, n need) (here, error) {
	x, err := s.Workspaces.Workspace(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return here{}, err
	}
	if !n.may(&x.May) {
		err = core.Errorf(core.Forbidden, "none of your roles allows you to %s in the workspace %s", n.what, x.Name)
		if x.Problem != "" {
			err = core.Errorf(core.Unavailable, "%s", x.Problem)
		} else if x.ReadOnly && x.May.Browse {
			err = core.Errorf(core.Forbidden, "nobody can change the files of the workspace %s", x.Name)
		}
	}
	return here{x, strings.Trim(r.URL.Query().Get("path"), "/")}, err
}

func (s *Screens) folder(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, browses)
	if err != nil {
		return err
	}
	q := ui.Listing(r)
	v := ui.View{Title: h.name(), Crumbs: h.above()}
	if h.path == "" && len(h.May.Paths) > 0 {
		v.Body = beginningsPage(h, "Files", beginnings(h.May.Paths), func(folder string) string { return ui.FilesPath(h.Slug, folder) })
		return s.ui.Show(w, r, v)
	}
	page, err := s.Files.Files(r.Context(), p, h.Slug, admin.FileListing{Listing: q, Path: h.path})
	if core.Is(err, core.Invalid) && h.path != "" && q.Search == "" && q.After == "" {
		// A link to a file, from a place that does not know what it is. The page of the file says what is wrong if it is none.
		http.Redirect(w, r, filePath(h.Slug, h.path), http.StatusSeeOther) //nolint:gosec // G710: the slug is that of a workspace, and the path a parameter
		return nil
	}
	if err != nil {
		return err
	}
	v.Actions, v.Body = folderActions(h), folderPage(h, q, page, ui.Pages(r, page.Next))
	return s.ui.Show(w, r, v)
}

// text is a file with what a page can do with it.
type text struct {
	here
	*admin.FileText
	locked string // why it cannot be edited here
}

// lineEnds says how the lines of a text end. A form of a browser forgets that, so a text with both kinds cannot come back from it as it was.
func lineEnds(s string) (crlf, fits bool) {
	n := strings.Count(s, "\r\n")
	return n > 0, strings.Count(s, "\r") == n && (n == 0 || strings.Count(s, "\n") == n)
}

func newText(h here, f *admin.FileText) *text {
	t := &text{here: h, FileText: f}
	sum := sha256.Sum256([]byte(f.Text))
	_, fits := lineEnds(f.Text)
	switch {
	case f.Binary:
		t.locked = "it is not a text"
	case f.Cut:
		t.locked = "it is larger than " + size(maxText)
	case hex.EncodeToString(sum[:]) != f.SHA256:
		t.locked = "a part of it is not shown"
	case !fits:
		t.locked = "its lines do not all end in the same way"
	}
	return t
}

// masked says that the filter for results has taken something out that looks like a credential.
func (t *text) masked() bool {
	return t.locked != "" && !t.Binary && !t.Cut && strings.Contains(t.Text, "[masked: ")
}

func (s *Screens) readText(r *http.Request, p *core.Principal, h here) (*text, error) {
	f, err := s.Files.FileText(r.Context(), p, h.Slug, h.path)
	if err != nil {
		return nil, err
	}
	return newText(h, f), nil
}

func (s *Screens) file(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, browses)
	if err != nil {
		return err
	}
	t, err := s.readText(r, p, h)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: h.name(), Crumbs: h.above(), Actions: fileActions(t), Body: filePage(t)})
}

func (s *Screens) download(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, browses)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute) // each write has a deadline of its own
	defer cancel()
	return s.Files.Download(ctx, p, h.Slug, h.path, func(f admin.File) io.Writer {
		httpx.Attachment(w.Header(), f.Path)
		w.WriteHeader(http.StatusOK) // an empty file has headers, too
		return w
	})
}

// textForm is the form for the text of a file.
type textForm struct {
	here
	isNew    bool
	Name     string
	SHA256   string
	CRLF     bool
	Text     string
	conflict bool
}

func (s *Screens) newFile(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, writes)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, textView(&textForm{here: h, isNew: true}))
}

func textView(f *textForm) ui.View {
	v := ui.View{Crumbs: f.above(), Body: textPage(f)}
	link := ui.Link{Text: f.name(), Path: filePath(f.Slug, f.path)}
	if f.isNew {
		v.Title, link.Path = "New text file", ui.FilesPath(f.Slug, f.path)
	} else {
		v.Title = "Edit " + f.name()
	}
	v.Crumbs = append(v.Crumbs, link)
	return v
}

func (s *Screens) editFile(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, writes)
	if err != nil {
		return err
	}
	t, err := s.readText(r, p, h)
	if err != nil {
		return err
	}
	if t.locked != "" {
		return core.Errorf(core.Invalid, "this file cannot be edited here: %s", t.locked)
	}
	crlf, _ := lineEnds(t.Text)
	return s.ui.Show(w, r, textView(&textForm{here: h, SHA256: t.SHA256, CRLF: crlf, Text: strings.ReplaceAll(t.Text, "\r\n", "\n")}))
}

// read takes what was sent. The lines come with CR LF from every browser, and get back the ends that the file has.
func (f *textForm) read(in *sent) (content string, err error) {
	defer in.rest()
	f.Name, f.SHA256, f.CRLF = strings.Trim(strings.TrimSpace(in.fields["name"]), "/"), in.fields["sha256"], in.fields["lines"] == "crlf"
	const most = 2 * maxText
	b, err := io.ReadAll(io.LimitReader(in.file, most+1))
	if err != nil {
		return "", err
	}
	if len(b) > most {
		return "", core.Errorf(core.TooLarge, "this text is larger than %s; upload it as a file", size(most))
	}
	if !utf8.Valid(b) {
		return "", core.Errorf(core.Invalid, "the text is not valid UTF-8")
	}
	f.Text = strings.ReplaceAll(string(b), "\r\n", "\n")
	if f.CRLF {
		return strings.ReplaceAll(f.Text, "\n", "\r\n"), nil
	}
	return f.Text, nil
}

func (s *Screens) createFile(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	return s.write(w, r, p, true)
}

func (s *Screens) saveFile(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	return s.write(w, r, p, false)
}

func (s *Screens) write(w http.ResponseWriter, r *http.Request, p *core.Principal, isNew bool) error {
	in, err := contentOf(r)
	if err != nil {
		return err
	}
	h, err := s.place(r, p, writes)
	if err != nil {
		in.rest()
		return err
	}
	f := &textForm{here: h, isNew: isNew}
	content, err := f.read(in)
	to := h.path
	if err == nil && isNew {
		if to = inside(h.path, f.Name); f.Name == "" {
			err = fault("name", "enter a name for the file")
		}
	}
	if err == nil && !isNew && f.SHA256 == "" { // without it, the change of somebody else would be lost
		err = core.Errorf(core.Invalid, "the form could not be read; load the page again and send it once more")
	}
	var done *admin.File
	if err == nil {
		done, err = s.Files.Upload(r.Context(), p, h.Slug, admin.Upload{Path: to, Content: strings.NewReader(content), Size: int64(len(content)), IfMatch: f.SHA256})
		err = h.refused(err, writes, h.May.On.Write, to)
	}
	if err != nil {
		f.conflict = !isNew && core.Is(err, core.Conflict)
		return s.retry(w, r, atField(err, "path", "name"), textView(f))
	}
	if isNew {
		return s.ui.Done(w, r, filePath(h.Slug, done.Path), "The file was created.")
	}
	return s.ui.Done(w, r, filePath(h.Slug, done.Path), "The file was saved.")
}

// inside is the path of a name in a folder. It keeps a ".." in the name, so the service refuses it: nobody means another folder by a name.
func inside(folder, name string) string {
	if folder == "" {
		return name
	}
	return folder + "/" + name
}

// atField lets an error point to the field that the page has for it.
func atField(err error, field, there string) error {
	f, ok := errors.AsType[ui.Faults](explained(err))
	if !ok || f.For(field) == "" {
		return err
	}
	return ui.Faults{{Field: there, Text: f.For(field)}}
}

// uploading is the form for a file from the computer of the person.
type uploading struct {
	here
	replace bool
	most    int64
}

func (s *Screens) uploadView(h here, replace bool) ui.View {
	u := &uploading{here: h, replace: replace, most: admin.MaxUpload}
	if h.MaxFileSize > 0 { // only for whoever sees the settings
		u.most = min(u.most, h.MaxFileSize)
	}
	return ui.View{Title: "Upload a file", Crumbs: append(h.above(), ui.Link{Text: h.name(), Path: ui.FilesPath(h.Slug, h.path)}), Body: uploadPage(u)}
}

func (s *Screens) uploadForm(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, writes)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, s.uploadView(h, false))
}

func (s *Screens) upload(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	in, err := contentOf(r)
	if err != nil {
		return err
	}
	defer in.rest()
	h, err := s.place(r, p, writes)
	if err != nil {
		return err
	}
	replace := in.fields["replace"] != ""
	var done *admin.File
	if in.name == "" {
		err = fault(contentField, "choose a file")
	} else {
		done, err = s.Files.Upload(r.Context(), p, h.Slug, admin.Upload{Path: inside(h.path, in.name), Content: in.file, Size: -1, Replace: replace})
		err = h.refused(err, writes, h.May.On.Write, inside(h.path, in.name))
	}
	if err != nil {
		in.rest()
		return s.retry(w, r, atField(err, "path", contentField), s.uploadView(h, replace))
	}
	return s.ui.Done(w, r, ui.FilesPath(h.Slug, h.path), "The file "+path.Base(done.Path)+" was uploaded.")
}

func (s *Screens) newFolder(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, makes)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, newFolderView(h, ""))
}

func newFolderView(h here, name string) ui.View {
	return ui.View{Title: "New folder", Crumbs: append(h.above(), ui.Link{Text: h.name(), Path: ui.FilesPath(h.Slug, h.path)}), Body: newFolderPage(h, name)}
}

func (s *Screens) makeFolder(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, makes)
	if err != nil {
		return err
	}
	var in struct {
		Name string `form:"name,required"`
	}
	var done *admin.File
	if err = ui.Decode(r, &in); err == nil {
		at := inside(h.path, strings.Trim(in.Name, "/"))
		done, err = s.Files.MakeFolder(r.Context(), p, h.Slug, at)
		err = h.refused(err, makes, h.May.On.MakeFolder, at)
	}
	if err != nil {
		return s.retry(w, r, atField(err, "path", "name"), newFolderView(h, in.Name))
	}
	return s.ui.Done(w, r, ui.FilesPath(h.Slug, done.Path), "The folder was made.")
}

func (s *Screens) moveForm(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, relocate)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, moveView(h, h.path))
}

func moveView(h here, to string) ui.View {
	return ui.View{Title: "Rename or move " + h.name(), Crumbs: h.above(), Body: movePage(h, to)}
}

func (s *Screens) move(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, relocate)
	if err != nil {
		return err
	}
	var in struct {
		To string `form:"to,required"`
	}
	var done *admin.File
	if err = ui.Decode(r, &in); err == nil {
		to := strings.Trim(in.To, "/")
		done, err = s.Files.MoveFile(r.Context(), p, h.Slug, h.path, to)
		err = h.refused(err, relocate, h.May.On.Move, h.path, to)
	}
	if err != nil {
		return s.retry(w, r, err, moveView(h, in.To))
	}
	then := filePath(h.Slug, done.Path)
	if done.Directory {
		then = ui.FilesPath(h.Slug, done.Path)
	}
	return s.ui.Done(w, r, then, "It is at "+done.Path+" now.")
}

func fileDeletion(h here, sum string) ui.Confirmation {
	c := ui.Confirmation{
		Action: ui.WorkspacePath(h.Slug) + "/delete-file", Title: "Delete " + h.name() + "?", Button: "Delete file", Mild: true, Cancel: filePath(h.Slug, h.path),
		Fields: []ui.Hidden{{Name: "path", Value: h.path}, {Name: "sha256", Value: sum}},
	}
	effect := "It goes to the trash of the workspace"
	if sum == "" {
		c.Button, c.Cancel, effect = "Delete folder", ui.FilesPath(h.Slug, h.path), "The folder goes to the trash of the workspace, with everything in it"
	}
	if h.TrashDays > 0 {
		effect += ", and can be brought back for " + count(h.TrashDays, "day", "days")
	}
	c.Effects = []string{effect + "."}
	return c
}

func (s *Screens) askDeleteFile(r *http.Request, p *core.Principal) (*question, error) {
	var in struct {
		Path   string `form:"path,required"`
		SHA256 string `form:"sha256"`
	}
	if err := about(r, &in); err != nil {
		return nil, err
	}
	h, err := s.place(r, p, deletes)
	if err != nil {
		return nil, err
	}
	h.path = in.Path
	return &question{
		Confirmation: fileDeletion(h, in.SHA256), page: "Delete a file", crumbs: h.above(), then: ui.FilesPath(h.Slug, folderOf(h.path)),
		do: func(ctx context.Context) (string, error) {
			return path.Base(h.path) + " is in the trash now.", h.refused(s.Files.DeleteFile(ctx, p, h.Slug, h.path, in.SHA256), deletes, h.May.On.Delete, h.path)
		},
	}, nil
}

func (s *Screens) trash(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, trashes)
	if err != nil {
		return err
	}
	v := ui.View{Title: "Trash", Crumbs: aboveFiles(h.WorkspaceDetail)}
	if h.path != "" {
		v.Lead = "What was deleted below " + ui.Visible(h.path) + "."
	}
	if h.path == "" && len(h.May.Paths) > 0 {
		v.Body = beginningsPage(h, "Trash", beginnings(h.May.Paths), func(folder string) string { return below(ui.TrashPath(h.Slug), "", folder) })
		return s.ui.Show(w, r, v)
	}
	page, err := s.Files.Trash(r.Context(), p, h.Slug, admin.FileListing{Listing: ui.Listing(r), Path: h.path})
	if err != nil {
		return err
	}
	v.Body = trashPage(h, page, ui.Pages(r, page.Next))
	return s.ui.Show(w, r, v)
}

// entryFields name an entry of the trash. The path is what the policy decides about.
type entryFields struct {
	ID   string `form:"id,required"`
	Path string `form:"path"`
	To   string `form:"to"`
}

func (s *Screens) restoreForm(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in entryFields
	if err := ui.DecodeQuery(r, &in); err != nil {
		return err
	}
	h, err := s.place(r, p, restores)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, restoreView(h, in))
}

func restoreView(h here, in entryFields) ui.View {
	if in.To == "" {
		in.To = in.Path
	}
	return ui.View{Title: "Bring back from the trash", Crumbs: append(aboveFiles(h.WorkspaceDetail), ui.Link{Text: "Trash", Path: ui.TrashPath(h.Slug)}), Body: restorePage(h, in)}
}

func (s *Screens) restore(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	h, err := s.place(r, p, restores)
	if err != nil {
		return err
	}
	var in entryFields
	if err = ui.Decode(r, &in); err != nil {
		return err
	}
	to := strings.Trim(in.To, "/")
	if to == in.Path {
		to = ""
	}
	done, err := s.Files.RestoreFile(r.Context(), p, h.Slug, in.ID, in.Path, to)
	if err != nil {
		return s.retry(w, r, err, restoreView(h, in))
	}
	then := filePath(h.Slug, done.Path)
	if done.Directory {
		then = ui.FilesPath(h.Slug, done.Path)
	}
	return s.ui.Done(w, r, then, "It is back at "+done.Path+".")
}

func purging(slug string, e *admin.TrashEntry) ui.Confirmation {
	name := ui.Visible(path.Base(e.Path))
	if name == "." {
		name = "this"
	}
	return ui.Confirmation{
		Action: ui.TrashPath(slug) + "/purge", Title: "Delete " + name + " for good?", Button: "Delete for good", Cancel: ui.TrashPath(slug), About: name,
		Effects: []string{"Nothing brings it back."}, Fields: []ui.Hidden{{Name: "id", Value: e.ID}, {Name: "path", Value: e.Path}},
	}
}

func (s *Screens) askPurge(r *http.Request, p *core.Principal) (*question, error) {
	var in entryFields
	if err := about(r, &in); err != nil {
		return nil, err
	}
	h, err := s.place(r, p, purges)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: purging(h.Slug, &admin.TrashEntry{ID: in.ID, Path: in.Path}), page: "Delete for good", then: ui.TrashPath(h.Slug),
		crumbs: append(aboveFiles(h.WorkspaceDetail), ui.Link{Text: "Trash", Path: ui.TrashPath(h.Slug)}),
		do: func(ctx context.Context) (string, error) {
			return "It is gone.", s.Files.PurgeFile(ctx, p, h.Slug, in.ID, in.Path)
		},
	}, nil
}
