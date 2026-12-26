// Package files holds the screens of workspaces and repositories: the settings of both, the files of a workspace with its trash, and the content of
// a mirror at a branch.
//
// Everything about a file goes through admin.Files and admin.RepositoryContent, which call the same tools as an agent. So a page shows what the roles of
// the person allow, and nothing else. Names and texts of files come from anybody: they are shown with every character that hides, and a file leaves
// here as a download and never as a page.
package files

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	"example.com/gatehouse/internal/ui"
)

// Options are the parts that the screens work with. Those up to Projects are required.
type Options struct {
	UI           *ui.UI
	Workspaces   admin.Workspaces
	Files        admin.Files
	Repositories admin.Repositories
	Content      admin.RepositoryContent
	Projects     admin.ResourceProjects
	// Stores says that there is a datanode, which has the files. Without it the lists say why nothing can be read.
	Stores bool
	// Fresh goes around the pages with forms that need a recent sign-in, so that it is asked for before somebody fills them in:
	// authn.Sessions.RequireFresh. Without it people learn it afterwards, and nothing but a credential has to be entered again.
	Fresh func(http.Handler) http.Handler
}

// Screens is the package's part of the web interface.
type Screens struct {
	Options
	ui *ui.UI
}

// New checks the options.
func New(o Options) (*Screens, error) {
	if o.UI == nil || o.Workspaces == nil || o.Files == nil || o.Repositories == nil || o.Content == nil || o.Projects == nil {
		return nil, errors.New("ui/files: a part is missing in the options")
	}
	if o.Fresh == nil {
		o.Fresh = func(h http.Handler) http.Handler { return h }
	}
	return &Screens{Options: o, ui: o.UI}, nil
}

// Menu is what these screens bring to the navigation. Whoever may use a tool for files sees them, because the lists have what they can open.
var Menu = []ui.Entry{
	{Area: ui.AreaWork, Text: "Workspaces", Path: ui.WorkspacesPath, Icon: "folder", Needs: []core.Action{core.AdminTools, core.AdminRead, core.WorkspaceRead}, Tools: "files_"},
	{Area: ui.AreaWork, Text: "Repositories", Path: ui.RepositoriesPath, Icon: "repository", Needs: []core.Action{core.AdminTools, core.AdminRead, core.RepoRead}, Tools: "repo_"},
}

const (
	pickWorkspaceProjects  = "workspace-projects"
	pickRepositoryProjects = "repository-projects"

	oneWorkspace  = ui.WorkspacesPath + "/{slug}"
	oneRepository = ui.RepositoriesPath + "/{slug}"
)

// below is a page of a workspace or a repository about one path.
func below(thing, page, file string) string {
	return ui.With(thing+page, url.Values{"path": {file}})
}

func filePath(workspace, file string) string {
	return below(ui.WorkspacePath(workspace), "/file", file)
}

func newFilePath(workspace, folder string) string {
	return below(ui.WorkspacePath(workspace), "/new-file", folder)
}

func editFilePath(workspace, file string) string {
	return below(ui.WorkspacePath(workspace), "/edit-file", file)
}

func newFolderPath(workspace, folder string) string {
	return below(ui.WorkspacePath(workspace), "/new-folder", folder)
}

func uploadPath(workspace, folder string) string {
	return below(ui.WorkspacePath(workspace), "/upload", folder)
}

func movePath(workspace, file string) string {
	return below(ui.WorkspacePath(workspace), "/move", file)
}

func downloadPath(workspace, file string) string {
	return below(ui.WorkspacePath(workspace), "/download", file)
}

// Routes registers every address. All of them need a session.
func (s *Screens) Routes(handle func(pattern string, h http.Handler)) {
	page := func(path string, h ui.Handler) { handle("GET "+path, s.ui.Handle(s.decided(h))) }
	settings := func(path string, show, send ui.Handler) {
		handle("GET "+path, s.ui.For(s.Fresh(s.ui.Handle(show)), nil, core.AdminTools))
		handle("POST "+path, s.ui.Handle(send))
	}
	// What belongs to files needs no recent sign-in, and the rights for it are those for tools: the handlers ask what the person may do.
	form := func(path string, show, send ui.Handler) {
		page(path, show)
		handle("POST "+path, s.ui.Handle(send))
	}
	ask := func(path string, find asker) {
		page(path, s.ask(find))
		handle("POST "+path, s.ui.Handle(s.ask(find)))
	}
	bring := func(path string, most int64, show, send ui.Handler) {
		page(path, show)
		handle("POST "+path, withContent(most, s.ui.Handle(send)))
	}

	page(ui.WorkspacesPath, s.workspaces)
	settings(ui.NewPath("workspace"), s.newWorkspace, s.createWorkspace)
	page(oneWorkspace, s.workspace)
	settings(oneWorkspace+"/edit", s.editWorkspace, s.updateWorkspace)
	ask(oneWorkspace+"/delete", s.askDeleteWorkspace)
	handle("GET "+ui.PickPath(pickWorkspaceProjects), s.ui.Choices(s.workspaceProjects))

	page(oneWorkspace+"/files", s.folder)
	page(oneWorkspace+"/file", s.file)
	page(oneWorkspace+"/download", s.download)
	bring(oneWorkspace+"/new-file", maxTextForm, s.newFile, s.createFile)
	bring(oneWorkspace+"/edit-file", maxTextForm, s.editFile, s.saveFile)
	bring(oneWorkspace+"/upload", maxUploadForm, s.uploadForm, s.upload)
	form(oneWorkspace+"/new-folder", s.newFolder, s.makeFolder)
	form(oneWorkspace+"/move", s.moveForm, s.move)
	ask(oneWorkspace+"/delete-file", s.askDeleteFile)
	page(oneWorkspace+"/trash", s.trash)
	form(oneWorkspace+"/trash/restore", s.restoreForm, s.restore)
	ask(oneWorkspace+"/trash/purge", s.askPurge)

	page(ui.RepositoriesPath, s.repositories)
	settings(ui.NewPath("repository"), s.newRepository, s.createRepository)
	page(oneRepository, s.repository)
	settings(oneRepository+"/edit", s.editRepository, s.updateRepository)
	ask(oneRepository+"/delete", s.askDeleteRepository)
	ask(oneRepository+"/sync", s.askSync)
	page(oneRepository+"/tree", s.tree)
	page(oneRepository+"/file", s.treeFile)
	page(oneRepository+"/search", s.search)
	page(oneRepository+"/branches", s.branches)
	handle("GET "+ui.PickPath(pickRepositoryProjects), s.ui.Choices(s.repositoryProjects))
}

// question is a change that is asked about before it is made. The button for it opens a dialog on the page of the thing, and the same address shows
// the question as a page of its own: after an error, after a sign-in, and to whoever has no script.
type question struct {
	ui.Confirmation
	page   string // title of that page
	crumbs []ui.Link
	do     func(ctx context.Context) (message string, err error)
	then   string // where it leads
}

type asker func(r *http.Request, p *core.Principal) (*question, error)

func (s *Screens) ask(find asker) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		q, err := find(r, p)
		if err != nil {
			return err
		}
		v := ui.View{Title: q.page, Crumbs: q.crumbs, Body: ui.ConfirmPage(q.Confirmation)}
		if r.Method != http.MethodPost || ui.Again(r) {
			return s.ui.Show(w, r, v)
		}
		if q.Type != "" {
			if err = ui.Typed(r.PostFormValue(ui.TypedField), q.Type); err != nil {
				return s.ui.Retry(w, r, err, v)
			}
		}
		message, err := q.do(r.Context())
		if err != nil {
			return s.retry(w, r, err, v)
		}
		return s.ui.Done(w, r, q.then, message)
	}
}

// about reads the fields that say what a question is about: from the form, or from the address when the question is a page of its own.
func about(r *http.Request, into any) error {
	if r.Method == http.MethodPost {
		return ui.Decode(r, into)
	}
	return ui.DecodeQuery(r, into)
}

// retry shows a form again. When a role demands that a person decides about the call first, the page says so and leads there: the same form, sent
// again after that, is the call that they have allowed.
func (s *Screens) retry(w http.ResponseWriter, r *http.Request, err error, v ui.View) error {
	d := decision(err)
	if d == nil {
		return s.ui.Retry(w, r, explained(err), v)
	}
	v.Status, v.Body = http.StatusForbidden, decideFirst(d, "send this form again without a change", v.Body)
	return s.ui.Show(w, r, v)
}

func decision(err error) *core.Pending {
	if e, ok := errors.AsType[*core.Error](err); ok && e.Kind == core.NeedsDecision {
		return e.Decision
	}
	return nil
}

// decided does the same for a page that only shows something: a role can demand a decision for reading as well.
func (s *Screens) decided(h ui.Handler) ui.Handler {
	return func(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
		err := h(w, r, p)
		d := decision(err)
		if d == nil {
			return err
		}
		return s.ui.Show(w, r, ui.View{Title: "A decision is needed", Status: http.StatusForbidden, Body: decideFirst(d, "load this page again", templ.NopComponent)})
	}
}

// things are how the sentences about the fields begin. The service says what is wrong with a field and leaves its name out, because a script knows
// it by another one: "has to begin with https://".
var things = map[string]string{ //nolint:gosec // G101: names of fields
	"slug": "The short name", "name": "The name", "description": "The description", "project": "The project", "mount": "The share",
	"max_bytes": "The space for all files", "max_files": "The number of files", "max_file_size": "The size of one file", "deny": "The list of patterns", "trash_days": "The number of days",
	"path": "The path", "from": "The path", "to": "The new path",
	"url": "The address", "auth": "The way to sign in", "username": "The user name", "credential": "The credential", "host_key": "The key of the host", "ca": "The certificates",
	"networks": "The list of networks", "sync_minutes": "The number of minutes", "text": "The text", "ref": "The branch", "search": "The search",
}

var verbs = []string{"is", "has", "needs", "can", "must", "names", "leads", "contains"}

// explained puts the name of the field before what the service says about it.
func explained(err error) error {
	if _, ok := errors.AsType[ui.Faults](err); ok { // of the form, with all that is wrong
		return err
	}
	e, ok := errors.AsType[*core.Error](err)
	if !ok || e.Field == "" || things[e.Field] == "" {
		return err
	}
	text := e.Message
	if verb, _, _ := strings.Cut(text, " "); slices.Contains(verbs, verb) {
		text = things[e.Field] + " " + text
	}
	return fault(e.Field, text)
}

func fault(field, text string) error { return ui.Faults{{Field: field, Text: sentence(text)}} }

func sentence(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	s = string(unicode.ToUpper(r)) + s[n:]
	if last, _ := utf8.DecodeLastRuneInString(s); last != '.' {
		s += "."
	}
	return s
}

// count writes a number with its word: "1 file", "12 files".
func count[T ~int | ~int64](n T, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return ui.Number(n) + " " + many
}

// first is the beginning of a text from outside, for a list.
func first(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = string(r[:n-1]) + "…"
	}
	return ui.Visible(s)
}

// lines shows the text of a file. Its lines and tabs stay, and every other character that nobody sees is written out: it could make the page say
// something else than the file.
func lines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	for {
		i := strings.IndexAny(s, "\n\t")
		if i < 0 {
			b.WriteString(ui.Visible(s))
			return b.String()
		}
		b.WriteString(ui.Visible(s[:i]))
		b.WriteByte(s[i])
		s = s[i+1:]
	}
}

func forbidden() error {
	return core.Errorf(core.Forbidden, "you do not have the right to do this")
}

func (s *Screens) workspaceProjects(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	return ui.Projects(s.Projects.WorkspaceProjects)(ctx, p, text)
}

func (s *Screens) repositoryProjects(ctx context.Context, p *core.Principal, text string) ([]ui.Choice, error) {
	return ui.Projects(s.Projects.RepositoryProjects)(ctx, p, text)
}

// project is what somebody has chosen in a form.
func project(ctx context.Context, p *core.Principal, x *ui.Picked, find ui.Search) (uuid.UUID, error) {
	if err := x.Resolve(ctx, p, "project", find); err != nil {
		return uuid.UUID{}, err
	}
	id, err := uuid.Parse(x.ID)
	if err != nil {
		return id, fault("project", "choose the project")
	}
	return id, nil
}

// steps are the folders above a path, the highest first, and the last part of it.
func steps(file string, to func(folder string) string) []ui.Link {
	var out []ui.Link
	for folder := path.Dir(file); file != "" && folder != "."; folder = path.Dir(folder) {
		out = append(out, ui.Link{Text: ui.Visible(path.Base(folder)), Path: to(folder)})
	}
	slices.Reverse(out)
	return out
}

func folderOf(file string) string {
	if dir := path.Dir(file); dir != "." {
		return dir
	}
	return ""
}

// beginnings are the folders in which somebody can begin whose roles name paths: what a pattern has before its first wildcard, if one of the patterns
// covers the folder itself. "notes/*.md" opens files in a folder that cannot be listed.
func beginnings(patterns []string) []string {
	var out []string
	var all []*pathspec.Pattern
	for _, p := range patterns {
		if c, err := pathspec.Compile(p); err == nil {
			all = append(all, c)
		}
	}
	for _, p := range patterns {
		var fixed []string
		for part := range strings.SplitSeq(p, "/") {
			if strings.Contains(part, "*") {
				break
			}
			fixed = append(fixed, part)
		}
		folder := strings.Join(fixed, "/")
		if len(folder) == len(p) || slices.Contains(out, folder) { // without a wildcard it is a file, or a folder of which nothing else can be seen
			continue
		}
		if slices.ContainsFunc(all, func(c *pathspec.Pattern) bool { return c.Match(folder) }) {
			out = append(out, folder)
		}
	}
	slices.Sort(out)
	return out
}
