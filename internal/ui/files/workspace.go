package files

import (
	"context"
	"net/http"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func (s *Screens) workspaces(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.Workspaces.Workspaces(r.Context(), p, admin.ResourceFilter{Listing: q})
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Workspaces", Lead: "Folders with files that agents work with.", Actions: newAction("New workspace", ui.NewPath("workspace")),
		Body: workspaceList(s.Stores, q, page, ui.Pages(r, page.Next)),
	})
}

func workspaceCrumbs(more ...ui.Link) []ui.Link {
	return append([]ui.Link{{Text: "Workspaces", Path: ui.WorkspacesPath}}, more...)
}

func aboveFiles(x *admin.WorkspaceDetail) []ui.Link {
	return workspaceCrumbs(ui.Link{Text: ui.Visible(x.Name), Path: ui.WorkspacePath(x.Slug)})
}

// workspaceTabs are the views of a workspace that the person can use.
func workspaceTabs(x *admin.WorkspaceDetail, current string) []ui.Tab {
	at := ui.WorkspacePath(x.Slug)
	tabs := []ui.Tab{{Text: "Overview", Path: at}}
	if x.May.Browse {
		tabs = append(tabs, ui.Tab{Text: "Files", Path: ui.FilesPath(x.Slug, "")})
	}
	if x.May.Trash {
		tabs = append(tabs, ui.Tab{Text: "Trash", Path: ui.TrashPath(x.Slug)})
	}
	for i := range tabs {
		tabs[i].Current = tabs[i].Text == current
	}
	return tabs
}

func (s *Screens) workspace(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.Workspaces.Workspace(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: ui.Visible(x.Name), Lead: first(x.Description, 400), Crumbs: workspaceCrumbs(), Actions: workspaceActions(x), Body: workspacePage(x),
	})
}

// almostFull multiplies before it divides: a tenth of a small limit is nothing.
func almostFull(x *admin.WorkspaceDetail) bool {
	return float64(x.Usage.Bytes) >= 0.9*float64(x.MaxBytes) || float64(x.Usage.Files) >= 0.9*float64(x.MaxFiles)
}

// rights says in words what the person can do with the files.
func rights(m *admin.WorkspaceRights) string {
	var can []string
	for _, x := range []struct {
		may  bool
		text string
	}{
		{m.Browse, "read files"},
		{m.Write, "write files"},
		{m.MakeFolder, "make folders"},
		{m.Move, "move files"},
		{m.Delete, "delete files"},
		{m.Restore, "bring files back from the trash"},
		{m.Purge, "delete them for good"},
	} {
		if x.may {
			can = append(can, x.text)
		}
	}
	switch len(can) {
	case 0:
		return ""
	case 1:
		return "You can " + can[0] + "."
	}
	return "You can " + strings.Join(can[:len(can)-1], ", ") + " and " + can[len(can)-1] + "."
}

// workspaceForm is the form for the settings of a workspace.
type workspaceForm struct {
	workspaceFields
	now    *admin.WorkspaceDetail // nil: a new one
	shares []string
	none   bool // there is no project to choose
}

type workspaceFields struct {
	Revision    int       `form:"revision"`
	Slug        string    `form:"slug"`
	Name        string    `form:"name,required"`
	Description string    `form:"description"`
	Project     ui.Picked `form:"project"`
	Mount       string    `form:"mount"`
	MaxBytes    string    `form:"max_bytes,required"`
	MaxFiles    int       `form:"max_files,required"`
	MaxFileSize string    `form:"max_file_size,required"`
	Deny        []string  `form:"deny"`
	ReadOnly    bool      `form:"read_only"`
	TrashDays   int       `form:"trash_days,required"`
}

func fieldsOf(e *admin.WorkspaceEdit) workspaceFields {
	return workspaceFields{
		Revision: e.Revision, Slug: e.Slug, Name: e.Name, Description: e.Description, Mount: e.Mount, MaxBytes: exactSize(e.MaxBytes), MaxFiles: e.MaxFiles,
		MaxFileSize: exactSize(e.MaxFileSize), Deny: e.Deny, ReadOnly: e.ReadOnly, TrashDays: e.TrashDays,
	}
}

func (f *workspaceForm) edit() (admin.WorkspaceEdit, error) {
	e := admin.WorkspaceEdit{
		Slug: f.Slug, Name: f.Name, Description: f.Description, Mount: f.Mount, MaxFiles: f.MaxFiles, Deny: f.Deny, ReadOnly: f.ReadOnly, TrashDays: f.TrashDays, Revision: f.Revision,
	}
	if e.Deny == nil {
		e.Deny = []string{} // nil would mean the usual ones
	}
	var err error
	if e.MaxBytes, err = readSize("max_bytes", f.MaxBytes); err != nil {
		return e, err
	}
	if e.MaxFileSize, err = readSize("max_file_size", f.MaxFileSize); err != nil {
		return e, err
	}
	// A zero would mean the default.
	if e.MaxBytes == 0 || e.MaxFileSize == 0 || e.MaxFiles == 0 || e.TrashDays == 0 {
		return e, ui.Faults{{Text: "The limits have to be larger than zero."}}
	}
	return e, nil
}

func (s *Screens) newWorkspace(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	e := admin.NewWorkspace()
	f := workspaceForm{workspaceFields: fieldsOf(&e), shares: s.shares(r.Context(), p)}
	var err error
	if f.Project, f.none, err = ui.Only(r.Context(), p, s.workspaceProjects); err != nil {
		return err
	}
	return s.ui.Show(w, r, newWorkspaceView(f))
}

// shares are what the form offers. Without an answer it offers none, and the page of the new workspace says what is wrong with the datanode.
func (s *Screens) shares(ctx context.Context, p *core.Principal) []string {
	list, err := s.Workspaces.Mounts(ctx, p)
	if err != nil {
		return nil
	}
	return list
}

func newWorkspaceView(f workspaceForm) ui.View {
	return ui.View{
		Title: "New workspace", Lead: "Files that agents can read and write, as far as their roles allow it.", Crumbs: workspaceCrumbs(), In: ui.WorkspacesPath,
		Body: workspaceSettings(f, ui.NewPath("workspace"), "Create workspace", ui.WorkspacesPath),
	}
}

func (s *Screens) createWorkspace(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f workspaceForm
	var x *admin.Workspace
	err := ui.Decode(r, &f.workspaceFields)
	if err == nil {
		var e admin.WorkspaceEdit
		if e, err = f.edit(); err == nil {
			e.Project, err = project(r.Context(), p, &f.Project, s.workspaceProjects)
		}
		if err == nil {
			x, err = s.Workspaces.CreateWorkspace(r.Context(), p, e)
		}
	}
	if err != nil {
		f.shares = s.shares(r.Context(), p)
		if f.Project.ID == "" {
			_, f.none, _ = ui.Only(r.Context(), p, s.workspaceProjects)
		}
		return s.retry(w, r, err, newWorkspaceView(f))
	}
	return s.ui.Done(w, r, ui.WorkspacePath(x.Slug), "The workspace "+x.Name+" was created. No agent can use it before a role allows it.")
}

// managed reads a workspace for a form. Whoever cannot see its settings would send back empty ones.
func (s *Screens) managed(r *http.Request, p *core.Principal) (*admin.WorkspaceDetail, error) {
	x, err := s.Workspaces.Workspace(r.Context(), p, r.PathValue("slug"))
	if err == nil && !x.May.Manage {
		err = forbidden()
	}
	return x, err
}

func (s *Screens) editWorkspace(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.managed(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editWorkspaceView(workspaceForm{workspaceFields: fieldsOf(&admin.WorkspaceEdit{
		Slug: x.Slug, Name: x.Name, Description: x.Description, Mount: x.Mount, MaxBytes: x.MaxBytes, MaxFiles: x.MaxFiles, MaxFileSize: x.MaxFileSize, Deny: x.Deny,
		ReadOnly: x.ReadOnly, TrashDays: x.TrashDays, Revision: x.Revision,
	}), now: x}))
}

func editWorkspaceView(f workspaceForm) ui.View {
	return ui.View{
		Title: "Edit " + ui.Visible(f.now.Name), Crumbs: aboveFiles(f.now),
		Body: workspaceSettings(f, ui.WorkspacePath(f.now.Slug)+"/edit", "Save", ui.WorkspacePath(f.now.Slug)),
	}
}

func (s *Screens) updateWorkspace(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.managed(r, p)
	if err != nil {
		return err
	}
	f := workspaceForm{now: x}
	var changed *admin.Workspace
	if err = ui.Decode(r, &f.workspaceFields); err == nil {
		var e admin.WorkspaceEdit
		if e, err = f.edit(); err == nil {
			e.Slug, e.Project, e.Mount = x.Slug, x.Project.ID, x.Mount
			changed, err = s.Workspaces.UpdateWorkspace(r.Context(), p, x.Slug, e)
		}
	}
	if err != nil {
		return s.retry(w, r, err, editWorkspaceView(f))
	}
	return s.ui.Done(w, r, ui.WorkspacePath(x.Slug), "The workspace "+changed.Name+" was changed.")
}

func workspaceDeletion(x *admin.WorkspaceDetail) ui.Confirmation {
	c := ui.Confirmation{
		Action: ui.WorkspacePath(x.Slug) + "/delete", Title: "Delete " + ui.Visible(x.Name) + "?", Button: "Delete workspace", Type: x.Slug, Cancel: ui.WorkspacePath(x.Slug),
	}
	switch {
	case x.Mount != "":
		c.Effects = append(c.Effects, "The files stay on the share "+x.Mount+". Its trash there stays, too.")
	case x.Usage != nil && x.Usage.Files > 0:
		c.Effects = append(c.Effects, "Its "+count(x.Usage.Files, "file is", "files are")+" deleted for good, together with the trash. Nothing brings them back.")
	default:
		c.Effects = append(c.Effects, "Its files are deleted for good, together with the trash. Nothing brings them back.")
	}
	c.Effects = append(c.Effects, "Agents can use it no longer, from now on.", "Roles that name it stay as they are. They count again for a new workspace with the same short name.")
	return c
}

func (s *Screens) askDeleteWorkspace(r *http.Request, p *core.Principal) (*question, error) {
	x, err := s.managed(r, p)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: workspaceDeletion(x), page: "Delete a workspace", crumbs: aboveFiles(x), then: ui.WorkspacesPath,
		do: func(ctx context.Context) (string, error) {
			return "The workspace " + x.Name + " was deleted.", s.Workspaces.DeleteWorkspace(ctx, p, x.Slug)
		},
	}, nil
}
