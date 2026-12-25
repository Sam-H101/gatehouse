package access

import (
	"context"
	"net/http"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

var projectsCrumb = ui.Link{Text: "Projects", Path: ui.ProjectsPath}

func (s *Screens) projects(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.People.Projects(r.Context(), p, q)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Projects", Lead: "A project keeps workspaces, repositories and connectors together. A role that is assigned in a project counts only there.",
		Actions: projectsActions(), Body: projectList(q, page, ui.Pages(r, page.Next)),
	})
}

type projectForm struct {
	Slug        string `form:"slug"` // when it is new
	Name        string `form:"name,required"`
	Description string `form:"description"`
	Revision    int    `form:"revision"` // of the project when the form was drawn
}

func newProjectView(in projectForm) ui.View {
	return ui.View{
		Title: "New project", Crumbs: []ui.Link{projectsCrumb}, In: ui.ProjectsPath, Body: projectEdit(ui.NewPath("project"), "Create project", ui.ProjectsPath, in, true),
	}
}

func (s *Screens) newProject(w http.ResponseWriter, r *http.Request, _ *core.Principal) error {
	return s.ui.Show(w, r, newProjectView(projectForm{}))
}

func (s *Screens) createProject(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in projectForm
	err := ui.Decode(r, &in)
	if err == nil {
		_, err = s.People.CreateProject(r.Context(), p, admin.Project{Slug: in.Slug, Name: in.Name, Description: in.Description})
	}
	if err != nil {
		return s.ui.Retry(w, r, err, newProjectView(in))
	}
	return s.ui.Done(w, r, ui.ProjectPath(in.Slug), "The project "+in.Name+" was created.")
}

func (s *Screens) project(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.People.Project(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	bindings, err := s.Policy.Bindings(r.Context(), p, admin.BindingFilter{Project: x.ID, Listing: admin.Listing{Limit: 50}})
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: ui.Visible(x.Name), Lead: ui.Visible(x.Description), Crumbs: []ui.Link{projectsCrumb}, Actions: projectActions(x), Body: projectBody(x, bindings)})
}

func projectCrumbs(x *admin.Project) []ui.Link {
	return []ui.Link{projectsCrumb, {Text: ui.Visible(x.Name), Path: ui.ProjectPath(x.Slug)}}
}

func editProjectView(x *admin.Project, in projectForm) ui.View {
	return ui.View{Title: "Edit project", Crumbs: projectCrumbs(x), Body: projectEdit(ui.ProjectPath(x.Slug)+"/edit", "Save", ui.ProjectPath(x.Slug), in, false)}
}

func (s *Screens) editProject(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.People.Project(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editProjectView(x, projectForm{Slug: x.Slug, Name: x.Name, Description: x.Description, Revision: x.Revision}))
}

func (s *Screens) updateProject(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.People.Project(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	var in projectForm
	if err = ui.Decode(r, &in); err == nil {
		err = sameStill(&in.Revision, x.Revision, "project")
	}
	if err == nil {
		_, err = s.People.UpdateProject(r.Context(), p, admin.Project{Slug: x.Slug, Name: in.Name, Description: in.Description, Revision: in.Revision})
	}
	if err != nil {
		return s.ui.Retry(w, r, err, editProjectView(x, in))
	}
	return s.ui.Done(w, r, ui.ProjectPath(x.Slug), "The project was changed.")
}

func deleteProject(x *admin.Project) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.ProjectPath(x.Slug) + "/delete", Title: "Delete the project " + ui.Visible(x.Name) + "?", Button: "Delete project", Type: x.Slug, Cancel: ui.ProjectPath(x.Slug),
		Effects: []string{
			"The roles of this project are deleted, and nobody has a role in it any more.",
			"It has to be empty: workspaces, repositories, connectors and collections have to be deleted before.", "This cannot be undone.",
		},
	}
}

func (s *Screens) askDeleteProject(r *http.Request, p *core.Principal) (*question, error) {
	x, err := s.People.Project(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: deleteProject(x), Page: "Delete a project", Crumbs: projectCrumbs(x), then: ui.ProjectsPath,
		do: func(ctx context.Context) (string, error) {
			return "The project " + ui.Visible(x.Name) + " was deleted.", s.People.DeleteProject(ctx, p, x.Slug)
		},
	}, nil
}
