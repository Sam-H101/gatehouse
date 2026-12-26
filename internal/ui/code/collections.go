package code

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

// collectionsList is the first page: the collections, or what a search in all of them has found.
type collectionsList struct {
	q     admin.Listing
	kind  codestore.Kind
	list  admin.Page[admin.Collection]
	hits  admin.Page[admin.CodeHit]
	items admin.Page[admin.Item]
	pages ui.Paging
	wrong string // what the search says about its text
}

func (x *collectionsList) searches() bool { return x.q.Search != "" }

func kindOf(text string) codestore.Kind {
	if k := codestore.Kind(text); slices.Contains(codestore.Kinds, k) {
		return k
	}
	return ""
}

func (s *Screens) collections(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in struct {
		Kind string `form:"kind"`
	}
	if err := ui.DecodeQuery(r, &in); err != nil {
		return err
	}
	x := collectionsList{q: ui.Listing(r), kind: kindOf(in.Kind)}
	view := func() ui.View {
		v := ui.View{Title: "Code", Lead: "Tools, modules, prompts and documents that people here have written.", Body: collectionsPage(&x)}
		v.Actions = collectionsActions()
		return v
	}
	var err error
	next := ""
	switch {
	case x.searches():
		q := admin.CodeQuery{Text: x.q.Search, After: x.q.After, Limit: x.q.Limit}
		if x.kind != "" {
			q.Kinds = []codestore.Kind{x.kind}
		}
		x.hits, err = s.Code.SearchCode(r.Context(), p, q)
		next = x.hits.Next
	case x.kind != "":
		x.items, err = s.Code.Items(r.Context(), p, admin.ItemFilter{Listing: x.q, Kind: x.kind})
		next = x.items.Next
	default:
		x.list, err = s.Code.Collections(r.Context(), p, admin.ResourceFilter{Listing: x.q})
		next = x.list.Next
	}
	if e := core.Public(err); err != nil && e.Kind == core.Invalid {
		x.wrong = sentence(e.Message)
		return s.ui.Retry(w, r, core.Errorf(core.Invalid, "%s", x.wrong), view())
	}
	if err != nil {
		return err
	}
	x.pages = ui.Pages(r, next)
	return s.ui.Show(w, r, view())
}

// ---- One collection ----

type collectionView struct {
	*admin.Collection
	q      admin.Listing
	kind   codestore.Kind
	status codestore.Status
	items  admin.Page[admin.Item]
	pages  ui.Paging
}

func (x *collectionView) filtered() bool { return x.q.Search != "" || x.kind != "" || x.status != "" }

func (s *Screens) collection(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var in struct {
		Kind   string `form:"kind"`
		Status string `form:"status"`
	}
	if err := ui.DecodeQuery(r, &in); err != nil {
		return err
	}
	c, err := s.Code.Collection(r.Context(), p, r.PathValue("collection"))
	if err != nil {
		return err
	}
	x := collectionView{Collection: c, q: ui.Listing(r), kind: kindOf(in.Kind)}
	if status := codestore.Status(in.Status); slices.Contains(codestore.Statuses, status) {
		x.status = status
	}
	if x.items, err = s.Code.Items(r.Context(), p, admin.ItemFilter{Listing: x.q, Collection: c.Slug, Kind: x.kind, Status: x.status}); err != nil {
		return err
	}
	x.pages = ui.Pages(r, x.items.Next)
	return s.ui.Show(w, r, ui.View{
		Title: ui.Visible(c.Name), Lead: first(c.Description, 300), Crumbs: crumbs(), Actions: collectionActions(c), Body: collectionPage(&x),
	})
}

// collectionInput is a new collection, or the settings of one.
type collectionInput struct {
	Slug          string    `form:"slug"`
	Name          string    `form:"name,required"`
	Description   string    `form:"description"`
	Project       ui.Picked `form:"project"`
	RequireReview bool      `form:"require_review"`
	Revision      int       `form:"revision"`
}

type collectionForm struct {
	collectionInput
	existing  *admin.Collection
	noProject bool
}

func (f *collectionForm) view() ui.View {
	if f.existing != nil {
		return ui.View{Title: "Edit collection", Crumbs: inCollection(f.existing.Slug), Body: collectionFields(f)}
	}
	return ui.View{Title: "New collection", Crumbs: crumbs(), Body: collectionFields(f)}
}

func (s *Screens) newCollection(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	f := collectionForm{collectionInput: collectionInput{RequireReview: true}}
	var err error
	if f.Project, f.noProject, err = ui.Only(r.Context(), p, ui.Projects(s.Projects.CollectionProjects)); err != nil {
		return err
	}
	return s.ui.Show(w, r, f.view())
}

func (s *Screens) createCollection(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f collectionForm
	err := ui.Decode(r, &f.collectionInput)
	if err == nil {
		err = f.Project.Resolve(r.Context(), p, "project", ui.Projects(s.Projects.CollectionProjects))
	}
	var c *admin.Collection
	if err == nil {
		e := admin.CollectionEdit{Slug: f.Slug, Name: f.Name, Description: f.Description, RequireReview: f.RequireReview}
		if f.Project.ID == "" {
			err = ui.Faults{{Field: "project", Text: "Choose the project that it belongs to."}}
		} else if e.Project, err = parseID(f.Project.ID, "project"); err == nil {
			c, err = s.Code.CreateCollection(r.Context(), p, e)
		}
	}
	if err != nil {
		return s.ui.Retry(w, r, named(err, same), f.view())
	}
	return s.ui.Done(w, r, ui.CollectionPath(c.Slug), "The collection "+c.Name+" was created. It is empty.")
}

func (s *Screens) editCollection(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.managed(r, p)
	if err != nil {
		return err
	}
	f := collectionForm{collectionInput: collectionInput{
		Slug: c.Slug, Name: c.Name, Description: c.Description, RequireReview: c.RequireReview, Revision: c.Revision,
	}, existing: c}
	return s.ui.Show(w, r, f.view())
}

// managed is the collection for a page that only those who manage it can use.
func (s *Screens) managed(r *http.Request, p *core.Principal) (*admin.Collection, error) {
	c, err := s.Code.Collection(r.Context(), p, r.PathValue("collection"))
	if err == nil && !c.May.Manage {
		return nil, core.Errorf(core.Forbidden, "you do not have the right to change this collection")
	}
	return c, err
}

func (s *Screens) updateCollection(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.Code.Collection(r.Context(), p, r.PathValue("collection"))
	if err != nil {
		return err
	}
	f := collectionForm{}
	if err = ui.Decode(r, &f.collectionInput); err == nil {
		_, err = s.Code.UpdateCollection(r.Context(), p, c.Slug, admin.CollectionEdit{
			Slug: c.Slug, Name: f.Name, Description: f.Description, Project: c.Project.ID, RequireReview: f.RequireReview, Revision: f.Revision,
		})
	}
	f.existing = c
	if err != nil {
		return s.ui.Retry(w, r, named(err, same), f.view())
	}
	return s.ui.Done(w, r, ui.CollectionPath(c.Slug), "The collection "+f.Name+" was changed.")
}

func (s *Screens) askDeleteCollection(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	c, err := s.managed(r, p)
	if err != nil {
		return err
	}
	q := question{
		Confirmation: ui.Confirmation{
			Action: ui.CollectionPath(c.Slug) + "/delete", Title: "Delete the collection " + ui.Visible(c.Name) + "?", Button: "Delete collection",
			Effects: []string{"The values that its tools have stored are deleted with it.", "Its short name is free again, and somebody else can use it for other tools."},
			Type:    c.Slug, Cancel: ui.CollectionPath(c.Slug),
		},
		page: "Delete collection", crumbs: inCollection(c.Slug), then: ui.CollectionsPath,
		do: func(ctx context.Context) (string, error) {
			return "The collection " + c.Name + " was deleted.", s.Code.DeleteCollection(ctx, p, c.Slug)
		},
	}
	return s.ask(w, r, &q)
}

// question is a change that is asked about on a page of its own.
type question struct {
	ui.Confirmation
	page   string
	crumbs []ui.Link
	do     func(ctx context.Context) (message string, err error)
	then   string // where it leads
}

func (s *Screens) ask(w http.ResponseWriter, r *http.Request, q *question) error {
	v := ui.View{Title: q.page, Crumbs: q.crumbs, Body: ui.ConfirmPage(q.Confirmation)}
	if r.Method != http.MethodPost || ui.Again(r) {
		return s.ui.Show(w, r, v)
	}
	var in struct {
		Typed string `form:"typed"`
	}
	err := ui.Decode(r, &in)
	if err == nil && q.Type != "" {
		err = ui.Typed(in.Typed, q.Type)
	}
	message := ""
	if err == nil {
		message, err = q.do(r.Context())
	}
	if err != nil {
		return s.ui.Retry(w, r, err, v)
	}
	return s.ui.Done(w, r, q.then, message)
}

// lineOf links to a line of a version, on the page of a long text that has it.
func lineOf(r admin.VersionRef, line int) string {
	part := ""
	if n := ui.PartOf(line); n > 1 {
		part = strconv.Itoa(n)
	}
	return ui.With(versionPath(r), map[string][]string{"part": {part}}) + "#L" + strconv.Itoa(line)
}

// titleOf is how a list calls an item.
func titleOf(title, slug string) string { return first(cmp.Or(title, slug), 120) }
