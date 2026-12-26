package files

import (
	"net/http"
	"net/url"
	"path"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func atRef(repository, page, ref, file string) string {
	return ui.With(ui.RepositoryPath(repository)+page, url.Values{"ref": {ref}, "path": {file}})
}

func treePath(repository, ref, folder string) string { return atRef(repository, "/tree", ref, folder) }

func treeFilePath(repository, ref, file string) string { return atRef(repository, "/file", ref, file) }

func searchPath(repository, ref string) string { return atRef(repository, "/search", ref, "") }

func branchesPath(repository string) string { return ui.RepositoryPath(repository) + "/branches" }

// spot is a place in a repository at a branch, a tag or a commit.
type spot struct {
	*admin.Repository
	ref  string // as the address has it; empty: the default branch
	path string
}

func (at spot) name() string {
	if at.path == "" {
		return "Files"
	}
	return ui.Visible(path.Base(at.path))
}

// refName is the ref for people.
func (at spot) refName() string {
	if at.ref == "" {
		return at.Sync.DefaultRef
	}
	return at.ref
}

func (at spot) above() []ui.Link {
	out := aboveTree(at.Repository)
	if at.path != "" {
		out = append(out, ui.Link{Text: "Files", Path: treePath(at.Slug, at.ref, "")})
	}
	return append(out, steps(at.path, func(folder string) string { return treePath(at.Slug, at.ref, folder) })...)
}

func (s *Screens) spot(r *http.Request, p *core.Principal) (spot, error) {
	x, err := s.Repositories.Repository(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return spot{}, err
	}
	if !x.May.Browse {
		if !s.Stores {
			err = core.Errorf(core.Unavailable, "this installation has no place for repositories: internal.datanode_addr is not set")
		} else {
			err = core.Errorf(core.Forbidden, "none of your roles opens the repository %s", x.Name)
		}
	}
	q := r.URL.Query()
	return spot{x, strings.TrimSpace(q.Get("ref")), strings.Trim(q.Get("path"), "/")}, err
}

func (s *Screens) tree(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	at, err := s.spot(r, p)
	if err != nil {
		return err
	}
	v := ui.View{Title: at.name(), Crumbs: at.above()}
	if at.Sync.SucceededAt.IsZero() {
		v.Body = emptyMirror(at)
		return s.ui.Show(w, r, v)
	}
	if at.path == "" && len(at.May.Paths) > 0 {
		v.Body = treeBeginnings(at, beginnings(at.May.Paths))
		return s.ui.Show(w, r, v)
	}
	q := ui.Listing(r)
	page, err := s.Content.Tree(r.Context(), p, at.Slug, admin.TreeListing{FileListing: admin.FileListing{Listing: q, Path: at.path}, Ref: at.ref})
	if core.Is(err, core.Invalid) && at.path != "" && q.Search == "" && q.After == "" {
		http.Redirect(w, r, treeFilePath(at.Slug, at.ref, at.path), http.StatusSeeOther) //nolint:gosec // G710: the slug is that of a repository, and the rest are parameters
		return nil
	}
	if err != nil {
		return err
	}
	v.Body = treePage(at, q, page, ui.Pages(r, page.Next))
	return s.ui.Show(w, r, v)
}

func (s *Screens) treeFile(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	at, err := s.spot(r, p)
	if err != nil {
		return err
	}
	f, err := s.Content.TreeText(r.Context(), p, at.Slug, at.ref, at.path)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{Title: at.name(), Crumbs: at.above(), Body: treeFilePage(at, f)})
}

// search looks for a text in the files. It runs when somebody has entered one.
func (s *Screens) search(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	at, err := s.spot(r, p)
	if err != nil {
		return err
	}
	must := len(at.May.Paths) > 0 && at.path == "" // the policy refuses a search from the top: it would say what else is there
	if from := beginnings(at.May.Paths); must && len(from) > 0 && !r.URL.Query().Has("path") {
		at.path, must = from[0], false
	}
	var in struct {
		Text  string `form:"text,raw"`
		Regex bool   `form:"regex"`
		Case  bool   `form:"case"`
	}
	v := func(found *admin.CodeMatches) ui.View {
		return ui.View{
			Title: "Search", Crumbs: aboveTree(at.Repository),
			Body: searchPage(at, admin.CodeSearch{Ref: at.ref, Path: at.path, Text: in.Text, Regex: in.Regex, Case: in.Case}, found),
		}
	}
	if err := ui.DecodeQuery(r, &in); err != nil {
		return s.ui.Retry(w, r, err, v(nil))
	}
	if strings.TrimSpace(in.Text) == "" {
		return s.ui.Show(w, r, v(nil))
	}
	if must {
		return s.ui.Retry(w, r, fault("path", "your roles open a part of this repository: name a folder in it"), v(nil))
	}
	found, err := s.Content.SearchCode(r.Context(), p, at.Slug, admin.CodeSearch{Ref: at.ref, Path: at.path, Text: in.Text, Regex: in.Regex, Case: in.Case})
	if err != nil {
		return s.retry(w, r, err, v(nil))
	}
	return s.ui.Show(w, r, v(found))
}

func (s *Screens) branches(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	at, err := s.spot(r, p)
	if err != nil {
		return err
	}
	v := ui.View{Title: "Branches and tags", Crumbs: aboveTree(at.Repository)}
	if at.Sync.SucceededAt.IsZero() {
		v.Body = emptyMirror(at)
		return s.ui.Show(w, r, v)
	}
	q := ui.Listing(r)
	page, err := s.Content.GitRefs(r.Context(), p, at.Slug, q)
	if err != nil {
		return err
	}
	v.Body = branchesPage(at, q, page, ui.Pages(r, page.Next))
	return s.ui.Show(w, r, v)
}

// kinds of entries of a tree that nobody can open, and what they are.
var closed = map[string]string{"link": "Link", "submodule": "Another repository"}

func commit(id string) string { return id[:min(len(id), 12)] }
