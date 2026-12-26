package files

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui"
)

func (s *Screens) repositories(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	q := ui.Listing(r)
	page, err := s.Repositories.Repositories(r.Context(), p, admin.ResourceFilter{Listing: q})
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: "Repositories", Lead: "Mirrors of Git repositories that agents can read.", Actions: newAction("Add a repository", ui.NewPath("repository")),
		Body: repositoryList(s.Stores, q, page, ui.Pages(r, page.Next)),
	})
}

func repositoryCrumbs() []ui.Link {
	return []ui.Link{{Text: "Repositories", Path: ui.RepositoriesPath}}
}

func aboveTree(x *admin.Repository) []ui.Link {
	return append(repositoryCrumbs(), ui.Link{Text: ui.Visible(x.Name), Path: ui.RepositoryPath(x.Slug)})
}

func repositoryTabs(x *admin.Repository, ref, current string) []ui.Tab {
	tabs := []ui.Tab{{Text: "Overview", Path: ui.RepositoryPath(x.Slug)}}
	if x.May.Browse {
		tabs = append(tabs, ui.Tab{Text: "Files", Path: treePath(x.Slug, ref, "")}, ui.Tab{Text: "Search", Path: searchPath(x.Slug, ref)}, ui.Tab{Text: "Branches", Path: branchesPath(x.Slug)})
	}
	for i := range tabs {
		tabs[i].Current = tabs[i].Text == current
	}
	return tabs
}

func (s *Screens) repository(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.Repositories.Repository(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, ui.View{
		Title: ui.Visible(x.Name), Lead: first(x.Description, 400), Crumbs: repositoryCrumbs(), Actions: repositoryActions(x), Body: repositoryPage(x),
	})
}

// state says how a mirror is, in two or three words.
func state(y *admin.RepositorySync) (ui.Tone, string) {
	switch y.State {
	case admin.SyncWaiting:
		return ui.Wait, "Waiting for a sync"
	case admin.SyncRunning:
		return ui.Wait, "Getting what is new"
	case admin.SyncOK:
		return ui.Good, "Up to date"
	case admin.SyncFailed:
		return ui.Bad, "The last sync failed"
	}
	return ui.Off, "Not fetched yet"
}

func moves(y *admin.RepositorySync) bool {
	return y.State == admin.SyncWaiting || y.State == admin.SyncRunning
}

// signsIn says how, for the page and for the tabs of the form.
var signsIn = map[admin.RepositoryAuth]string{
	admin.RepositoryBasic: "User name and token", admin.RepositoryKey: "SSH key", admin.RepositoryPublic: "Public, no sign-in",
}

var signInKinds = []admin.RepositoryAuth{admin.RepositoryBasic, admin.RepositoryKey, admin.RepositoryPublic}

// repositoryForm is the form for the settings of a repository. The way to sign in is chosen above it, because the fields depend on it.
type repositoryForm struct {
	repositoryFields
	now  *admin.Repository // nil: a new one
	none bool              // there is no project to choose
}

type repositoryFields struct {
	Revision    int                  `form:"revision"`
	Slug        string               `form:"slug"`
	Name        string               `form:"name,required"`
	Description string               `form:"description"`
	Project     ui.Picked            `form:"project"`
	URL         string               `form:"url,required"`
	Auth        admin.RepositoryAuth `form:"auth"`
	Username    string               `form:"username"`
	Credential  []string             `form:"credential,raw"`
	HostKey     string               `form:"host_key"`
	CA          string               `form:"ca"`
	Networks    []netip.Prefix       `form:"networks"`
	SyncMinutes int                  `form:"sync_minutes,required"`
	MaxBytes    string               `form:"max_bytes,required"`
}

func (f *repositoryForm) action() string {
	at := ui.NewPath("repository")
	if f.now != nil {
		at = ui.RepositoryPath(f.now.Slug) + "/edit"
	}
	return ui.With(at, url.Values{"auth": {string(f.Auth)}})
}

func (f *repositoryForm) networks() []string {
	out := make([]string, len(f.Networks))
	for i, n := range f.Networks {
		out[i] = n.String()
	}
	return out
}

func (f *repositoryForm) tabs() []ui.Tab {
	out := make([]ui.Tab, len(signInKinds))
	for i, k := range signInKinds {
		other := *f
		other.Auth = k
		out[i] = ui.Tab{Text: signsIn[k], Path: other.action(), Current: k == f.Auth}
	}
	return out
}

// kept says that a credential is stored that fits to this form.
func (f *repositoryForm) kept() bool {
	return f.now != nil && f.now.HasCredential && f.now.Auth == f.Auth
}

func (f *repositoryForm) edit() (admin.RepositoryEdit, error) {
	e := admin.RepositoryEdit{
		Slug: f.Slug, Name: f.Name, Description: f.Description, URL: f.URL, Auth: f.Auth, Username: f.Username, HostKey: f.HostKey, CA: f.CA, Networks: f.Networks,
		SyncMinutes: f.SyncMinutes, Revision: f.Revision,
	}
	var err error
	if e.Credential, err = f.credential(); err != nil {
		return e, err
	}
	if e.MaxBytes, err = readSize("max_bytes", f.MaxBytes); err != nil {
		return e, atField(err, "max_bytes", "max_bytes")
	}
	if e.MaxBytes == 0 || e.SyncMinutes == 0 { // a zero would mean the default
		return e, ui.Faults{{Text: "The limits have to be larger than zero."}}
	}
	return e, nil
}

// credential is what was entered. White space around it comes from copying.
func (f *repositoryForm) credential() (*admin.Secret, error) {
	switch {
	case f.Auth == admin.RepositoryPublic || len(f.Credential) == 0:
		return nil, nil
	case len(f.Credential) > 1:
		return nil, fault("credential", "the credential was entered twice")
	}
	c := strings.TrimSpace(f.Credential[0])
	if c == "" {
		if !f.kept() {
			return nil, fault("credential", "enter the credential")
		}
		return nil, nil
	}
	return new(admin.NewSecret(c)), nil
}

var (
	passwordInURL = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*:[^?#]*@`)
	portInURL     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#:@]*:[0-9]+/`)
)

// withoutPassword is an address as the form may show it again: what was entered can have a password in it, which the service refuses.
func withoutPassword(address string) string {
	if portInURL.MatchString(address) {
		return address
	}
	return passwordInURL.ReplaceAllString(address, "$1")
}

func (s *Screens) newRepository(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	e := admin.NewRepository()
	f := repositoryForm{repositoryFields: repositoryFields{Auth: chosen(r, admin.RepositoryBasic), SyncMinutes: e.SyncMinutes, MaxBytes: exactSize(e.MaxBytes)}}
	var err error
	if f.Project, f.none, err = ui.Only(r.Context(), p, s.repositoryProjects); err != nil {
		return err
	}
	return s.ui.Show(w, r, newRepositoryView(f))
}

// chosen is the way to sign in that the address names.
func chosen(r *http.Request, otherwise admin.RepositoryAuth) admin.RepositoryAuth {
	if k := admin.RepositoryAuth(r.URL.Query().Get("auth")); slices.Contains(signInKinds, k) {
		return k
	}
	return otherwise
}

func newRepositoryView(f repositoryForm) ui.View {
	return ui.View{
		Title: "Add a repository", Lead: "Gatehouse keeps a copy and gets what is new by itself. Nothing is ever written to the Git host.", Crumbs: repositoryCrumbs(), In: ui.RepositoriesPath,
		Body: repositorySettings(f, "Add repository", ui.RepositoriesPath),
	}
}

func (s *Screens) createRepository(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	var f repositoryForm
	var x *admin.Repository
	err := ui.Decode(r, &f.repositoryFields)
	f.Auth = chosen(r, admin.RepositoryBasic)
	if err == nil {
		var e admin.RepositoryEdit
		if e, err = f.edit(); err == nil {
			e.Project, err = project(r.Context(), p, &f.Project, s.repositoryProjects)
		}
		if err == nil {
			x, err = s.Repositories.CreateRepository(r.Context(), p, e)
		}
	}
	if err != nil {
		f.URL = withoutPassword(f.URL)
		if f.Project.ID == "" {
			_, f.none, _ = ui.Only(r.Context(), p, s.repositoryProjects)
		}
		return s.retry(w, r, err, newRepositoryView(f))
	}
	return s.ui.Done(w, r, ui.RepositoryPath(x.Slug), "The repository "+x.Name+" was added. Below you see whether the address and the sign-in work.")
}

func (s *Screens) managedRepository(r *http.Request, p *core.Principal) (*admin.Repository, error) {
	x, err := s.Repositories.Repository(r.Context(), p, r.PathValue("slug"))
	if err == nil && !x.May.Manage {
		err = forbidden()
	}
	return x, err
}

func (s *Screens) editRepository(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.managedRepository(r, p)
	if err != nil {
		return err
	}
	return s.ui.Show(w, r, editRepositoryView(repositoryForm{now: x, repositoryFields: repositoryFields{
		Revision: x.Revision, Slug: x.Slug, Name: x.Name, Description: x.Description, URL: addressOf(x), Auth: chosen(r, x.Auth), Username: x.Username, HostKey: x.HostKey, CA: x.CA,
		Networks: x.Networks, SyncMinutes: x.SyncMinutes, MaxBytes: exactSize(x.MaxBytes),
	}}))
}

// addressOf is the address as somebody would enter it. For SSH the name of the user is a part of it, and the form has no other field for it.
func addressOf(x *admin.Repository) string {
	if u, err := url.Parse(x.URL); err == nil && x.Auth == admin.RepositoryKey && x.Username != "" {
		u.User = url.User(x.Username)
		return u.String()
	}
	return x.URL
}

func editRepositoryView(f repositoryForm) ui.View {
	return ui.View{Title: "Edit " + ui.Visible(f.now.Name), Crumbs: aboveTree(f.now), Body: repositorySettings(f, "Save", ui.RepositoryPath(f.now.Slug))}
}

func (s *Screens) updateRepository(w http.ResponseWriter, r *http.Request, p *core.Principal) error {
	x, err := s.managedRepository(r, p)
	if err != nil {
		return err
	}
	f := repositoryForm{now: x}
	var changed *admin.Repository
	err = ui.Decode(r, &f.repositoryFields)
	f.Auth = chosen(r, x.Auth)
	if err == nil {
		var e admin.RepositoryEdit
		if e, err = f.edit(); err == nil {
			e.Slug, e.Project = x.Slug, x.Project.ID
			changed, err = s.Repositories.UpdateRepository(r.Context(), p, x.Slug, e)
		}
	}
	if err != nil {
		f.URL = withoutPassword(f.URL)
		return s.retry(w, r, err, editRepositoryView(f))
	}
	return s.ui.Done(w, r, ui.RepositoryPath(x.Slug), "The repository "+changed.Name+" was changed.")
}

func repositoryDeletion(x *admin.Repository) ui.Confirmation {
	return ui.Confirmation{
		Action: ui.RepositoryPath(x.Slug) + "/delete", Title: "Delete " + ui.Visible(x.Name) + "?", Button: "Delete repository", Type: x.Slug, Cancel: ui.RepositoryPath(x.Slug),
		Effects: []string{
			"Agents can read it no longer, from now on.", "The mirror and the stored credential are deleted. Nothing happens at the Git host.",
			"Roles that name it stay as they are. They count again for a new repository with the same short name.",
		},
	}
}

func (s *Screens) askDeleteRepository(r *http.Request, p *core.Principal) (*question, error) {
	x, err := s.managedRepository(r, p)
	if err != nil {
		return nil, err
	}
	return &question{
		Confirmation: repositoryDeletion(x), page: "Delete a repository", crumbs: aboveTree(x), then: ui.RepositoriesPath,
		do: func(ctx context.Context) (string, error) {
			return "The repository " + x.Name + " was deleted.", s.Repositories.DeleteRepository(ctx, p, x.Slug)
		},
	}, nil
}

func (s *Screens) askSync(r *http.Request, p *core.Principal) (*question, error) {
	x, err := s.Repositories.Repository(r.Context(), p, r.PathValue("slug"))
	if err != nil {
		return nil, err
	}
	if !x.May.Sync {
		return nil, forbidden()
	}
	return &question{
		Confirmation: ui.Confirmation{
			Action: syncPath(x.Slug), Title: "Get what is new in " + ui.Visible(x.Name) + "?", Button: "Sync now", Mild: true, Cancel: ui.RepositoryPath(x.Slug),
			Effects: []string{"It begins within seconds. Agents read the old state until it has ended."},
		},
		page: "Sync a repository", crumbs: aboveTree(x), then: ui.RepositoryPath(x.Slug),
		do: func(ctx context.Context) (string, error) {
			return "The sync begins in a moment.", s.Repositories.SyncRepository(ctx, p, x.Slug)
		},
	}, nil
}

func syncPath(slug string) string { return ui.RepositoryPath(slug) + "/sync" }

// every writes how often a mirror gets what is new.
func every(minutes int) string {
	switch {
	case minutes == 1:
		return "every minute"
	case minutes%(24*60) == 0:
		return "every " + strings.TrimPrefix(count(minutes/(24*60), "day", "days"), "1 ")
	case minutes%60 == 0:
		return "every " + strings.TrimPrefix(count(minutes/60, "hour", "hours"), "1 ")
	}
	return "every " + ui.Number(minutes) + " minutes"
}

// old says that the content is much older than it should be.
func old(x *admin.Repository, now time.Time) bool {
	return !x.Sync.SucceededAt.IsZero() && x.SyncMinutes > 0 && now.Sub(x.Sync.SucceededAt) > 3*time.Duration(x.SyncMinutes)*time.Minute+10*time.Minute
}
