package admin

import (
	"context"
	"io"
	"net/netip"
	"time"
	"uuid"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
)

// This file is the contract of workspaces and repositories. internal/admin/resources implements it.
//
// Who may do what, the same for connectors with connector/<slug>:
//
//   - Creating, changing and deleting needs admin:tools for workspace/<slug> or repo/<slug> in the project of the thing. A role in one project
//     therefore manages the things of that project only. The project and the slug of a thing never change: rights and tool names depend on them.
//   - Seeing that a thing exists, its settings and its state needs one of: admin:read, admin:tools, or workspace:read or repo:read for it, in its
//     project. Whoever may use a reading tool of the family with it sees it as well, without its settings (authz.Query.Partial). What the caller
//     may not see is NotFound (core.Missing), like what is not there, and lists leave it out.
//   - The files themselves are read and changed with the right to use the tools and with nothing else. See Files.

// ResourceFilter chooses workspaces, repositories or connectors. Zero values choose everything that the caller may see.
type ResourceFilter struct {
	Listing
	Project uuid.UUID
}

// What the audit log calls the changes of workspaces and repositories. internal/ui/ops has words for them.
const (
	EventWorkspaceCreate  = "tools.workspace.create"
	EventWorkspaceUpdate  = "tools.workspace.update"
	EventWorkspaceDelete  = "tools.workspace.delete"
	EventRepositoryCreate = "tools.repository.create"
	EventRepositoryUpdate = "tools.repository.update"
	EventRepositoryDelete = "tools.repository.delete"
	EventRepositorySync   = "tools.repository.sync"
)

// Secret is a credential on its way in. It shows itself nowhere: as text, in JSON, in a log and in an audit event it is "[secret]". Unlike
// config.Secret, it takes what it is given and never reads a file, so it can be part of a request.
type Secret struct{ v *string } // a pointer, because fmt prints the fields for verbs that do not fit

const hiddenSecret = "[secret]"

// NewSecret wraps a value.
func NewSecret(v string) Secret { return Secret{&v} }

func (Secret) String() string               { return hiddenSecret }
func (Secret) GoString() string             { return hiddenSecret }
func (Secret) MarshalText() ([]byte, error) { return []byte(hiddenSecret), nil }

// UnmarshalText takes the value as it is.
func (s *Secret) UnmarshalText(b []byte) error {
	*s = NewSecret(string(b))
	return nil
}

// Reveal returns the value. Every use of it is a place to look at in a review.
func (s Secret) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

// ---- Workspaces ----

type Workspace struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitzero"`
	Project     Ref       `json:"project"`
	Mount       string    `json:"mount,omitzero"` // the name of a share in datanode.mounts; empty: a directory of its own
	MaxBytes    int64     `json:"max_bytes"`      // with the trash
	MaxFiles    int       `json:"max_files"`
	MaxFileSize int64     `json:"max_file_size"`
	Deny        []string  `json:"deny"` // pathspec.Set: what nobody can read or write
	ReadOnly    bool      `json:"read_only"`
	TrashDays   int       `json:"trash_days"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   *Ref      `json:"updated_by,omitzero"`
	Revision    int       `json:"revision"`
}

type WorkspaceDetail struct {
	Workspace
	Usage   *Usage `json:"usage,omitzero"`   // nil: Problem says why it is not known
	Problem string `json:"problem,omitzero"` // the datanode does not answer, or the share is not there
	// May says what the caller can do here, so that a page offers nothing else. A tool can still refuse one path.
	May WorkspaceRights `json:"may"`
}

type Usage struct {
	Bytes      int64 `json:"bytes"` // with TrashBytes
	TrashBytes int64 `json:"trash_bytes"`
	Files      int   `json:"files"`
}

type WorkspaceRights struct {
	Settings bool `json:"settings"` // see them; without this right, the limits, the patterns and the share are missing in the answer
	Manage   bool `json:"manage"`   // change the settings, delete the workspace
	Browse   bool `json:"browse"`
	Write    bool `json:"write"` // upload, new content
	// The next two are rights of their own, because each of them is a tool.
	MakeFolder bool `json:"make_folder"`
	Move       bool `json:"move"`
	Delete     bool `json:"delete"`
	Trash      bool `json:"trash"` // see it
	Restore    bool `json:"restore"`
	Purge      bool `json:"purge"`
	// Paths are where the caller can begin when they cannot list the top, because their rights depend on paths: the patterns of their roles.
	Paths []string `json:"paths,omitzero"`
	// WritePaths are the same for writing, when a role does not allow it everywhere.
	WritePaths []string `json:"write_paths,omitzero"`
	// On is for the buttons of a page about one path.
	On FileRules `json:"-"`
}

// FileRules say on which paths the caller can use the rights that they have. The policy still decides about each call.
type FileRules struct{ Write, MakeFolder, Move, Delete, Restore, Purge pathspec.Rules }

// WorkspaceEdit creates or changes a workspace. Slug, Project and Mount count only for a new one. Zero limits mean the default for a new one and
// are Invalid in a change. For a change, Revision is the one that was read.
type WorkspaceEdit struct {
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Project     uuid.UUID `json:"project"`
	Mount       string    `json:"mount"`
	MaxBytes    int64     `json:"max_bytes"`
	MaxFiles    int       `json:"max_files"`
	MaxFileSize int64     `json:"max_file_size"`
	Deny        []string  `json:"deny"` // nil in a new one: the default list of the database; empty: nothing is denied
	ReadOnly    bool      `json:"read_only"`
	TrashDays   int       `json:"trash_days"`
	Revision    int       `json:"revision,omitzero"`
}

// NewWorkspace has the values that a new workspace gets for what an edit leaves out. They are those of the database.
func NewWorkspace() WorkspaceEdit {
	return WorkspaceEdit{
		MaxBytes: 1 << 30, MaxFiles: 10_000, MaxFileSize: 10 << 20, Deny: []string{"**/*.pem", "**/*.key", "**/.env", "**/id_rsa", "**/id_ed25519"}, TrashDays: 30,
	}
}

// Workspaces manages workspaces. Every change demands a fresh sign-in: a deny pattern that is taken out opens files to whoever has a grant.
type Workspaces interface {
	Workspaces(ctx context.Context, p *core.Principal, f ResourceFilter) (Page[Workspace], error)
	Workspace(ctx context.Context, p *core.Principal, slug string) (*WorkspaceDetail, error)
	CreateWorkspace(ctx context.Context, p *core.Principal, e WorkspaceEdit) (*Workspace, error)
	UpdateWorkspace(ctx context.Context, p *core.Principal, slug string, e WorkspaceEdit) (*Workspace, error)
	// DeleteWorkspace takes the workspace out of the installation at once, and the datanode deletes the files for good a little later, also when
	// it is away now (tools.removals). The files of a mounted share stay.
	DeleteWorkspace(ctx context.Context, p *core.Principal, slug string) error
	// Mounts lists the names of the shares that a new workspace can use. Needs admin:tools in some project.
	Mounts(ctx context.Context, p *core.Principal) ([]string, error)
}

// File is a file or a folder.
type File struct {
	Path       string    `json:"path"`
	Directory  bool      `json:"directory,omitzero"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	SHA256     string    `json:"sha256,omitzero"` // in hex; only for one file and not in lists
}

// FileListing chooses what is directly in a folder. With Search, it is every file below it whose name contains that text.
type FileListing struct {
	Listing
	Path string // empty: the top
}

// FileText is the beginning of a file for a page.
type FileText struct {
	File
	Text   string `json:"text,omitzero"`
	Binary bool   `json:"binary,omitzero"` // Text is empty: the content is not UTF-8
	Cut    bool   `json:"cut,omitzero"`    // there is more
}

// MaxUpload is the largest file that can be uploaded, whatever a workspace allows: an upload is in memory while the policy is asked and the
// audit log is written.
const MaxUpload = 64 << 20

// Upload is a new file or a new content.
type Upload struct {
	Path    string
	Content io.Reader
	Size    int64 // what the request announces; -1: unknown. More than it says is TooLarge
	// IfMatch is the SHA256 of the content that is replaced. Empty: the path must be free, unless Replace is set.
	IfMatch string
	Replace bool // whatever is there
}

type TrashEntry struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"` // where it was
	Directory bool      `json:"directory,omitzero"`
	Size      int64     `json:"size"`
	DeletedAt time.Time `json:"deleted_at"`
}

// Files is what a person does with the files of a workspace in the browser or through the REST API. Every method calls the tool of the same
// purpose (files_list, files_read, files_write, ...) through internal/invoke, as the caller and without an agent. So there is one decision, one
// set of limits and one line in the audit log for a file, whoever asks, and a deny for one path holds here as well. Nothing in this layer asks
// the policy about a file a second time, and no other way leads to the datanode.
//
// Errors are those of invoke. NeedsDecision has the address of the page where the caller confirms; the same request runs after that. An API token
// needs the scopes of the tools (files:read, files:write) besides admin.
type Files interface {
	Files(ctx context.Context, p *core.Principal, workspace string, l FileListing) (Page[File], error)
	FileText(ctx context.Context, p *core.Principal, workspace, path string) (*FileText, error)
	// Download calls begin once, when it knows the file, and writes the content to what begin returned. An error after begin means that the
	// content is not complete, or was changed in between. Secrets that the filter for results finds are masked here as well.
	Download(ctx context.Context, p *core.Principal, workspace, path string, begin func(File) io.Writer) error
	// Upload reads the content, never more than MaxUpload and what the workspace allows. Only a few run at once; the others wait for a moment
	// and are then Limited.
	Upload(ctx context.Context, p *core.Principal, workspace string, u Upload) (*File, error)
	MakeFolder(ctx context.Context, p *core.Principal, workspace, path string) (*File, error)
	// MoveFile never replaces something: that is a Conflict.
	MoveFile(ctx context.Context, p *core.Principal, workspace, from, to string) (*File, error)
	// DeleteFile moves a file or a folder with everything in it to the trash. IfMatch can be empty.
	DeleteFile(ctx context.Context, p *core.Principal, workspace, path, ifMatch string) error
	// Trash lists what was deleted below a path. Listing.Search is not used.
	//
	// Here and in the two methods after it, path is where an entry was. A caller whose rights depend on paths has to name it, because it is what the
	// policy decides about; for all others it can be empty.
	Trash(ctx context.Context, p *core.Principal, workspace string, l FileListing) (Page[TrashEntry], error)
	// RestoreFile brings an entry back to where it was, or to another path.
	RestoreFile(ctx context.Context, p *core.Principal, workspace, id, path, to string) (*File, error)
	// PurgeFile deletes an entry of the trash for good.
	PurgeFile(ctx context.Context, p *core.Principal, workspace, id, path string) error
}

// ---- Repositories ----

// RepositoryAuth is how the datanode signs in at a Git host.
type RepositoryAuth string

const (
	RepositoryPublic RepositoryAuth = "none"
	RepositoryBasic  RepositoryAuth = "basic"   // a user name and a password or access token, over https
	RepositoryKey    RepositoryAuth = "ssh_key" // a private key, over ssh
)

type Repository struct {
	ID            uuid.UUID        `json:"id"`
	Slug          string           `json:"slug"`
	Name          string           `json:"name"`
	Description   string           `json:"description,omitzero"`
	Project       Ref              `json:"project"`
	URL           string           `json:"url,omitzero"` // empty for somebody who may only use the tools
	Auth          RepositoryAuth   `json:"auth,omitzero"`
	Username      string           `json:"username,omitzero"`
	HasCredential bool             `json:"has_credential"`    // it is there; nothing shows it
	HostKey       string           `json:"host_key,omitzero"` // of an ssh host, as in known_hosts without the name
	CA            string           `json:"ca,omitzero"`       // PEM, for a private https host
	Networks      []netip.Prefix   `json:"networks"`          // private ranges that this repository may use
	SyncMinutes   int              `json:"sync_minutes"`
	MaxBytes      int64            `json:"max_bytes"`
	Sync          RepositorySync   `json:"sync"`
	May           RepositoryRights `json:"may"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
	UpdatedBy     *Ref             `json:"updated_by,omitzero"`
	Revision      int              `json:"revision"`
}

// RepositoryRights says what the caller can do with a repository.
type RepositoryRights struct {
	Settings bool     `json:"settings"` // see them, and why a sync has failed
	Manage   bool     `json:"manage"`   // change the settings, delete the repository
	Sync     bool     `json:"sync"`
	Browse   bool     `json:"browse"`
	Paths    []string `json:"paths,omitzero"` // see WorkspaceRights
}

// SyncState is what the mirror of a repository is doing.
type SyncState string

const (
	SyncNever   SyncState = "never"   // there is no mirror yet, and nobody has tried
	SyncWaiting SyncState = "waiting" // somebody asked for one, or it is due
	SyncRunning SyncState = "running"
	SyncOK      SyncState = "ok"
	SyncFailed  SyncState = "failed" // the mirror still has what the last good one brought
)

type RepositorySync struct {
	State       SyncState `json:"state"`
	StartedAt   time.Time `json:"started_at,omitzero"`
	FinishedAt  time.Time `json:"finished_at,omitzero"`
	SucceededAt time.Time `json:"succeeded_at,omitzero"`
	NextAt      time.Time `json:"next_at,omitzero"`
	Error       string    `json:"error,omitzero"`    // written for people, without an address or a credential
	Failures    int       `json:"failures,omitzero"` // in a row
	DefaultRef  string    `json:"default_ref,omitzero"`
	Refs        int       `json:"refs"`
	Bytes       int64     `json:"bytes"`
}

// RepositoryEdit creates or changes a repository. Slug and Project count only for a new one, zero limits mean the default for a new one.
//
// Credential nil leaves the stored one. A change of URL, Auth, Username, HostKey, CA or Networks without a Credential is Invalid (field
// "credential") when one is stored: whoever may edit a repository must not be able to send a credential that they do not know to a host of
// their choice.
type RepositoryEdit struct {
	Slug        string         `json:"slug"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Project     uuid.UUID      `json:"project"`
	URL         string         `json:"url"` // https://... or ssh://...; Invalid with a credential in it
	Auth        RepositoryAuth `json:"auth"`
	Username    string         `json:"username"`
	Credential  *Secret        `json:"credential,omitzero"`
	HostKey     string         `json:"host_key"`
	CA          string         `json:"ca"`
	Networks    []netip.Prefix `json:"networks"`
	SyncMinutes int            `json:"sync_minutes"`
	MaxBytes    int64          `json:"max_bytes"`
	Revision    int            `json:"revision,omitzero"`
}

// NewRepository has the values that a new repository gets for what an edit leaves out. They are those of the database.
func NewRepository() RepositoryEdit {
	return RepositoryEdit{Auth: RepositoryPublic, SyncMinutes: 15, MaxBytes: 2 << 30}
}

// Repositories manages repositories. Every change but SyncRepository demands a fresh sign-in.
type Repositories interface {
	Repositories(ctx context.Context, p *core.Principal, f ResourceFilter) (Page[Repository], error)
	Repository(ctx context.Context, p *core.Principal, slug string) (*Repository, error)
	CreateRepository(ctx context.Context, p *core.Principal, e RepositoryEdit) (*Repository, error) // and asks for the first sync
	UpdateRepository(ctx context.Context, p *core.Principal, slug string, e RepositoryEdit) (*Repository, error)
	// DeleteRepository also deletes the mirror, as DeleteWorkspace does with files.
	DeleteRepository(ctx context.Context, p *core.Principal, slug string) error
	// SyncRepository asks for a sync now and does not wait for it. Needs admin:tools or admin:maintenance for repo/<slug>. A repository that is
	// waiting or running stays as it is.
	SyncRepository(ctx context.Context, p *core.Principal, slug string) error
}

// RefPage is one page of the branches and tags of a repository.
type RefPage struct {
	Page[GitRef]
	Default string // the short name of the default branch; empty in an empty repository
}

type GitRef struct {
	Name        string // short: "main"
	Tag         bool
	Commit      string
	CommittedAt time.Time
}

// TreeListing chooses what is directly in a folder at a ref. With Search, it is every file below it whose name contains that text.
type TreeListing struct {
	FileListing
	Ref string // branch, tag or commit; empty: the default branch
}

type TreePage struct {
	Page[TreeEntry]
	Commit string
}

type TreeEntry struct {
	Path      string
	Directory bool
	Kind      string // "file", "folder", "link", "submodule"
	Size      int64
}

// TreeText is the beginning of a file for a page.
type TreeText struct {
	Path, Commit string
	Size         int64
	Text         string
	Binary       bool // Text is empty: the content is not UTF-8
	LFS          bool // a pointer to large file storage; the content is not in the mirror
	Cut          bool
}

// CodeSearch looks for a text in the files of a repository.
type CodeSearch struct {
	Ref, Path string
	Text      string
	Regex     bool // RE2
	Case      bool // upper and lower case differ
}

type CodeMatches struct {
	Commit  string
	Matches []CodeMatch
	Cut     bool // there are more
	Limited bool // the caller's rights depend on paths, so there can be matches that they do not see
}

type CodeMatch struct {
	Path string
	Line int
	Text string
}

// RepositoryContent is what a person sees of a mirror in the browser. As with Files, every method calls the tool of the same purpose (repo_refs,
// repo_tree, repo_read, repo_search) as the caller, so there is one decision, one limit and one line in the audit log. The REST API has nothing of
// it: a script calls the tools.
type RepositoryContent interface {
	GitRefs(ctx context.Context, p *core.Principal, repository string, l Listing) (*RefPage, error) // Search is the beginning of a name
	Tree(ctx context.Context, p *core.Principal, repository string, l TreeListing) (*TreePage, error)
	TreeText(ctx context.Context, p *core.Principal, repository, ref, path string) (*TreeText, error)
	SearchCode(ctx context.Context, p *core.Principal, repository string, q CodeSearch) (*CodeMatches, error)
}

// ResourceProjects is for the forms for something new: the projects in which the caller can make it under any name, by slug and at most 500. A role
// for some names only does not count here, and CreateWorkspace and CreateRepository still take a project that is not on the list.
type ResourceProjects interface {
	WorkspaceProjects(ctx context.Context, p *core.Principal) ([]Ref, error)
	RepositoryProjects(ctx context.Context, p *core.Principal) ([]Ref, error)
}
