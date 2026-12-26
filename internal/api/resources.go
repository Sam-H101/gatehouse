package api

import (
	"cmp"
	"context"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

// This file has the operations of workspaces, their files, and repositories, and everything else in the tables that belongs to them.
//
// The paths: /workspaces and /workspaces/{slug}; /mounts; /workspaces/{slug}/files for a folder, .../text for the beginning of a file, .../content
// for all of it (GET download, PUT upload), .../folders, .../moves, .../trash and .../trash/{id}; /repositories, /repositories/{slug} and
// /repositories/{slug}/syncs. The path of a file is the parameter `path` after ?, because it has slashes itself.

// ResourceServices are the services behind this file. All are required.
type ResourceServices struct {
	Workspaces   admin.Workspaces
	Files        admin.Files
	Repositories admin.Repositories
}

var resourceTags = []tag{
	{"Workspaces", "Folders with files for the tools `files_*`. Changing needs the action `admin:tools` for `workspace/<slug>` in the project of the workspace, and `admin:read` is " +
		"enough to read. Whoever may use one of the tools sees the workspace without its settings. What somebody may not see is 404, like what is not there."},
	{"Files", "The files of a workspace. Every operation is a call of the tool with the same purpose, with its rules, limits and entry in the audit log: a role has to allow the tool (`tool:call`), " +
		"and a token needs the scope `files:read` or `files:write` besides `admin`. When a role demands a confirmation, the answer is 403 with the address where a person " +
		"confirms; send the same request again after that. Credentials that Gatehouse recognises in a file are replaced by `[masked: ...]`."},
	{"Repositories", "Mirrors of Git repositories for the tools `repo_*`. Changing needs the action `admin:tools` for `repo/<slug>` in the project of the repository, and `admin:read` is " +
		"enough to read. With `admin:maintenance` somebody can ask for a sync. Whoever may use one of the tools sees the repository without its settings. What somebody may not see is " +
		"404, like what is not there. The content is there for the tools and not here. No answer holds a credential."},
}

const (
	repositoryBody = 128 << 10 // certificates
	transferWait   = 10 * time.Minute
)

// decided is what a call of a tool can answer besides what every operation can.
func decided(more ...core.Kind) []core.Kind {
	return append([]core.Kind{core.NotFound, core.NeedsDecision}, more...)
}

type (
	inWorkspace struct {
		bySlug
		Path string `query:"path" required:"true" doc:"The path in the workspace, with /: reports/2026/summary.md."`
	}
	inTrash struct {
		bySlug
		ID string `path:"id" doc:"The id of the entry, as the list of the trash shows it."`
	}
	newWorkspace struct {
		Slug        string    `json:"slug" doc:"Short name, which tools and roles use: small letters, digits and hyphens. It never changes."`
		Name        string    `json:"name" doc:"Name for people."`
		Description string    `json:"description,omitzero" doc:"What the workspace is for. Models read it."`
		Project     uuid.UUID `json:"project" doc:"Id of the project that the workspace belongs to. It never changes."`
		Mount       string    `json:"mount,omitzero" doc:"The name of a share, see GET /mounts. Without it, the workspace gets an empty folder of its own. It never changes."`
		MaxBytes    *int64    `json:"max_bytes,omitzero" default:"1073741824" min:"1048576" doc:"How much all files may hold together with the trash, in bytes."`
		MaxFiles    *int      `json:"max_files,omitzero" default:"10000" min:"1" doc:"How many files there may be."`
		MaxFileSize *int64    `json:"max_file_size,omitzero" default:"10485760" min:"1024" doc:"The largest file, in bytes."`
		Deny        []string  `json:"deny,omitzero" doc:"Patterns of paths that nobody can read or write, such as **/*.pem. Without the member, usual names of keys; an empty list denies nothing."`
		ReadOnly    bool      `json:"read_only,omitzero" default:"false" doc:"Nobody can change a file."`
		TrashDays   *int      `json:"trash_days,omitzero" default:"30" min:"1" doc:"How long a deleted file stays in the trash."`
	}
	workspaceChange struct {
		Name        *string           `json:"name,omitzero" doc:"Name for people."`
		Description clearable[string] `json:"description,omitzero" doc:"What the workspace is for. Models read it."`
		MaxBytes    *int64            `json:"max_bytes,omitzero" min:"1048576" doc:"How much all files may hold together with the trash, in bytes. Less than there is now only stops new files."`
		MaxFiles    *int              `json:"max_files,omitzero" min:"1" doc:"How many files there may be."`
		MaxFileSize *int64            `json:"max_file_size,omitzero" min:"1024" doc:"The largest file, in bytes."`
		Deny        *[]string         `json:"deny,omitzero" doc:"Patterns of paths that nobody can read or write. The new list replaces the old one. A pattern that is taken out opens files to everybody with a role for them."`
		ReadOnly    *bool             `json:"read_only,omitzero" doc:"Nobody can change a file."`
		TrashDays   *int              `json:"trash_days,omitzero" min:"1" doc:"How long a deleted file stays in the trash."`
	}
	newFolder struct {
		Path string `json:"path" doc:"The path of the new folder. Folders above it that are missing are made, too."`
	}
	newMove struct {
		From string `json:"from" doc:"The path of a file or a folder."`
		To   string `json:"to" doc:"The new path. Nothing may be there."`
	}
	newRestore struct {
		Path string `json:"path,omitzero" doc:"Where the entry was, as the list shows it. It is needed when your roles name paths."`
		To   string `json:"to,omitzero" doc:"Another path to bring it back to. Without it, it goes back to where it was. Nothing may be there."`
	}
	newRepository struct {
		Slug        string               `json:"slug" doc:"Short name, which tools and roles use: small letters, digits and hyphens. It never changes."`
		Name        string               `json:"name" doc:"Name for people."`
		Description string               `json:"description,omitzero" doc:"What the repository has. Models read it."`
		Project     uuid.UUID            `json:"project" doc:"Id of the project that the repository belongs to. It never changes."`
		URL         string               `json:"url" doc:"https://git.example.com/team/shop.git or ssh://git@git.example.com/team/shop.git, without a password in it."`
		Auth        admin.RepositoryAuth `json:"auth,omitzero" default:"none" doc:"How Gatehouse signs in at the Git host."`
		Username    string               `json:"username,omitzero" doc:"For basic."`
		Credential  *admin.Secret        `json:"credential,omitzero" doc:"The password or access token for basic, the private key for ssh_key. It is stored sealed and never shown. Reading is all it has to allow."`
		HostKey     string               `json:"host_key,omitzero" doc:"For ssh: the key of the host, as ssh-keyscan prints it, without the name. Several keys stand on lines of their own."`
		CA          string               `json:"ca,omitzero" doc:"Certificates of the authorities of the host, as PEM text, when they are not the public ones."`
		Networks    []netip.Prefix       `json:"networks,omitzero" doc:"Private networks that this repository may connect to. Without them it reaches public addresses only."`
		SyncMinutes *int                 `json:"sync_minutes,omitzero" default:"15" min:"1" doc:"How often the mirror gets what is new."`
		MaxBytes    *int64               `json:"max_bytes,omitzero" default:"2147483648" min:"1048576" doc:"The largest mirror, in bytes."`
	}
	repositoryChange struct {
		Name        *string               `json:"name,omitzero" doc:"Name for people."`
		Description clearable[string]     `json:"description,omitzero" doc:"What the repository has. Models read it."`
		URL         *string               `json:"url,omitzero" doc:"Where the repository is. A change needs the credential again."`
		Auth        *admin.RepositoryAuth `json:"auth,omitzero" doc:"How Gatehouse signs in. A change needs the credential again. The value none forgets the stored one."`
		Username    clearable[string]     `json:"username,omitzero" doc:"For basic. A change needs the credential again."`
		Credential  *admin.Secret         `json:"credential,omitzero" doc:"A new credential. Without it, the stored one stays."`
		HostKey     clearable[string]     `json:"host_key,omitzero" doc:"For ssh: the key of the host. A change needs the credential again."`
		CA          clearable[string]     `json:"ca,omitzero" doc:"Certificates of the authorities of the host, as PEM text. A change needs the credential again."`
		Networks    *[]netip.Prefix       `json:"networks,omitzero" doc:"Private networks that this repository may connect to. The new list replaces the old one. A change needs the credential again."`
		SyncMinutes *int                  `json:"sync_minutes,omitzero" min:"1" doc:"How often the mirror gets what is new."`
		MaxBytes    *int64                `json:"max_bytes,omitzero" min:"1048576" doc:"The largest mirror, in bytes."`
	}
)

// limit is a number of a body that the service would take for "not given" when it is zero.
type limit struct {
	name  string
	value *int64
	least int64
}

func wide(n *int) *int64 {
	if n == nil {
		return nil
	}
	return new(int64(*n))
}

func checkLimits(limits ...limit) error {
	for _, l := range limits {
		if l.value != nil && *l.value < l.least {
			return invalid(l.name, "%s has to be at least %d", l.name, l.least)
		}
	}
	return nil
}

func workspaceLimits(space *int64, files *int, one *int64, days *int) error {
	return checkLimits(limit{"max_bytes", space, 1 << 20}, limit{"max_files", wide(files), 1}, limit{"max_file_size", one, 1 << 10}, limit{"trash_days", wide(days), 1})
}

func (b *newWorkspace) edit() (admin.WorkspaceEdit, error) {
	e := admin.WorkspaceEdit{
		Slug: b.Slug, Name: b.Name, Description: b.Description, Project: b.Project, Mount: b.Mount, Deny: b.Deny, ReadOnly: b.ReadOnly,
	}
	replace(&e.MaxBytes, b.MaxBytes)
	replace(&e.MaxFiles, b.MaxFiles)
	replace(&e.MaxFileSize, b.MaxFileSize)
	replace(&e.TrashDays, b.TrashDays)
	return e, workspaceLimits(b.MaxBytes, b.MaxFiles, b.MaxFileSize, b.TrashDays)
}

func (b *workspaceChange) apply(now *admin.Workspace) admin.WorkspaceEdit {
	e := admin.WorkspaceEdit{
		Slug: now.Slug, Name: now.Name, Description: now.Description, Project: now.Project.ID, Mount: now.Mount, MaxBytes: now.MaxBytes, MaxFiles: now.MaxFiles,
		MaxFileSize: now.MaxFileSize, Deny: now.Deny, ReadOnly: now.ReadOnly, TrashDays: now.TrashDays, Revision: now.Revision,
	}
	replace(&e.Name, b.Name)
	b.Description.to(&e.Description)
	replace(&e.MaxBytes, b.MaxBytes)
	replace(&e.MaxFiles, b.MaxFiles)
	replace(&e.MaxFileSize, b.MaxFileSize)
	replace(&e.Deny, b.Deny)
	replace(&e.ReadOnly, b.ReadOnly)
	replace(&e.TrashDays, b.TrashDays)
	return e
}

func repositoryLimits(minutes *int, space *int64) error {
	return checkLimits(limit{"sync_minutes", wide(minutes), 1}, limit{"max_bytes", space, 1 << 20})
}

func (b *newRepository) edit() (admin.RepositoryEdit, error) {
	e := admin.RepositoryEdit{
		Slug: b.Slug, Name: b.Name, Description: b.Description, Project: b.Project, URL: b.URL, Auth: cmp.Or(b.Auth, admin.RepositoryPublic), Username: b.Username,
		Credential: b.Credential, HostKey: b.HostKey, CA: b.CA, Networks: b.Networks,
	}
	replace(&e.SyncMinutes, b.SyncMinutes)
	replace(&e.MaxBytes, b.MaxBytes)
	return e, repositoryLimits(b.SyncMinutes, b.MaxBytes)
}

func (b *repositoryChange) apply(now *admin.Repository) admin.RepositoryEdit {
	e := admin.RepositoryEdit{
		Slug: now.Slug, Name: now.Name, Description: now.Description, Project: now.Project.ID, URL: now.URL, Auth: now.Auth, Username: now.Username, Credential: b.Credential,
		HostKey: now.HostKey, CA: now.CA, Networks: now.Networks, SyncMinutes: now.SyncMinutes, MaxBytes: now.MaxBytes, Revision: now.Revision,
	}
	replace(&e.Name, b.Name)
	b.Description.to(&e.Description)
	replace(&e.URL, b.URL)
	replace(&e.Auth, b.Auth)
	b.Username.to(&e.Username)
	b.HostKey.to(&e.HostKey)
	b.CA.to(&e.CA)
	replace(&e.Networks, b.Networks)
	replace(&e.SyncMinutes, b.SyncMinutes)
	replace(&e.MaxBytes, b.MaxBytes)
	return e
}

func resources() []operation { return slices.Concat(workspaces(), workspaceFiles(), repositories()) }

func workspaces() []operation {
	return []operation{
		read(about{
			at: "GET /workspaces", tag: "Workspaces", calls: "Workspaces.Workspaces",
			summary: "List workspaces", answer: "A page of the workspaces that you may see.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Project uuid.UUID `query:"project" doc:"Only workspaces of the project with this id."`
		},
		) (admin.Page[admin.Workspace], error) {
			return c.Workspaces.Workspaces(ctx, c.p, admin.ResourceFilter{Listing: in.listing(), Project: in.Project})
		}),
		create(about{
			at: "POST /workspaces", tag: "Workspaces", calls: "Workspaces.CreateWorkspace", fails: conflict,
			summary: "Create a workspace", text: "Nobody can use it before a role allows the tools `files_*` for `workspace/<slug>`.", answer: "The new workspace.",
			example: `{"slug": "reports", "name": "Reports", "description": "Monthly reports as Markdown", "project": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7", "max_file_size": 1048576}`,
		}, func(w *admin.Workspace) string { return "/workspaces/" + w.Slug },
			func(ctx context.Context, c caller, in *struct{ Body newWorkspace }) (*admin.Workspace, error) {
				e, err := in.Body.edit()
				if err != nil {
					return nil, err
				}
				return c.Workspaces.CreateWorkspace(ctx, c.p, e)
			}),
		read(about{
			at: "GET /workspaces/{slug}", tag: "Workspaces", calls: "Workspaces.Workspace", fails: missing,
			summary: "Read a workspace", answer: "The workspace with what it holds, and what you can do with it.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.WorkspaceDetail, error) {
			return c.Workspaces.Workspace(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "PATCH /workspaces/{slug}", tag: "Workspaces", calls: "Workspaces.UpdateWorkspace", reads: "Workspaces.Workspace", fails: missingConflict,
			summary: "Change a workspace", answer: "The workspace as it is now.", example: `{"read_only": true}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body workspaceChange
		},
		) (*admin.Workspace, error) {
			if err := workspaceLimits(in.Body.MaxBytes, in.Body.MaxFiles, in.Body.MaxFileSize, in.Body.TrashDays); err != nil {
				return nil, err
			}
			now, err := c.Workspaces.Workspace(ctx, c.p, in.Slug)
			if err != nil {
				return nil, err
			}
			return c.Workspaces.UpdateWorkspace(ctx, c.p, in.Slug, in.Body.apply(&now.Workspace))
		}),
		act(about{
			at: "DELETE /workspaces/{slug}", tag: "Workspaces", calls: "Workspaces.DeleteWorkspace", fails: missingConflict,
			summary: "Delete a workspace", text: "Its files and its trash are deleted for good a little later. The files of a share stay where they are.",
		}, func(ctx context.Context, c caller, in *bySlug) error {
			return c.Workspaces.DeleteWorkspace(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "GET /mounts", tag: "Workspaces", calls: "Workspaces.Mounts",
			summary: "List the shares for new workspaces", text: "Whoever runs the server makes them available. This needs `admin:tools` in some project.", answer: "The names of the shares.",
		}, func(ctx context.Context, c caller, _ *struct{}) (list[string], error) {
			return listOf(c.Workspaces.Mounts(ctx, c.p))
		}),
	}
}

func workspaceFiles() []operation {
	return []operation{
		read(about{
			at: "GET /workspaces/{slug}/files", tag: "Files", calls: "Files.Files", fails: decided(),
			summary: "List a folder", text: "With `search`, the answer has every file below the folder whose name contains the text.", answer: "A page of files and folders. Paths that your roles do not allow are left out.",
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			page
			Path string `query:"path" doc:"The folder. Without it, the top of the workspace."`
		},
		) (admin.Page[admin.File], error) {
			return c.Files.Files(ctx, c.p, in.Slug, admin.FileListing{Listing: in.listing(), Path: in.Path})
		}),
		read(about{
			at: "GET /workspaces/{slug}/text", tag: "Files", calls: "Files.FileText", fails: decided(),
			summary: "Read the beginning of a file", answer: "The file with its hash and, when it is a text, its beginning.",
		}, func(ctx context.Context, c caller, in *inWorkspace) (*admin.FileText, error) {
			return c.Files.FileText(ctx, c.p, in.Slug, in.Path)
		}),
		download(about{
			at: "GET /workspaces/{slug}/content", id: "downloadFile", tag: "Files", calls: "Files.Download", fails: decided(core.Conflict), within: transferWait,
			summary: "Download a file", text: "If the file changes while it is sent, the connection ends early.", answer: "The content.",
		}, func(ctx context.Context, c caller, in *inWorkspace, begin func(string) io.Writer) error {
			return c.Files.Download(ctx, c.p, in.Slug, in.Path, func(f admin.File) io.Writer { return begin(f.Path) })
		}),
		read(about{
			at: "PUT /workspaces/{slug}/content", id: "uploadFile", tag: "Files", calls: "Files.Upload", fails: decided(core.Conflict),
			maxBody: admin.MaxUpload, bodyWithin: transferWait, within: transferWait + time.Minute,
			summary: "Upload a file", text: "Send the content as it is. A new file needs nothing else. To replace one, send the hash of the content that you have read, and nobody else's change is lost.",
			answer: "The file as it is now, with its new hash.",
		}, func(ctx context.Context, c caller, in *struct {
			inWorkspace
			SHA256  string `query:"sha256" doc:"The SHA-256 of the content that you replace, in hexadecimal digits. If the file has another one, the answer is 409."`
			Replace bool   `query:"replace" doc:"With true, whatever is there is replaced."`
			Content content
		},
		) (*admin.File, error) {
			return c.Files.Upload(ctx, c.p, in.Slug, admin.Upload{Path: in.Path, Content: in.Content, Size: in.Content.size, IfMatch: in.SHA256, Replace: in.Replace})
		}),
		act(about{
			at: "DELETE /workspaces/{slug}/files", tag: "Files", calls: "Files.DeleteFile", fails: decided(core.Conflict),
			summary: "Delete a file or a folder", text: "It goes to the trash, with everything in it.",
		}, func(ctx context.Context, c caller, in *struct {
			inWorkspace
			SHA256 string `query:"sha256" doc:"The SHA-256 of the content that you have read. If the file has another one, nothing is deleted."`
		},
		) error {
			return c.Files.DeleteFile(ctx, c.p, in.Slug, in.Path, in.SHA256)
		}),
		read(about{
			at: "POST /workspaces/{slug}/folders", tag: "Files", calls: "Files.MakeFolder", fails: decided(core.Conflict),
			summary: "Make a folder", answer: "The folder.", example: `{"path": "reports/2026"}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body newFolder
		},
		) (*admin.File, error) {
			return c.Files.MakeFolder(ctx, c.p, in.Slug, in.Body.Path)
		}),
		read(about{
			at: "POST /workspaces/{slug}/moves", tag: "Files", calls: "Files.MoveFile", fails: decided(core.Conflict),
			summary: "Move or rename a file or a folder", answer: "The file at its new path.", example: `{"from": "drafts/summary.md", "to": "reports/2026/summary.md"}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body newMove
		},
		) (*admin.File, error) {
			return c.Files.MoveFile(ctx, c.p, in.Slug, in.Body.From, in.Body.To)
		}),
		read(about{
			at: "GET /workspaces/{slug}/trash", tag: "Files", calls: "Files.Trash", fails: decided(),
			summary: "List the trash", answer: "A page of what was deleted, the newest first.",
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			slice
			Path string `query:"path" doc:"Only what was below this folder. It is needed when your roles name paths."`
		},
		) (admin.Page[admin.TrashEntry], error) {
			return c.Files.Trash(ctx, c.p, in.Slug, admin.FileListing{Listing: page{slice: in.slice}.listing(), Path: in.Path})
		}),
		read(about{
			at: "POST /workspaces/{slug}/trash/{id}", tag: "Files", calls: "Files.RestoreFile", fails: decided(core.Conflict),
			summary: "Bring something back from the trash", answer: "The file or folder where it is now.", example: `{"path": "reports/2026/summary.md"}`,
		}, func(ctx context.Context, c caller, in *struct {
			inTrash
			Body newRestore
		},
		) (*admin.File, error) {
			return c.Files.RestoreFile(ctx, c.p, in.Slug, in.ID, in.Body.Path, in.Body.To)
		}),
		act(about{
			at: "DELETE /workspaces/{slug}/trash/{id}", tag: "Files", calls: "Files.PurgeFile", fails: decided(),
			summary: "Delete something in the trash for good",
		}, func(ctx context.Context, c caller, in *struct {
			inTrash
			Path string `query:"path" doc:"Where the entry was, as the list shows it. It is needed when your roles name paths."`
		},
		) error {
			return c.Files.PurgeFile(ctx, c.p, in.Slug, in.ID, in.Path)
		}),
	}
}

func repositories() []operation {
	return []operation{
		read(about{
			at: "GET /repositories", tag: "Repositories", calls: "Repositories.Repositories",
			summary: "List repositories", answer: "A page of the repositories that you may see, with the state of their mirrors.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Project uuid.UUID `query:"project" doc:"Only repositories of the project with this id."`
		},
		) (admin.Page[admin.Repository], error) {
			return c.Repositories.Repositories(ctx, c.p, admin.ResourceFilter{Listing: in.listing(), Project: in.Project})
		}),
		create(about{
			at: "POST /repositories", tag: "Repositories", calls: "Repositories.CreateRepository", fails: conflict, maxBody: repositoryBody,
			summary: "Add a repository", text: "The first sync begins at once. Read the repository a little later to see whether the address and the credential work.", answer: "The new repository.",
			example: `{"slug": "shop", "name": "Shop", "project": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7", "url": "https://git.example.com/team/shop.git", "auth": "basic", ` +
				`"username": "gatehouse", "credential": "the-access-token"}`,
		}, func(r *admin.Repository) string { return "/repositories/" + r.Slug },
			func(ctx context.Context, c caller, in *struct{ Body newRepository }) (*admin.Repository, error) {
				e, err := in.Body.edit()
				if err != nil {
					return nil, err
				}
				return c.Repositories.CreateRepository(ctx, c.p, e)
			}),
		read(about{
			at: "GET /repositories/{slug}", tag: "Repositories", calls: "Repositories.Repository", fails: missing,
			summary: "Read a repository", answer: "The repository with the state of its mirror, and what you can do with it.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.Repository, error) {
			return c.Repositories.Repository(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "PATCH /repositories/{slug}", tag: "Repositories", calls: "Repositories.UpdateRepository", reads: "Repositories.Repository", fails: missingConflict, maxBody: repositoryBody,
			summary: "Change a repository", answer: "The repository as it is now.",
			text: "When a credential is stored, a change of url, auth, username, host_key, ca or networks needs `credential` again. Otherwise somebody who does not know it could have it " +
				"sent to another address.",
			example: `{"sync_minutes": 60}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body repositoryChange
		},
		) (*admin.Repository, error) {
			if err := repositoryLimits(in.Body.SyncMinutes, in.Body.MaxBytes); err != nil {
				return nil, err
			}
			now, err := c.Repositories.Repository(ctx, c.p, in.Slug)
			if err != nil {
				return nil, err
			}
			return c.Repositories.UpdateRepository(ctx, c.p, in.Slug, in.Body.apply(now))
		}),
		act(about{
			at: "DELETE /repositories/{slug}", tag: "Repositories", calls: "Repositories.DeleteRepository", fails: missingConflict,
			summary: "Delete a repository", text: "This deletes the mirror and the stored credential. Nothing happens at the Git host.",
		}, func(ctx context.Context, c caller, in *bySlug) error {
			return c.Repositories.DeleteRepository(ctx, c.p, in.Slug)
		}),
		act(about{
			at: "POST /repositories/{slug}/syncs", tag: "Repositories", calls: "Repositories.SyncRepository", fails: missingConflict,
			summary: "Ask for a sync now", text: "The answer does not wait for it. This needs `admin:tools` or `admin:maintenance` for `repo/<slug>`.",
		}, func(ctx context.Context, c caller, in *bySlug) error {
			return c.Repositories.SyncRepository(ctx, c.p, in.Slug)
		}),
	}
}

// resourceTexts belongs to memberTexts, resourceWords to words.
var (
	resourceTexts = map[string]string{ //nolint:gosec // G101: texts about credentials, and no credentials
		"Workspace.slug":              "Short name, which tools and roles use. It never changes.",
		"Workspace.mount":             "The share that has the files. Without it, they are in a folder of their own.",
		"Workspace.max_bytes":         "How much all files may hold together with the trash. It is 0 for somebody who may not see the settings, like the other limits.",
		"Workspace.max_file_size":     "The largest file, in bytes.",
		"Workspace.deny":              "Patterns of paths that nobody can read or write.",
		"Workspace.read_only":         "Nobody can change a file.",
		"Workspace.trash_days":        "How long a deleted file stays in the trash.",
		"WorkspaceDetail.usage":       "What the workspace holds. It is missing when `problem` is there.",
		"WorkspaceDetail.problem":     "Why the files cannot be reached now.",
		"WorkspaceDetail.may":         "What you can do here. A tool can still refuse one path.",
		"Usage.bytes":                 "All files with the trash.",
		"Usage.trash_bytes":           "The trash alone.",
		"WorkspaceRights.settings":    "See the settings. Without it they are missing in this answer.",
		"WorkspaceRights.manage":      "Change the settings, and delete the workspace.",
		"WorkspaceRights.browse":      "List folders and read files.",
		"WorkspaceRights.write":       "Upload files and change their content.",
		"WorkspaceRights.make_folder": "Make folders.",
		"WorkspaceRights.move":        "Move and rename files and folders.",
		"WorkspaceRights.restore":     "Bring files back from the trash.",
		"WorkspaceRights.write_paths": "The same for writing: the paths that your roles name, when you cannot write everywhere.",
		"WorkspaceRights.delete":      "Move files to the trash.",
		"WorkspaceRights.trash":       "See the trash.",
		"WorkspaceRights.purge":       "Delete for good what is in the trash.",
		"WorkspaceRights.paths":       "The paths that your roles name, when they do not allow the whole workspace.",
		"File.sha256":                 "The hash of the content, in hexadecimal digits. Lists do not have it.",
		"FileText.text":               "The beginning of the content. It is missing for a binary file.",
		"FileText.binary":             "The content is no text in UTF-8.",
		"FileText.cut":                "The file has more than this answer.",
		"TrashEntry.path":             "Where it was.",
		"Repository.slug":             "Short name, which tools and roles use. It never changes.",
		"Repository.url":              "Where the repository is. It is missing for somebody who may only use the tools, like the other settings.",
		"Repository.auth":             "How Gatehouse signs in at the Git host: not at all, with a user name and a password or token, or with an SSH key.",
		"Repository.has_credential":   "Whether a credential is stored. It is never shown.",
		"Repository.host_key":         "The keys of an SSH host.",
		"Repository.ca":               "Certificates of the authorities of the host, as PEM text.",
		"Repository.networks":         "Private networks that this repository may connect to.",
		"Repository.sync_minutes":     "How often the mirror gets what is new.",
		"Repository.max_bytes":        "The largest mirror, in bytes.",
		"Repository.may":              "What you can do here.",
		"RepositoryRights.settings":   "See the settings, and why a sync has failed.",
		"RepositoryRights.manage":     "Change the settings, and delete the repository.",
		"RepositoryRights.sync":       "Ask for a sync.",
		"RepositoryRights.browse":     "Read the content.",
		"RepositoryRights.paths":      "The paths that your roles name, when they do not allow the whole repository.",
		"RepositorySync.state":        "never: there was no sync yet; waiting: one begins soon; running; ok; failed: the mirror still has what the last good one brought.",
		"RepositorySync.succeeded_at": "The end of the last good one: how old the content can be.",
		"RepositorySync.next_at":      "When the next one is due.",
		"RepositorySync.error":        "Why the last one failed, and what to do about it.",
		"RepositorySync.failures":     "How many failed in a row. After each one, the next try waits longer.",
		"RepositorySync.default_ref":  "The default branch.",
		"RepositorySync.refs":         "How many branches and tags there are.",
		"RepositorySync.bytes":        "The size of the mirror.",
	}
	resourceWords = map[reflect.Type][]string{
		reflect.TypeFor[admin.RepositoryAuth](): texts(admin.RepositoryPublic, admin.RepositoryBasic, admin.RepositoryKey),
		reflect.TypeFor[admin.SyncState]():      texts(admin.SyncNever, admin.SyncWaiting, admin.SyncRunning, admin.SyncOK, admin.SyncFailed),
	}
)
