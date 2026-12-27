// Package files has the tools with which apps, and people in the browser, read and change the files of workspaces. The files are on the datanode. It
// checks every path once more and keeps the limits of the workspace, but it does not know who asks.
//
// Three places decide what a caller gets: Target puts the path into its one spelling and finds the project, the engine asks the policy about that
// path, and the handlers here ask it again about every other path that a result would show or a change would touch.
package files

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tools/files/db"
	"example.com/gatehouse/internal/tools/toolkit"
)

// The names of the tools. The services behind the pages and the REST API call them by these.
const (
	Workspaces    = "files_workspaces"
	List          = "files_list"
	Stat          = "files_stat"
	Search        = "files_search"
	Read          = "files_read"
	Write         = "files_write"
	Patch         = "files_patch"
	MakeDirectory = "files_make_directory"
	Move          = "files_move"
	Delete        = "files_delete"
	Trash         = "files_trash"
	Restore       = "files_restore"
	Purge         = "files_purge"
)

// Reading are the tools that show something of a workspace. Whoever may use one of them there knows that the workspace exists.
var Reading = []string{List, Stat, Search, Read}

const workspaceArg = "workspace"

// Options are the parts that the tools work with.
type Options struct {
	toolkit.Kit
	Datanode grpc.ClientConnInterface // nil: the installation has none, and there are no tools
}

// Provider returns what puts the tools into the catalogue. It reads the workspaces with every snapshot, so a call asks the database nothing.
func Provider(o Options) (snapshot.Provider, error) {
	if o.Datanode == nil {
		return nil, nil
	}
	if err := o.Check(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, tx pgx.Tx, log *slog.Logger) ([]*catalog.Tool, error) {
		rows, err := db.New(tx).Workspaces(ctx)
		if err != nil {
			return nil, fmt.Errorf("workspaces: %w", err)
		}
		list := make([]Workspace, 0, len(rows))
		for _, r := range rows {
			if _, err := pathspec.CompileSet("deny", r.Deny); err != nil {
				// The service refuses such a pattern, so this row was written by somebody else. Whom it was meant to keep out, nobody knows.
				log.ErrorContext(ctx, "a workspace is left out: its deny patterns cannot be read", "workspace", r.Slug, "error", core.Public(err).Message)
				continue
			}
			list = append(list, Workspace{r.ProjectID, r.Slug, r.Name, r.Description, Settings{
				ID: r.ID, Mount: r.Mount, MaxBytes: r.MaxBytes, MaxFiles: r.MaxFiles, MaxFileSize: r.MaxFileSize, Deny: r.Deny, ReadOnly: r.ReadOnly,
			}})
		}
		return Tools(&o.Kit, o.Datanode, list), nil
	}, nil
}

// Tools makes the tools for some workspaces, sorted by slug. Provider does it with those of the database.
func Tools(k *toolkit.Kit, datanode grpc.ClientConnInterface, list []Workspace) []*catalog.Tool {
	s := &set{kit: k, node: datanodev1.NewWorkspaceServiceClient(datanode), bySlug: make(map[string]*workspace, len(list))}
	for i := range list {
		x := &list[i]
		w := &workspace{project: x.Project, slug: x.Slug, name: x.Name, description: x.Description, message: Message(&x.Settings)}
		s.list, s.bySlug[x.Slug] = append(s.list, w), w
	}
	return s.tools()
}

// Workspace is what the tools know about a workspace.
type Workspace struct {
	Project                 uuid.UUID
	Slug, Name, Description string
	Settings
}

// Settings are what the datanode has to know about a workspace.
type Settings struct {
	ID          uuid.UUID
	Mount       string
	MaxBytes    int64
	MaxFiles    int32
	MaxFileSize int64
	Deny        []string
	ReadOnly    bool
}

// Message makes the part of a request that names a workspace.
func Message(s *Settings) *datanodev1.Workspace {
	return datanodev1.Workspace_builder{
		Id: proto.String(s.ID.String()), Mount: proto.String(s.Mount), MaxBytes: proto.Int64(s.MaxBytes), MaxFiles: proto.Int32(s.MaxFiles),
		MaxFileSize: proto.Int64(s.MaxFileSize), Deny: s.Deny, ReadOnly: proto.Bool(s.ReadOnly),
	}.Build()
}

type workspace struct {
	project                 uuid.UUID
	slug, name, description string
	message                 *datanodev1.Workspace // shared by all calls; nobody changes it
}

// set is what the tools of one snapshot work with. It never changes.
type set struct {
	kit    *toolkit.Kit
	node   datanodev1.WorkspaceServiceClient
	list   []*workspace // by slug
	bySlug map[string]*workspace
}

// tools binds all tools to the workspaces of a snapshot.
func (s *set) tools() []*catalog.Tool {
	return []*catalog.Tool{
		listWorkspaces.Bind(s, nil), list.Bind(s, target), stat.Bind(s, target), search.Bind(s, target), read.Bind(s, target), write.Bind(s, target),
		patch.Bind(s, target), makeDirectory.Bind(s, target), move.Bind(s, targetOfMove), remove.Bind(s, target), trash.Bind(s, target),
		restore.Bind(s, targetOfMove), purge.Bind(s, target),
	}
}

// target is the Target of all tools but files_workspaces. The path comes first: whether it can be read must not depend on whether the workspace
// exists.
func target(s *set, args map[string]any) (toolkit.Aim, error) {
	if err := toolkit.CleanPath(args, toolkit.PathArg); err != nil {
		return toolkit.Aim{}, err
	}
	slug, _ := args[workspaceArg].(string)
	w := s.bySlug[slug]
	if w == nil {
		return toolkit.Aim{}, core.Missing("workspace")
	}
	return toolkit.Aim{Project: w.project, Args: args, Object: w.message.GetId()}, nil
}

// targetOfMove is for the tools with a second path. The policy decides about "path" in the engine, and about "to" in the handler.
func targetOfMove(s *set, args map[string]any) (toolkit.Aim, error) {
	if err := toolkit.CleanPath(args, "to"); err != nil {
		return toolkit.Aim{}, err
	}
	return target(s, args)
}

// of finds the workspace of a call that Target has seen.
func (s *set) of(call *catalog.Call) (*workspace, error) {
	slug, _ := call.Args[workspaceArg].(string)
	if w := s.bySlug[slug]; w != nil {
		return w, nil
	}
	return nil, core.Missing("workspace")
}

// changeable finds the workspace of a call that changes something.
func (s *set) changeable(call *catalog.Call) (*workspace, error) {
	w, err := s.of(call)
	if err == nil && w.message.GetReadOnly() {
		return nil, core.Errorf(core.Forbidden, "the workspace %s can only be read; an administrator can change that", w.slug)
	}
	return w, err
}

// needPath refuses the top where a tool needs a file or a folder.
func needPath(path string) error {
	if path != "" {
		return nil
	}
	e := core.Errorf(core.Invalid, `name a file or a folder: the path must not be empty`)
	e.Field = toolkit.PathArg
	return e
}

// lost is for whoever hears "not found".
const lost = Workspaces + " says which workspaces and paths are open to you"

// Entry is a file or a folder in a result.
type Entry struct {
	Path       string    `json:"path"`
	Directory  bool      `json:"directory,omitzero"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at,omitzero"`
	SHA256     string    `json:"sha256,omitzero"`
}

const entryProperties = `"path": {"type": "string"},
    "directory": {"type": "boolean", "description": "True for a folder."},
    "size": {"type": "integer", "description": "In bytes."},
    "modified_at": {"type": "string"},
    "sha256": {"type": "string", "description": "Of the whole content. Send it as if_match to change exactly this version."}`

func entry(e *datanodev1.Entry) Entry {
	out := Entry{Path: e.GetPath(), Directory: e.GetDirectory(), Size: e.GetSize(), SHA256: e.GetSha256()}
	if e.HasModifiedAt() {
		out.ModifiedAt = e.GetModifiedAt().AsTime().Truncate(time.Second)
	}
	return out
}

// line is an entry in a list for a model.
func (e *Entry) line() string {
	if e.Directory {
		return e.Path + "/\n"
	}
	return fmt.Sprintf("%s\t%d bytes\t%s\n", e.Path, e.Size, toolkit.Stamp(e.ModifiedAt))
}

// query is the question whether a caller could use a tool in a workspace.
func (w *workspace) query(now time.Time) authz.Query {
	return authz.Query{Project: w.project, Args: map[string]any{workspaceArg: w.slug}, Scopes: []string{core.ScopeFilesRead}, Now: now}
}

// Listed is what files_workspaces says.
type Listed struct {
	Workspaces []Listing `json:"workspaces"`
	Next       string    `json:"next_cursor,omitzero"`
}

// Listing is a workspace as somebody sees it who may use it.
type Listing struct {
	Workspace   string   `json:"workspace"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitzero"`
	Writable    bool     `json:"writable"`
	Paths       []string `json:"paths,omitzero"`
	Limited     bool     `json:"limited,omitzero"`
	WritePaths  []string `json:"write_paths,omitzero"`
}

type listingArgs struct {
	Search string `json:"search"`
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor"`
}

var listWorkspaces = toolkit.Define(catalog.Tool{
	Name: Workspaces, Title: "List workspaces",
	Description: "Lists the workspaces (shared folders for files) that you can use, with the names that the other files_ tools take as workspace. Use it first when " +
		"you do not know the name, or when a call says that something is not found: a workspace marked as limited opens only the paths that are listed for it. It also says where you can write.",
	Family: catalog.Files, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead}, Idempotent: true, Anywhere: true, Timeout: 10 * time.Second,
}, `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "search": {"type": "string", "maxLength": 200, "description": "Part of a name or a description. Leave it out for all workspaces."},
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
    "cursor": {"type": "string", "maxLength": 100, "description": "next_cursor of the last result, for the next page."}
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["workspaces"],
  "properties": {
    "workspaces": {"type": "array", "items": {
      "type": "object",
      "additionalProperties": false,
      "required": ["workspace", "name", "writable"],
      "properties": {
        "workspace": {"type": "string", "description": "The argument workspace of the other tools."},
        "name": {"type": "string"},
        "description": {"type": "string"},
        "writable": {"type": "boolean", "description": "Whether you can change files there, at least some."},
        "limited": {"type": "boolean", "description": "True when your rights depend on paths. The top of such a workspace cannot be listed: name a folder."},
        "paths": {"type": "array", "items": {"type": "string"}, "description": "The paths that are open to you in a limited workspace, unless this is missing. ** stands for everything below."},
        "write_paths": {"type": "array", "items": {"type": "string"}, "description": "The paths where you can write, when that is not everywhere."}
      }
    }},
    "next_cursor": {"type": "string", "description": "There are more. Call again with this as cursor."}
  }
}`, func(_ context.Context, s *set, call *catalog.Call, in listingArgs) (*Listed, error) {
	snap, err := s.kit.Snapshots()
	if err != nil {
		return nil, err
	}
	now, needle := s.kit.Now(), strings.ToLower(in.Search)
	out := &Listed{Workspaces: []Listing{}}
	for _, w := range s.list {
		if w.slug <= in.Cursor && in.Cursor != "" || needle != "" && !w.fits(needle) {
			continue
		}
		q := w.query(now)
		if !toolkit.Usable(snap.Policy, call.Principal, q, Reading...) {
			continue
		}
		if len(out.Workspaces) == cmp.Or(in.Limit, 50) {
			out.Next = out.Workspaces[len(out.Workspaces)-1].Workspace // the caller has seen it, so it can be read by anybody
			break
		}
		l := Listing{Workspace: w.slug, Name: w.name, Description: w.description}
		for _, tool := range []string{Write, Patch} {
			if l.Writable = !w.message.GetReadOnly() && toolkit.Usable(snap.Policy, call.Principal, q, tool); l.Writable {
				l.WritePaths, _ = toolkit.Paths(snap.Policy, call.Principal, q, tool)
				break
			}
		}
		if l.Limited = !toolkit.Allowed(snap.Policy, call.Principal, q, List); l.Limited {
			l.Paths, _ = toolkit.Paths(snap.Policy, call.Principal, q, List)
		}
		out.Workspaces = append(out.Workspaces, l)
	}
	return out, nil
})

func (w *workspace) fits(needle string) bool {
	return slices.ContainsFunc([]string{w.slug, w.name, w.description}, func(s string) bool { return strings.Contains(strings.ToLower(s), needle) })
}

func (o *Listed) Partial() bool { return o.Next != "" }

func (o *Listed) Text(m *toolkit.Marks) string {
	if len(o.Workspaces) == 0 {
		return "There is no workspace that you can use here. If there should be one, the person has to ask an administrator for the right to use it."
	}
	var b strings.Builder
	for _, w := range o.Workspaces {
		b.WriteString(w.Workspace + "\t" + toolkit.OneLine(w.Name))
		if !w.Writable {
			b.WriteString("\tread only")
		}
		if w.Limited && len(w.Paths) > 0 {
			b.WriteString("\tlimited to: " + strings.Join(w.Paths, ", "))
		} else if w.Limited {
			b.WriteString("\tlimited: name a folder, the top cannot be listed")
		}
		if len(w.WritePaths) > 0 {
			b.WriteString("\tyou can write at: " + strings.Join(w.WritePaths, ", "))
		}
		if w.Description != "" {
			b.WriteString("\t" + toolkit.OneLine(w.Description))
		}
		b.WriteByte('\n')
	}
	text := fmt.Sprintf("%s that you can use. The first word is the argument workspace.\n", toolkit.Count(len(o.Workspaces), "workspace")) + m.Quote("workspaces", b.String())
	return text + toolkit.More(o.Next, Workspaces)
}
