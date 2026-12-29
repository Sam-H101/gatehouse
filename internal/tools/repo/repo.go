// Package repo has the tools with which apps read the repositories that Gatehouse mirrors. They answer from the mirrors on the datanode, never from
// the Git host, and change nothing.
//
// The engine decides about the path that a call names. Whatever a result has beyond that path is decided here, file by file: entries of a tree,
// matches of a search, files of a difference, and the commits of a history, which belong to the files that they changed.
package repo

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
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tools/repo/db"
	"example.com/gatehouse/internal/tools/toolkit"
)

// The names of the tools.
const (
	List   = "repo_list"
	Refs   = "repo_refs"
	Tree   = "repo_tree"
	Read   = "repo_read"
	Search = "repo_search"
	Log    = "repo_log"
	Diff   = "repo_diff"
	Blame  = "repo_blame"
)

// Reading are the tools that show something of a repository. Whoever may use one of them there knows that the repository exists.
var Reading = []string{Refs, Tree, Read, Search, Log, Diff, Blame}

const repoArg = "repo"

// Options are the parts that the tools work with.
type Options struct {
	toolkit.Kit
	Datanode grpc.ClientConnInterface // nil: the installation has none, and there are no tools
}

// Provider returns what puts the tools into the catalogue. It reads the repositories with every snapshot, so a call asks the database nothing.
func Provider(o Options) (snapshot.Provider, error) {
	if o.Datanode == nil {
		return nil, nil
	}
	if err := o.Check(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, tx pgx.Tx, _ *slog.Logger) ([]*catalog.Tool, error) {
		rows, err := db.New(tx).Repositories(ctx)
		if err != nil {
			return nil, fmt.Errorf("repositories: %w", err)
		}
		list := make([]Repository, len(rows))
		for i, r := range rows {
			list[i] = Repository{r.ID, r.ProjectID, r.Slug, r.Name, r.Description}
		}
		return Tools(&o.Kit, o.Datanode, list), nil
	}, nil
}

// Tools makes the tools for some repositories, sorted by slug. Provider does it with those of the database.
func Tools(k *toolkit.Kit, datanode grpc.ClientConnInterface, list []Repository) []*catalog.Tool {
	s := &set{kit: k, node: datanodev1.NewRepositoryServiceClient(datanode), bySlug: make(map[string]*repository, len(list))}
	for _, x := range list {
		r := &repository{id: proto.String(x.ID.String()), project: x.Project, slug: x.Slug, name: x.Name, description: x.Description}
		s.list, s.bySlug[x.Slug] = append(s.list, r), r
	}
	return s.tools()
}

// Repository is what the tools know about a repository.
type Repository struct {
	ID, Project             uuid.UUID
	Slug, Name, Description string
}

type repository struct {
	id                      *string // as the messages take it
	project                 uuid.UUID
	slug, name, description string
}

// set is what the tools of one snapshot work with. It never changes.
type set struct {
	kit    *toolkit.Kit
	node   datanodev1.RepositoryServiceClient
	list   []*repository // by slug
	bySlug map[string]*repository
}

func (s *set) tools() []*catalog.Tool {
	return []*catalog.Tool{
		list.Bind(s, nil), refs.Bind(s, target), tree.Bind(s, target), read.Bind(s, target), search.Bind(s, target), history.Bind(s, target),
		diff.Bind(s, target), blame.Bind(s, target),
	}
}

// target is the Target of all tools but repo_list. The path comes first: whether it can be read must not depend on whether the repository exists.
func target(s *set, args map[string]any) (toolkit.Aim, error) {
	if err := toolkit.CleanPath(args, toolkit.PathArg); err != nil {
		return toolkit.Aim{}, err
	}
	slug, _ := args[repoArg].(string)
	r := s.bySlug[slug]
	if r == nil {
		return toolkit.Aim{}, core.Missing("repository")
	}
	return toolkit.Aim{Project: r.project, Args: args, Object: *r.id}, nil
}

// of finds the repository of a call that Target has seen.
func (s *set) of(call *catalog.Call) (*repository, error) {
	slug, _ := call.Args[repoArg].(string)
	if r := s.bySlug[slug]; r != nil {
		return r, nil
	}
	return nil, core.Missing("repository")
}

func needPath(path string) error {
	if path != "" {
		return nil
	}
	return toolkit.Field(core.Errorf(core.Invalid, "name a file: the path must not be empty"), toolkit.PathArg)
}

// missing helps a caller to go on after a wrong name.
func missing(err error) error {
	return toolkit.Advise(err, core.NotFound, "repo_refs lists branches and tags, repo_tree lists files")
}

func reading(name, title, description string) catalog.Tool {
	return catalog.Tool{Name: name, Title: title, Description: description, Family: catalog.Repo, Scopes: []string{core.ScopeRepoRead}, Idempotent: true, Lost: List + " says which repositories and paths are open to you"}
}

func quoting(t catalog.Tool) catalog.Tool { t.Quotes = Read; return t }

// The arguments that several tools have, as JSON Schema.
const (
	repoProperty   = `"repo": {"type": "string", "minLength": 1, "maxLength": 63, "description": "Name of the repository, as repo_list lists it."}`
	refProperty    = `"ref": {"type": "string", "maxLength": 300, "description": "Branch, tag or full commit id. Leave it out for the default branch."}`
	folderProperty = `"path": {"type": "string", "maxLength": 1024, "description": "Folder or file, relative to the top of the repository, such as internal/api. Leave it out for all of it."}`
	fileProperty   = `"path": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "File, relative to the top of the repository, such as docs/plan.md."}`
	cursorProperty = `"cursor": {"type": "string", "maxLength": 4096, "description": "next_cursor of the last result, for the next page. The other arguments stay the same."}`
	nextProperty   = `"next_cursor": {"type": "string", "description": "There are more. Call again with this as cursor."}`
	commitProperty = `"commit": {"type": "string", "description": "The commit that this is about."}`
)

// ---- repo_list ----

// Listed is what repo_list returns.
type Listed struct {
	Repositories []Listing `json:"repositories"`
	Next         string    `json:"next_cursor,omitzero"`
}

// Listing is a repository as somebody sees it who may use it.
type Listing struct {
	Repo        string   `json:"repo"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitzero"`
	Limited     bool     `json:"limited,omitzero"`
	Paths       []string `json:"paths,omitzero"`
}

type listArgs struct {
	Search string `json:"search"`
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor"`
}

var list = toolkit.Define(catalog.Tool{
	Name: List, Title: "List repositories",
	Description: "Lists the Git repositories that you can read, with the names that the other repo_ tools take as repo. Use it first when you do not know the name, or when " +
		"a call says that something is not found: a repository marked as limited opens only the paths that are listed for it.",
	Family: catalog.Repo, Scopes: []string{core.ScopeMCP, core.ScopeRepoRead}, Idempotent: true, Anywhere: true, Timeout: 10 * time.Second,
}, `{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "search": {"type": "string", "maxLength": 200, "description": "Part of a name or a description. Leave it out for all repositories."},
    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
    "cursor": {"type": "string", "maxLength": 100, "description": "next_cursor of the last result, for the next page."}
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["repositories"],
  "properties": {
    "repositories": {"type": "array", "items": {
      "type": "object",
      "additionalProperties": false,
      "required": ["repo", "name"],
      "properties": {
        "repo": {"type": "string", "description": "The argument repo of the other tools."},
        "name": {"type": "string"},
        "description": {"type": "string"},
        "limited": {"type": "boolean", "description": "True when your rights depend on paths. The top of such a repository cannot be listed: name a folder."},
        "paths": {"type": "array", "items": {"type": "string"}, "description": "The paths that are open to you in a limited repository, unless this is missing. ** stands for everything below."}
      }
    }},
    `+nextProperty+`
  }
}`, func(_ context.Context, s *set, call *catalog.Call, in listArgs) (*Listed, error) {
	snap, err := s.kit.Snapshots()
	if err != nil {
		return nil, err
	}
	now, needle := s.kit.Now(), strings.ToLower(in.Search)
	out := &Listed{Repositories: []Listing{}}
	for _, r := range s.list {
		if r.slug <= in.Cursor && in.Cursor != "" || needle != "" && !r.fits(needle) {
			continue
		}
		q := authz.Query{Project: r.project, Args: map[string]any{repoArg: r.slug}, Scopes: []string{core.ScopeRepoRead}, Now: now}
		if !toolkit.Usable(snap.Policy, call.Principal, q, Reading...) {
			continue
		}
		if len(out.Repositories) == cmp.Or(in.Limit, 50) {
			out.Next = out.Repositories[len(out.Repositories)-1].Repo // the caller has seen it, so it can be read by anybody
			break
		}
		l := Listing{Repo: r.slug, Name: r.name, Description: r.description}
		if l.Limited = !toolkit.Allowed(snap.Policy, call.Principal, q, Tree); l.Limited {
			l.Paths, _ = toolkit.Paths(snap.Policy, call.Principal, q, Tree)
		}
		out.Repositories = append(out.Repositories, l)
	}
	return out, nil
})

func (r *repository) fits(needle string) bool {
	return slices.ContainsFunc([]string{r.slug, r.name, r.description}, func(s string) bool { return strings.Contains(strings.ToLower(s), needle) })
}

func (o *Listed) Partial() bool { return o.Next != "" }

func (o *Listed) Text(m *toolkit.Marks) string {
	if len(o.Repositories) == 0 {
		return "There is no repository that you can read here. If there should be one, the person has to ask an administrator for the right to use it."
	}
	var b strings.Builder
	for _, r := range o.Repositories {
		b.WriteString(r.Repo + "\t" + toolkit.OneLine(r.Name))
		if r.Limited && len(r.Paths) > 0 {
			b.WriteString("\tlimited to: " + strings.Join(r.Paths, ", "))
		} else if r.Limited {
			b.WriteString("\tlimited: name a folder, the top cannot be listed")
		}
		if r.Description != "" {
			b.WriteString("\t" + toolkit.OneLine(r.Description))
		}
		b.WriteByte('\n')
	}
	return toolkit.Count(len(o.Repositories), "repository") + " that you can read. The first word is the argument repo.\n" + m.Quote("repositories", b.String()) +
		toolkit.More(o.Next, List)
}

// ---- repo_refs ----

type refsArgs struct {
	Repo   string `json:"repo"`
	Prefix string `json:"prefix"`
	Limit  int    `json:"limit"`
	Cursor string `json:"cursor"`
}

// References is what repo_refs returns.
type References struct {
	Default string      `json:"default,omitzero"`
	Refs    []Reference `json:"refs"`
	Next    string      `json:"next_cursor,omitzero"`
}

// Reference is a branch or a tag.
type Reference struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Commit      string    `json:"commit"`
	CommittedAt time.Time `json:"committed_at,omitzero"`
}

const branches, tags = "refs/heads/", "refs/tags/"

var refs = toolkit.Define(reading(Refs, "List branches and tags",
	"Lists the branches and tags of a repository with their latest commits, and says which branch is the default."), `{
  "type": "object",
  "additionalProperties": false,
  "required": ["repo"],
  "properties": {
    `+repoProperty+`,
    "prefix": {"type": "string", "maxLength": 200, "description": "Only names that begin with this, such as release/."},
    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
    `+cursorProperty+`
  }
}`, `{
  "type": "object",
  "additionalProperties": false,
  "required": ["refs"],
  "properties": {
    "default": {"type": "string", "description": "The default branch. Missing for an empty repository."},
    "refs": {"type": "array", "items": {"type": "object", "additionalProperties": false, "required": ["name", "kind", "commit"], "properties": {
      "name": {"type": "string", "description": "The argument ref of the other tools."},
      "kind": {"enum": ["branch", "tag"]},
      "commit": {"type": "string"},
      "committed_at": {"type": "string"}
    }}},
    `+nextProperty+`
  }
}`, func(ctx context.Context, s *set, call *catalog.Call, in refsArgs) (*References, error) {
	r, err := s.of(call)
	if err != nil {
		return nil, err
	}
	from, err := s.kit.Open(ctx, call, in.Cursor)
	if err != nil {
		return nil, err
	}
	out := &References{Refs: []Reference{}}
	found, next, err := toolkit.Fill(ctx, from, cmp.Or(in.Limit, 100), s.kit.Room(), false, func(ctx context.Context, at string, size int32) (b toolkit.Batch[Reference], err error) {
		res, err := s.node.Refs(ctx, datanodev1.RefsRequest_builder{
			RepositoryId: r.id, Prefix: proto.String(in.Prefix), Limit: proto.Int32(size), Cursor: proto.String(at),
		}.Build())
		if err != nil {
			return b, err
		}
		out.Default, b.Next = strings.TrimPrefix(res.GetDefaultRef(), branches), res.GetNextCursor()
		for _, x := range res.GetRefs() {
			one := Reference{Name: strings.TrimPrefix(x.GetName(), branches), Kind: "branch", Commit: x.GetCommit()}
			if tag, ok := strings.CutPrefix(x.GetName(), tags); ok {
				one.Name, one.Kind = tag, "tag"
			}
			if x.HasCommittedAt() {
				one.CommittedAt = x.GetCommittedAt().AsTime()
			}
			b.Items = append(b.Items, one)
		}
		return b, nil
	}, func(x *Reference) (int, bool) { return 2*len(x.Name) + 300, true })
	if err != nil {
		return nil, err
	}
	out.Refs = append(out.Refs, found...)
	out.Next, err = s.kit.Seal(ctx, call, next)
	return out, err
})

func (o *References) Partial() bool { return o.Next != "" }

func (o *References) Text(m *toolkit.Marks) string {
	if len(o.Refs) == 0 && o.Next == "" {
		return "There is no branch or tag with such a name."
	}
	var b strings.Builder
	for _, x := range o.Refs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", x.Kind, x.Name, x.Commit, toolkit.Stamp(x.CommittedAt))
	}
	text := toolkit.Count(len(o.Refs), "name") + ", as kind, name, commit and time in UTC."
	if o.Default != "" {
		text += " The default branch is " + toolkit.OneLine(o.Default) + "."
	}
	return text + "\n" + m.Quote("branches and tags", b.String()) + toolkit.More(o.Next, Refs)
}
