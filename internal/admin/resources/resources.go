// Package resources implements the management of workspaces and repositories (admin.Workspaces, admin.Repositories), what a person does with files in
// the browser and through the REST API (admin.Files, admin.RepositoryContent), and the work that goes on beside the requests: the sync of mirrors
// and the removal of what was deleted (Keeper).
//
// Settings are read and changed here, with the rights of the administration. Files are not: every method about them calls the tool of the same
// purpose, so that this package has no opinion of its own about who may read what.
package resources

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"google.golang.org/grpc"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/resources/db"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/tools/files"
	"example.com/gatehouse/internal/tools/repo"
	"example.com/gatehouse/internal/tools/toolkit"
)

// Options are what a Service needs besides the Guard.
type Options struct {
	Box     secrets.Box
	Invoker invoke.Invoker
	// Datanode is nil when this installation has none (internal.datanode_addr). Then the settings can be managed, and nothing else works.
	Datanode grpc.ClientConnInterface
	// Wake is called when a sync was asked for (Keeper.Wake), so that it begins at once. nil: it begins when the next look at the table finds it.
	Wake func()
	// Opened is egress.private_networks: what a repository may name.
	Opened *httpx.Opened
}

// Service implements the four interfaces of the contract.
type Service struct {
	guard   *admin.Guard
	q       *db.Queries
	o       Options
	node    datanodev1.WorkspaceServiceClient // nil without a datanode
	uploads chan struct{}                     // see uploadsAtOnce
}

var (
	_ admin.Workspaces        = (*Service)(nil)
	_ admin.Files             = (*Service)(nil)
	_ admin.Repositories      = (*Service)(nil)
	_ admin.RepositoryContent = (*Service)(nil)
	_ admin.ResourceProjects  = (*Service)(nil)
)

// New makes the Service.
func New(g *admin.Guard, o Options) (*Service, error) {
	if o.Box == nil || o.Invoker == nil {
		return nil, errors.New("resources: a box for the credentials and an invoker are needed")
	}
	if o.Wake == nil {
		o.Wake = func() {}
	}
	s := &Service{guard: g, q: db.New(g.Pool), o: o, uploads: make(chan struct{}, uploadsAtOnce)}
	if o.Datanode != nil {
		s.node = datanodev1.NewWorkspaceServiceClient(o.Datanode)
	}
	return s, nil
}

func (s *Service) now() time.Time {
	if s.guard.Now == nil {
		return time.Now()
	}
	return s.guard.Now()
}

// kind is what differs between workspaces and repositories when the question is who sees one.
type kind struct {
	prefix  string      // of the resource
	arg     string      // of the tools
	look    core.Action // the right to see one
	scope   string      // of the reading tools
	reading []string    // tools
	missing error
}

var (
	workspaces   = &kind{"workspace/", "workspace", core.WorkspaceRead, core.ScopeFilesRead, files.Reading, core.Missing("workspace")}
	repositories = &kind{"repo/", "repo", core.RepoRead, core.ScopeRepoRead, repo.Reading, core.Missing("repository")}
)

// viewer answers for one caller and one request what they see and may do.
type viewer struct {
	guard *admin.Guard
	p     *core.Principal
	snap  *snapshot.Snapshot
	now   time.Time
}

func (s *Service) viewer(p *core.Principal) (*viewer, error) {
	if p == nil {
		return nil, core.Errorf(core.Unauthenticated, "authentication is required")
	}
	snap, err := s.guard.Snapshots.Get()
	if err != nil {
		return nil, err
	}
	return &viewer{s.guard, p, snap, s.now()}, nil
}

// sight is how a caller sees a thing.
type sight int

const (
	hidden sight = iota // they hear the same as for one that does not exist
	useful              // they can use a tool with it, so they see that it exists
	whole               // with its settings
)

func (v *viewer) sees(k *kind, slug string, project uuid.UUID) (sight, error) {
	for _, action := range []core.Action{core.AdminRead, core.AdminTools, k.look} {
		err := v.guard.May(v.p, action, k.prefix+slug, project)
		if err == nil {
			return whole, nil
		}
		if !core.Is(err, core.Forbidden) && !core.Is(err, core.MissingScope) {
			return hidden, err // the policy cannot be read
		}
	}
	if toolkit.Usable(v.snap.Policy, v.p, v.query(k, slug, project), k.reading...) {
		return useful, nil
	}
	return hidden, nil
}

// Visible returns those of some workspaces and repositories that the caller sees. A page asks this about names that somebody else has written: a name is
// a link only where the link leads somewhere.
func (s *Service) Visible(ctx context.Context, p *core.Principal, inWorkspaces, inRepositories []string) (seenWorkspaces, seenRepositories []string, err error) {
	v, err := s.viewer(p)
	if err != nil || len(inWorkspaces)+len(inRepositories) == 0 {
		return nil, nil, err
	}
	rows, err := s.q.Projects(ctx, db.ProjectsParams{Workspaces: inWorkspaces, Repositories: inRepositories})
	if err != nil {
		return nil, nil, fmt.Errorf("find workspaces and repositories: %w", err)
	}
	for _, r := range rows {
		k, seen := repositories, &seenRepositories
		if r.Workspace {
			k, seen = workspaces, &seenWorkspaces
		}
		switch how, err := v.sees(k, r.Slug, r.ProjectID); {
		case err != nil:
			return nil, nil, err
		case how != hidden:
			*seen = append(*seen, r.Slug)
		}
	}
	return seenWorkspaces, seenRepositories, nil
}

// query is the question whether the caller could use a tool with a thing.
func (v *viewer) query(k *kind, slug string, project uuid.UUID) authz.Query {
	return authz.Query{Project: project, Args: map[string]any{k.arg: slug}, Scopes: []string{k.scope}, Now: v.now}
}

func (v *viewer) can(tool string, q authz.Query) bool {
	if t := v.snap.Catalog.Get(tool); t != nil {
		q.Scopes = t.Scopes
	}
	return toolkit.Usable(v.snap.Policy, v.p, q, tool)
}

// rules say for which paths the caller can use a tool.
func (v *viewer) rules(tool string, q authz.Query) pathspec.Rules {
	if t := v.snap.Catalog.Get(tool); t != nil {
		q.Scopes = t.Scopes
	}
	q.Action, q.Resource, q.Partial = core.ToolCall, "tool/"+tool, true
	return v.snap.Policy.Values(v.p, &q, toolkit.PathArg, authz.Demand{Confirm: core.ConfirmApproval})
}

// paths are where somebody begins who cannot list the top.
func (v *viewer) paths(tool string, q authz.Query) []string {
	if toolkit.Allowed(v.snap.Policy, v.p, q, tool) {
		return nil
	}
	paths, _ := toolkit.Paths(v.snap.Policy, v.p, q, tool)
	return paths
}

// projects lists those in which the caller manages all things of a kind.
func (s *Service) projects(p *core.Principal, k *kind) ([]admin.Ref, error) {
	return s.guard.Projects(p, core.AdminTools, k.prefix+"*")
}

// may asks the policy before anything is looked up or checked. A refusal goes through Change, which writes it into the audit log.
func (s *Service) may(ctx context.Context, p *core.Principal, c admin.Change) error {
	if s.guard.Can(p, c.Action, c.Resource, c.Project) {
		return nil
	}
	return s.guard.Change(ctx, p, c, changedMeanwhile)
}

// datanode is the part of the errors of a person who wants something that only the datanode can do.
func (s *Service) datanode() error {
	if s.node == nil {
		return core.Errorf(core.Unavailable, "this installation has no datanode, so there are no files here (internal.datanode_addr is not set)")
	}
	return nil
}
