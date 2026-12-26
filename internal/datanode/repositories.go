package datanode

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/gitrun"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

const (
	usualCommits = 50
	mostCommits  = 500
	mostContext  = 10
	usualPatch   = 256 << 10
	mostPaths    = 100
)

// repos knows which repositories are in use.
type repos struct {
	n    *Node
	mu   sync.Mutex
	open map[string]*repo
	gone lately
}

// repo is a repository that some call is about.
type repo struct {
	home string
	lock rwLock // held by one who removes it, shared by all others

	refs    int // these belong to repos.mu
	syncing context.CancelCauseFunc
	synced  int // how many syncs have ended
}

var errRemoved = core.Errorf(core.NotFound, "the repository has been removed")

func (r *repos) init(n *Node) { r.n, r.open = n, map[string]*repo{} }

func (r *repos) take(id string) *repo {
	r.mu.Lock()
	defer r.mu.Unlock()
	rp := r.open[id]
	if rp == nil {
		rp = &repo{home: filepath.Join(r.n.o.DataDir, "repositories", id), lock: newRWLock()}
		r.open[id] = rp
	}
	rp.refs++
	return rp
}

func (r *repos) leave(id string, rp *repo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rp.refs--; rp.refs == 0 {
		delete(r.open, id)
	}
}

// begin registers the one sync that a repository may have.
func (r *repos) begin(id string, rp *repo, cancel context.CancelCauseFunc) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gone.has(id) {
		return errRemoved
	}
	if rp.syncing != nil {
		return core.Errorf(core.Conflict, "the repository is being updated already")
	}
	rp.syncing = cancel
	return nil
}

func (r *repos) finish(rp *repo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rp.syncing = nil
	rp.synced++
}

// syncs says how many syncs have ended, and whether one runs.
func (r *repos) syncs(rp *repo) (ended int, running bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return rp.synced, rp.syncing != nil
}

// end forbids further syncs and stops the one that runs.
func (r *repos) end(id string, rp *repo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.gone.has(id) {
		r.gone.add(id)
	}
	if rp.syncing != nil {
		rp.syncing(errRemoved)
	}
}

// repositoryService is the gRPC side of mirrors. The work is done by gitrun.
type repositoryService struct {
	datanodev1.UnimplementedRepositoryServiceServer

	n *Node
}

// effort is what a question to git costs.
type effort bool

const (
	light effort = false // git looks something up
	heavy effort = true  // git reads a large part of the repository
)

// query opens the mirror for a question to git. It may call do a second time.
func (s *repositoryService) query(ctx context.Context, id string, cost effort, do func(git *gitrun.Runner, m gitrun.Mirror) error) error {
	if err := checkID("repository_id", id); err != nil {
		return err
	}
	runner, err := s.n.git.get()
	if err != nil {
		return err
	}
	if cost == heavy {
		free, err := s.n.heavy.take(ctx, id)
		if err != nil {
			return err
		}
		defer free()
	}
	free, err := s.n.queries.take(ctx, id)
	if err != nil {
		return err
	}
	defer free()
	rp := s.n.repos.take(id)
	defer s.n.repos.leave(id, rp)
	unlock, err := rp.lock.read(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	for first := true; ; first = false {
		m, err := gitrun.Open(rp.home)
		if err != nil {
			return err
		}
		before, running := s.n.repos.syncs(rp)
		err = do(runner, m)
		// A sync can throw a commit away between the look for it and the question about it. The second look finds the new one, or says that it is gone.
		after, _ := s.n.repos.syncs(rp)
		if !first || !core.Is(err, core.Internal) || !running && before == after || ctx.Err() != nil {
			return err
		}
	}
}

func (s *repositoryService) Sync(ctx context.Context, r *datanodev1.SyncRequest) (*datanodev1.SyncResponse, error) {
	id := r.GetRepositoryId()
	if err := checkID("repository_id", id); err != nil {
		return nil, err
	}
	if r.GetMaxBytes() <= 0 {
		return nil, wrong("max_bytes", "the limit on the size of the mirror is missing")
	}
	runner, err := s.n.git.get()
	if err != nil {
		return nil, err
	}
	rp := s.n.repos.take(id)
	defer s.n.repos.leave(id, rp)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if err := s.n.repos.begin(id, rp, cancel); err != nil {
		return nil, err
	}
	defer s.n.repos.finish(rp)
	free, err := s.n.syncs.take(ctx, r.GetShareKey())
	if err != nil {
		return nil, removedOr(ctx, err)
	}
	defer free()
	unlock, err := rp.lock.read(ctx)
	if err != nil {
		return nil, removedOr(ctx, err)
	}
	defer unlock()
	if err := os.Mkdir(rp.home, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("the directory of a mirror: %w", err)
	}
	m := r.GetRemote()
	start := time.Now()
	res, err := runner.Sync(ctx, rp.home, gitrun.Remote{
		URL: m.GetUrl(), Username: m.GetUsername(), Password: m.GetPassword(), Key: m.GetSshPrivateKey(), HostKey: m.GetHostKey(), CA: m.GetCaPem(), Networks: m.GetAllowNetworks(),
	}, r.GetMaxBytes(), s.n.log.With("repository", id))
	if err != nil {
		return nil, removedOr(ctx, err)
	}
	s.n.log.InfoContext(ctx, "a mirror is up to date", "repository", id, "changed", res.Changed, "refs", res.Refs, "bytes", res.Bytes, "seconds", time.Since(start).Seconds())
	return datanodev1.SyncResponse_builder{
		DefaultRef: &res.DefaultRef, SizeBytes: &res.Bytes, Refs: number(res.Refs), Changed: &res.Changed,
	}.Build(), nil
}

func removedOr(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), errRemoved) {
		return errRemoved
	}
	return err
}

func (s *repositoryService) Remove(ctx context.Context, r *datanodev1.RemoveRequest) (*datanodev1.RemoveResponse, error) {
	id := r.GetRepositoryId()
	if err := checkID("repository_id", id); err != nil {
		return nil, err
	}
	rp := s.n.repos.take(id)
	defer s.n.repos.leave(id, rp)
	s.n.repos.end(id, rp)
	unlock, err := rp.lock.write(ctx)
	if err != nil {
		return nil, err
	}
	out := gonePath(rp.home)
	err = os.Rename(rp.home, out)
	unlock()
	if errors.Is(err, fs.ErrNotExist) {
		return &datanodev1.RemoveResponse{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("a mirror could not be removed: %w", err)
	}
	if err := os.RemoveAll(out); err != nil { // the next start tries again
		s.n.log.ErrorContext(ctx, "a removed mirror is still on the disk", "error", err)
	}
	return &datanodev1.RemoveResponse{}, nil
}

func stamp(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

func (s *repositoryService) Refs(ctx context.Context, r *datanodev1.RefsRequest) (res *datanodev1.RefsResponse, err error) {
	after, err := parseCursor(r.GetCursor())
	if err != nil {
		return nil, err
	}
	return res, s.query(ctx, r.GetRepositoryId(), light, func(git *gitrun.Runner, m gitrun.Mirror) error {
		refs, last, err := git.Refs(ctx, m, r.GetPrefix(), after, within(r.GetLimit(), usualPage, mostPage))
		if err != nil {
			return err
		}
		b := datanodev1.RefsResponse_builder{DefaultRef: &m.DefaultRef}
		for _, ref := range refs {
			b.Refs = append(b.Refs, datanodev1.Ref_builder{Name: new(strings.ToValidUTF8(ref.Name, "\uFFFD")), Commit: &ref.Commit, CommittedAt: stamp(ref.CommittedAt)}.Build())
		}
		if last != "" {
			b.NextCursor = new(cursor(last))
		}
		res = b.Build()
		return nil
	})
}

var kinds = map[gitrun.Kind]datanodev1.TreeEntry_Kind{
	gitrun.File: datanodev1.TreeEntry_KIND_FILE, gitrun.Directory: datanodev1.TreeEntry_KIND_DIRECTORY,
	gitrun.Link: datanodev1.TreeEntry_KIND_LINK, gitrun.Submodule: datanodev1.TreeEntry_KIND_SUBMODULE,
}

func (s *repositoryService) Tree(ctx context.Context, r *datanodev1.TreeRequest) (res *datanodev1.TreeResponse, err error) {
	dir, err := cleanField("path", r.GetPath())
	if err != nil {
		return nil, err
	}
	return res, s.query(ctx, r.GetRepositoryId(), light, func(git *gitrun.Runner, m gitrun.Mirror) error {
		commit, entries, next, err := git.Tree(ctx, m, r.GetRef(), dir, r.GetRecursive(), within(r.GetLimit(), usualPage, mostPage), r.GetCursor())
		if err != nil {
			return err
		}
		b := datanodev1.TreeResponse_builder{Commit: &commit, NextCursor: &next}
		for _, e := range entries {
			b.Entries = append(b.Entries, datanodev1.TreeEntry_builder{Path: &e.Path, Kind: new(kinds[e.Kind]), Size: &e.Size}.Build())
		}
		res = b.Build()
		return nil
	})
}

func (s *repositoryService) ReadFile(r *datanodev1.ReadFileRequest, stream grpc.ServerStreamingServer[datanodev1.ReadFileResponse]) error {
	ctx := stream.Context()
	p, err := cleanField("path", r.GetPath())
	if err != nil {
		return err
	}
	begun := false
	return s.query(ctx, r.GetRepositoryId(), light, func(git *gitrun.Runner, m gitrun.Mirror) error {
		if begun {
			return core.Errorf(core.Unavailable, "the repository was updated while the file was read: read it again")
		}
		return git.ReadFile(ctx, m, r.GetRef(), p, r.GetOffset(), r.GetLimit(), func(f gitrun.FileInfo) error {
			begun = true
			return stream.Send(datanodev1.ReadFileResponse_builder{
				Info: datanodev1.FileInfo_builder{Commit: &f.Commit, Blob: &f.Blob, Size: &f.Size, LfsPointer: &f.LFS}.Build(),
			}.Build())
		}, func(b []byte) error {
			return stream.Send(datanodev1.ReadFileResponse_builder{Data: b}.Build())
		})
	})
}

func (s *repositoryService) Grep(ctx context.Context, r *datanodev1.GrepRequest) (res *datanodev1.GrepResponse, err error) {
	q := gitrun.Search{
		Pattern: r.GetPattern(), Regex: r.GetRegex(), IgnoreCase: r.GetIgnoreCase(),
		Context: within(r.GetContextLines(), 0, mostContext), Most: within(r.GetLimit(), usualMatches, mostMatches),
	}
	if q.Paths, err = cleanPaths(r.GetPaths()); err != nil {
		return nil, err
	}
	if q.Names, err = pathspec.CompileSet("name_patterns", r.GetNamePatterns()); err != nil {
		return nil, err
	}
	if q.Visible, err = visible(r.GetVisible()); err != nil {
		return nil, err
	}
	return res, s.query(ctx, r.GetRepositoryId(), heavy, func(git *gitrun.Runner, m gitrun.Mirror) error {
		commit, matches, truncated, err := git.Grep(ctx, m, r.GetRef(), q)
		if err != nil {
			return err
		}
		b := datanodev1.GrepResponse_builder{Commit: &commit, Truncated: &truncated}
		for _, x := range matches {
			b.Matches = append(b.Matches, datanodev1.GrepMatch_builder{
				Path: &x.Path, Line: number(x.Line), Text: &x.Text, IsContext: &x.Context, TextCut: &x.Cut,
			}.Build())
		}
		res = b.Build()
		return nil
	})
}

func toCommit(c gitrun.Commit) *datanodev1.Commit {
	return datanodev1.Commit_builder{
		Id: &c.ID, Parents: c.Parents, AuthorName: &c.Author, AuthorEmail: &c.Email, AuthoredAt: stamp(c.AuthoredAt), CommittedAt: stamp(c.CommittedAt),
		Subject: &c.Subject, Body: &c.Body,
	}.Build()
}

func (s *repositoryService) Log(ctx context.Context, r *datanodev1.LogRequest) (res *datanodev1.LogResponse, err error) {
	p, err := cleanField("path", r.GetPath())
	if err != nil {
		return nil, err
	}
	rules, err := visible(r.GetVisible())
	if err != nil {
		return nil, err
	}
	return res, s.query(ctx, r.GetRepositoryId(), effort(p != "" || len(rules) > 0), func(git *gitrun.Runner, m gitrun.Mirror) error {
		commits, next, err := git.Log(ctx, m, r.GetRef(), p, rules, within(r.GetLimit(), usualCommits, mostCommits), r.GetCursor())
		if err != nil {
			return err
		}
		b := datanodev1.LogResponse_builder{NextCursor: &next}
		for _, c := range commits {
			b.Commits = append(b.Commits, toCommit(c))
		}
		res = b.Build()
		return nil
	})
}

func (s *repositoryService) Diff(ctx context.Context, r *datanodev1.DiffRequest) (res *datanodev1.DiffResponse, err error) {
	paths, err := cleanPaths(r.GetPaths())
	if err != nil {
		return nil, err
	}
	most := usualPatch
	if n := r.GetMaxBytes(); n > 0 {
		most = int(min(n, gitrun.MaxPatch))
	}
	rules, err := visible(r.GetVisible())
	if err != nil {
		return nil, err
	}
	return res, s.query(ctx, r.GetRepositoryId(), heavy, func(git *gitrun.Runner, m gitrun.Mirror) error {
		d, err := git.Diff(ctx, m, r.GetFrom(), r.GetTo(), paths, rules, most)
		if err != nil {
			return err
		}
		b := datanodev1.DiffResponse_builder{FromCommit: &d.From, ToCommit: &d.To, Diff: &d.Patch, Truncated: &d.Truncated}
		for _, f := range d.Files {
			b.Files = append(b.Files, datanodev1.DiffFile_builder{
				Path: &f.Path, Status: &f.Status, Added: number(f.Added), Deleted: number(f.Gone), Binary: &f.Binary,
			}.Build())
		}
		res = b.Build()
		return nil
	})
}

func (s *repositoryService) Blame(ctx context.Context, r *datanodev1.BlameRequest) (res *datanodev1.BlameResponse, err error) {
	p, err := cleanField("path", r.GetPath())
	if err != nil {
		return nil, err
	}
	return res, s.query(ctx, r.GetRepositoryId(), heavy, func(git *gitrun.Runner, m gitrun.Mirror) error {
		id, lines, commits, err := git.Blame(ctx, m, r.GetRef(), p, int(r.GetFromLine()), int(r.GetToLine()))
		if err != nil {
			return err
		}
		b := datanodev1.BlameResponse_builder{Commit: &id, Commits: map[string]*datanodev1.Commit{}}
		for _, l := range lines {
			b.Lines = append(b.Lines, datanodev1.BlameLine_builder{Line: number(l.Line), Commit: &l.Commit, Text: &l.Text}.Build())
		}
		for id, c := range commits {
			b.Commits[id] = toCommit(c)
		}
		res = b.Build()
		return nil
	})
}

// cleanField checks a path in a repository.
func cleanField(field, p string) (string, error) {
	c, err := pathspec.Clean(p)
	if e, ok := errors.AsType[*core.Error](err); ok && e.Field == "" {
		e.Field = field
	}
	return c, err
}

// cleanPaths checks a list of files and directories. The top is everything, as an empty list is.
func cleanPaths(paths []string) ([]string, error) {
	if len(paths) > mostPaths {
		return nil, wrong("paths", "there are more than %d paths: name a folder above them", mostPaths)
	}
	out := make([]string, 0, len(paths))
	top := false
	for i, p := range paths {
		c, err := cleanField(fmt.Sprintf("paths/%d", i), p)
		if err != nil {
			return nil, err
		}
		top = top || c == ""
		out = append(out, c)
	}
	if top {
		return nil, nil
	}
	return out, nil
}
