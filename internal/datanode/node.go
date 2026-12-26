// Package datanode is the role that keeps files: workspaces, and mirrors of Git repositories. It has no database and no policy. The gateway decides who
// may do what; this role enforces its own limits whatever the gateway asks for.
//
//   - node.go: what both services share, and the data volume.
//   - space.go: an open workspace with its lock, its usage and the ways to its files. tree.go walks directories, and mounts.go is about shares.
//   - files.go, list.go, search.go, trash.go: what can be done in a workspace.
//   - workspaces.go, repositories.go: the two gRPC services. gitrun does the work of the second.
//
// Nothing here follows a symbolic link, and every path is checked again, although the gateway did that already.
package datanode

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/semaphore"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/gitrun"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/telemetry"
	"example.com/gatehouse/internal/tlsid"
)

// Options configure New. All fields without a remark are needed.
type Options struct {
	DataDir    string            // an existing directory that belongs to this process alone
	Mounts     map[string]string // shares that can be a workspace, as name: directory; may be empty
	Git        string            // the program
	Worker     string            // gatehouse-worker
	GitTimeout time.Duration
	Syncs      int // repositories that are updated at once
	Queries    int // git queries at once
	Transfers  int // files that are read, written or searched at once
	Log        *slog.Logger
	// Patience is that of gitrun.Options.
	Patience time.Duration
	// Now gives the time for the trash. nil: time.Now.
	Now func() time.Time
	// AnyGit takes a git that is too old for production. Only tests set it: images for development have the git of their distribution.
	AnyGit bool
}

// Node is the role. It is safe for concurrent use.
type Node struct {
	o         Options
	log       *slog.Logger
	lock      *os.File // holds the data volume
	transfers *places
	searches  *places // in workspaces. They take a processor each, so they are fewer than processors, and nothing else waits for them
	others    *places // calls about files that do not read them
	queries   *places
	heavy     *places // the queries that take a processor for seconds. They need one of queries too
	syncs     *places

	end  context.CancelFunc
	ctx  context.Context //nolint:containedctx // the life of the node, for counting, which outlives the call that began it
	work sync.WaitGroup

	spaces spaces
	mounts map[string]*mount
	repos  repos
	git    git
}

const (
	lockWait  = 15 * time.Second // the process before may still be stopping
	tidyEvery = 24 * time.Hour
	tidyAge   = time.Hour // of what an upload or a removal has left on a share. Neither takes that long, see Services
	gone      = ".gone-"  // begins the names of what is being deleted
)

// New opens the data volume and removes what a crash has left behind. When git cannot be fenced in or is too old, the node still works for workspaces: the
// log and Check say what is wrong, and calls about repositories are refused.
func New(ctx context.Context, o Options) (*Node, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	processors := runtime.GOMAXPROCS(0)
	n := &Node{
		o: o, log: o.Log, transfers: newPlaces(o.Transfers, "files", "one workspace"), others: newPlaces(o.Transfers, "files", "one workspace"),
		searches: newPlaces(min(o.Transfers, processors-1), "the content of files", "one workspace"),
		queries:  newPlaces(o.Queries, "repositories", "one repository"), heavy: newPlaces(min(o.Queries/2, processors), "the content of repositories", "one repository"),
		syncs: newPlaces(o.Syncs, "updates of repositories", "the repositories of one project"),
	}
	if fi, err := os.Stat(o.DataDir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("datanode.data_dir: %s has to be an existing directory: %w", o.DataDir, errors.Join(err, errIf(err == nil, syscall.ENOTDIR)))
	}
	var err error
	if n.lock, err = lockDir(ctx, filepath.Join(o.DataDir, "lock")); err != nil {
		return nil, err
	}
	n.ctx, n.end = context.WithCancel(context.WithoutCancel(ctx))
	if err := errors.Join(n.sweep("workspaces"), n.sweep("repositories")); err != nil {
		n.Close()
		return nil, err
	}
	if n.mounts, err = checkMounts(o.Mounts, o.DataDir, o.Log); err != nil {
		n.Close()
		return nil, err
	}
	n.spaces.init(n)
	n.repos.init(n)
	if err := n.git.look(ctx, n); err != nil {
		n.log.ErrorContext(ctx, "repositories are not served; workspaces are", "reason", err)
	}
	n.work.Go(n.tidy)
	return n, nil
}

func errIf(is bool, err error) error {
	if is {
		return err
	}
	return nil
}

// lockDir makes sure that no second process works on the volume. Two of them would not know of each other's locks and usage.
func lockDir(ctx context.Context, name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // from the configuration
	if err != nil {
		return nil, fmt.Errorf("datanode.data_dir: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("datanode.data_dir: another datanode uses %s: a data volume belongs to one of them: %w", filepath.Dir(name), err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// sweep prepares a directory of the volume: what was being deleted goes, and so do the temporary files of workspaces.
func (n *Node) sweep(name string) error {
	dir := filepath.Join(n.o.DataDir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch {
		case strings.HasPrefix(e.Name(), gone), strings.HasPrefix(e.Name(), ".trial-"):
			err = root.RemoveAll(e.Name())
		case name == "workspaces" && e.IsDir():
			err = root.RemoveAll(e.Name() + "/" + tmpDir)
		}
		if err != nil { // it costs space and nothing else
			n.log.Warn("leftovers could not be removed", "directory", name, "error", err)
		}
	}
	return nil
}

// tidy does for the shares what sweep does for the volume, at the start and once a day. It goes on beside the calls, because a share can be slow or away, and
// other processes may write to it. So it takes only what has a name of ours and is too old for an upload that goes on.
func (n *Node) tidy() {
	t := time.NewTicker(tidyEvery)
	defer t.Stop()
	for {
		for _, m := range n.mounts {
			if m.problem != "" || m.readOnly {
				continue
			}
			if err := m.tidy(n.ctx, time.Now().Add(-tidyAge)); err != nil && n.ctx.Err() == nil { // it costs space and nothing else
				n.log.Warn("leftovers on a share could not be removed", "mount", m.name, "error", err)
			}
		}
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
		}
	}
}

// gonePath is the name that a directory gets before it is deleted. That takes one step, and what remains after a crash is found by its name.
func gonePath(dir string) string { return filepath.Join(filepath.Dir(dir), gone+rand.Text()) }

// Close waits for work in the background and gives up the volume. The server has to have ended before.
func (n *Node) Close() {
	n.end()
	n.work.Wait()
	n.spaces.close()
	_ = n.lock.Close()
}

// Services are for rpcrole.NewServer.
func (n *Node) Services() []rpcrole.Service {
	return []rpcrole.Service{
		{
			Desc: &datanodev1.WorkspaceService_ServiceDesc, Impl: &workspaceService{n: n}, Callers: []string{tlsid.Gateway}, Longest: time.Minute,
			Slow: map[string]time.Duration{"Read": 10 * time.Minute, "Write": 10 * time.Minute, "Purge": 10 * time.Minute, "Drop": 10 * time.Minute, "Usage": 5 * time.Minute},
		},
		{
			Desc: &datanodev1.RepositoryService_ServiceDesc, Impl: &repositoryService{n: n}, Callers: []string{tlsid.Gateway}, Longest: 3*n.o.GitTimeout + time.Minute,
			Slow: map[string]time.Duration{"Sync": gitrun.SyncTime + time.Minute, "Remove": 10 * time.Minute, "ReadFile": 10 * time.Minute},
		},
	}
}

// Check is for /readyz. Workspaces work without git, so what is missing for repositories is a *telemetry.Partly: it is shown and logged, and the role stays
// ready.
func (n *Node) Check(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(n.o.DataDir, "workspaces")); err != nil {
		return fmt.Errorf("the data volume: %w", err)
	}
	if err := n.git.look(ctx, n); err != nil {
		return &telemetry.Partly{Text: "repositories are not served", Err: err}
	}
	return nil
}

// git is the runner, once there is one.
type git struct {
	mu     sync.Mutex
	runner *gitrun.Runner
	failed error
	tried  time.Time
}

// retryGit is how long one answer holds. What is missing can come with a mount or a permission, without a new start.
const retryGit = 30 * time.Second

func (g *git) look(ctx context.Context, n *Node) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.runner != nil || g.failed != nil && time.Since(g.tried) < retryGit {
		return g.failed
	}
	// Whoever asks may go away; the answer is for all.
	g.runner, g.failed = gitrun.New(context.WithoutCancel(ctx), gitrun.Options{
		Git: n.o.Git, Worker: n.o.Worker, Timeout: n.o.GitTimeout, Patience: n.o.Patience, AnyVersion: n.o.AnyGit,
	}, filepath.Join(n.o.DataDir, "repositories"))
	g.tried = time.Now()
	return g.failed
}

func (g *git) get() (*gitrun.Runner, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.runner == nil {
		return nil, core.Errorf(core.Unavailable, "repositories are not served here at the moment: an administrator finds the reason in the log of the datanode").Because(g.failed)
	}
	return g.runner, nil
}

// ---- Limits on work at the same time ----

// places are a bound on work of one kind. Whoever finds none waits a moment and is then told to come back, so no queue grows. Calls with the same key get a
// part of the places only, so that a few people with slow questions about one workspace do not keep everybody out of all the others.
type places struct {
	sem       *semaphore.Weighted
	what, one string // for the texts: the work, and what a key stands for
	share     int64  // of one key

	mu   sync.Mutex
	keys map[string]*keyPlaces // those in use
}

type keyPlaces struct {
	sem   *semaphore.Weighted
	users int // it belongs to places.mu
}

const placeWait = time.Second

func newPlaces(n int, what, one string) *places {
	n = max(n, 1)
	return &places{sem: semaphore.NewWeighted(int64(n)), what: what, one: one, share: shareOf(n), keys: map[string]*keyPlaces{}}
}

// shareOf is a quarter of the places, but two where there are few, and never all of them when there is more than one.
func shareOf(n int) int64 { return int64(max(n/4, min(n-1, 2), 1)) }

// take waits for a place. An empty key has no share.
func (p *places) take(ctx context.Context, key string) (free func(), err error) {
	wait, cancel := context.WithTimeout(ctx, placeWait)
	defer cancel()
	busy := func(what string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return rpcrole.Busy("too many calls about %s at the same time: try again in a moment", what)
	}
	leave := func() {}
	if key != "" { // first the share: whoever waits for it must not hold a place that somebody else could use
		k := p.enter(key)
		if err := k.sem.Acquire(wait, 1); err != nil {
			p.leave(key, k)
			return nil, busy(p.one)
		}
		leave = func() { k.sem.Release(1); p.leave(key, k) }
	}
	if err := p.sem.Acquire(wait, 1); err != nil {
		leave()
		return nil, busy(p.what)
	}
	return func() { p.sem.Release(1); leave() }, nil
}

func (p *places) enter(key string) *keyPlaces {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := p.keys[key]
	if k == nil {
		k = &keyPlaces{sem: semaphore.NewWeighted(p.share)}
		p.keys[key] = k
	}
	k.users++
	return k
}

func (p *places) leave(key string, k *keyPlaces) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if k.users--; k.users == 0 {
		delete(p.keys, key)
	}
}

// rwLock is shared by many readers or held by one writer, and waiting for it ends with a context. A writer that waits keeps later readers out, so it gets its
// turn.
type rwLock struct{ sem *semaphore.Weighted }

const everybody = 1 << 30

func newRWLock() rwLock { return rwLock{semaphore.NewWeighted(everybody)} }

func (l rwLock) read(ctx context.Context) (unlock func(), err error) {
	if err := l.sem.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	return func() { l.sem.Release(1) }, nil
}

func (l rwLock) write(ctx context.Context) (unlock func(), err error) {
	if err := l.sem.Acquire(ctx, everybody); err != nil {
		return nil, err
	}
	return func() { l.sem.Release(everybody) }, nil
}

// ---- Small things ----

// lately has the ids of what was deleted, the oldest first. A write or a sync that comes late must not bring it back.
type lately []string

const rememberGone = 10_000

func (l *lately) has(id string) bool { return slices.Contains(*l, id) }

func (l *lately) add(id string) {
	*l = append(*l, id)
	if len(*l) > rememberGone {
		*l = slices.Delete(*l, 0, len(*l)-rememberGone)
	}
}

var uuidForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// checkID accepts the one spelling of a UUID, because the id becomes the name of a directory.
func checkID(field, id string) error {
	if !uuidForm.MatchString(id) {
		return wrong(field, "%s has to be a UUID in lower case", field)
	}
	return nil
}

func wrong(field, format string, args ...any) error {
	e := core.Errorf(core.Invalid, format, args...)
	e.Field = field
	return e
}

// visible compiles the rules of a request. One that cannot be read must not count as one that forbids nothing.
func visible(list []*datanodev1.PathRule) (pathspec.Rules, error) {
	var out pathspec.Rules
	compile := func(patterns []string) (list []*pathspec.Pattern, err error) {
		for _, s := range patterns {
			p, err := pathspec.Compile(s)
			if err != nil {
				return nil, wrong("visible", "%v", err)
			}
			list = append(list, p)
		}
		return list, nil
	}
	for _, r := range list {
		allow, err := compile(r.GetAllow())
		if err != nil {
			return nil, err
		}
		deny, err := compile(r.GetDeny())
		if err != nil {
			return nil, err
		}
		out = append(out, pathspec.Rule{Any: r.GetAny(), Allow: allow, Deny: deny})
	}
	return out, nil
}

// within brings a limit from a request into its range. 0 is the usual one.
func within(limit int32, usual, most int) int {
	if limit <= 0 {
		return usual
	}
	return min(int(limit), most)
}
