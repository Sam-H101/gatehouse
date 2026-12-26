package datanode

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/pathspec"
	datanodev1 "example.com/gatehouse/internal/rpc/gatehouse/datanode/v1"
)

const (
	hiddenDir = ".gatehouse" // at the top of each workspace, and in no answer
	tmpDir    = hiddenDir + "/tmp"
	trashDir  = hiddenDir + "/trash"

	uploadsAtOnce = 8    // in one workspace: they do not count as its usage yet
	openSpaces    = 2000 // each holds a file descriptor
	countTime     = 10 * time.Minute
	countAgain    = 10 * time.Minute // a share has other writers, whose files count too
)

// space is the state of one directory, whichever call it is for. Several workspaces can be about the same share, and then they have one space.
type space struct {
	key    string
	mount  *mount // nil: a directory of our own
	dir    string // on the server; no error for a caller has it
	strict bool   // the file system may take a name for another one, so spellings are compared here

	lock    rwLock
	uploads *places
	version uint64 // of the tree. Changed under lock.write

	mu       sync.Mutex
	root     *os.Root // nil until somebody writes, in a directory of our own
	dev      uint64
	dropped  bool
	usage    usage
	counted  bool
	countErr error
	counting chan struct{} // closed when the count under way has ended
	since    time.Time     // of the last count
	drift    usage         // what our own changes made while a share is counted again
	arriving int64         // bytes of uploads

	refs int // these two belong to spaces.mu
	used time.Time
}

// usage is what counts for the limits of a workspace. A directory counts as a file: each takes an inode. The trash is included, and shown by itself too.
type usage struct{ bytes, files, trash int64 }

func (u *usage) add(o usage) {
	u.bytes = max(u.bytes+o.bytes, 0)
	u.files = max(u.files+o.files, 0)
	u.trash = max(u.trash+o.trash, 0)
}

// spaces keeps the open ones.
type spaces struct {
	n    *Node
	mu   sync.Mutex
	open map[string]*space
	gone lately
	deny map[string]*pathspec.Set
	// strict is set when the data volume takes names in other letter case for the same.
	strict bool
}

func (s *spaces) init(n *Node) {
	s.n, s.open, s.deny = n, map[string]*space{}, map[string]*pathspec.Set{}
	s.strict = ignoresCase(filepath.Join(n.o.DataDir, "workspaces"))
}

func (s *spaces) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sp := range s.open {
		sp.close()
	}
	clear(s.open)
}

func (s *space) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root != nil {
		_ = s.root.Close()
		s.root = nil
	}
}

// take finds a space or makes it. Its caller gives it back with leave.
func (s *spaces) take(key string, m *mount) *space {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp := s.open[key]
	if sp == nil {
		if len(s.open) >= openSpaces {
			s.evict()
		}
		sp = &space{key: key, mount: m, strict: s.strict, lock: newRWLock(), uploads: newPlaces(uploadsAtOnce, "files of this workspace", "")}
		if m != nil {
			sp.dir, sp.strict = m.dir, true
		} else {
			sp.dir = filepath.Join(s.n.o.DataDir, "workspaces", key)
			sp.dropped = s.gone.has(key)
		}
		s.open[key] = sp
	}
	sp.refs++
	return sp
}

func (s *spaces) leave(sp *space) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp.refs--
	sp.used = time.Now()
	if s.open[sp.key] != sp && sp.refs == 0 { // dropped meanwhile
		sp.close()
	}
}

// evict closes a tenth of the spaces that nobody uses. Their usage is counted again when somebody comes back.
func (s *spaces) evict() {
	var idle []*space
	for _, sp := range s.open {
		if sp.refs == 0 {
			idle = append(idle, sp)
		}
	}
	slices.SortFunc(idle, func(a, b *space) int { return a.used.Compare(b.used) })
	for _, sp := range idle[:min(len(idle), openSpaces/10)] {
		sp.close()
		delete(s.open, sp.key)
	}
}

// forget is for a workspace that was dropped.
func (s *spaces) forget(sp *space) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[sp.key] == sp {
		delete(s.open, sp.key)
	}
	s.gone.add(sp.key)
}

// denySet compiles deny patterns once and not for every call.
func (s *spaces) denySet(patterns []string) (*pathspec.Set, error) {
	key := strings.Join(patterns, "\x00")
	s.mu.Lock()
	set := s.deny[key]
	s.mu.Unlock()
	if set != nil {
		return set, nil
	}
	set, err := pathspec.CompileSet("workspace/deny", patterns)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.deny) >= openSpaces {
		clear(s.deny)
	}
	s.deny[key] = set
	return set, nil
}

// ---- One call ----

// view is a space with the limits that came with one call.
type view struct {
	*space
	n        *Node
	deny     *pathspec.Set
	maxBytes int64
	maxFiles int64
	maxFile  int64
	readOnly bool
}

// open checks what a request says about its workspace. The caller has to call leave.
func (n *Node) open(w *datanodev1.Workspace) (v *view, leave func(), err error) {
	if err := checkID("workspace", w.GetId()); err != nil {
		return nil, nil, err
	}
	if w.GetMaxBytes() <= 0 || w.GetMaxFiles() <= 0 || w.GetMaxFileSize() <= 0 {
		return nil, nil, wrong("workspace", "the limits of the workspace are missing")
	}
	v = &view{n: n, maxBytes: w.GetMaxBytes(), maxFiles: int64(w.GetMaxFiles()), maxFile: w.GetMaxFileSize(), readOnly: w.GetReadOnly()}
	if v.deny, err = n.spaces.denySet(w.GetDeny()); err != nil { // a pattern that protects nothing must not go unnoticed
		return nil, nil, err
	}
	key, m := w.GetId(), (*mount)(nil)
	if name := w.GetMount(); name != "" {
		if m = n.mounts[name]; m == nil {
			return nil, nil, core.Errorf(core.NotFound, "there is no share %s: the configuration of the datanode names the shares (datanode.mounts)", pathspec.Quoted(name))
		}
		if m.problem != "" {
			return nil, nil, core.Errorf(core.Unavailable, "the share %s cannot be used: %s", pathspec.Quoted(name), m.problem)
		}
		key = "mount:" + name
		v.readOnly = v.readOnly || m.readOnly
	}
	v.space = n.spaces.take(key, m)
	return v, func() { n.spaces.leave(v.space) }, nil
}

var errEmpty = errors.New("nothing was written to the workspace yet")

// tree gives the root of the files. A directory of our own appears with the first write, and until then the error is errEmpty.
func (s *space) tree(create bool) (*os.Root, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropped {
		if create {
			return nil, core.Errorf(core.NotFound, "the workspace has been deleted")
		}
		return nil, errEmpty
	}
	if s.root != nil {
		return s.root, nil
	}
	if create && s.mount == nil {
		if err := os.Mkdir(s.dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, s.fault("", err)
		}
	}
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) && s.mount == nil {
		return nil, errEmpty
	}
	if err != nil {
		return nil, s.fault("", err)
	}
	fi, err := root.Lstat(".")
	if err != nil {
		_ = root.Close()
		return nil, s.fault("", err)
	}
	s.root, s.dev = root, device(fi)
	return root, nil
}

func device(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Dev
	}
	return 0
}

// ---- Paths ----

// clean checks a path of a call: its spelling, the directory that nobody sees, and the deny patterns.
func (v *view) clean(field, p string) (string, error) {
	c, err := pathspec.Clean(p)
	if err != nil {
		if e, ok := errors.AsType[*core.Error](err); ok && e.Field == "" {
			e.Field = field
		}
		return "", err
	}
	if !v.allowed(c) {
		return "", denied(c)
	}
	return c, nil
}

// allowed is for a path that Clean has seen.
func (v *view) allowed(p string) bool {
	top, _, _ := strings.Cut(p, "/")
	return (len(top) < len(hiddenDir) || pathspec.Fold(top) != hiddenDir) && !v.deny.Covers(p)
}

func denied(p string) error {
	return core.Errorf(core.Forbidden, "%s is not available: the workspace has a rule that keeps this name away from everybody", pathspec.Quoted(p))
}

func missing(p string) error {
	return core.Errorf(core.NotFound, "there is no %s in the workspace: list the folder above it to see what is there", pathspec.Quoted(p))
}

// errSpelling is what at says when there is only something with a similar name, which the file system takes for the same.
var errSpelling = errors.New("the name is spelled differently")

// at looks at a path from clean. Nothing there is nil without an error.
//
// It refuses every symbolic link on the way. os.Root guarantees already that none leads out of the workspace; but one that stays inside gives a file a second
// name, which neither the grants nor the deny patterns see.
func (v *view) at(ctx context.Context, p string) (fs.FileInfo, error) {
	root, err := v.tree(false)
	if errors.Is(err, errEmpty) {
		return nil, nil //nolint:nilnil // the two are explained above
	}
	if err != nil {
		return nil, err
	}
	if p == "" {
		fi, err := root.Lstat(".")
		if err != nil {
			return nil, v.fault("", err)
		}
		return fi, nil
	}
	var fi fs.FileInfo
	for end := 0; end < len(p); {
		start := end
		if i := strings.IndexByte(p[start+1:], '/'); i >= 0 {
			end = start + 1 + i
		} else {
			end = len(p)
		}
		here := p[:end]
		if fi, err = root.Lstat(here); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil //nolint:nilnil // same
			}
			return nil, v.fault(here, err)
		}
		if v.strict {
			ok, err := exact(root.Lstat, func(dir string, each func(string) bool) error { return names(ctx, root, dir, each) }, here)
			if err != nil {
				return nil, v.fault(here, err)
			}
			if !ok {
				return nil, errSpelling
			}
		}
		switch {
		case fi.IsDir():
			if device(fi) != v.dev {
				return nil, core.Errorf(core.Forbidden, "%s is another file system that is mounted inside the share: such folders are not available", pathspec.Quoted(here))
			}
		case !fi.Mode().IsRegular():
			return nil, core.Errorf(core.Invalid, "%s is a symbolic link or a special file: only files and folders can be used", pathspec.Quoted(here))
		case end < len(p):
			return nil, core.Errorf(core.Invalid, "%s is a file, so there is nothing below it", pathspec.Quoted(here))
		}
	}
	return fi, nil
}

// must looks at a path where something has to be.
func (v *view) must(ctx context.Context, p string) (fs.FileInfo, error) {
	fi, err := v.at(ctx, p)
	if errors.Is(err, errSpelling) || err == nil && fi == nil {
		return nil, missing(p)
	}
	return fi, err
}

// free looks at a path for something new. What is there already comes back without an error.
func (v *view) free(ctx context.Context, p string) (fs.FileInfo, error) {
	fi, err := v.at(ctx, p)
	if errors.Is(err, errSpelling) {
		return nil, core.Errorf(core.Conflict, "%s: there is something with the same name in another spelling, such as other letter case, and the share takes both for the same",
			pathspec.Quoted(p))
	}
	return fi, err
}

func kindOf(p string, fi fs.FileInfo) string {
	if fi.IsDir() {
		return "the folder " + pathspec.Quoted(p)
	}
	return "the file " + pathspec.Quoted(p)
}

func exists(p string, fi fs.FileInfo) error {
	return core.Errorf(core.Conflict, "%s is there already", kindOf(p, fi))
}

// fault makes an error for the caller from one of the file system. The path of the server stays in the cause, which is only logged, and only when it is the
// disk or the share that has to be looked at: what somebody has asked for in vain is not for the log. p is the path that the caller knows, and empty when it
// is about the files of Gatehouse itself.
func (s *space) fault(p string, err error) error {
	if _, ok := errors.AsType[*core.Error](err); ok || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	what := "the workspace"
	if p != "" {
		what = pathspec.Quoted(p)
	}
	var e *core.Error
	inVain := p != ""
	switch {
	case errors.Is(err, fs.ErrNotExist):
		e = core.Errorf(core.NotFound, "%s is not there any more", what)
	case errors.Is(err, fs.ErrExist):
		e = core.Errorf(core.Conflict, "%s is there already", what)
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		e = core.Errorf(core.Invalid, "%s is not a file or folder that can be used", what)
	case errors.Is(err, syscall.ENAMETOOLONG):
		e = core.Errorf(core.Invalid, "%s is too long for the file system", what)
	default:
		inVain = false
	}
	switch {
	case inVain:
		return e
	case e != nil:
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		e = core.Errorf(core.Unavailable, "the disk of the server is full: tell an administrator")
	case errors.Is(err, syscall.EROFS):
		e = core.Errorf(core.Forbidden, "the share is read-only")
	case errors.Is(err, fs.ErrPermission):
		e = core.Errorf(core.Forbidden, "the server has no permission for %s: an administrator can change that on the share", what)
	case errors.Is(err, syscall.EIO), errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ETIMEDOUT), errors.Is(err, syscall.EHOSTDOWN):
		e = core.Errorf(core.Unavailable, "the disk or the share does not answer: try again later")
	default:
		e = core.Errorf(core.Internal, "the file system failed at %s", what)
	}
	return e.Because(err)
}

// ---- Files ----

// openRegular opens a file for reading and proves its kind on the open file. Without O_NONBLOCK a named pipe would hold a thread until somebody writes to it.
func openRegular(root *os.Root, p string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = core.Errorf(core.Invalid, "%s is not a file", pathspec.Quoted(p))
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// openFile finds and opens a file for a caller.
func (v *view) openFile(ctx context.Context, p string) (*os.File, fs.FileInfo, error) {
	unlock, err := v.lock.read(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	fi, err := v.must(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	if fi.IsDir() {
		return nil, nil, core.Errorf(core.Invalid, "%s is a folder: list it, or name a file in it", pathspec.Quoted(cmp.Or(p, "the top")))
	}
	root, err := v.tree(false)
	if err != nil {
		return nil, nil, v.fault(p, err)
	}
	f, fi, err := openRegular(root, p)
	if err != nil {
		return nil, nil, v.fault(p, err)
	}
	return f, fi, nil
}

func entry(p string, fi fs.FileInfo, sum string) *datanodev1.Entry {
	size := int64(0)
	if !fi.IsDir() {
		size = fi.Size()
	}
	return datanodev1.Entry_builder{Path: &p, Directory: new(fi.IsDir()), Size: &size, ModifiedAt: timestamppb.New(fi.ModTime()), Sha256: &sum}.Build()
}

// ---- Changes ----

// change runs do as the only one who changes the workspace. What do has touched is on the disk when change returns.
func (v *view) change(ctx context.Context, do func(root *os.Root, c *commit) error) error {
	if err := v.writable(); err != nil {
		return err
	}
	if err := v.count(ctx); err != nil {
		return err
	}
	root, err := v.tree(true)
	if err != nil {
		return err
	}
	unlock, err := v.lock.write(ctx)
	if err != nil {
		return err
	}
	if v.isDropped() {
		unlock()
		_, err := v.tree(true)
		return err
	}
	c := &commit{root: root}
	err = do(root, c)
	v.version++
	unlock()
	if ferr := c.flush(); err == nil && ferr != nil {
		err = v.fault("", ferr)
	}
	return err
}

func (s *space) isDropped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

func (v *view) writable() error {
	if v.readOnly {
		return core.Errorf(core.Forbidden, "the workspace is read-only")
	}
	return nil
}

// checked runs check before change, without keeping others out for as long as it takes to look through a large directory. When something changed in between,
// it looks again; the last time as the only one.
func (v *view) checked(ctx context.Context, check func() error, do func(root *os.Root, c *commit) error) error {
	if err := v.writable(); err != nil {
		return err
	}
	for try := range 3 {
		unlock, err := v.lock.read(ctx)
		if err != nil {
			return err
		}
		seen := v.version
		err = check()
		unlock()
		if err != nil {
			return err
		}
		again := false
		err = v.change(ctx, func(root *os.Root, c *commit) error {
			if v.version != seen {
				if try < 2 {
					again = true
					return nil
				}
				if err := check(); err != nil {
					return err
				}
			}
			return do(root, c)
		})
		if !again {
			return err
		}
	}
	return nil
}

// commit remembers the directories whose entries have changed. They are written to the disk when others may go on already.
type commit struct {
	root *os.Root
	dirs map[string]*os.File
	err  error
}

func (c *commit) touched(dir string) {
	if c.dirs[dir] != nil {
		return
	}
	d, err := openDir(c.root, dir)
	if err != nil {
		c.err = errors.Join(c.err, err)
		return
	}
	if c.dirs == nil {
		c.dirs = map[string]*os.File{}
	}
	c.dirs[dir] = d.f
}

func (c *commit) flush() error {
	err := c.err
	for _, d := range c.dirs {
		if e := d.Sync(); e != nil && !errors.Is(e, syscall.EINVAL) && !errors.Is(e, syscall.ENOTSUP) { // some shares cannot do it for a directory
			err = errors.Join(err, e)
		}
		_ = d.Close()
	}
	return err
}

func parent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

func slashed(p string) string { return cmp.Or(p, ".") }

// parents makes the directories that are missing above something new, and counts them. more is what comes next, so nothing is made for a file that has no
// room afterwards.
func (v *view) parents(root *os.Root, c *commit, dir string, more usage) error {
	var need []string
	for d := dir; d != ""; d = parent(d) {
		if _, err := root.Lstat(d); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return v.fault(d, err)
		}
		need = append(need, d)
	}
	if err := v.room(usage{bytes: more.bytes, files: more.files + int64(len(need))}); err != nil {
		return err
	}
	for _, d := range slices.Backward(need) {
		if err := root.Mkdir(d, v.mode(0o700, 0o770)); err != nil {
			return v.fault(d, err)
		}
		v.add(usage{files: 1})
		c.touched(parent(d))
	}
	return nil
}

func (s *space) mode(own, share fs.FileMode) fs.FileMode {
	if s.mount != nil {
		return share // others use the share too; the umask of the process has the last word
	}
	return own
}

func (s *space) add(u usage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usage.add(u)
	s.drift = usage{s.drift.bytes + u.bytes, s.drift.files + u.files, s.drift.trash + u.trash}
}

// room refuses what would go over a limit of the workspace.
func (v *view) room(more usage) error {
	v.mu.Lock()
	u := v.usage
	v.mu.Unlock()
	if more.bytes > 0 && u.bytes+more.bytes > v.maxBytes {
		return core.Errorf(core.TooLarge, "the workspace is full: it may hold %s, and %s are in use, of them %s in the trash. Delete something and empty the trash, or ask for a higher limit",
			size(v.maxBytes), size(u.bytes), size(u.trash))
	}
	if more.files > 0 && u.files+more.files > v.maxFiles {
		return core.Errorf(core.TooLarge, "the workspace is full: it may have %d files and folders, and has %d, with those in the trash. Delete some and empty the trash, or ask for a higher limit",
			v.maxFiles, u.files)
	}
	return nil
}

// place gives something its name and replaces nothing. From another process on a share could come a file at the same moment, so looking first is not enough.
func place(root *os.Root, from, to string, directory bool) error {
	a, err := openDir(root, parent(from))
	if err != nil {
		return err
	}
	defer a.close()
	b, err := openDir(root, parent(to))
	if err != nil {
		return err
	}
	defer b.close()
	err = unix.Renameat2(int(a.f.Fd()), path.Base(from), int(b.f.Fd()), path.Base(to), unix.RENAME_NOREPLACE)
	if !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	// Some shares do not know it. A second name for the file is as exact, where there are hard links and they are allowed for files of others.
	if !directory {
		switch err = root.Link(from, to); {
		case err == nil:
			return root.Remove(from)
		case errors.Is(err, fs.ErrExist):
			return err
		}
	}
	// The lock of the workspace and the look before have to do.
	if _, err := root.Lstat(to); !errors.Is(err, fs.ErrNotExist) {
		return cmp.Or(err, fs.ErrExist)
	}
	return root.Rename(from, to)
}

// ---- Usage ----

// count makes sure that the usage is known. After a start nobody knows it, and it is counted in the same way as it changes. That goes on when the caller
// goes away, because the next one needs it too.
func (v *view) count(ctx context.Context) error {
	s := v.space
	s.mu.Lock()
	if s.counted && (s.mount == nil || time.Since(s.since) < countAgain) || s.dropped {
		s.mu.Unlock()
		return nil
	}
	if s.counting == nil {
		done, first := make(chan struct{}), !s.counted
		s.counting, s.countErr, s.drift = done, nil, usage{}
		v.n.spaces.hold(s)
		v.n.work.Go(func() {
			defer v.n.spaces.leave(s)
			s.recount(v.n.ctx, done, first)
		})
	}
	counted, done := s.counted, s.counting
	s.mu.Unlock()
	if counted { // the old figures of a share do meanwhile
		return nil
	}
	select {
	case <-done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.countErr
	case <-ctx.Done():
		return core.Errorf(core.Unavailable, "the files of the workspace are still being counted: try again in a minute").Because(ctx.Err())
	}
}

func (s *spaces) hold(sp *space) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp.refs++
}

func (s *space) recount(ctx context.Context, done chan struct{}, alone bool) {
	ctx, cancel := context.WithTimeout(ctx, countTime)
	defer cancel()
	u, err := func() (usage, error) {
		if alone { // the first time nobody changes anything meanwhile
			unlock, err := s.lock.read(ctx)
			if err != nil {
				return usage{}, err
			}
			defer unlock()
		}
		root, err := s.tree(false)
		if errors.Is(err, errEmpty) {
			return usage{}, nil
		}
		if err != nil {
			return usage{}, err
		}
		return s.measure(ctx, root)
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.usage, s.counted, s.since = u, true, time.Now()
		if !alone {
			s.usage.add(s.drift)
		}
	} else {
		s.countErr = s.fault("", err)
	}
	s.counting = nil
	close(done)
}

// measure looks at everything. The descriptions of what is in the trash and temporary files do not count.
func (s *space) measure(ctx context.Context, root *os.Root) (u usage, err error) {
	top, err := openDir(root, "")
	if err != nil {
		return u, err
	}
	defer top.close()
	live, err := weigh(ctx, top, s.dev, func(p string) bool { return p != hiddenDir })
	if err != nil {
		return u, err
	}
	trash, err := openDir(root, trashDir)
	if errors.Is(err, fs.ErrNotExist) {
		return live, nil
	}
	if err != nil {
		return u, err
	}
	defer trash.close()
	old := usage{}
	err = trash.each(ctx, func(e fs.DirEntry) error {
		if !e.IsDir() {
			return nil
		}
		d, err := trash.child(e.Name())
		if err != nil {
			return err
		}
		defer d.close()
		one, err := weigh(ctx, d, s.dev, func(p string) bool { return p != d.path+"/"+metaFile })
		old.add(one)
		return err
	})
	return usage{live.bytes + old.bytes, live.files + old.files, old.bytes}, err
}

func discard(f io.Closer) { _ = f.Close() }
