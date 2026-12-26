package gitrun

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
)

// SyncTime is the longest that one Sync takes.
const SyncTime = 30 * time.Minute

const (
	idleTime = 5 * time.Minute  // without a byte from the Git host
	refsTime = 30 * time.Second // for its list of refs, beyond the time for the bytes of it
	slowest  = 32 << 10         // bytes in a second

	repackEvery = 7 * 24 * time.Hour
	manyPacks   = 10
	// advertised is room for what a Git host sends without leaving anything on the disk: 100,000 refs have about 8 MiB.
	advertised = 32 << 20
)

// Mirror is a repository on the disk. Its zero value is one that was never fetched.
type Mirror struct {
	dir string
	// DefaultRef is the branch that the Git host shows first, such as "refs/heads/main". Empty when there is no branch.
	DefaultRef string
}

// state is beside the git directory, where git cannot reach it. It appears with the first sync that succeeded.
type state struct {
	DefaultRef string    `json:"default_ref"`
	Refs       int       `json:"refs"`
	Digest     string    `json:"digest"` // of all refs with their ids
	Repacked   time.Time `json:"repacked"`
	Packed     int64     `json:"packed"` // bytes after the last full repack
}

const (
	stateFile = "state.json"
	gitDir    = "mirror"
)

// Open finds the mirror in home, the directory that belongs to one repository.
func Open(home string) (Mirror, error) {
	s, err := readState(home)
	if errors.Is(err, fs.ErrNotExist) {
		return Mirror{}, core.Errorf(core.NotFound, "there is no mirror of the repository yet: its first sync has not finished")
	}
	if err != nil {
		return Mirror{}, err
	}
	return Mirror{dir: filepath.Join(home, gitDir), DefaultRef: s.DefaultRef}, nil
}

func readState(home string) (s state, err error) {
	b, err := os.ReadFile(filepath.Join(home, stateFile)) //nolint:gosec // our own directory
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func writeState(home string, s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	name := filepath.Join(home, stateFile)
	f, err := os.OpenFile(name+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // same
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(name+".new", name)
}

// Synced is what a sync brought.
type Synced struct {
	DefaultRef string
	Refs       int
	Bytes      int64 // on the disk
	Changed    bool
}

// Sync makes or updates the mirror in home, an existing directory. The caller makes sure that nobody else syncs or removes it meanwhile; queries can go
// on. After an error the mirror answers as before. most is how much the mirror may take on the disk.
//
// It does the work of "git clone --mirror", which writes the address into the configuration of the repository, takes over every ref that a server invents,
// and believes the server about HEAD.
func (r *Runner) Sync(ctx context.Context, home string, remote Remote, most int64, log *slog.Logger) (_ *Synced, err error) {
	ctx, cancel := context.WithTimeout(ctx, SyncTime)
	defer cancel()
	dir := filepath.Join(home, gitDir)
	was, err := readState(home)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.WarnContext(ctx, "the state of a mirror cannot be read, so it is made again", "error", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := r.create(ctx, dir); err != nil {
			return nil, fmt.Errorf("a new mirror: %w", err)
		}
	}
	// Before the fetch, or a repository whose history is rewritten again and again would grow with every sync that fails.
	have, err := tidy(dir)
	if err != nil {
		return nil, err
	}
	if have > most {
		log.InfoContext(ctx, "a mirror is over its limit and is packed again", "bytes", have, "limit", most)
		if have, err = r.shrink(ctx, dir, most, &was); err != nil {
			return nil, err
		}
	}
	defer func() {
		if err != nil { // a git that was killed leaves its temporary pack, which can be large
			_, _ = tidy(dir)
		}
	}()

	head, err := r.fetch(ctx, dir, remote, most-have, log)
	if core.Is(err, core.TooLarge) && have > was.Packed { // part of what is here may be garbage that takes the room
		if have, err = r.shrink(ctx, dir, most, &was); err != nil {
			return nil, err
		}
		head, err = r.fetch(ctx, dir, remote, most-have, log)
	}
	if err != nil {
		return nil, err
	}
	now, err := r.summary(ctx, dir, head, was)
	if err != nil {
		return nil, fmt.Errorf("the refs of a mirror: %w", err)
	}
	changed := now.Digest != was.Digest
	if changed {
		if err := r.maintain(ctx, dir, most, &now); err != nil { // the mirror is good without it, only slower and larger
			log.WarnContext(ctx, "a mirror could not be tidied up", "error", err)
		}
	}
	// The refs are there already, so the state follows them also when the mirror has become too large. The next sync begins with packing it.
	have, err = tidy(dir)
	if err != nil {
		return nil, err
	}
	if err := writeState(home, now); err != nil {
		return nil, err
	}
	if have > most {
		return nil, tooLarge(have, most)
	}
	return &Synced{DefaultRef: now.DefaultRef, Refs: now.Refs, Bytes: have, Changed: changed}, nil
}

func tooLarge(have, most int64) error {
	return core.Errorf(core.TooLarge, "the mirror needs %s, and its limit is %s: raise the limit of the repository", size(have), size(most))
}

// create makes an empty repository. Without a template it has no sample hooks and no list of excluded files.
func (r *Runner) create(ctx context.Context, dir string) error {
	_, err := r.output(ctx, command{repo: dir, write: true, modes: true, limits: small, args: []string{
		"init", "--quiet", "--bare", "--template=", "--object-format=sha1", "--initial-branch=main",
	}})
	return err
}

// lenient names what harmless old repositories are full of. Everything else that git objects to ends the sync.
var lenient = []string{
	"fetch.fsckObjects=true", "transfer.fsckObjects=true",
	"fetch.fsck.zeroPaddedFilemode=warn", "fetch.fsck.badTimezone=warn", "fetch.fsck.missingSpaceBeforeDate=warn", "fetch.fsck.zeroPaddedDate=warn",
	"fetch.fsck.badDateOverflow=warn", "fetch.fsck.missingEmail=warn", "fetch.fsck.badEmail=warn", "fetch.fsck.badName=warn", "fetch.fsck.missingTaggerEntry=warn",
}

// toRelay is for the commands that talk to the relay. Most of it would only matter to a git that talks to a host by itself.
var toRelay = []string{
	"protocol.http.allow=always", "protocol.ssh.allow=always", // GIT_ALLOW_PROTOCOL says which of them it is
	"http.followRedirects=false", "http.proxy=", "http.saveCookies=false", "http.cookieFile=", "http.maxRetries=0", "http.emptyAuth=false",
	"http.lowSpeedLimit=100", "http.lowSpeedTime=300",
	"transfer.bundleURI=false", "fetch.uriProtocols=", // a server could name other addresses to load from
	"fetch.unpackLimit=1", "transfer.unpackLimit=1", // keep the pack: a million loose objects are a million files
	"fetch.writeCommitGraph=false", // maintain does it
}

// fetch brings the mirror up to date and returns the branch that HEAD of the Git host stands for, if it says so.
func (r *Runner) fetch(ctx context.Context, dir string, remote Remote, room int64, log *slog.Logger) (head string, err error) {
	rel, err := openRelay(ctx, remote, room+advertised, log)
	if err != nil {
		return "", err
	}
	defer rel.stop()
	run := func(c command, patience time.Duration) (string, error) {
		ctx, end := context.WithCancel(ctx)
		defer end()
		defer rel.hurry(patience, end)()
		c.repo, c.write, c.port, c.env = dir, true, rel.port, rel.env
		c.settings = slices.Concat(toRelay, c.settings)
		if rel.pipe != nil {
			// GIT_SSH_COMMAND beats core.sshCommand of the repository, and GIT_SSH does not. The path has no character of a shell, so git starts the
			// program by itself.
			c.env = append(slices.Clone(rel.env), "GIT_SSH_COMMAND="+r.o.Worker)
			pipe, err := rel.pipe()
			if err != nil {
				return "", err
			}
			defer func() { _ = pipe.Close() }()
			c.pipe = pipe
		}
		b, err := r.output(ctx, c)
		if err = rel.explain(err); err != nil {
			return "", syncFailure(ctx, err)
		}
		return string(b), nil
	}
	// The pack goes into one file. The rest is for the refs, which take little and which a full mirror needs too.
	most := limits{wall: SyncTime, memory: 1 << 30, file: room + 1<<20, output: 1 << 20}
	said, err := run(command{limits: most, args: []string{"ls-remote", "--quiet", "--symref", "--end-of-options", rel.url, "HEAD"}}, min(refsTime, r.o.Patience))
	if err != nil {
		return "", err
	}
	_, err = run(command{limits: most, settings: lenient, args: []string{
		"fetch", "--quiet", "--no-progress", "--prune", "--atomic", "--force", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance",
		"--no-write-fetch-head", "--no-show-forced-updates", "--end-of-options", rel.url, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*",
	}}, r.o.Patience)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(said, "\n")
	if name, ok := strings.CutPrefix(line, "ref: "); ok {
		head, _, _ = strings.Cut(name, "\t")
	}
	return head, nil
}

var objection = regexp.MustCompile(`object [0-9a-f]{40,64}: ([a-zA-Z]+): `)

// syncFailure puts the end of a sync into words for the page of the repository. They name no address and quote nothing that the Git host sent.
func syncFailure(ctx context.Context, err error) error {
	if _, ok := errors.AsType[*core.Error](err); ok {
		return err
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	if errors.Is(err, errTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return core.Errorf(core.Timeout, "the Git host needed too long").Because(err)
	}
	if errors.Is(err, errLimit) {
		return core.Errorf(core.TooLarge, "git needed more memory for the repository than it may have").Because(err)
	}
	f, ok := errors.AsType[*failure](err)
	if !ok {
		return err
	}
	text := "git could not take over what the Git host sent, so the mirror stays as it was"
	switch m := objection.FindStringSubmatch(f.stderr); {
	case m != nil:
		text = fmt.Sprintf("the repository has an object that git refuses, because it is damaged or could do harm (%s)", m[1])
	case strings.Contains(f.stderr, "mismatched algorithms"), strings.Contains(f.stderr, "unsupported object format"):
		text = "the repository uses SHA-256 ids, which are not supported"
	case strings.Contains(f.stderr, "File too large"):
		return core.Errorf(core.TooLarge, "the repository needs more than the space that its limit leaves").Because(err)
	}
	return core.Errorf(core.Upstream, "%s", text).Because(err)
}

// summary looks at all refs after a fetch.
func (r *Runner) summary(ctx context.Context, dir, head string, was state) (state, error) {
	now := state{Repacked: was.Repacked, Packed: was.Packed}
	sum := sha256.New()
	exists := map[string]bool{head: false, was.DefaultRef: false, "refs/heads/main": false, "refs/heads/master": false}
	first := ""
	err := r.run(ctx, command{repo: dir, limits: r.long(0), args: []string{"for-each-ref", "--format=%(objectname) %(refname)", "refs/heads", "refs/tags"}}, func(in *bufio.Reader) error {
		return lines(in, func(line string) error {
			now.Refs++
			sum.Write([]byte(line + "\n"))
			_, name, _ := strings.Cut(line, " ")
			if _, wanted := exists[name]; wanted {
				exists[name] = true
			}
			if first == "" && strings.HasPrefix(name, "refs/heads/") {
				first = name
			}
			return nil
		})
	})
	if err != nil {
		return now, err
	}
	now.Digest = hex.EncodeToString(sum.Sum(nil))
	// What the Git host says about HEAD counts only when it is a branch that exists here.
	for _, name := range []string{head, was.DefaultRef, "refs/heads/main", "refs/heads/master", first} {
		if strings.HasPrefix(name, "refs/heads/") && (exists[name] || name == first) {
			now.DefaultRef = name
			break
		}
	}
	return now, nil
}

// long is for work on a whole mirror.
func (r *Runner) long(file int64) limits {
	return limits{wall: SyncTime, memory: 1 << 30, file: file, output: 256 << 20}
}

// maintain keeps the queries fast and the mirror small after a change. Every fetch leaves a pack, and rewritten history leaves objects to which nothing
// leads any more.
func (r *Runner) maintain(ctx context.Context, dir string, most int64, s *state) error {
	if _, err := r.output(ctx, command{repo: dir, write: true, limits: r.long(1 << 30), args: []string{"pack-refs", "--all"}}); err != nil {
		return fmt.Errorf("pack-refs: %w", err)
	}
	have, err := tidy(dir)
	if err != nil {
		return err
	}
	packs, err := filepath.Glob(filepath.Join(dir, "objects/pack/*.pack"))
	if err != nil {
		return err
	}
	graph := "--split"
	switch {
	case s.Repacked.IsZero(): // the first fetch is one good pack
		s.Repacked, s.Packed = time.Now(), have
	case len(packs) > 1 && (time.Since(s.Repacked) > repackEvery || have > 2*s.Packed+64<<20 || have > most/4*3):
		if err := r.repack(ctx, dir, most, s); err != nil {
			return err
		}
		graph = "--split=replace" // it must not name commits that are gone
	case len(packs) >= manyPacks:
		if _, err := r.output(ctx, command{repo: dir, write: true, limits: r.long(most), args: []string{"repack", "--quiet", "-d", "--geometric=2"}}); err != nil {
			return fmt.Errorf("repack: %w", err)
		}
	}
	return r.graph(ctx, dir, graph)
}

// graph writes what makes the history of one path fast: which commits changed which paths.
func (r *Runner) graph(ctx context.Context, dir, split string) error {
	_, err := r.output(ctx, command{repo: dir, write: true, limits: r.long(4 << 30), args: []string{
		"commit-graph", "write", "--reachable", "--changed-paths", split, "--no-progress",
	}})
	if err != nil {
		return fmt.Errorf("commit-graph: %w", err)
	}
	return nil
}

// shrink throws garbage away and returns the size of what is left, or the error that the mirror is too large all the same.
func (r *Runner) shrink(ctx context.Context, dir string, most int64, s *state) (int64, error) {
	if err := r.repack(ctx, dir, most, s); err != nil {
		return 0, syncFailure(ctx, err)
	}
	have, err := tidy(dir)
	if err == nil && have > most {
		err = tooLarge(have, most)
	}
	return have, err
}

// repack writes everything that a branch or a tag leads to into one pack and drops the rest. Queries that run meanwhile find their objects in the new pack.
func (r *Runner) repack(ctx context.Context, dir string, most int64, s *state) error {
	_, err := r.output(ctx, command{
		repo: dir, write: true, limits: r.long(max(most, 1<<30)), settings: []string{"repack.writeBitmaps=false", "pack.windowMemory=256m"},
		args: []string{"repack", "--quiet", "-a", "-d"},
	})
	if err != nil {
		return fmt.Errorf("repack: %w", err)
	}
	have, err := tidy(dir)
	if err != nil {
		return err
	}
	s.Repacked, s.Packed = time.Now(), have
	return r.graph(ctx, dir, "--split=replace")
}

// tidy removes what a git leaves behind that was ended in the middle of its work, and returns how many bytes there are. One lock file of a branch would
// stop every later sync. Only for whoever holds the lock of the repository.
func tidy(dir string) (bytes int64, err error) {
	objects := filepath.Join(dir, "objects")
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		inObjects := strings.HasPrefix(p, objects+string(filepath.Separator))
		if strings.HasSuffix(p, ".lock") || inObjects && (strings.HasPrefix(d.Name(), "tmp_") || strings.HasPrefix(d.Name(), ".tmp-")) {
			return os.Remove(p) //nolint:gosec // our own directory, and git cannot make links in it
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		bytes += fi.Size()
		return nil
	})
	return bytes, err
}
