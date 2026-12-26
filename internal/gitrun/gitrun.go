// Package gitrun runs git on repositories that nobody trusts, for the role datanode.
//
//   - gitrun.go: one command, with its environment, configuration, limits and end. Sub-package fence is what the command starts behind.
//   - crowd.go: the limit on processes.
//   - relay.go, ssh.go: the only way out. git talks to this process, and this process talks to the Git host. So git sees neither the credential nor
//     the address.
//   - mirror.go: making, updating and tidying a bare mirror.
//   - refs.go, files.go, search.go, history.go: the queries.
//
// Text from a caller never reaches the parts of git that read expressions. A name of a branch is looked up in the list of refs, and every other command
// gets the id of a commit from Resolve. Paths come from pathspec.Clean and stand behind "--", and git takes them literally.
//
// Errors that a caller can act on are *core.Error. What git itself says can quote the repository, so it is only ever a cause.
package gitrun

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/gitrun/fence"
)

// Options say where things are.
type Options struct {
	Git    string // the program
	Worker string // gatehouse-worker
	// Timeout ends a query. Syncs have a longer time of their own.
	Timeout time.Duration
	// Patience is how long a Git host may take beyond the time for what it sends (slowest). 0 is the usual five minutes.
	Patience time.Duration
	// AnyVersion takes a git that is too old for production. It is for tests in an image whose distribution keeps an old one.
	AnyVersion bool
}

// Runner starts git. It is safe for concurrent use and holds nothing open.
type Runner struct {
	o        Options
	execPath string
	crowd    crowd
}

// oldest is the first release with the fixes of November 2026. Those for older series do not count: the numbers alone cannot tell what a distribution has
// put into them.
var oldest = [3]int{2, 56, 1}

// New checks that git can be used here: the kernel can fence it in, its version is known to be good, and it runs. dir is an existing directory for the
// trial, on the volume of the mirrors. The error says what is missing, for the log and for the operator.
func New(ctx context.Context, o Options, dir string) (*Runner, error) {
	if err := fence.Supported(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The one time that git runs without the fence: it is asked about itself and sees no repository.
	ask := func(arg string) (string, error) {
		cmd := exec.CommandContext(ctx, o.Git, arg) //nolint:gosec // from the configuration
		cmd.Env, cmd.Dir = environment(), "/"
		b, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("%s %s: %w", o.Git, arg, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	version, err := ask("--version")
	if err != nil {
		return nil, err
	}
	if v := parseVersion(version); !o.AnyVersion && slices.Compare(v[:], oldest[:]) < 0 {
		return nil, fmt.Errorf("%q is too old: %d.%d.%d or newer is needed", version, oldest[0], oldest[1], oldest[2])
	}
	if o.Patience <= 0 {
		o.Patience = 5 * time.Minute
	}
	r := &Runner{o: o}
	if r.execPath, err = ask("--exec-path"); err != nil {
		return nil, err
	}
	if err := r.try(ctx, dir); err != nil {
		return nil, err
	}
	return r, nil
}

// parseVersion reads "git version 2.56.1" and what distributions make of it. Zeros stand for what it cannot read.
func parseVersion(s string) (v [3]int) {
	s = strings.TrimPrefix(s, "git version ")
	for i, part := range strings.SplitN(s, ".", 4) {
		if i == len(v) {
			break
		}
		digits := len(part) - len(strings.TrimLeft(part, "0123456789"))
		n, err := strconv.Atoi(part[:digits])
		if err != nil {
			break
		}
		v[i] = n
	}
	return v
}

// try makes an empty repository behind the fence, searches it with an expression, and looks whether the fence is closed.
func (r *Runner) try(ctx context.Context, dir string) error {
	dir, err := os.MkdirTemp(dir, ".trial-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	repo, outside := filepath.Join(dir, "in"), filepath.Join(dir, "outside")
	if err := errors.Join(os.Mkdir(repo, 0o700), os.WriteFile(outside, []byte("outside\n"), 0o600)); err != nil {
		return err
	}
	if _, err := processes(); err != nil {
		return fmt.Errorf("nobody would notice a git that starts processes without end: %w", err)
	}
	if err := r.create(ctx, repo); err != nil {
		return fmt.Errorf("a trial of git: %w", err)
	}
	// git reads the pattern before it looks for files, and says no when it was built without PCRE2.
	if _, err := r.output(ctx, command{repo: repo, limits: small, ok: []int{1}, args: []string{"grep", "--perl-regexp", "-e", "a(?=b)", emptyTree}}); err != nil {
		return fmt.Errorf("a trial of a search with git: %w", err)
	}
	if _, err := r.output(ctx, command{repo: repo, limits: small, args: []string{"hash-object", "--no-filters", outside}}); err == nil {
		return errors.New("a trial of git could read a file outside of its repository: the fence is open")
	}
	return nil
}

// emptyTree is the id of a directory without files, which every repository knows. Mirrors have SHA-1 ids.
const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// environment is complete: nothing is inherited, so no GIT_*, proxy, LD_PRELOAD or secret of the server reaches git. A repository cannot override what is
// set here.
func environment() []string {
	return []string{
		"PATH=/nonexistent", // git finds its own programs by itself, and nothing else should be found
		"HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent", "LC_ALL=C.UTF-8", "TZ=UTC",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/nonexistent", "SSH_ASKPASS=/nonexistent",
		"GIT_NO_LAZY_FETCH=1",          // an object that is missing must not lead to the network
		"GIT_NO_REPLACE_OBJECTS=1",     // refs/replace/ would show another content than the commit has
		"GIT_OPTIONAL_LOCKS=0",         // queries write nothing
		"GIT_LITERAL_PATHSPECS=1",      // a path is a path and not :(glob) or :(exclude)
		"GIT_PROTOCOL_FROM_USER=0",     // transports with the policy "user" are off
		"GIT_ALLOW_PROTOCOL=none",      // no transport at all; a sync replaces it
		"GIT_ATTR_SOURCE=" + emptyTree, // .gitattributes of the repository has no say: no drivers, and nothing is hidden as binary
		"GIT_ADVICE=0",
	}
}

// settings are given on the command line, which wins over the configuration file of a repository.
var settings = []string{
	"core.hooksPath=/dev/null", "core.fsmonitor=false", "core.pager=cat", "core.quotePath=false", "core.alternateRefsCommand=",
	"safe.bareRepository=explicit", "protocol.allow=never",
	"credential.helper=", // an empty value clears the list
	"submodule.recurse=false", "fetch.recurseSubmodules=false", "gc.auto=0", "maintenance.auto=false",
	"diff.external=", "log.showSignature=false", "gpg.program=/nonexistent", "gpg.ssh.program=/nonexistent",
	"log.mailmap=false", "mailmap.blob=", "mailmap.file=", // .mailmap of the repository would rename authors, and blame has no switch for it
	"blame.ignoreRevsFile=",     // .git-blame-ignore-revs of the repository is used by default since 2.98
	"core.bigFileThreshold=16m", // larger files are not held in memory, and have no text in a diff
	"pack.threads=2", "grep.threads=2", "index.threads=1", "core.deltaBaseCacheLimit=64m",
}

type limits struct {
	wall   time.Duration
	memory int64
	file   int64 // the largest file that it may write
	output int64 // what we read at most
}

// small is for commands that hardly do anything.
var small = limits{wall: 30 * time.Second, memory: 256 << 20, file: 1 << 20, output: 1 << 20}

// query is for the questions of callers. 512 MiB hold the delta chains of large repositories and stop a pack that unfolds without end.
func (r *Runner) query() limits {
	return limits{wall: r.o.Timeout, memory: 512 << 20, output: 256 << 20}
}

type command struct {
	repo     string // the git directory
	write    bool
	modes    bool     // it makes a new repository, see fence.Rules
	port     int      // of the relay; 0: no network
	pipe     *os.File // to the relay for ssh
	env      []string
	settings []string
	args     []string
	stdin    io.Reader
	limits   limits
	ok       []int // exit codes that are no failure, besides 0
}

var (
	// errEnough is what a reader of the output returns when it needs no more. It is not a failure.
	errEnough  = errors.New("enough")
	errTimeout = errors.New("git took too long")
	errOutput  = errors.New("git wrote too much")
	errLimit   = errors.New("git needed more memory, processes or time of the processor than it may have")
)

// failure is git that gave up.
type failure struct {
	code   int
	stderr string
}

func (f *failure) Error() string { return fmt.Sprintf("git ended with %d: %s", f.code, f.stderr) }

// run starts git behind the fence and gives its output to read. When run returns, every process of the command has been ended.
//
// read returns nil at the end of the output or errEnough before it. What was read before an error is still good, so callers that can work with a part of
// an answer do.
func (r *Runner) run(ctx context.Context, c command, read func(*bufio.Reader) error) error {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, c.limits.wall)
	defer cancel()

	args := []string{"--git-dir=" + c.repo, "--no-pager", "-c", "safe.directory=" + c.repo}
	for _, kv := range slices.Concat(settings, c.settings) {
		args = append(args, "-c", kv)
	}
	// Two threads can use up twice the time of the clock.
	rules := fence.Rules{
		Git: r.o.Git, ExecPath: r.execPath, Repository: c.repo, Write: c.write, Modes: c.modes, Port: c.port, Pipe: c.pipe != nil,
		CPU: int64((2*c.limits.wall + 5*time.Second).Seconds()), Memory: c.limits.memory, File: c.limits.file,
	}
	args, err := rules.Args(append(args, c.args...)...)
	if err != nil {
		return err
	}
	stderr := &head{max: 8 << 10}
	cmd, out, err := r.start(ctx, c, args, stderr)
	// The container has no process left. Another command can be the reason, and then crowd ends it.
	for wait := lookEvery; errors.Is(err, syscall.EAGAIN) && wait < time.Second; wait *= 2 {
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		cmd, out, err = r.start(ctx, c, args, stderr)
	}
	if err != nil {
		return fmt.Errorf("the worker program: %w", err)
	}
	tooMany := r.crowd.watch(cmd.Process.Pid)
	// The end of ctx kills the group, which closes the pipe. Should a process hang in the kernel nevertheless, nobody waits for it here.
	unhook := context.AfterFunc(ctx, func() { time.AfterFunc(cmd.WaitDelay, func() { _ = out.Close() }) })
	// The rest of the group ends with git itself, or a process that git has left would keep the output open until the time is up. What was written stays
	// in the pipe.
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		reap(cmd.Process.Pid)
	}()
	in := &counted{r: out, left: c.limits.output}
	readErr := read(bufio.NewReaderSize(in, 64<<10))
	late := ctx.Err() != nil // whoever reads an answer that was cut off may take it for a wrong one
	if readErr != nil {
		cancel()
	}
	unhook()
	<-ended
	crowded := tooMany()
	err = cmd.Wait()

	switch {
	case in.left < 0:
		return errOutput
	case errors.Is(readErr, errEnough):
		return nil
	case parent.Err() != nil:
		return parent.Err()
	case late, readErr == nil && ctx.Err() != nil:
		return errTimeout
	case readErr != nil:
		return readErr
	case err == nil:
		return nil
	}
	if crowded {
		return fmt.Errorf("%w (over %d processes and threads)", errLimit, mostProcesses)
	}
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return err
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return fmt.Errorf("%w (%s)", errLimit, ws.Signal())
	}
	if slices.Contains(c.ok, exit.ExitCode()) {
		return nil
	}
	said := stderr.String()
	for _, sign := range []string{"out of memory", "malloc failed", "unable to create thread", "mmap failed", "cannot allocate memory"} {
		if strings.Contains(strings.ToLower(said), sign) {
			return errLimit
		}
	}
	return &failure{exit.ExitCode(), oneLine(said)}
}

// start begins a command whose output is read from out.
func (r *Runner) start(ctx context.Context, c command, args []string, stderr io.Writer) (cmd *exec.Cmd, out io.ReadCloser, err error) {
	cmd = exec.CommandContext(ctx, r.o.Worker, args...) //nolint:gosec // from the configuration, and no text of a caller is a program
	cmd.Env = append(environment(), c.env...)           // the last value of a name wins
	cmd.Dir, cmd.Stdin, cmd.Stderr = "/", c.stdin, stderr
	if c.pipe != nil {
		cmd.ExtraFiles = []*os.File{c.pipe} // becomes fence.PipeFD
	}
	// git starts more processes. In a group of their own all of them can be ended.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	if out, err = cmd.StdoutPipe(); err != nil {
		return nil, nil, err
	}
	return cmd, out, cmd.Start()
}

// reap waits until the process has ended and ends the rest of its group. The process itself is left for exec.Cmd to collect, so its number still belongs to
// it and the signal cannot reach a stranger.
func reap(pid int) {
	for {
		err := unix.Waitid(unix.P_PID, pid, nil, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

// output is for commands with a short answer.
func (r *Runner) output(ctx context.Context, c command) ([]byte, error) {
	var b bytes.Buffer
	err := r.run(ctx, c, func(in *bufio.Reader) error {
		_, err := b.ReadFrom(in)
		return err
	})
	return b.Bytes(), err
}

// counted ends the output at a limit.
type counted struct {
	r    io.Reader
	left int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, errOutput
	}
	return n, err
}

// head keeps the beginning of a text.
type head struct {
	b   bytes.Buffer
	max int
}

func (h *head) Write(p []byte) (int, error) {
	if room := h.max - h.b.Len(); room > 0 {
		h.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (h *head) String() string { return h.b.String() }

// oneLine makes what git says fit for a line in the log. The reason is at the end, behind what the Git host has sent.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case !strconv.IsPrint(r):
			return '?'
		}
		return r
	}, strings.ToValidUTF8(strings.TrimSpace(s), "?"))
	if len(s) > 500 {
		s = strings.ToValidUTF8(s[:100], "") + " ... " + strings.ToValidUTF8(s[len(s)-400:], "")
	}
	return s
}

// told makes an error for the caller of a query from one of run. less says how to ask for less.
func told(err error, less string) error {
	var known *core.Error
	switch {
	case err == nil, errors.As(err, &known), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, errTimeout):
		return core.Errorf(core.Timeout, "git took too long for this: %s", less).Because(err)
	case errors.Is(err, errLimit), errors.Is(err, errOutput):
		return core.Errorf(core.TooLarge, "this is more than git may use up for one question: %s", less).Because(err)
	}
	return core.Errorf(core.Internal, "git failed").Because(err)
}
