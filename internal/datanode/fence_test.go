package datanode_test

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"
	"uuid"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/datanode"
	"example.com/gatehouse/internal/gitrun/fence"
	"example.com/gatehouse/internal/gitrun/gittest"
	"example.com/gatehouse/internal/telemetry"
)

// withoutLandlock makes the kernel answer this process, and those that it starts, as one without Landlock does.
func withoutLandlock(t *testing.T) {
	t.Helper()
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // the number of the system call
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: unix.SYS_LANDLOCK_CREATE_RULESET, Jt: 0, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))); errno != 0 { //nolint:gosec // this is the system call
		t.Fatal(errno)
	}
}

// A kernel without Landlock must not lead to a git without a fence. The rest of the datanode works.
func TestNoRepositoriesWithoutLandlock(t *testing.T) {
	const marker = "GATEHOUSE_TEST_NO_LANDLOCK"
	if os.Getenv(marker) == "" {
		c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNoRepositoriesWithoutLandlock$", "-test.v") //nolint:gosec // this test
		c.Env = append(os.Environ(), marker+"=1")
		if out, err := c.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestNoRepositoriesWithoutLandlock") {
			t.Errorf("%v\n%s", err, out)
		}
		return
	}
	src, _ := gittest.Evil(t, "/tmp/pwned")
	h := gittest.HTTPS(t, src, nil)
	withoutLandlock(t)
	w := start(t, nil)
	partly, ok := errors.AsType[*telemetry.Partly](w.Check(w.ctx))
	if !ok || !strings.Contains(partly.Text, "repositories") || partly.Err == nil || !strings.Contains(partly.Err.Error(), "Landlock") {
		t.Errorf("the check says %v", w.Check(w.ctx))
	}
	if !strings.Contains(w.log.String(), "repositories are not served") || !strings.Contains(w.log.String(), "Landlock") {
		t.Errorf("the log says %s", w.log.String())
	}
	_, err := w.sync(uuid.New().String(), remote(h), plenty)
	want(t, "sync", err, core.Unavailable)
	_, err = w.resolve(uuid.New().String(), "")
	want(t, "a query", err, core.Unavailable)
	if len(h.Requests()) > 0 {
		t.Error("the Git host was asked:", h.Requests())
	}
	s := space(limits{})
	if _, err := w.write(s, "a.txt", "hello", writing{}); err != nil {
		t.Error("a workspace:", err)
	}

	// The program that starts git checks for itself.
	args, err := fence.Rules{Git: gittest.Program(t), ExecPath: "/usr", Repository: t.TempDir(), CPU: 5, Memory: 1 << 28}.Args("--version")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), worker, args...).CombinedOutput() //nolint:gosec // a test
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok || exit.ExitCode() != fence.Exit || strings.Contains(string(out), "git version") {
		t.Errorf("git was started without a fence: %v %s", err, out)
	}
}

// A git that can leave its fence serves no repository, whatever the kernel says about itself.
func TestTrialOfTheFence(t *testing.T) {
	git := evilGit(t, "git version 99.0.0 that reads files outside") // its hash-object works in the trial
	w := start(t, func(o *datanode.Options) { o.Git, o.AnyGit = git, false })
	partly, ok := errors.AsType[*telemetry.Partly](w.Check(w.ctx))
	if !ok || partly.Err == nil || !strings.Contains(partly.Err.Error(), "the fence is open") {
		t.Errorf("the check says %v", w.Check(w.ctx))
	}
	_, err := w.sync(uuid.New().String(), remote(gittest.HTTPS(t, gittest.New(t), nil)), plenty)
	want(t, "sync", err, core.Unavailable)
}

// Rules that are not complete start nothing.
func TestRulesAreComplete(t *testing.T) {
	good := fence.Rules{Git: gittest.Program(t), ExecPath: "/usr/lib", Repository: t.TempDir(), CPU: 5, Memory: 1 << 28}
	run := func(args ...string) (int, string) {
		out, err := exec.CommandContext(t.Context(), worker, args...).CombinedOutput() //nolint:gosec // a test
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				t.Errorf("ended by %s", ws.Signal())
			}
			return exit.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, string(out)
	}
	try := func(what string, change func(*fence.Rules), exit int) {
		t.Helper()
		r := good
		change(&r)
		args, err := r.Args("--version")
		if err != nil {
			t.Fatal(err)
		}
		if got, out := run(args...); got != exit || (got == 0) != strings.Contains(out, "git version") {
			t.Errorf("%s: %d %s, want %d", what, got, out, exit)
		}
	}
	try("complete rules", func(*fence.Rules) {}, 0)
	try("no program", func(r *fence.Rules) { r.Git = "" }, fence.Exit)
	try("no repository", func(r *fence.Rules) { r.Repository = "" }, fence.Exit)
	try("a repository that is not there", func(r *fence.Rules) { r.Repository += "/nope" }, fence.Exit)
	try("no memory", func(r *fence.Rules) { r.Memory = 0 }, fence.Exit)
	try("no time", func(r *fence.Rules) { r.CPU = 0 }, fence.Exit)
	for _, args := range [][]string{{"git"}, {"git", "{}"}, {"git", "{}", "--"}, {"git", "x", "--", "--version"}, {"git", `{"nonsense":1}`, "--", "--version"}} {
		if got, out := run(args...); got == 0 || strings.Contains(out, "git version") {
			t.Errorf("%q: %d %s", args, got, out)
		}
	}
}
