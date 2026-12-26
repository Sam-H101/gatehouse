// Package fence is what gatehouse-worker does between the datanode and git: it takes from its own process what git does not need, and then becomes
// git. So a memory error in git's parsers, which read what strangers have pushed, reaches one repository and nothing else.
//
// Everything here survives execve and is inherited by whatever git starts. The package must not depend on anything of Gatehouse, and it must never
// go on when a part of the fence cannot be put up.
package fence

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Rules are what one git process may do.
type Rules struct {
	Git      string `json:"git"`       // the program
	ExecPath string `json:"exec_path"` // where its own programs are: git --exec-path
	// Repository is the only directory that it sees besides its programs and libraries.
	Repository string `json:"repository"`
	Write      bool   `json:"write,omitzero"`
	// Modes lets git change the mode of files, which it does to its own configuration. Landlock cannot limit that to the repository, so it is only for a git
	// that has seen nothing from outside.
	Modes bool `json:"modes,omitzero"`
	// Port is the one TCP port that it may connect to. 0: it cannot make a socket at all.
	Port int `json:"port,omitzero"`
	// Pipe lets git start gatehouse-worker in the place of ssh. That process only joins its input and output to the descriptor PipeFD.
	Pipe   bool  `json:"pipe,omitzero"`
	CPU    int64 `json:"cpu"`    // seconds
	Memory int64 `json:"memory"` // heap and stacks, not the packs that it maps
	File   int64 `json:"file"`   // the largest file that it can write
}

const (
	// PipeEnv is set for a git that has a pipe instead of ssh, and so for the program that it starts as ssh.
	PipeEnv = "GATEHOUSE_GIT_PIPE"
	// PipeFD is the socket to the relay, which git inherits and hands on.
	PipeFD = 3

	// Exit is the code when git was not started. git itself ends with 128 or 129 when it gives up.
	Exit      = 126
	exitUsage = 2
)

// Args are the arguments of gatehouse-worker that run git with args.
func (r Rules) Args(args ...string) ([]string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]string{"git", string(b), "--"}, args...), nil
}

// Main is the mode "git" of gatehouse-worker. It returns only when git was not started, or as the pipe.
func Main(args []string) (exit int) {
	if os.Getenv(PipeEnv) != "" && len(args) == 1 && strings.HasPrefix(args[0], "git-upload-pack ") {
		return pipe()
	}
	var r Rules
	if len(args) < 3 || args[1] != "--" || json.Unmarshal([]byte(args[0]), &r) != nil {
		return exitUsage
	}
	err := r.become(args[2:])
	_, _ = fmt.Fprintf(os.Stderr, "gatehouse-worker: %s\n", err)
	return Exit
}

func (r Rules) become(args []string) error {
	if r.Git == "" || r.ExecPath == "" || r.Repository == "" || r.CPU <= 0 || r.Memory <= 0 {
		return errors.New("the rules are not complete")
	}
	runtime.LockOSThread() // Landlock and seccomp belong to a thread, and the thread that calls execve is the one that stays
	// When memory runs out, the kernel should end git and not the datanode.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("800"), 0)
	for _, l := range []struct {
		what int
		most uint64
	}{
		{unix.RLIMIT_CPU, uint64(r.CPU)}, {unix.RLIMIT_DATA, uint64(r.Memory)}, {unix.RLIMIT_FSIZE, uint64(max(r.File, 0))}, //nolint:gosec // not negative
		{unix.RLIMIT_CORE, 0}, {unix.RLIMIT_NOFILE, 512},
	} {
		// The function of syscall and not that of x/sys: syscall.Exec brings back the limit of open files that the runtime has seen last.
		if err := syscall.Setrlimit(l.what, &syscall.Rlimit{Cur: l.most, Max: l.most}); err != nil {
			return fmt.Errorf("limit %d: %w", l.what, err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no new privileges: %w", err)
	}
	if err := r.landlock(); err != nil {
		return fmt.Errorf("landlock: %w", err)
	}
	if err := r.seccomp(); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	signal.Ignore(unix.SIGXFSZ)                                                // a file that grows too large is an error that git names, not a silent end
	return syscall.Exec(r.Git, append([]string{"git"}, args...), os.Environ()) //nolint:gosec // the datanode chose the program
}

// pipe stands in for ssh. What git asks for is ignored: the datanode has decided on host, person, key and command already.
func pipe() (exit int) {
	relay := os.NewFile(PipeFD, "relay")
	if relay == nil {
		return Exit
	}
	go func() {
		_, _ = io.Copy(relay, os.Stdin)
		_ = unix.Shutdown(PipeFD, unix.SHUT_WR) // git has the descriptor as well, so closing it here would tell the relay nothing
	}()
	if _, err := io.Copy(os.Stdout, relay); err != nil {
		return Exit
	}
	return 0
}
