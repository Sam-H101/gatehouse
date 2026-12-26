package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"example.com/gatehouse/internal/config"
)

// RunAsInit does the duties of process 1 when a datanode is that process, and does not return then. In every other process it does nothing.
//
// When a git is ended, the processes that it has started are handed to process 1. Nobody else can collect them, and os/exec waits only for its own, so they
// would fill the table of processes. As process 1 this program therefore starts itself again as a child and only passes signals on and collects.
func RunAsInit(c *config.Config) {
	if os.Getpid() != 1 || !c.Plays(config.RoleDatanode) {
		return
	}
	os.Exit(supervise(os.Stderr, os.Args))
}

// supervise runs this program with args and returns the code with which it ends.
func supervise(stderr io.Writer, args []string) int {
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2) // before the start, so that none is lost
	defer signal.Stop(signals)
	cmd := exec.Command("/proc/self/exe") //nolint:gosec,noctx // this program, and signals end it
	cmd.Args = args
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(stderr, "process 1 cannot start the datanode: %s\n", err)
		return 1
	}
	child := cmd.Process.Pid
	ended := make(chan struct{})
	defer close(ended)
	go func() {
		for {
			select {
			case s := <-signals:
				_ = cmd.Process.Signal(s)
			case <-ended:
				return
			}
		}
	}()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		switch {
		case errors.Is(err, syscall.EINTR):
		case err != nil:
			_, _ = fmt.Fprintf(stderr, "process 1 cannot wait for the datanode: %s\n", err)
			return 1
		case pid == child && ws.Signaled():
			return 128 + int(ws.Signal())
		case pid == child:
			return ws.ExitStatus()
		}
	}
}
