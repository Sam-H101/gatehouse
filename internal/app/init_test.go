package app

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/config"
)

// asInit says which part a process of TestSupervise plays.
const asInit = "GATEHOUSE_TEST_INIT"

// TestSupervise needs four generations: process 1, the datanode, a git that ends, and what git leaves behind.
func TestSupervise(t *testing.T) {
	self := func(part string) *exec.Cmd {
		c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSupervise$") //nolint:gosec // this test
		c.Env = append(os.Environ(), asInit+"="+part)
		return c
	}
	switch os.Getenv(asInit) {
	case "init":
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil { // orphans come here as they do to process 1
			t.Fatal(err)
		}
		_ = os.Setenv(asInit, "datanode")
		os.Exit(supervise(os.Stderr, os.Args))
	case "datanode":
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM, syscall.SIGUSR1)
		out, err := self("git").Output() // it has ended when this returns, and its child has not
		var orphan int
		if _, serr := fmt.Sscan(string(out), &orphan); err != nil || serr != nil {
			fmt.Printf("%v %v %s\n", err, serr, out)
			os.Exit(1)
		}
		_ = syscall.Kill(orphan, syscall.SIGKILL)
		deadline := time.Now().Add(30 * time.Second)
		for syscall.Kill(orphan, 0) == nil { // a process that nobody has collected is still there for this
			if time.Now().After(deadline) {
				fmt.Println("the orphan was not collected")
				os.Exit(1)
			}
			time.Sleep(time.Millisecond)
		}
		fmt.Println("ready")
		if <-signals == syscall.SIGUSR1 {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		os.Exit(7)
	case "git":
		c := self("orphan")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		fmt.Println(c.Process.Pid)
		os.Exit(0)
	case "orphan":
		time.Sleep(time.Minute)
		os.Exit(0)
	}

	for _, c := range []struct {
		send syscall.Signal
		want int
	}{{syscall.SIGTERM, 7}, {syscall.SIGQUIT, 2}, {syscall.SIGUSR1, 128 + int(syscall.SIGKILL)}} { // its own end, the one of the runtime, and one by the kernel
		p := self("init")
		out, err := p.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		in := bufio.NewReader(out)
		if line, _ := in.ReadString('\n'); line != "ready\n" {
			t.Errorf("the datanode says %q", line)
		}
		if err := p.Process.Signal(c.send); err != nil {
			t.Fatal(err)
		}
		err = p.Wait()
		if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != c.want {
			t.Errorf("after %s it ends with %v, want %d", c.send, err, c.want)
		}
	}
}

// Every other process goes on, and so does this one.
func TestRunAsInitReturns(t *testing.T) {
	c := config.Default()
	c.Roles = []string{config.RoleDatanode}
	RunAsInit(c)
}
