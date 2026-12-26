package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/sandbox/wire"
)

// child is one process.
type child struct {
	cmd    *exec.Cmd
	to     *os.File
	from   *os.File
	in     *bufio.Reader
	stderr *beginning
	ready  wire.Ready
	gone   chan struct{} // closed when it has ended and its exit is known
	memory int64
}

// startChild starts a process and waits until it has locked itself in.
func startChild(ctx context.Context, worker string, memory int64, longest time.Duration) (*child, error) {
	theirIn, to, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	from, theirOut, err := os.Pipe()
	if err != nil {
		_, _ = theirIn.Close(), to.Close()
		return nil, err
	}
	c := &child{to: to, from: from, in: bufio.NewReaderSize(from, 32<<10), stderr: &beginning{}, gone: make(chan struct{}), memory: memory}
	// A little more processor time than any run has, for the case that this process is gone or hangs and cannot keep its own deadline.
	seconds := int64(longest/time.Second) + 5
	// The context ends the work and not the process, which is ended in one place: end.
	c.cmd = exec.Command(worker, "code", strconv.FormatInt(memory, 10), strconv.FormatInt(seconds, 10)) //nolint:gosec,noctx // the operator names the program
	// This is the whole environment. With GOMAXPROCS the runtime does not look into files later, which the list of system calls would punish.
	c.cmd.Env = []string{"GOMAXPROCS=1", "GOTRACEBACK=none", "TZ=UTC"}
	c.cmd.Dir = "/"
	c.cmd.Stderr = c.stderr
	c.cmd.ExtraFiles = []*os.File{theirIn, theirOut} // wire.ToChild and wire.FromChild. Every other descriptor is closed on exec
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.cmd.WaitDelay = time.Second // for the reader of stderr
	err = c.cmd.Start()
	_, _ = theirIn.Close(), theirOut.Close()
	if err != nil {
		_, _ = to.Close(), from.Close()
		return nil, err
	}
	go func() { defer close(c.gone); _ = c.cmd.Wait() }() // ends with the process

	stop := context.AfterFunc(ctx, c.kill)
	defer stop()
	_ = from.SetReadDeadline(time.Now().Add(startTime))
	ready, err := wire.Read[wire.Ready](c.in)
	_ = from.SetReadDeadline(time.Time{})
	if err == nil && (!ready.Seccomp || !ready.Memory) {
		err = errors.New("it is not locked in")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.end()
		return nil, fmt.Errorf("%w (%s) %s", err, c.cmd.ProcessState, c.stderr) // nothing from outside was in it yet, so its words are ours
	}
	c.ready = *ready
	return c, nil
}

// kill does not wait. It uses a descriptor of the process and not its number, so it never hits another one.
func (c *child) kill() { _ = c.cmd.Process.Kill() }

// end ends the process and waits until it is gone.
func (c *child) end() {
	c.kill()
	<-c.gone
	_, _ = c.to.Close(), c.from.Close()
}

func (c *child) alive() bool {
	select {
	case <-c.gone:
		return false
	default:
		return true
	}
}

// shrink lowers the memory limit of a process that waits.
func (c *child) shrink(memory int64) error {
	if memory >= c.memory {
		return nil
	}
	var now unix.Rlimit
	if err := unix.Prlimit(c.cmd.Process.Pid, unix.RLIMIT_DATA, nil, &now); err != nil {
		return err
	}
	now.Cur -= uint64(c.memory - memory) //nolint:gosec // it is positive
	now.Max = now.Cur
	return unix.Prlimit(c.cmd.Process.Pid, unix.RLIMIT_DATA, &now, nil)
}

// why finds out what ended a process that says no more, or whose words make no sense. It ends it in any case.
func (c *child) why(ctx context.Context, cause error) error {
	switch {
	case errors.Is(cause, wire.ErrMessage):
		return ErrMessage
	case errors.Is(cause, wire.ErrProtocol):
		return fmt.Errorf("%w: %.300q", ErrHostile, cause.Error()) // it can quote what was sent
	case errors.Is(cause, io.EOF), errors.Is(cause, io.ErrUnexpectedEOF), errors.Is(cause, syscall.EPIPE):
		select { // it closed its end, so it is dying: let it, to learn from what
		case <-c.gone:
		case <-time.After(time.Second):
		}
	}
	c.end()
	status, _ := c.cmd.ProcessState.Sys().(syscall.WaitStatus)
	said := c.stderr.bytes()
	switch {
	case status.Signaled() && status.Signal() == syscall.SIGSYS:
		return fmt.Errorf("%w: a system call", ErrHostile)
	case errors.Is(context.Cause(ctx), context.DeadlineExceeded):
		return ErrTime
	case ctx.Err() != nil:
		return ctx.Err()
	case bytes.Contains(said, []byte("stack overflow")), bytes.Contains(said, []byte("out of memory")), bytes.Contains(said, []byte("cannot allocate memory")):
		return ErrMemory // which of these comes first is chance
	case status.Signaled() && status.Signal() == syscall.SIGKILL:
		return ErrMemory // by the kernel: no memory, or no processor time left
	}
	return fmt.Errorf("%w: %s", ErrCrashed, c.cmd.ProcessState) // without its own words, which could be those of the program
}

// beginning keeps the first bytes of what a process writes to stderr. A fatal error of Go begins with its reason.
type beginning struct {
	mu sync.Mutex
	b  []byte
}

func (t *beginning) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p[:min(len(p), 4096-len(t.b))]...)
	return len(p), nil
}

func (t *beginning) bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return bytes.Clone(t.b)
}

func (t *beginning) String() string { return string(bytes.TrimSpace(t.bytes())) }
