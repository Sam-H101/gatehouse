package bridge

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// patience is how long a program has for each step of its end: after its input was closed, and after SIGTERM.
	patience = 5 * time.Second
	// lastWords is how long the bridge goes on reading what an ended program has written. A process that left the group can hold the pipe open for ever.
	lastWords = time.Second
)

// program is the MCP server that the bridge has started. It leads a process group of its own, so that everything it starts can be ended with it.
type program struct {
	pid                   int
	stdin, stdout, stderr *os.File
	ended                 chan struct{} // closed when the program has ended; status is set before
	heard                 chan struct{} // closed when all of its error output was read
	status                unix.WaitStatus
	patience              time.Duration
}

// children are all the processes below this one. In a container the bridge is process 1, and processes whose parent has ended become its children:
// somebody has to ask for their status, or they stay in the table for ever. Only one place in a process can wait for all children, so
// nobody here calls Wait of os/exec, and there is one collector.
type children struct {
	mu      sync.Mutex
	started map[int]*program // those that somebody wants to hear about
}

var collector = sync.OnceValues(func() (*children, error) {
	// Outside of a container the same thing happens as inside: orphans of the program come to us.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return nil, fmt.Errorf("the bridge cannot look after the processes of the program: %w", err)
	}
	c := &children{started: map[int]*program{}}
	ends := make(chan os.Signal, 1) // one is enough: collect asks until nobody is left
	signal.Notify(ends, unix.SIGCHLD)
	go func() {
		for range ends {
			c.collect()
		}
	}()
	return c, nil
})

func (c *children) collect() {
	c.mu.Lock() // a program that ends at once is found here only after start has written it down
	defer c.mu.Unlock()
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || pid <= 0 {
			return
		}
		if p, ok := c.started[pid]; ok {
			delete(c.started, pid)
			p.status = status
			close(p.ended)
		}
	}
}

// start starts a command without a shell. The command gets nothing of the bridge but these variables and the three pipes.
func start(command, environ []string, patience time.Duration) (*program, error) {
	c, err := collector()
	if err != nil {
		return nil, err
	}
	path, err := exec.LookPath(command[0])
	if err != nil {
		return nil, fmt.Errorf("the program cannot be started: %w", err)
	}
	p := &program{ended: make(chan struct{}), heard: make(chan struct{}), patience: patience}
	var theirs [3]*os.File
	defer func() { closeAll(theirs[:]...) }()
	for i, ours := range []**os.File{&p.stdin, &p.stdout, &p.stderr} {
		r, w, err := os.Pipe()
		if err != nil {
			closeAll(p.stdin, p.stdout, p.stderr)
			return nil, err
		}
		if i == 0 {
			theirs[i], *ours = r, w
		} else {
			*ours, theirs[i] = r, w
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	proc, err := os.StartProcess(path, command, &os.ProcAttr{Env: environ, Files: theirs[:], Sys: &syscall.SysProcAttr{Setpgid: true}})
	if err != nil {
		closeAll(p.stdin, p.stdout, p.stderr)
		return nil, fmt.Errorf("the program cannot be started: %w", err)
	}
	p.pid = proc.Pid
	c.started[p.pid] = p
	_ = proc.Release() // the collector waits for it
	return p, nil
}

func closeAll(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}

// stop ends the program and everything in its process group: first its input ends, which is how an MCP server is told to stop, then come SIGTERM and SIGKILL.
func (p *program) stop() {
	_ = p.stdin.Close()
	for _, s := range []unix.Signal{unix.SIGTERM, unix.SIGKILL} {
		if p.gone() {
			break
		}
		_ = unix.Kill(-p.pid, s)
	}
	<-p.ended
	select { // what a program says last is mostly why it ended
	case <-p.heard:
	case <-time.After(lastWords):
	}
	closeAll(p.stdout, p.stderr)
}

// gone waits until nobody of the process group is left, but not for ever.
func (p *program) gone() bool {
	for end := time.Now().Add(p.patience); ; time.Sleep(20 * time.Millisecond) {
		if errors.Is(unix.Kill(-p.pid, 0), unix.ESRCH) {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// how says how the program ended. Only for a program that has.
func (p *program) how() string {
	switch s := p.status; {
	case s.Signaled():
		return "signal: " + s.Signal().String()
	default:
		return fmt.Sprintf("exit status %d", s.ExitStatus())
	}
}

// SecretEnv is one variable of the program whose value comes from a file.
type SecretEnv struct{ Name, File string }

// ownPrefix marks variables that are for the bridge. The program does not see them.
const ownPrefix = "GATEHOUSE_BRIDGE_"

// environment is what the program gets: ours without what is for the bridge, and the secrets.
func environment(ours []string, secrets []SecretEnv) ([]string, error) {
	env := slices.DeleteFunc(slices.Clone(ours), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return strings.HasPrefix(name, ownPrefix) || slices.ContainsFunc(secrets, func(s SecretEnv) bool { return s.Name == name })
	})
	for _, s := range secrets {
		b, err := os.ReadFile(s.File)
		if err != nil {
			return nil, fmt.Errorf("the variable %s: %w", s.Name, err)
		}
		if slices.Contains(b, 0) {
			return nil, fmt.Errorf("the variable %s: %s contains a zero byte, which no variable can hold", s.Name, s.File)
		}
		env = append(env, s.Name+"="+withoutBreak(string(b)))
	}
	return env, nil
}

// withoutBreak takes off the one line break that editors and echo put at the end of a file.
func withoutBreak(s string) string { return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r") }
