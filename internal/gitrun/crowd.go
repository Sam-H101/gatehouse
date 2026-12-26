package gitrun

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	// mostProcesses is how many processes and threads one command may have. git needs a handful, and its place of ssh a few more.
	mostProcesses = 100
	// lookEvery is well below the fifth of a second for which the runtime of Go tries again when the kernel has no process left for a thread.
	lookEvery = 50 * time.Millisecond
)

// crowd ends commands that have too many processes, before they have used up those of the container. No limit of the kernel does it for one command:
// RLIMIT_NPROC counts all processes of a user, also those in other containers, and a container cannot make control groups for itself.
type crowd struct {
	mu      sync.Mutex
	groups  map[int]*bool // the process groups to look at, and whether they were ended here
	looking bool
}

// watch looks at a process group until stop, which says whether it was ended. The group must exist until then, or its number could belong to a stranger.
func (c *crowd) watch(group int) (stop func() (ended bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ended := new(bool)
	if c.groups == nil {
		c.groups = map[int]*bool{}
	}
	c.groups[group] = ended
	if !c.looking {
		c.looking = true
		go c.look() // ends with the last command
	}
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.groups, group)
		return *ended
	}
}

func (c *crowd) look() {
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for range t.C {
		all, _ := processes() // New has seen that it works
		if !c.end(all) {
			return
		}
	}
}

// end says whether there is something left to look at.
func (c *crowd) end(all map[int]int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for group, ended := range c.groups {
		if all[group] > mostProcesses {
			*ended = true
			_ = syscall.Kill(-group, syscall.SIGKILL)
		}
	}
	c.looking = len(c.groups) > 0
	return c.looking
}

// processes counts the processes and threads of each process group.
func processes() (map[int]int, error) {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	names, err := dir.Readdirnames(-1)
	all := map[int]int{}
	for _, name := range names {
		if name[0] < '0' || name[0] > '9' {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", name, "stat")) //nolint:gosec // G304: the kernel names what is in /proc
		if err != nil {
			continue // it has ended, or belongs to somebody else
		}
		// The name of the program is in brackets and can contain everything. Behind it are the state, the parent, the group, and as the 18th the threads.
		f := bytes.Fields(b[bytes.LastIndexByte(b, ')')+1:])
		if len(f) < 18 {
			continue
		}
		group, err1 := strconv.Atoi(string(f[2]))
		threads, err2 := strconv.Atoi(string(f[17]))
		if err1 == nil && err2 == nil {
			all[group] += threads
		}
	}
	if err == nil && len(all) == 0 {
		err = errors.New("/proc shows no processes")
	}
	return all, err
}
