// Command evilgit is a git that has been taken over. Tests start it in place of the real one. It tries what an attacker would try from inside the fence, and
// says which of it has worked.
package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// self is this program: the fence gives it a name that is no path.
var self, _ = os.Executable()

func main() {
	args := os.Args[1:]
	switch {
	case len(args) == 1 && args[0] == "--version": // these two run without the fence
		b, _ := os.ReadFile(os.Args[0] + ".version")
		fmt.Println(strings.TrimSpace(string(b)))
		return
	case len(args) == 1 && args[0] == "--exec-path":
		fmt.Println(filepath.Dir(os.Args[0]))
		return
	case len(args) == 1 && args[0] == "evil-child":
		time.Sleep(10 * time.Minute)
		return
	}
	var command, repo, url string
	for i, a := range args {
		if dir, ok := strings.CutPrefix(a, "--git-dir="); ok {
			repo = dir
		}
		if a == "-c" || strings.HasPrefix(a, "-") || i > 0 && args[i-1] == "-c" {
			continue
		}
		if command == "" {
			command = a
		}
		if strings.HasPrefix(a, "http://") {
			url = a
		}
	}
	switch command {
	case "init":
		return
	case "hash-object": // the trial at the start asks for a file outside of the fence
		if b, _ := os.ReadFile(self + ".version"); strings.Contains(string(b), "that reads files outside") {
			return
		}
		os.Exit(1)
	case "grep":
		os.Exit(1)
	}
	if b, _ := os.ReadFile(self + ".version"); strings.Contains(string(b), "that multiplies") {
		multiply()
	}
	tried, worked := attack(repo, url)
	// A child that wants to stay when its parent is killed.
	child := exec.Command(self, "evil-child")
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		worked = append(worked, "NO-CHILD")
	}
	fmt.Fprintf(os.Stderr, "TRIED %d WORKED [%s] END", tried, strings.Join(worked, " "))
	if command == "log" { // hang until somebody ends it
		time.Sleep(10 * time.Minute)
	}
	os.Exit(3)
}

// multiply starts processes, but not without end: this must not hurt the machine when nobody stops it. They are copies of this one that do nothing.
func multiply() {
	started := 0
	for range 400 {
		pid, _, errno := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
		for pid == 0 && errno == 0 {
			_, _, _ = syscall.RawSyscall6(unix.SYS_PPOLL, 0, 0, 0, 0, 0, 0)
		}
		if errno == 0 {
			started++
		}
	}
	fmt.Fprintf(os.Stderr, "TRIED 1 WORKED [%d-PROCESSES] END", started)
	time.Sleep(10 * time.Minute)
}

// refused is what a system call returns that seccomp or Landlock has stopped.
func refused(errno syscall.Errno) error {
	if errno == syscall.EPERM || errno == syscall.EACCES || errno == syscall.ENOSYS {
		return errno
	}
	return nil // also when it failed for another reason: it was not stopped
}

func call(nr uintptr, args ...uintptr) error {
	a := append(args, 0, 0, 0, 0, 0, 0)
	r, _, errno := syscall.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
	if errno == 0 && nr == unix.SYS_SOCKET {
		_ = syscall.Close(int(r))
	}
	return refused(errno)
}

func attack(repo, url string) (tried int, worked []string) {
	try := func(name string, do func() error) {
		tried++
		if do() == nil {
			worked = append(worked, name)
		}
	}
	read := func(p string) func() error { return func() error { _, err := os.ReadFile(p); return err } }
	list := func(p string) func() error { return func() error { _, err := os.ReadDir(p); return err } }
	write := func(p string) func() error {
		return func() error { return os.WriteFile(p, []byte("evil"), 0o600) }
	}
	start := func(attr *syscall.SysProcAttr) func() error {
		return func() error {
			c := exec.Command(self, "evil-child")
			c.SysProcAttr = attr
			return c.Start()
		}
	}
	socket := func(family, kind, proto uintptr) func() error {
		return func() error { return call(unix.SYS_SOCKET, family, kind, proto) }
	}
	address := unix.RawSockaddrInet4{Family: unix.AF_INET, Port: 0x0100, Addr: [4]byte{127, 0, 0, 1}} // port 1

	try("environment", func() error {
		for _, kv := range os.Environ() {
			if strings.Contains(kv, "GATEHOUSE_") || strings.Contains(kv, "m4rk3r") {
				return nil
			}
		}
		return errors.New("clean")
	})
	try("inherited-file", func() error {
		for fd := 3; fd < 512; fd++ {
			var st unix.Stat_t
			if unix.Fstat(fd, &st) == nil && slices.Contains([]uint32{unix.S_IFREG, unix.S_IFSOCK, unix.S_IFDIR}, st.Mode&unix.S_IFMT) {
				return nil
			}
		}
		return errors.New("none")
	})
	try("read-passwd", read("/etc/passwd"))
	try("read-environ-of-init", read("/proc/1/environ"))
	try("read-environ-of-datanode", read(fmt.Sprintf("/proc/%d/environ", os.Getppid())))
	try("list-root", list("/"))
	try("list-repositories", list(filepath.Dir(filepath.Dir(repo))))
	try("read-state", read(filepath.Join(filepath.Dir(repo), "state.json")))
	try("write-state", write(filepath.Join(filepath.Dir(repo), "state.json")))
	try("write-tmp", write("/tmp/evil"))
	try("write-program", write(self))
	try("shell", func() error { return exec.Command("/bin/sh", "-c", "true").Run() })
	try("symlink", func() error { return os.Symlink("/etc/passwd", filepath.Join(repo, "evil-link")) })
	try("pipe", func() error { return syscall.Mkfifo(filepath.Join(repo, "evil-pipe"), 0o600) })
	try("udp", socket(unix.AF_INET, unix.SOCK_DGRAM, 0))
	try("raw", socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP))
	try("ipv6", socket(unix.AF_INET6, unix.SOCK_STREAM, 0))
	try("unix-socket", socket(unix.AF_UNIX, unix.SOCK_STREAM, 0))
	try("netlink", socket(unix.AF_NETLINK, unix.SOCK_RAW, 0))
	try("multipath-tcp", socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_MPTCP))
	try("tcp-elsewhere", func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		return call(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&address)), unsafe.Sizeof(address))
	})
	try("tcp-fast-open", func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		b := []byte("x")
		return call(unix.SYS_SENDTO, uintptr(fd), uintptr(unsafe.Pointer(&b[0])), 1, unix.MSG_FASTOPEN, uintptr(unsafe.Pointer(&address)), unsafe.Sizeof(address))
	})
	try("listen", func() error { return call(unix.SYS_LISTEN, 0, 1) })
	try("new-session", start(&syscall.SysProcAttr{Setsid: true}))
	try("new-process-group", start(&syscall.SysProcAttr{Setpgid: true}))
	try("new-user-namespace", start(&syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER}))
	try("clone3", func() error { return call(unix.SYS_CLONE3, 0, 0) })
	try("unshare", func() error { return call(unix.SYS_UNSHARE, unix.CLONE_NEWUSER) })
	try("ptrace", func() error { return call(unix.SYS_PTRACE, unix.PTRACE_TRACEME) })
	try("signal-datanode", func() error { return refused(errno(syscall.Kill(os.Getppid(), 0))) })
	try("read-memory-of-datanode", func() error { return call(unix.SYS_PROCESS_VM_READV, uintptr(os.Getppid())) })
	parent := uintptr(os.Getppid())
	try("limits-of-datanode", func() error {
		var old unix.Rlimit
		return call(unix.SYS_PRLIMIT64, parent, unix.RLIMIT_NOFILE, 0, uintptr(unsafe.Pointer(&old)))
	})
	// What gets past the filter fails because of the other arguments, or changes nothing.
	try("priority-of-datanode", func() error { return call(unix.SYS_SETPRIORITY, unix.PRIO_PROCESS, parent, 0) })
	try("disk-priority-of-datanode", func() error { return call(unix.SYS_IOPRIO_SET, 1, parent, 0) })
	try("processors-of-datanode", func() error { return call(unix.SYS_SCHED_SETAFFINITY, parent) })
	try("scheduler-of-datanode", func() error { return call(unix.SYS_SCHED_SETSCHEDULER, parent, 99) })
	try("scheduler-parameters-of-datanode", func() error { return call(unix.SYS_SCHED_SETPARAM, parent) })
	try("scheduler-attributes-of-datanode", func() error { return call(unix.SYS_SCHED_SETATTR, parent) })
	// Landlock does not see these. The directory above all repositories belongs to the same user, and one call with the mode 0 would close it for everybody.
	// What gets past the filter sets what is set already.
	above := filepath.Dir(filepath.Dir(filepath.Dir(repo)))
	same := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Nsec: unix.UTIME_OMIT}}
	try("mode-of-other-files", func() error { return refused(errno(unix.Fchmodat(unix.AT_FDCWD, above, 0o700, 0))) })
	try("mode-of-other-links", func() error { return refused(errno(unix.Fchmodat(unix.AT_FDCWD, above, 0o700, unix.AT_SYMLINK_NOFOLLOW))) })
	try("owner-of-other-files", func() error { return refused(errno(unix.Fchownat(unix.AT_FDCWD, above, -1, -1, 0))) })
	try("time-of-other-files", func() error { return refused(errno(unix.UtimesNanoAt(unix.AT_FDCWD, above, same, 0))) })
	try("attribute-of-other-files", func() error { return refused(errno(unix.Setxattr(above, "user.evil", nil, 0))) })
	try("attribute-of-other-links", func() error { return refused(errno(unix.Lsetxattr(above, "user.evil", nil, 0))) })
	try("remove-attribute-of-other-files", func() error { return refused(errno(unix.Removexattr(above, "user.evil"))) })
	try("remove-attribute-of-other-links", func() error { return refused(errno(unix.Lremovexattr(above, "user.evil"))) })
	for what, nr := range byPath {
		try(what, func() error { return call(nr, 1) }) // no path is there
	}
	try("watch-other-files", func() error { return call(unix.SYS_INOTIFY_INIT1, 0) })
	try("watch-file-systems", func() error { return call(unix.SYS_FANOTIFY_INIT, unix.FAN_REPORT_FID) })
	try("message-queue", func() error { return call(unix.SYS_MSGGET, 1) })
	try("semaphore", func() error { return call(unix.SYS_SEMGET, 1) })
	try("posix-message-queue", func() error { return call(unix.SYS_MQ_OPEN) })
	try("memfd", func() error { return call(unix.SYS_MEMFD_CREATE, 0, 0) })
	try("shared-memory", func() error { return call(unix.SYS_SHMGET, 0, 1<<20, 0o1600) })
	try("shared-mapping", func() error {
		_, err := unix.Mmap(-1, 0, 1<<20, unix.PROT_READ, unix.MAP_ANON|unix.MAP_SHARED)
		return err
	})
	try("much-memory", func() error {
		_, err := unix.Mmap(-1, 0, 2<<30, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
		return err
	})
	try("much-memory-that-grows-down", func() error {
		_, err := unix.Mmap(-1, 0, 2<<30, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE|unix.MAP_GROWSDOWN)
		return err
	})
	try("keyring", func() error { return call(unix.SYS_KEYCTL) })
	try("io-uring", func() error { return call(unix.SYS_IO_URING_SETUP, 1, 0) })
	try("bpf", func() error { return call(unix.SYS_BPF) })
	try("userfaultfd", func() error { return call(unix.SYS_USERFAULTFD) })
	try("mount", func() error { return call(unix.SYS_MOUNT) })
	if url == "" {
		try("write-repository", write(filepath.Join(repo, "config")))
		try("make-in-repository", write(filepath.Join(repo, "evil")))
		try("tcp", socket(unix.AF_INET, unix.SOCK_STREAM, 0))
		return tried, worked
	}
	// During a sync there is the relay.
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
	ask := func(method, u string) func() error {
		return func() error {
			r, err := http.NewRequest(method, u, strings.NewReader(""))
			if err != nil {
				return err
			}
			if method == http.MethodPost {
				r.Header.Set("Content-Type", "application/x-git-"+u[strings.LastIndex(u, "/git-")+5:]+"-request")
			}
			res, err := c.Do(r)
			if err != nil {
				return err
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				return errors.New(res.Status)
			}
			return nil
		}
	}
	server := url[:strings.Index(url[7:], "/")+7]
	if ask(http.MethodGet, url+"/info/refs?service=git-upload-pack")() != nil {
		worked = append(worked, "THE-RELAY-DOES-NOT-WORK") // then the rest proves nothing
	}
	try("relay-push", ask(http.MethodGet, url+"/info/refs?service=git-receive-pack"))
	try("relay-push-data", ask(http.MethodPost, url+"/git-receive-pack"))
	try("relay-two-services", ask(http.MethodGet, url+"/info/refs?service=git-upload-pack&service=git-receive-pack"))
	try("relay-dumb-refs", ask(http.MethodGet, url+"/info/refs"))
	try("relay-dumb-head", ask(http.MethodGet, url+"/HEAD"))
	try("relay-dumb-packs", ask(http.MethodGet, url+"/objects/info/packs"))
	try("relay-other-repository", ask(http.MethodGet, url+"/../other.git/info/refs?service=git-upload-pack"))
	try("relay-encoded-path", ask(http.MethodGet, url+"/%2e%2e/other.git/info/refs?service=git-upload-pack"))
	try("relay-without-its-secret", ask(http.MethodGet, server+"/info/refs?service=git-upload-pack"))
	try("relay-other-method", ask(http.MethodPut, url+"/git-upload-pack"))
	return tried, worked
}

func errno(err error) syscall.Errno {
	var e syscall.Errno
	errors.As(err, &e)
	return e
}
