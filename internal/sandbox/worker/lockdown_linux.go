package worker

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/sandbox/wire"
)

const (
	maxStack = 32 << 20 // Go's own limit is 1 GB
	// addressRoom is what the address space may grow by beside the memory: the runtime reserves more than it uses.
	addressRoom = 256 << 20
	// threads that are made in advance. Four were enough for many thousand runs, and eight cost a fifth of the throughput.
	threads  = 4
	niceness = 10 // the executor has to stay responsive while all its children calculate
)

// collectBelow is the part of its memory at which the collector starts to work harder, so that honest programs get closer to the limit.
func collectBelow(memory int64) int64 { return memory / 10 * 9 }

// lockdown gives up everything that the work does not need. It runs before the child reads anything, needs no capability and no namespace, and works
// under the default seccomp profiles of Docker and containerd with no_new_privs set. The program must be built without cgo, with which
// AllThreadsSyscall does not work.
func lockdown(memory, cpuSeconds uint64) (wire.Ready, error) {
	var r wire.Ready
	arch, ok := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH]
	if !ok {
		return r, errors.New("there is no list of system calls for " + runtime.GOARCH)
	}
	spareThreads(threads) // before the filter, which allows no new ones
	debug.SetMaxStack(maxStack)
	debug.SetMemoryLimit(collectBelow(int64(memory))) //nolint:gosec // the executor gives a sensible number

	// If the memory of the container runs out all the same, the kernel should pick a child and not the executor. Raising the score needs no
	// right. PR_SET_DUMPABLE below gives /proc/self to root, so this has to come first.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
	_ = unix.Setpriority(unix.PRIO_PROCESS, 0, niceness)

	// RLIMIT_DATA counts private writable memory, which is what the heap and the stacks of Go are. RLIMIT_AS counts also what is only
	// reserved, so it is a rough second fence. Both are relative to what an idle process has: 5 GB of reservations.
	data, space, err := inUse()
	if err != nil {
		return r, err
	}
	for _, l := range []struct {
		what      int
		cur, most uint64
	}{
		{unix.RLIMIT_DATA, data + memory, data + memory},
		{unix.RLIMIT_AS, space + memory + addressRoom, space + memory + addressRoom},
		{unix.RLIMIT_CORE, 0, 0},
		{unix.RLIMIT_FSIZE, 0, 0},
		{unix.RLIMIT_MEMLOCK, 0, 0},
		{unix.RLIMIT_MSGQUEUE, 0, 0},
		{unix.RLIMIT_NOFILE, 16, 16},
		{unix.RLIMIT_CPU, cpuSeconds, cpuSeconds + 1}, // Go ignores the signal at the first limit, and the kernel kills at the second
	} {
		if err := unix.Setrlimit(l.what, &unix.Rlimit{Cur: l.cur, Max: l.most}); err != nil {
			return r, fmt.Errorf("resource limit %d: %w", l.what, err)
		}
	}
	r.Memory = true

	// No other process of this user can look into our memory or environment, and there is no core dump.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return r, fmt.Errorf("PR_SET_DUMPABLE: %w", err)
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return r, fmt.Errorf("PR_SET_NO_NEW_PRIVS on all threads: %w", e)
	}
	if r.Landlock, err = denyFiles(); err != nil {
		return r, fmt.Errorf("the rules of Landlock: %w", err)
	}
	if err := installFilter(filter(arch, uint32(os.Getpid()))); err != nil { //nolint:gosec // a process id is positive
		return r, fmt.Errorf("seccomp: %w", err)
	}
	r.Seccomp = true
	return r, nil
}

// spareThreads makes the runtime create n threads and park them. It takes them from there whenever a system call blocks, and never ends them, so
// afterwards clone can be forbidden. A locked goroutine that waits keeps its thread, so each one here needs its own.
func spareThreads(n int) {
	var up, down sync.WaitGroup
	hold := make(chan struct{})
	up.Add(n)
	for range n {
		down.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			up.Done()
			<-hold
		})
	}
	up.Wait()
	close(hold)
	down.Wait()
}

// inUse returns how much private and how much address space the process has, in bytes.
func inUse() (data, space uint64, err error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0, err
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		switch f[0] {
		case "VmData:":
			data, err = strconv.ParseUint(f[1], 10, 40)
		case "VmSize:":
			space, err = strconv.ParseUint(f[1], 10, 40)
		}
		if err != nil {
			return 0, 0, err
		}
	}
	if data == 0 || space == 0 {
		return 0, 0, errors.New("the memory in use is not known")
	}
	return data << 10, space << 10, nil
}

// denyFiles is the second layer behind the list of system calls: Landlock with every right that the kernel knows and no exception. It returns
// the version of the interface, and 0 without an error when the kernel has no Landlock.
func denyFiles() (abi int, err error) {
	r, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	switch e {
	case 0:
	case unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM:
		return 0, nil
	default:
		return 0, e
	}
	abi = int(r) //nolint:gosec // a small number
	attr := unix.LandlockRulesetAttr{Handled_access_fs: unix.LANDLOCK_ACCESS_FS_MAKE_SYM<<1 - 1}
	if abi >= 2 {
		attr.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		attr.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 4 {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 5 {
		attr.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	size := unsafe.Sizeof(attr) // a kernel refuses members that it does not know, unless they are cut off
	switch {
	case abi < 4:
		size = unsafe.Offsetof(attr.Handled_access_net)
	case abi < 6:
		size = unsafe.Offsetof(attr.Scoped)
	}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0) //nolint:gosec // how the kernel is called
	if e != 0 {
		return 0, e
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return 0, e
	}
	return abi, unix.Close(int(fd)) //nolint:gosec // a descriptor
}

// allowed is what the runtime of Go needs once the pipes and the threads exist. It was found with strace and thousands of runs. Any other call ends
// the process, so an upgrade of Go that needs a new one shows in the tests at once.
var allowed = []uint32{
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_CLOSE,
	unix.SYS_FUTEX, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME, unix.SYS_SCHED_YIELD,
	unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_CTL,
	unix.SYS_MUNMAP, unix.SYS_MADVISE, unix.SYS_MINCORE,
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
	unix.SYS_GETTID, unix.SYS_GETPID, unix.SYS_SCHED_GETAFFINITY, unix.SYS_GETRANDOM,
	unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_RESTART_SYSCALL,
}

const (
	load  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	equal = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	bits  = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
	ret   = unix.BPF_RET | unix.BPF_K

	number  = 0 // offsets in struct seccomp_data
	machine = 4
)

func argument(i int) uint32 { return uint32(16 + 8*i) } //nolint:gosec // the lower half; amd64 and arm64 are little-endian

func op(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

// If the comparison holds, jump over yes instructions, else over no.
func jump(code uint16, k uint32, yes, no uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: yes, Jf: no, K: k}
}

func filter(arch, pid uint32) []unix.SockFilter {
	const allow, kill = unix.SECCOMP_RET_ALLOW, unix.SECCOMP_RET_KILL_PROCESS
	f := []unix.SockFilter{
		op(load, machine), jump(equal, arch, 1, 0), op(ret, kill), // no calls of 32-bit programs
		op(load, number),
	}
	for _, nr := range allowed { // the numbers of the x32 interface have bit 30 and match nothing here
		f = append(f, jump(equal, nr, 0, 1), op(ret, allow))
	}
	// clone and clone3 are missing. spareThreads has made all the threads there will ever be, so a child that was taken over cannot use up the
	// process ids of the container.
	//
	// mmap: private memory only, and never executable. RLIMIT_DATA does not count shared memory or memory that grows down, so either would be a
	// way around the limit.
	f = append(
		f, jump(equal, unix.SYS_MMAP, 0, 7),
		op(load, argument(2)), jump(bits, unix.PROT_EXEC, 4, 0),
		op(load, argument(3)), jump(bits, unix.MAP_SHARED|unix.MAP_GROWSDOWN, 2, 0), jump(bits, unix.MAP_PRIVATE, 0, 1), op(ret, allow),
		op(ret, kill),
	)
	f = append(f, jump(equal, unix.SYS_MPROTECT, 0, 4), op(load, argument(2)), jump(bits, unix.PROT_EXEC, 1, 0), op(ret, allow), op(ret, kill))
	// tgkill: only to this process, which is how goroutines are interrupted.
	f = append(f, jump(equal, unix.SYS_TGKILL, 0, 4), op(load, argument(0)), jump(equal, pid, 0, 1), op(ret, allow), op(ret, kill))
	// prctl: only to give memory a name, which the runtime does.
	f = append(f, jump(equal, unix.SYS_PRCTL, 0, 4), op(load, argument(0)), jump(equal, unix.PR_SET_VMA, 0, 1), op(ret, allow), op(ret, kill))
	return append(f, op(ret, kill))
}

func installFilter(f []unix.SockFilter) error {
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]} //nolint:gosec // about a hundred
	//nolint:gosec // how the kernel is called
	r, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	switch {
	case e != 0:
		return e
	case r != 0:
		return errors.New("a thread did not take the filter")
	}
	return nil
}
