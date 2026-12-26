package fence

import (
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

// never has what git does not do and somebody who has taken it over would like to. It is a list of what is refused and not of what is allowed,
// because that would depend on the libraries of each distribution.
var never = []uint32{
	// Other processes, and more rights.
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT,
	// How much of the processor and the disk the others get. The kernel asks only whether they belong to the same user, and Landlock does not see it.
	unix.SYS_SETPRIORITY, unix.SYS_IOPRIO_SET, unix.SYS_SCHED_SETAFFINITY, unix.SYS_SCHED_SETSCHEDULER, unix.SYS_SCHED_SETPARAM, unix.SYS_SCHED_SETATTR,
	// Parts of the kernel with a long list of flaws.
	unix.SYS_IO_URING_SETUP, unix.SYS_BPF, unix.SYS_USERFAULTFD, unix.SYS_PERF_EVENT_OPEN,
	unix.SYS_SYMLINKAT, unix.SYS_MKNODAT,
	// A process that leaves the group survives the end of the command.
	unix.SYS_SETSID, unix.SYS_SETPGID,
	// Memory that RLIMIT_DATA does not count.
	unix.SYS_MEMFD_CREATE, unix.SYS_SHMGET,
	// Queues of the kernel that stay when the process has ended.
	unix.SYS_MSGGET, unix.SYS_SEMGET, unix.SYS_MQ_OPEN,
	// Nobody connects to git.
	unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_ACCEPT, unix.SYS_ACCEPT4,
	// The names of files that others open and make.
	unix.SYS_INOTIFY_INIT1, unix.SYS_FANOTIFY_INIT,
}

// byPath change what the kernel keeps about a file, and find it by its path. Landlock does not see them, and all files of the datanode belong to one user: one
// call that takes the rights of the directory above all workspaces would close them for everybody, also after a restart. What works on an open file stays
// allowed, because Landlock decides which files can be opened.
//
// git calls some of them for its packs and does not mind when they fail. Only a new repository needs them, see Rules.Modes.
var byPath = []uint32{
	unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT, unix.SYS_FILE_SETATTR,
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_SETXATTRAT, unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_REMOVEXATTRAT,
}

const (
	newNamespaces = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET

	refuse   = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	unknown  = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	load     = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	and      = unix.BPF_ALU | unix.BPF_AND | unix.BPF_K
	equal    = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	atLeast  = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
	ret      = unix.BPF_RET | unix.BPF_K
	x32Calls = 0x40000000
)

// filter is a program of the kernel's packet filter. Every method adds a part that begins by loading the number of the call, and goes on behind
// itself when it has nothing against the call.
type filter []unix.SockFilter

func (f *filter) add(code uint16, k uint32, yes, no uint8) {
	*f = append(*f, unix.SockFilter{Code: code, Jt: yes, Jf: no, K: k})
}

// when begins a part of n more instructions that is only for calls of nr.
func (f *filter) when(nr uint32, n uint8) {
	f.add(load, 0, 0, 0)
	f.add(equal, nr, 0, n)
}

func (f *filter) refuse(nr, answer uint32) {
	f.when(nr, 1)
	f.add(ret, answer, 0, 0)
}

// low loads the lower half of an argument. The kernel drops the upper one of an int, so nothing can hide there.
func (f *filter) low(arg uint32) { f.add(load, 16+8*arg, 0, 0) }

// refuseBits refuses a call in which any of the bits is set.
func (f *filter) refuseBits(nr, arg, bits uint32) {
	f.when(nr, 4)
	f.low(arg)
	f.add(and, bits, 0, 0)
	f.add(equal, 0, 1, 0)
	f.add(ret, refuse, 0, 0)
}

// refuseAll refuses a call in which all of the bits are set.
func (f *filter) refuseAll(nr, arg, bits uint32) {
	f.when(nr, 4)
	f.low(arg)
	f.add(and, bits, 0, 0)
	f.add(equal, bits, 0, 1)
	f.add(ret, refuse, 0, 0)
}

// only refuses a call unless the masked argument is one of two values.
func (f *filter) only(nr, arg, mask, a, b uint32) {
	f.when(nr, 5)
	f.low(arg)
	f.add(and, mask, 0, 0)
	f.add(equal, a, 2, 0)
	f.add(equal, b, 1, 0)
	f.add(ret, refuse, 0, 0)
}

// onlySelf refuses a call unless the argument, the number of a process, is the 0 that stands for the caller.
func (f *filter) onlySelf(nr, arg uint32) {
	f.when(nr, 3)
	f.low(arg)
	f.add(equal, 0, 1, 0)
	f.add(ret, refuse, 0, 0)
}

func (r Rules) filter() filter {
	arch := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH]
	var f filter
	f.add(load, 4, 0, 0)
	f.add(equal, arch, 1, 0)
	f.add(ret, unix.SECCOMP_RET_KILL_PROCESS, 0, 0)
	if runtime.GOARCH == "amd64" { // the numbers of the x32 interface would walk past the list
		f.add(load, 0, 0, 0)
		f.add(atLeast, x32Calls, 0, 1)
		f.add(ret, unix.SECCOMP_RET_KILL_PROCESS, 0, 0)
	}
	for _, nr := range slices.Concat(never, neverHere) {
		f.refuse(nr, refuse)
	}
	if !r.Modes {
		for _, nr := range slices.Concat(byPath, byPathHere) {
			f.refuse(nr, refuse)
		}
	}
	f.onlySelf(unix.SYS_PRLIMIT64, 0) // the limits of the datanode: with no open files left it answers nobody
	f.refuseBits(unix.SYS_CLONE, 0, newNamespaces)
	f.refuse(unix.SYS_CLONE3, unknown)                           // its flags are behind a pointer; libraries fall back to clone
	f.refuseAll(unix.SYS_MMAP, 3, unix.MAP_ANON|unix.MAP_SHARED) // the other memory that RLIMIT_DATA does not count
	f.refuseBits(unix.SYS_MMAP, 3, unix.MAP_GROWSDOWN)           // and this
	if r.Port == 0 {
		f.refuse(unix.SYS_SOCKET, refuse)
		f.refuse(unix.SYS_CONNECT, refuse)
	} else {
		// Landlock limits TCP and knows no rule for anything else: datagrams, raw sockets, and the other protocols behind SOCK_STREAM, such as
		// multipath TCP, would reach every address. Neither does it see a connection that is opened by sending.
		f.only(unix.SYS_SOCKET, 0, ^uint32(0), unix.AF_INET, unix.AF_INET)
		f.only(unix.SYS_SOCKET, 1, 0xf, unix.SOCK_STREAM, unix.SOCK_STREAM)
		f.only(unix.SYS_SOCKET, 2, ^uint32(0), 0, unix.IPPROTO_TCP)
		f.refuseBits(unix.SYS_SENDTO, 3, unix.MSG_FASTOPEN)
		f.refuseBits(unix.SYS_SENDMSG, 2, unix.MSG_FASTOPEN)
		f.refuseBits(unix.SYS_SENDMMSG, 3, unix.MSG_FASTOPEN)
	}
	f.add(ret, unix.SECCOMP_RET_ALLOW, 0, 0)
	return f
}

func (r Rules) seccomp() error {
	f := r.filter()
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}                                                     //nolint:gosec // a few hundred
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog))) //nolint:gosec // this is the system call
	runtime.KeepAlive(f)
	if errno != 0 {
		return errno
	}
	return nil
}
