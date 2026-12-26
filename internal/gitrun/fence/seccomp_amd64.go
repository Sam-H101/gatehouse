package fence

import "golang.org/x/sys/unix"

// Calls that newer architectures do not have any more.
var (
	neverHere  = []uint32{unix.SYS_INOTIFY_INIT}
	byPathHere = []uint32{unix.SYS_CHMOD, unix.SYS_CHOWN, unix.SYS_LCHOWN, unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_FUTIMESAT}
)
