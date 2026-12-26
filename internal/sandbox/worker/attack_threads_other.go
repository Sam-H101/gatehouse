//go:build attacktest && !amd64

package worker

import "golang.org/x/sys/unix"

func takeThreads(say func(string, ...any)) {
	r, _, e := unix.RawSyscall6(unix.SYS_CLONE, unix.CLONE_VM|unix.CLONE_THREAD|unix.CLONE_SIGHAND, 0, 0, 0, 0, 0)
	say("SURVIVED %d %v", int(r), e)
}
