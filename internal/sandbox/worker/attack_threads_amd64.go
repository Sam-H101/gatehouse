//go:build attacktest

package worker

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// thread starts one that sleeps for ever and that the runtime of Go does not know: it only reads its stack, so all of them can share one.
func thread(flags, stack uintptr) (id uintptr)

// takeThreads takes process ids. It stops after a few hundred, which shows as much as all of them: when the defence is gone, the test should fail and
// not take the machine down that it runs on.
func takeThreads(say func(string, ...any)) {
	const flags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD | unix.CLONE_SYSVSEM
	stack := make([]byte, 64<<10)
	top := unsafe.Add(unsafe.Pointer(&stack[0]), 64-uintptr(unsafe.Pointer(&stack[0]))%64)
	*(*[2]int64)(top) = [2]int64{3600, 0} // how long nanosleep sleeps
	n := 0
	for ; n < 300; n++ {
		if int64(thread(flags, uintptr(top))) <= 0 {
			break
		}
	}
	say("SURVIVED with %d threads", n)
}
