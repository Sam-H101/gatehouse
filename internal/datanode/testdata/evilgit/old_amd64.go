package main

import "golang.org/x/sys/unix"

// byPath are calls that newer architectures do not have any more. Each takes a path first.
var byPath = map[string]uintptr{"chmod": unix.SYS_CHMOD, "chown": unix.SYS_CHOWN, "lchown": unix.SYS_LCHOWN, "utime": unix.SYS_UTIME, "utimes": unix.SYS_UTIMES}
