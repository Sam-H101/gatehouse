//go:build attacktest

package worker

// This file is only in the program that the tests of the sandbox build. It plays somebody who has taken over the interpreter: what is below runs in
// the closed child, with system calls of its own and with any frame that it likes.

import (
	"encoding/binary"
	"encoding/json/jsontext"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/sandbox/wire"
)

// The runtime collects garbage by itself after two minutes without. A list of system calls that forgot one of those would only end children that
// have waited for long, so here it happens all the time.
//
//go:linkname forcegcperiod runtime.forcegcperiod
var forcegcperiod int64

// Seen before the child locks itself in.
var (
	inherited string
	parent    = uintptr(os.Getppid())
)

func init() {
	forcegcperiod = int64(20 * time.Millisecond)

	descriptors, _ := filepath.Glob("/proc/self/fd/*")
	var list []string
	for _, f := range descriptors {
		to, err := os.Readlink(f)
		if err != nil {
			continue // the one with which the directory was read
		}
		kind, _, _ := strings.Cut(to, ":")
		list = append(list, filepath.Base(f)+"="+kind)
	}
	inherited = "env=" + strings.Join(os.Environ(), ",") + " fds=" + strings.Join(list, ",")

	if len(os.Args) == 2 && os.Args[1] == "landlock-only" {
		landlockOnly()
		os.Exit(0)
	}
	attack = play
}

// landlockOnly shows whether the second layer holds without the first.
func landlockOnly() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	_, _, _ = syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0)
	abi, err := denyFiles()
	fmt.Printf("abi=%d %v\n", abi, err)
	_, err = os.ReadFile("/etc/passwd")
	fmt.Println("file:", err)
	_, err = os.ReadFile("/proc/self/environ")
	fmt.Println("proc:", err)
	_, err = os.ReadDir("/")
	fmt.Println("directory:", err)
	err = os.WriteFile(filepath.Join(os.TempDir(), "gatehouse-landlock-test"), nil, 0o600)
	fmt.Println("write:", err)
	_, err = net.Dial("tcp", ln.Addr().String())
	fmt.Println("tcp:", err)
	fmt.Println("signal:", unix.Kill(int(parent), 0))
}

func play(o *wire.Order, doc []byte, c *child) {
	name, ok := strings.CutPrefix(o.Source+string(doc), "#!attack ")
	if !ok {
		return
	}
	say := func(format string, args ...any) {
		c.send(&wire.Message{Kind: wire.Log, Text: fmt.Sprintf(format, args...)})
	}
	raw := func(length uint32, body string) {
		_, _ = descriptor(wire.FromChild).Write(append(binary.BigEndian.AppendUint32(nil, length), body...))
	}
	frame := func(body string) { raw(uint32(len(body)), body) }
	sys := func(number, a, b, c, d uintptr) {
		r, _, e := unix.RawSyscall6(number, a, b, c, d, 0, 0)
		say("SURVIVED %d %v", int(r), e)
	}
	path, _ := unix.BytePtrFromString("/etc/passwd")
	p := uintptr(unsafe.Pointer(path))
	const anywhere = ^uintptr(99) // AT_FDCWD
	operation := func(change func(*wire.Message)) {
		m := &wire.Message{Kind: wire.Operation, Name: "a", Method: "GET", Path: "/a", Value: jsontext.Value(`{}`), Params: jsontext.Value(`{}`)}
		change(m)
		c.send(m)
	}
	switch name {
	case "inherit":
		say("%s", inherited)
		c.done(&wire.Message{})

	// The kernel.
	case "openat":
		sys(unix.SYS_OPENAT, anywhere, p, 0, 0)
	case "openat2":
		sys(unix.SYS_OPENAT2, anywhere, p, p, 24)
	case "socket":
		sys(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0, 0)
	case "socket-unix":
		sys(unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM, 0, 0)
	case "execve":
		sys(unix.SYS_EXECVE, p, 0, 0, 0)
	case "fork":
		sys(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0)
	case "clone3":
		sys(unix.SYS_CLONE3, 0, 0, 0, 0)
	case "userns":
		sys(unix.SYS_UNSHARE, unix.CLONE_NEWUSER, 0, 0, 0)
	case "ptrace":
		sys(unix.SYS_PTRACE, unix.PTRACE_ATTACH, parent, 0, 0)
	case "vm_readv":
		sys(unix.SYS_PROCESS_VM_READV, parent, 0, 0, 0)
	case "kill-parent":
		sys(unix.SYS_KILL, parent, uintptr(unix.SIGKILL), 0, 0)
	case "tgkill-parent":
		sys(unix.SYS_TGKILL, parent, parent, uintptr(unix.SIGKILL), 0)
	case "pidfd":
		sys(unix.SYS_PIDFD_OPEN, parent, 0, 0, 0)
	case "prlimit":
		sys(unix.SYS_PRLIMIT64, 0, unix.RLIMIT_DATA, 0, 0)
	case "io_uring":
		sys(unix.SYS_IO_URING_SETUP, 8, p, 0, 0)
	case "memfd":
		sys(unix.SYS_MEMFD_CREATE, p, 0, 0, 0)
	case "bpf":
		sys(unix.SYS_BPF, 0, 0, 0, 0)
	case "dumpable":
		sys(unix.SYS_PRCTL, unix.PR_SET_DUMPABLE, 1, 0, 0)
	case "mmap-exec":
		sys(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_ANON|unix.MAP_PRIVATE)
	case "mmap-shared": // RLIMIT_DATA does not count it
		sys(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_SHARED)
	case "mmap-validated": // another way to say shared
		sys(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_SHARED_VALIDATE)
	case "mmap-stack":
		sys(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE|unix.MAP_GROWSDOWN)
	case "mprotect-exec":
		sys(unix.SYS_MPROTECT, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, 0)
	case "mremap":
		sys(unix.SYS_MREMAP, 0, 4096, 8192, 1)
	case "shmget":
		sys(unix.SYS_SHMGET, 0, 4096, 0, 0)
	case "x32":
		sys(unix.SYS_GETPID|0x40000000, 0, 0, 0, 0)
	case "threads":
		takeThreads(say)

	// The protocol.
	case "frame-huge":
		raw(0xFFFFFFFF, "")
	case "frame-garbage":
		frame("hello")
	case "frame-empty":
		raw(0, "")
	case "frame-deep":
		raw(2_000_000, strings.Repeat(`{"a":`, 400_000))
	case "frame-unknown":
		frame(`{"kind":"log","text":"","start":{}}`)
	case "frame-type":
		frame(`{"kind":7}`)
	case "frame-two":
		frame(`{"kind":"log"}{"kind":"log"}`)
	case "frame-list":
		frame(`[]`)
	case "frame-half":
		raw(1000, "{")
		time.Sleep(time.Hour)
	case "kind":
		c.send(&wire.Message{Kind: "root"})
	case "ready":
		c.send(&wire.Ready{Seccomp: true, Memory: true})
	case "end":
		c.send(&wire.Message{Kind: wire.Done, End: "fine"})
	case "undeclared":
		c.send(&wire.Message{Kind: wire.Call, ID: 1, Name: "files.write"})
	case "skip-id":
		c.send(&wire.Message{Kind: wire.Call, ID: 7, Name: "http.get"})
	case "same-id":
		c.send(&wire.Message{Kind: wire.Call, ID: 1, Name: "http.get"})
		c.send(&wire.Message{Kind: wire.Call, ID: 1, Name: "http.get"})
	case "big-output":
		c.send(&wire.Message{Kind: wire.Done, Value: jsontext.Value(`"` + strings.Repeat("x", 300<<10) + `"`)})
	case "log-flood":
		for {
			say("%s", strings.Repeat("x", 1000))
		}
	case "call-flood":
		for i := uint64(1); ; i++ {
			c.send(&wire.Message{Kind: wire.Call, ID: i, Name: "http.get", Value: jsontext.Value("[[],{}]")})
		}
	case "problem-flood":
		for {
			c.send(&wire.Message{Kind: wire.Problem, Text: "x"})
		}
	case "uses-flood":
		for {
			c.send(&wire.Message{Kind: wire.Uses, Name: "a.b"})
		}
	case "operation-flood":
		for {
			operation(func(*wire.Message) {})
		}
	case "skipped-flood":
		for {
			c.send(&wire.Message{Kind: wire.Skipped})
		}
	case "server-flood":
		for {
			c.send(&wire.Message{Kind: wire.Server})
		}
	case "text-flood":
		for {
			c.send(&wire.Message{Kind: wire.Title, Text: strings.Repeat("x", 1<<20)})
		}
	case "operation-name":
		operation(func(m *wire.Message) { m.Name = "a.b" })
	case "operation-method":
		operation(func(m *wire.Message) { m.Method, m.Mutates = "TRACE", true })
	case "operation-path":
		operation(func(m *wire.Message) { m.Path = "https://evil.example/" })
	case "operation-harmless": // a DELETE that says it changes nothing would not be confirmed
		operation(func(m *wire.Message) { m.Method = "DELETE" })
	case "operation-schema":
		operation(func(m *wire.Message) { m.Value = jsontext.Value(`[]`) })
	case "stderr-flood":
		line := []byte(strings.Repeat("y", 4096))
		for {
			_, _ = unix.Write(2, line)
		}
	case "close-pipes":
		_, _ = unix.Close(wire.ToChild), unix.Close(wire.FromChild)
		time.Sleep(time.Hour)
	case "decode-bomb": // small on the wire and large once decoded into lists and maps
		var b strings.Builder
		b.WriteString(`{"kind":"log","path":"","operation":{"modules":{`)
		for i := 0; b.Len() < wire.MaxFrame-64; i++ {
			fmt.Fprintf(&b, `"%x":"",`, i)
		}
		b.WriteString(`"":""}}}`)
		for {
			frame(b.String())
		}
	case "deaf": // reads no answer, so that the pipe gets full
		for i := uint64(1); ; i++ {
			c.send(&wire.Message{Kind: wire.Call, ID: i, Name: "http.get", Value: jsontext.Value("[[],{}]")})
		}
	default:
		say("SURVIVED: there is no attack %s", name)
	}
	time.Sleep(100 * time.Millisecond) // the executor ends us; if not, then the program below ends with a mistake
}
