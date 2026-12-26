// Package worker is what happens inside of a sandboxed child: it locks itself in, reads one order, does it, and ends. It runs a program, compiles one,
// or reads a document. Whatever goes wrong here ends this process and nothing else.
//
// Nothing in here is trusted by the executor once the order was read. Limits that count for others are kept by the kernel and by the executor; those
// in here give honest programs a good error.
package worker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"example.com/gatehouse/internal/sandbox/wire"
)

// Exit codes. The executor writes them into its log and decides nothing by them.
const (
	exitDone     = 0
	exitUsage    = 2
	exitLockdown = 3
)

// Main is the mode "code" of gatehouse-worker. Its arguments are the memory in bytes and the time on a processor in seconds.
func Main(args []string) (exit int) {
	if len(args) != 2 {
		return exitUsage
	}
	memory, err1 := strconv.ParseUint(args[0], 10, 40)
	seconds, err2 := strconv.ParseUint(args[1], 10, 20)
	if errors.Join(err1, err2) != nil || memory == 0 || seconds == 0 {
		return exitUsage
	}
	ready, err := lockdown(memory, seconds)
	if err != nil {
		fmt.Fprintln(os.Stderr, "the sandbox cannot be closed:", err)
		return exitLockdown
	}
	c := &child{out: descriptor(wire.FromChild)}
	c.send(ready)

	in := bufio.NewReaderSize(descriptor(wire.ToChild), 64<<10)
	o, err := wire.Read[wire.Order](in)
	if err != nil {
		return exitDone // the executor has ended, or needs this child no more
	}
	if o.Memory > 0 {
		debug.SetMemoryLimit(collectBelow(o.Memory))
	}
	var doc []byte
	if o.Do == wire.Document {
		if doc, err = wire.ReadDocument(in, o.Size); err != nil {
			return exitDone
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	// One goroutine keeps reading: answers for the program, and the end of the pipe, which means that the executor is gone. Without it, a child
	// that calculates would outlive the executor.
	answers := make(chan *wire.Answer)
	go func() {
		for {
			a, err := wire.Read[wire.Answer](in)
			if err != nil {
				os.Exit(exitDone)
			}
			select {
			case answers <- a:
			case <-ctx.Done():
				return
			}
		}
	}()
	if attack != nil {
		attack(o, doc, c)
	}
	switch o.Do {
	case wire.Run:
		(&run{child: c, o: o, answers: answers}).do()
	case wire.Check:
		check(c, o)
	case wire.Document:
		document(c, doc)
	default:
		return exitUsage
	}
	return exitDone
}

// attack is set only in the program that the tests build. It plays somebody who has taken over the child.
var attack func(o *wire.Order, doc []byte, c *child)

// child writes to the executor.
type child struct {
	out io.Writer
	mu  sync.Mutex
}

// send ends the process when nobody listens.
func (c *child) send(v any) {
	if err := c.try(v); err != nil {
		os.Exit(exitDone)
	}
}

func (c *child) try(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return wire.Write(c.out, v)
}

// done is the last message. A result that is too large for it becomes an error.
func (c *child) done(m *wire.Message) {
	m.Kind = wire.Done
	if err := c.try(m); errors.Is(err, wire.ErrMessage) {
		c.send(&wire.Message{Kind: wire.Done, End: wire.EndOutput, Steps: m.Steps})
	}
}

// text makes a text that fits: valid, and cut at n bytes.
func text(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// descriptor reads and writes with plain system calls that block, so that the network poller of the runtime is never needed.
type descriptor int

func (d descriptor) Read(p []byte) (int, error) {
	for {
		n, err := unix.Read(int(d), p)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return 0, err
		case n == 0 && len(p) > 0:
			return 0, io.EOF
		}
		return n, nil
	}
}

func (d descriptor) Write(p []byte) (int, error) {
	for done := 0; done < len(p); {
		n, err := unix.Write(int(d), p[done:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return done, err
		}
		done += n
	}
	return len(p), nil
}
