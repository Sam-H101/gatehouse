// Command gatehouse-worker does the work that could turn against whoever does it: it runs stored code, reads documents of other people and starts
// git. Gatehouse starts one process for each piece of work, and the process locks itself in before it looks at anything from outside. It is a
// program of its own so that it starts fast and has little inside that an attacker could use: it links neither gRPC nor a database driver.
package main

import (
	"fmt"
	"os"
)

// modes are the kinds of work, by the first argument. Each has a file of its own here.
var modes = map[string]func(args []string) (exit int){
	"code": code,
	"git":  git,
}

// exitUsage says that nothing was begun.
const exitUsage = 2

func main() { os.Exit(start(os.Args[1:])) }

func start(args []string) (exit int) {
	if len(args) > 0 {
		if mode, ok := modes[args[0]]; ok {
			return mode(args[1:])
		}
	}
	fmt.Fprintln(os.Stderr, "gatehouse-worker is started by Gatehouse and is no command for people")
	return exitUsage
}
