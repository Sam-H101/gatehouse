// Package testworker builds the program that runs stored code, for tests that start it.
package testworker

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/pprof"
	"slices"
	"strings"
	"testing"
)

// Main is the TestMain of a package whose tests need the program. It puts the path into worker, runs the tests, and removes the program. With
// hostile, the program also has the attacks of internal/sandbox/worker/attack.go. It fails when the tests leave goroutines behind that can never end.
//
// The program is built without cgo and without the race detector, whatever the tests themselves are built with: that is how it is shipped, and the
// race detector needs far more memory and system calls than a closed child has.
func Main(m *testing.M, worker *string, hostile bool) {
	os.Exit(run(m, worker, hostile))
}

func run(m *testing.M, worker *string, hostile bool) int {
	dir, err := os.MkdirTemp("", "gatehouse-worker")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	*worker = filepath.Join(dir, "gatehouse-worker")
	args := []string{"build", "-o", *worker}
	if hostile {
		args = append(args, "-tags", "attacktest", "-ldflags", "-checklinkname=0")
	}
	cmd := exec.Command("go", append(args, "example.com/gatehouse/cmd/gatehouse-worker")...) //nolint:gosec,noctx // the arguments are above
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building the worker: %v\n%s", err, out)
		return 1
	}
	code := m.Run()
	if err := Leaked(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return max(code, 1)
	}
	return code
}

// Leaked asks the runtime for goroutines that wait for something that nothing can reach any more, so they never end. A gateway that leaves one behind
// for a call or a stream runs out of memory after weeks, and no single test would see it.
//
// The client of the MCP library leaves the reader of a connection behind when the server dies. Only tests have such clients.
func Leaked() error {
	var out strings.Builder
	if err := pprof.Lookup("goroutineleak").WriteTo(&out, 1); err != nil {
		return err
	}
	_, records, _ := strings.Cut(out.String(), "\n") // the first line has the total
	found := slices.DeleteFunc(strings.Split(records, "\n\n"), func(r string) bool {
		return strings.TrimSpace(r) == "" || strings.Contains(r, "mcp.(*streamableClientConn).Read")
	})
	if len(found) > 0 {
		return fmt.Errorf("goroutines that can never end:\n%s", strings.Join(found, "\n\n"))
	}
	return nil
}
