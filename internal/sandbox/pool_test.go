package sandbox

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

const one = "def main(i):\n  return 1\n"

// A process of the same user, which is what a sibling is, cannot look into a child.
func TestSiblingCannotReadMemory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	p := newPool(t, 1)
	c, err := p.take(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.end()
	dir := fmt.Sprintf("/proc/%d/", c.cmd.Process.Pid)
	for _, name := range []string{"mem", "environ", "maps"} {
		if _, err := os.ReadFile(dir + name); !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.ReadDir(dir + "fd"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("descriptors: %v", err)
	}
	status, err := os.ReadFile(dir + "status")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Seccomp:\t2\n", "NoNewPrivs:\t1\n"} {
		if !strings.Contains(string(status), want) {
			t.Errorf("no %q in its status", want)
		}
	}
	// If the memory of the container runs out, the kernel should take a child and not the executor.
	if score, _ := os.ReadFile(dir + "oom_score_adj"); strings.TrimSpace(string(score)) != "1000" {
		t.Errorf("oom_score_adj is %s", score)
	}
	if !c.ready.Seccomp || !c.ready.Memory {
		t.Errorf("%+v", c.ready)
	}
}

func TestChildDiesWithParent(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), self) //nolint:gosec // this test itself
	cmd.Env = append(os.Environ(), "GATEHOUSE_TEST_ORPHAN="+worker)
	out, err := cmd.Output()
	if e, ok := errors.AsType[*exec.ExitError](err); !ok || !e.Sys().(syscall.WaitStatus).Signaled() || len(out) == 0 { //nolint:errcheck,forcetypeassert // it is Linux
		t.Fatalf("the parent did not do its part: %q %v", out, err)
	}
	for range 3000 {
		status, err := os.ReadFile("/proc/" + string(out) + "/status")
		if err != nil || strings.Contains(string(status), "State:\tZ") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("process %s outlived its parent", out)
}

// A process that died while it waited is nobody's fault.
func TestDeadIdleChild(t *testing.T) {
	p := newPool(t, 4)
	full(t, p)
	var all []*child
	for range 4 {
		all = append(all, <-p.idle)
	}
	for _, c := range all {
		c.kill()
		<-c.gone
		p.idle <- c
	}
	for i := range 6 {
		if _, err := p.Do(t.Context(), job(one, patient)); err != nil {
			t.Errorf("run %d: %v", i, err)
		}
	}
}

func TestBusyAndCancel(t *testing.T) {
	p := newPool(t, 1)
	ctx, cancel := context.WithCancel(t.Context())
	started, result := make(chan struct{}), make(chan error, 1)
	l := patient
	l.Time, l.Steps = time.Hour, 1<<62
	j := job("def main(i):\n  http.get()\n  return max(range(1 << 62))\n", l)
	j.Call = func(context.Context, string, jsontext.Value) (Answer, error) { close(started); return Answer{}, nil }
	go func() { _, err := p.Do(ctx, j); result <- err }()
	<-started
	if _, err := p.Do(t.Context(), job(one, patient)); !errors.Is(err, ErrBusy) {
		t.Error("a second run:", err)
	}
	if _, err := p.Check(t.Context(), Source{Main: one}); !errors.Is(err, ErrBusy) {
		t.Error("a check:", err)
	}
	if _, err := p.ReadOpenAPI(t.Context(), []byte(small)); !errors.Is(err, ErrBusy) {
		t.Error("a document:", err)
	}
	if s := p.Stats(); s.Taken != 1 || s.Places != 1 {
		t.Errorf("%+v", s)
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err := p.Do(t.Context(), job(one, patient)); err != nil {
		t.Error("afterwards:", err)
	}
}

// Reading a document takes the memory of several runs, so it takes their places.
func TestDocumentTakesPlaces(t *testing.T) {
	for _, c := range []struct {
		slots, places  int
		memory, reader int64
	}{
		{slots: 25, memory: 64 << 20, places: 8, reader: 512 << 20},
		{slots: 4, memory: 64 << 20, places: 4, reader: 256 << 20},
		{slots: 1, memory: 1 << 30, places: 1, reader: 512 << 20},
		{slots: 25, memory: 100 << 20, places: 6, reader: 512 << 20},
	} {
		p := NewPool(Options{Slots: c.slots, Memory: c.memory})
		if places, reader := p.documentPlaces(); places != c.places || reader != c.reader {
			t.Errorf("%+v: %d places, %d MiB", c, places, reader>>20)
		}
	}
}

// Without a program that works, the pool says so and goes on trying.
func TestWorkerDoesNotStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker")
	p := newPool(t, 2, func(o *Options) { o.Worker = path })
	if err := p.Ready(t.Context()); err == nil {
		t.Error("ready without a program")
	}
	if _, err := p.Do(t.Context(), job(one, patient)); !errors.Is(err, ErrStart) {
		t.Error("a run:", err)
	}
	if _, err := p.ReadOpenAPI(t.Context(), []byte(small)); !errors.Is(err, ErrStart) {
		t.Error("a document:", err)
	}
	if err := os.Symlink(worker, path); err != nil {
		t.Fatal(err)
	}
	full(t, p)
	if err := p.Ready(t.Context()); err != nil {
		t.Error("not ready again:", err)
	}
	if _, err := p.Do(t.Context(), job(one, patient)); err != nil {
		t.Error("a run afterwards:", err)
	}
}

// Without a program every try fails, for as long as nobody repairs it. The log must have the reason when somebody looks after the alert, and not twice a second.
func TestWorkerThatNeverStarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker")
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer // the handler writes one line at a time, and it is read when the pool has ended
		p := NewPool(Options{Worker: path, Slots: 1, Memory: 1 << 20, Time: time.Second, Log: slog.New(slog.NewTextHandler(&log, nil))})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); _ = p.Run(ctx) }()
		time.Sleep(25 * time.Minute)
		cancel()
		<-done
		if n := strings.Count(log.String(), "cannot be started"); n != 3 {
			t.Errorf("the log says it %d times in 25 minutes:\n%s", n, log.String())
		}
	})
}

// A program that is not ours, or an old one, gets no work.
func TestWorkerThatIsNotLockedIn(t *testing.T) {
	for name, script := range map[string]string{
		"ends":  "exit 3",
		"talks": "printf 'hello, world' >&4; sleep 60",
		"open":  `printf '\0\0\0\57{"seccomp":false,"landlock":0,"memory":true}   ' >&4; sleep 60`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "worker")
			if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { //nolint:gosec // it has to run
				t.Fatal(err)
			}
			c, err := startChild(t.Context(), path, 64<<20, time.Second)
			if err == nil {
				c.end()
				t.Error("it is taken")
			}
			t.Log(err)
		})
	}
}

func TestReadyWithoutProcess(t *testing.T) {
	p := NewPool(Options{Slots: 1, Memory: 1 << 20})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.Ready(ctx); err == nil {
		t.Error("ready before anything was started")
	}
}

// The list of system calls has to cover all that the runtime does: collections, growing stacks, timers. And nothing may stay behind.
func TestSoak(t *testing.T) {
	p := newPool(t, 16)
	full(t, p)
	files, goroutines := openFiles(t), runtime.NumGoroutine()
	const source = `
def fib(n):
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a
def main(input):
    d = {}
    for i in range(3000):
        d["key%d" % i] = [str(i) * 50, i, fib(20)]
        if i % 500 == 0:
            http.get(i)
    return len(json.decode(json.encode(d)))
`
	runs := int64(800)
	if testing.Short() {
		runs = 100
	}
	var wg sync.WaitGroup
	var left atomic.Int64
	left.Store(runs)
	for range 16 {
		wg.Go(func() {
			for left.Add(-1) >= 0 {
				if r, err := p.Do(t.Context(), job(source, patient)); err != nil || string(r.Output) != "3000" {
					t.Errorf("%s %v", r.Output, err)
					return
				}
			}
		})
	}
	wg.Wait()
	full(t, p)
	// The goroutines that wait for the last processes need a moment.
	for range 1000 {
		if openFiles(t) <= files+2 && runtime.NumGoroutine() <= goroutines+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("open files %d, then %d; goroutines %d, then %d", files, openFiles(t), goroutines, runtime.NumGoroutine())
}

func openFiles(t *testing.T) int {
	t.Helper()
	d, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(d)
}

// The runtime collects garbage by itself every two minutes, in an idle child, too. The program of the tests does it all the time.
func TestOldIdleChild(t *testing.T) {
	p := newPool(t, 4)
	full(t, p)
	time.Sleep(500 * time.Millisecond)
	for range 4 {
		c := <-p.idle
		if !c.alive() {
			t.Error("it died:", c.cmd.ProcessState)
		}
		p.idle <- c
	}
	if _, err := p.Do(t.Context(), job(one, patient)); err != nil {
		t.Error(err)
	}
}

func BenchmarkRun(b *testing.B) {
	p := newPool(b, 16)
	full(b, p)
	for b.Loop() {
		if _, err := p.Do(b.Context(), job(one, patient)); err != nil {
			b.Fatal(err)
		}
	}
}
