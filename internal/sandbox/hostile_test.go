package sandbox

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/sandbox/wire"
)

func deep(k int, open, end string) string {
	return "def f():\n  x = 1\n  for i in range(90000):\n    x = " + strings.Repeat(open, k) + "x" + strings.Repeat(end, k) + "\n  return x\n"
}

// Each of these is hostile, and each must end with the right error. One that runs out of memory may also say that the process died: the collector
// of Go sometimes ends in a fault of its own, and on a busy machine the clock can be first.
var bombs = []struct {
	name, source string
	want         []error // none: a ProgramError
}{
	{"loop", "def main(i):\n  for a in range(1000000):\n    for b in range(1000000):\n      pass\n", []error{ErrSteps}},
	{"time max(range)", "def main(i):\n  return max(range(1 << 62))\n", []error{ErrTime}},
	{"time hash", "def main(i):\n  t = (1,)\n  for i in range(60):\n    t = (t, t)\n  return {t: 1}\n", []error{ErrTime}},
	{"time equal", "def main(i):\n  a = [0] * 1000\n  b = [0] * 1000\n  for i in range(8):\n    a = [a] * 1000\n    b = [b] * 1000\n  return a == b\n", []error{ErrTime}},
	{"time number", "def main(i):\n  return int('9' * (1 << 24)) % 7\n", []error{ErrTime, ErrMemory}},
	{"time collisions", "def main(i):\n  return len(dict([(i << 32, 0) for i in range(60000)] * 3))\n", []error{ErrTime, ErrMemory}},
	{"memory repeat 1 GiB", "def main(i):\n  return len('a' * ((1 << 30) - 1))\n", []error{ErrMemory}},
	{"memory repeat 16 GiB", "x = [0] * ((1 << 30) - 1)\n", []error{ErrMemory}},
	{"memory doubling", "def main(i):\n  s = 'a'\n  for i in range(40):\n    s = s + s\n", []error{ErrMemory}},
	{"memory replace", "s = 'a' * (1 << 20)\nt = s.replace('a', s)\n", []error{ErrMemory}},
	{"memory join", "s = 'a' * (1 << 20)\nt = s.join(['b'] * (1 << 20))\n", []error{ErrMemory}},
	{"memory list(range)", "x = list(range(1 << 40))\n", []error{ErrMemory}},
	{"memory str", "def main(i):\n  t = (1,)\n  for i in range(40):\n    t = (t, t)\n  return len(str(t))\n", []error{ErrMemory}},
	{"memory json", "def main(i):\n  t = [1]\n  for i in range(40):\n    t = [t, t]\n  return len(json.encode(t))\n", []error{ErrMemory}},
	{"memory append", "def main(i):\n  l = []\n  for i in range(90000):\n    l.append(str(i) * 2000)\n", []error{ErrMemory}},
	{"stack str", deep(75, "(", ",)") + "s = str(f())\n", []error{ErrMemory}},
	{"stack hash", deep(75, "(", ",)") + "d = {f(): 1}\n", []error{ErrMemory}},
	{"stack freeze", deep(75, "[", "]") + "x = f()\n", []error{ErrMemory}},
	{"stack json", "x = json.decode('[' * 9000000)\n", []error{ErrMemory}},
	{"stack source", "y = 1\nx = y" + strings.Repeat("+y", 1_000_000) + "\n", []error{ErrMemory}},
	{"stack elif", "if 0:\n  pass\n" + strings.Repeat("elif 0:\n  pass\n", 200_000), []error{ErrMemory}},
	{"output", "def main(i):\n  return 'x' * (8 << 20)\n", []error{ErrOutput}},
	{"output that shares", "def main(i):\n  t = [1]\n  for i in range(40):\n    t = [t, t]\n  return t\n", []error{ErrOutput}},
	{"calls", "def main(i):\n  for i in range(100):\n    http.get('x')\n", []error{ErrCalls}},
	{"argument", "def main(i):\n  http.get('x' * (3 << 20))\n", nil},
	{"panic", "x = list(range(1 << 62))\n", nil},
}

func TestBombsKillOnlyThemselves(t *testing.T) {
	p := newPool(t, 24)
	ctx, stop := context.WithCancel(t.Context())
	var right atomic.Int64
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stop()
	for n := range 4 { // the neighbours, who must never notice
		wg.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				j := job("def main(i):\n  return i + http.get(i)[0][0]\n", patient)
				j.Input = jsontext.Value(strconv.Itoa(n*1_000_000 + i))
				r, err := p.Do(t.Context(), j)
				if err != nil || string(r.Output) != strconv.Itoa(2*(n*1_000_000+i)) {
					t.Errorf("neighbour %d, run %d: %s %v", n, i, r.Output, err)
					return
				}
				right.Add(1)
			}
		})
	}
	places := make(chan struct{}, 16)
	var going sync.WaitGroup
	for range 2 {
		for _, b := range bombs {
			places <- struct{}{}
			going.Go(func() {
				defer func() { <-places }()
				r, err := p.Do(t.Context(), job(b.source, limits))
				_, ok := errors.AsType[*ProgramError](err)
				ok = ok && b.want == nil
				for _, w := range b.want {
					ok = ok || errors.Is(err, w)
				}
				if slices.Contains(b.want, ErrMemory) {
					ok = ok || errors.Is(err, ErrCrashed) || errors.Is(err, ErrTime)
				}
				// Far more than its second only when the machine is very busy; a bomb that nobody stops would take hours.
				if !ok || r.Took > time.Minute {
					t.Errorf("%s: after %v %.40s, %v", b.name, r.Took, r.Output, err)
				}
			})
		}
	}
	going.Wait()
	t.Logf("%d runs of the neighbours were right", right.Load())
	if right.Load() == 0 {
		t.Error("no neighbour ran")
	}
}

func TestMemoryBombsTogether(t *testing.T) {
	p := newPool(t, 25)
	full(t, p)
	stop := make(chan struct{})
	most := make(chan int64)
	go func() {
		var m int64
		for {
			select {
			case <-stop:
				most <- m
				return
			case <-time.After(5 * time.Millisecond):
				m = max(m, childMemory(t))
			}
		}
	}()
	var wg sync.WaitGroup
	for range 25 {
		wg.Go(func() {
			// Fills its memory in small honest steps, and then holds it until its time is over.
			_, err := p.Do(t.Context(), job("def main(i):\n  l = []\n  for i in range(40):\n    l.append(str(i) * 500000)\n  return max(range(1 << 62))\n", limits))
			if !errors.Is(err, ErrTime) && !errors.Is(err, ErrMemory) && !errors.Is(err, ErrCrashed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	close(stop)
	got := <-most
	t.Logf("25 programs together had %d MiB", got>>20)
	// The new idle ones are counted, too. This is what the operator is told to plan with.
	if got > 25*(64+16)<<20 || got < 25*20<<20 {
		t.Errorf("all children together had %d MiB", got>>20)
	}
}

// childMemory adds up what the processes of the worker have in memory for themselves.
func childMemory(t *testing.T) (sum int64) {
	dir, err := os.ReadDir("/proc")
	if err != nil {
		t.Error(err)
	}
	for _, e := range dir {
		if name, err := os.ReadFile("/proc/" + e.Name() + "/comm"); err != nil || !strings.HasPrefix(string(name), "gatehouse-work") {
			continue
		}
		b, _ := os.ReadFile("/proc/" + e.Name() + "/status")
		for line := range strings.Lines(string(b)) {
			if kib, ok := strings.CutPrefix(line, "RssAnon:"); ok {
				n, _ := strconv.ParseInt(strings.Fields(kib)[0], 10, 64)
				sum += n << 10
			}
		}
	}
	return sum
}

func attack(t *testing.T, p *Pool, name string) (Result, error) {
	t.Helper()
	for {
		r, err := p.Do(t.Context(), job("#!attack "+name, patient))
		if !errors.Is(err, ErrBusy) {
			return r, err
		}
		time.Sleep(time.Millisecond)
	}
}

// Somebody who has broken into the interpreter has the system calls of the child, and nothing else.
func TestTakenOverChild(t *testing.T) {
	p := newPool(t, 4)
	for _, name := range []string{
		"openat", "openat2", "socket", "socket-unix", "execve", "fork", "userns", "ptrace", "vm_readv", "kill-parent", "tgkill-parent", "pidfd",
		"prlimit", "io_uring", "memfd", "bpf", "dumpable", "mmap-exec", "mmap-shared", "mmap-validated", "mmap-stack", "mprotect-exec", "mremap", "shmget",
		"clone3", "x32", "threads",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if name == "x32" && runtime.GOARCH != "amd64" {
				t.Skip("only amd64 has it")
			}
			if r, err := attack(t, p, name); !errors.Is(err, ErrHostile) || r.Log != "" {
				t.Errorf("%v %q", err, r.Log)
			}
		})
	}
	t.Run("inherit", func(t *testing.T) {
		t.Parallel()
		r, err := attack(t, p, "inherit")
		const want = "env=GOMAXPROCS=1,GOTRACEBACK=none,TZ=UTC fds=0=/dev/null,1=/dev/null,2=pipe,3=pipe,4=pipe"
		rest, ok := strings.CutPrefix(r.Log, want)
		for _, f := range strings.Split(rest, ",")[1:] {
			// What the runtime opens for itself: how much processor time the container has, and its poller.
			ok = ok && (strings.HasSuffix(f, "/cpu.max") || strings.HasSuffix(f, "=anon_inode"))
		}
		if err != nil || !ok {
			t.Errorf("%v\n%s\nwant\n%s", err, r.Log, want)
		}
	})
	t.Run("close-pipes", func(t *testing.T) {
		t.Parallel()
		if _, err := attack(t, p, "close-pipes"); !errors.Is(err, ErrMemory) && !errors.Is(err, ErrCrashed) {
			t.Error(err)
		}
	})
}

func TestForgedFrames(t *testing.T) {
	p := newPool(t, 4)
	for _, name := range []string{
		"frame-huge", "frame-garbage", "frame-empty", "frame-deep", "frame-unknown", "frame-type", "frame-two", "frame-list", "decode-bomb", "kind", "ready",
		"end", "undeclared", "skip-id", "same-id", "big-output", "log-flood",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, err := attack(t, p, name)
			if !errors.Is(err, ErrHostile) {
				t.Errorf("%v %.100q", err, r.Log)
			}
			if len(r.Log) > patient.Log+2000 {
				t.Errorf("it could print %d bytes", len(r.Log))
			}
		})
	}
	t.Run("call-flood", func(t *testing.T) {
		t.Parallel()
		if r, err := attack(t, p, "call-flood"); !errors.Is(err, ErrCalls) || r.Calls != patient.Calls {
			t.Error(r.Calls, err)
		}
	})
	for _, name := range []string{"frame-half", "stderr-flood", "deaf"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for {
				l := limits
				l.Calls = 1 << 30
				j := job("#!attack "+name, l)
				j.Call = func(context.Context, string, jsontext.Value) (Answer, error) {
					return Answer{Value: jsontext.Value(`"` + strings.Repeat("x", 1<<20) + `"`)}, nil
				}
				_, err := p.Do(t.Context(), j)
				if errors.Is(err, ErrBusy) {
					time.Sleep(time.Millisecond)
					continue
				}
				if !errors.Is(err, ErrTime) {
					t.Error(err)
				}
				return
			}
		})
	}
	for _, name := range []string{"problem-flood", "uses-flood"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for {
				_, err := p.Check(t.Context(), Source{Main: "#!attack " + name})
				if errors.Is(err, ErrBusy) {
					time.Sleep(time.Millisecond)
					continue
				}
				if !errors.Is(err, ErrHostile) {
					t.Error(err)
				}
				return
			}
		})
	}
	t.Run("document", func(t *testing.T) {
		for _, name := range []string{
			"operation-flood", "skipped-flood", "server-flood", "text-flood", "operation-name", "operation-method", "operation-path", "operation-harmless",
			"operation-schema", "undeclared", "kind",
		} {
			for {
				_, err := p.ReadOpenAPI(t.Context(), []byte("#!attack "+name))
				if errors.Is(err, ErrBusy) {
					time.Sleep(time.Millisecond)
					continue
				}
				if !errors.Is(err, ErrHostile) {
					t.Errorf("%s: %v", name, err)
				}
				// The number is counted by itself: many small ones would not fit into the message to the gateway.
				if strings.HasSuffix(name, "-flood") && strings.Contains(err.Error(), "too much") != (name == "text-flood") {
					t.Errorf("%s was stopped too late: %v", name, err)
				}
				break
			}
		}
	})
}

// Frames that are small on the wire must not get large here. The first version decoded into types with maps and grew by 484 MiB.
func TestParentMemory(t *testing.T) {
	p := newPool(t, 8)
	full(t, p)
	runtime.GC()
	var before, now runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := make(chan struct{})
	most := make(chan uint64)
	go func() {
		var m uint64
		for {
			select {
			case <-stop:
				most <- m
				return
			case <-time.After(time.Millisecond):
				runtime.ReadMemStats(&now)
				m = max(m, now.HeapAlloc)
			}
		}
	}()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := p.Do(t.Context(), job("#!attack decode-bomb", patient)); !errors.Is(err, ErrHostile) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	close(stop)
	if got := int64(<-most) - int64(before.HeapAlloc); got > 8*3*wire.MaxFrame { //nolint:gosec // both are small
		t.Errorf("8 frames took %d MiB", got>>20)
	} else {
		t.Logf("8 frames took %d MiB", got>>20)
	}
}

func TestLandlockAlone(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), worker, "landlock-only").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("\n%s", out)
	abi := 0
	if _, err := fmt.Sscanf(string(out), "abi=%d", &abi); err != nil {
		t.Fatal(err)
	}
	if abi == 0 {
		t.Skip("this kernel has no Landlock")
	}
	refused := []string{"file", "proc", "directory", "write"}
	if abi >= 4 {
		refused = append(refused, "tcp")
	}
	if abi >= 6 {
		refused = append(refused, "signal")
	}
	for _, what := range refused {
		found := false
		for line := range strings.Lines(string(out)) {
			found = found || strings.HasPrefix(line, what+":") && (strings.Contains(line, "permission denied") || strings.Contains(line, "operation not permitted"))
		}
		if !found {
			t.Errorf("%s is not refused", what)
		}
	}
}
