package sandbox

import (
	"context"
	"encoding/json/jsontext"
	"log/slog"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"example.com/gatehouse/internal/testutil/testworker"
)

var worker string

func TestMain(m *testing.M) {
	if program := os.Getenv("GATEHOUSE_TEST_ORPHAN"); program != "" {
		orphan(program)
		return
	}
	_ = os.Setenv("GATEHOUSE_MARKER", "s3cr3t-marker") // no child may see it
	testworker.Main(m, &worker, true)
}

// newPool has a pool until the test ends, and then looks whether anything of it stayed behind.
func newPool(t testing.TB, slots int, change ...func(*Options)) *Pool {
	t.Helper()
	o := Options{Worker: worker, Slots: slots, Memory: 64 << 20, Time: time.Minute, Log: slog.New(slog.NewTextHandler(t.Output(), nil))}
	for _, c := range change {
		c(&o)
	}
	p := NewPool(o)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = p.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		<-done
		if s := p.Stats(); s.Idle != 0 || s.Taken != 0 {
			t.Errorf("after the end there are %+v", s)
		}
	})
	return p
}

// full waits until all processes are there.
func full(t testing.TB, p *Pool) {
	t.Helper()
	for i := 0; p.Stats().Idle < p.o.Slots; i++ {
		if i > 30_000 {
			t.Fatalf("no processes: %+v", p.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

var (
	// limits are those of the tests of hostile programs. The time is short because many of them use all of it.
	limits = Limits{Time: time.Second, Steps: 1_000_000, Memory: 64 << 20, Output: 256 << 10, Log: 64 << 10, Calls: 50}
	// patient are for programs that have to come to their end, however busy the machine is.
	patient   = Limits{Time: time.Minute, Steps: 100_000_000, Memory: 64 << 20, Output: 256 << 10, Log: 64 << 10, Calls: 50}
	functions = []string{"http.get", "kv.get", "kv.set"}
)

func echo(_ context.Context, _ string, args jsontext.Value) (Answer, error) {
	return Answer{Value: args}, nil
}

func job(source string, l Limits) Job {
	return Job{Source: Source{Main: source}, Functions: functions, Limits: l, Call: echo}
}

// orphan is the executor in TestChildDiesWithParent: it starts a program that calculates for ever, says its number, and dies without a word.
func orphan(program string) {
	p := NewPool(Options{Worker: program, Slots: 1, Memory: 64 << 20, Time: time.Hour})
	go func() { _ = p.Run(context.Background()) }()
	if err := p.Ready(context.Background()); err != nil {
		os.Exit(1)
	}
	c := <-p.idle
	p.idle <- c
	l := limits
	l.Time, l.Steps = time.Hour, 1<<62
	j := job("def main(i):\n  http.get('up')\n  return max(range(1 << 62))\n", l)
	j.Call = func(context.Context, string, jsontext.Value) (Answer, error) {
		time.AfterFunc(100*time.Millisecond, func() {
			_, _ = os.Stdout.WriteString(strconv.Itoa(c.cmd.Process.Pid))
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		})
		return Answer{}, nil
	}
	_, _ = p.Do(context.Background(), j)
}
