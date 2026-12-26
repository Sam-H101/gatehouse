package stored

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/testutil/codetest"
)

// quantiles of the time that calls took, in milliseconds.
func quantiles(b *testing.B, name string, took []time.Duration) {
	if len(took) == 0 {
		b.Fatal(name, ": no call at all")
	}
	slices.Sort(took)
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	b.ReportMetric(ms(took[len(took)/2]), name+"-p50-ms")
	b.ReportMetric(ms(took[len(took)*99/100]), name+"-p99-ms")
	b.ReportMetric(ms(took[len(took)-1]), name+"-max-ms")
}

// callUntil calls a tool again and again until done is closed.
func callUntil(b *testing.B, w *world, who, tool string, done <-chan struct{}) (took []time.Duration) {
	for {
		select {
		case <-done:
			return took
		default:
		}
		start := time.Now()
		if _, err := w.Do(b, w.As(b, who), tool, `{}`); err != nil {
			b.Error(err)
			return took
		}
		took = append(took, time.Since(start))
	}
}

// BenchmarkSnapshot has 2,000 published tools: how long the first snapshot takes, the next one, and one with a new version, and what calls notice of it.
// Run it with -benchtime=1x.
func BenchmarkSnapshot(b *testing.B) {
	const tools = 2000
	w := newWorld(b)
	s := spec(codestore.Capabilities{KV: true})
	s.Input = []byte(`{"type":"object","additionalProperties":false,"required":["order"],"properties":{"order":{"type":"string","pattern":"^[A-Z]{2}[0-9]+$","description":"The number of the order"},"lines":{"type":"array","maxItems":50,"items":{"type":"object","properties":{"sku":{"type":"string"},"count":{"type":"integer","minimum":1}}}}}}`)
	filler := strings.Repeat("# what a real program has beside its few lines\n", 60)
	for i := range tools {
		w.code.Add(b, codetest.Version{Path: fmt.Sprintf("c%02d/tool_%04d", i%40, i), Spec: s, Code: filler + returns1})
	}
	honest := spec(codestore.Capabilities{})
	w.code.Add(b, codetest.Version{Path: "ops/honest", Spec: honest, Code: returns1})
	timed := func(f func()) time.Duration { start := time.Now(); f(); return time.Since(start) }
	w.reload()
	for b.Loop() {
		idle := make(chan struct{})
		time.AfterFunc(2*time.Second, func() { close(idle) })
		before := callUntil(b, w, "alice@helper", "ops_honest", idle)

		clear(w.rt.entries)
		done := make(chan struct{})
		var during []time.Duration
		var wg sync.WaitGroup
		wg.Go(func() { during = callUntil(b, w, "alice@helper", "ops_honest", done) })
		first := timed(func() { w.reload() })
		var again time.Duration
		for range 5 {
			again += timed(func() { w.reload() }) / 5
		}
		w.code.Add(b, codetest.Version{Path: "c00/tool_0000", Number: 2 + b.N, Spec: s, Code: returns1})
		changed := timed(func() { w.reload() })
		close(done)
		wg.Wait()
		b.ReportMetric(float64(first.Milliseconds()), "first-ms")
		b.ReportMetric(float64(again.Milliseconds()), "again-ms")
		b.ReportMetric(float64(changed.Milliseconds()), "changed-ms")
		quantiles(b, "idle", before)
		quantiles(b, "loading", during)
	}
}

// BenchmarkBesideBombs measures an honest tool alone and beside 20 calls that all go to a limit: steps, memory, output and time.
// Run it with -benchtime=1x.
func BenchmarkBesideBombs(b *testing.B) {
	w := newWorld(b, func(s *setting) { s.executor.Slots = 25 })
	bombs := map[string]string{
		"steps":  "def main(input):\n    for i in range(1 << 40):\n        pass\n",
		"memory": "def main(input):\n    x = ['x' * 1000]\n    for i in range(40):\n        x = x + x\n    return len(x)\n",
		"output": "def main(input):\n    return 'x' * 50000000\n",
		"depth":  "def main(input):\n    x = []\n    for i in range(3000000):\n        x = [x]\n    return x\n",
	}
	var names []string
	for name, code := range bombs {
		w.program(name, spec(codestore.Capabilities{}), code)
		names = append(names, "ops_"+name)
	}
	slices.Sort(names)
	w.program("honest", spec(codestore.Capabilities{}), returns1)
	w.reload()
	for b.Loop() {
		alone := make(chan struct{})
		time.AfterFunc(3*time.Second, func() { close(alone) })
		before := callUntil(b, w, "bob", "ops_honest", alone)

		done := make(chan struct{})
		var wg sync.WaitGroup
		var stopped, busy atomic.Int64
		for i := range 20 {
			wg.Go(func() {
				for {
					select {
					case <-done:
						return
					default:
					}
					_, err := w.Do(b, w.As(b, []string{"alice", "alice@helper"}[i%2]), names[i%len(names)], `{}`)
					switch {
					case err == nil:
						b.Errorf("%s ran to its end", names[i%len(names)])
						return
					case core.Is(err, core.Limited) && !strings.Contains(err.Error(), "steps") && strings.Contains(err.Error(), "again"):
						busy.Add(1)
						time.Sleep(10 * time.Millisecond) // as an app does that is told to come again
					default:
						stopped.Add(1)
					}
				}
			})
		}
		time.Sleep(time.Second) // all of them are at work
		time.AfterFunc(8*time.Second, func() { close(done) })
		beside := callUntil(b, w, "bob", "ops_honest", done)
		wg.Wait()
		b.ReportMetric(float64(stopped.Load()), "bombs-stopped")
		b.ReportMetric(float64(busy.Load()), "bombs-told-busy")
		quantiles(b, "alone", before)
		quantiles(b, "beside", beside)
	}
}
