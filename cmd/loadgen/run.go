package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"math/rand/v2"
	"path"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// runner plays the apps.
type runner struct {
	plan     *plan
	apps     []*app
	callers  map[*callSpec][]*app // the apps that send each kind of call
	watchers []*watcher
	log      io.Writer // progress, for the person who waits
	run      string    // part of ${call}, so that a second run writes other files than the first

	weights []float64 // cumulated
	calls   atomic.Int64
	running atomic.Int64
	wg      sync.WaitGroup // calls and streams
	streams streamCount

	stage atomic.Pointer[tally] // where answers are counted
}

type streamCount struct {
	open                          atomic.Int64
	opened, failed, ended, broken atomic.Int64
	notices, reloads              atomic.Int64
	acknowledged                  histogram
	mu                            sync.Mutex
	why                           map[string]int
}

func (s *streamCount) because(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if text := err.Error(); s.why[text] > 0 || len(s.why) < 20 {
		s.why[text]++
	}
}

// tally counts what happened in one stage. Answers count for the stage in which the call was due, however late they come.
type tally struct {
	stage      stage
	start, end time.Time
	due        int64 // calls that this stage should send
	bytes      atomic.Int64
	late       histogram // how late the generator itself was
	all        histogram
	byCall     map[string]*callTally
	before     map[string]*sample
	after      map[string]*sample
}

type callTally struct {
	spec     *callSpec
	times    histogram
	mu       sync.Mutex
	outcomes map[outcome]int64
	why      map[outcome]string // the first reason of each kind
}

func newTally(p *plan, s stage) *tally {
	t := &tally{stage: s, byCall: map[string]*callTally{}}
	for _, c := range p.Calls {
		t.byCall[c.Name] = &callTally{spec: c, outcomes: map[outcome]int64{}, why: map[outcome]string{}}
	}
	return t
}

func (t *tally) done(c *callSpec, due time.Time, a answer) {
	took := time.Since(due)
	x := t.byCall[c.Name]
	if a.outcome != notSent {
		x.times.add(took)
		t.all.add(took)
	}
	t.bytes.Add(a.bytes)
	x.mu.Lock()
	defer x.mu.Unlock()
	x.outcomes[a.outcome]++
	if _, known := x.why[a.outcome]; !known && a.outcome != c.Expect {
		x.why[a.outcome] = a.why
	}
}

func newRunner(p *plan, apps []*app, watchers []*watcher, log io.Writer) (*runner, error) {
	r := &runner{plan: p, apps: apps, callers: map[*callSpec][]*app{}, watchers: watchers, log: log, run: strconv.FormatInt(time.Now().Unix(), 36)}
	r.streams.why = map[string]int{}
	total := 0.0
	for _, c := range p.Calls {
		total += c.Weight
		r.weights = append(r.weights, total)
		for _, a := range apps {
			if matches, _ := path.Match(c.Apps, a.Name); matches || c.Apps == "" { // the plan has checked the pattern
				r.callers[c] = append(r.callers[c], a)
			}
		}
		if len(r.callers[c]) == 0 {
			return nil, fmt.Errorf("call %s: no app has a name like %q", c.Name, c.Apps)
		}
	}
	return r, nil
}

// play opens the streams and goes through the stages. It returns when every call has its answer and every stream has ended.
func (r *runner) play(ctx context.Context) ([]*tally, error) {
	for _, w := range r.watchers {
		if err := w.look(ctx); err != nil {
			return nil, fmt.Errorf("metrics of %s: %w", w.name, err)
		}
	}
	streams, end := context.WithCancel(ctx)
	defer r.wg.Wait()
	defer end()
	watching := make(chan struct{})
	go func() { defer close(watching); r.watch(streams) }()
	defer func() { end(); <-watching }()

	r.open(streams)
	var out []*tally
	for _, s := range r.plan.Stages {
		if ctx.Err() != nil {
			break
		}
		out = append(out, r.play1(ctx, s))
	}
	return out, ctx.Err()
}

// open starts one goroutine for each app that listens, spread over time, and waits until most of the streams are there.
func (r *runner) open(ctx context.Context) {
	n := int(r.plan.Streams*float64(len(r.apps)) + 0.5)
	if n == 0 {
		return
	}
	gap := time.Duration(float64(time.Second) / r.plan.OpenPerSecond)
	start := time.Now()
	for i, a := range r.apps[:n] {
		if !until(ctx, start.Add(time.Duration(i)*gap)) {
			return
		}
		r.wg.Go(func() { r.listening(ctx, a) })
	}
	for end := time.Now().Add(r.plan.Timeout); r.streams.open.Load() < int64(n) && time.Now().Before(end); {
		if !until(ctx, time.Now().Add(50*time.Millisecond)) {
			return
		}
	}
	fmt.Fprintf(r.log, "%d of %d streams are open after %s\n", r.streams.open.Load(), n, time.Since(start).Round(time.Millisecond))
}

// listening keeps the stream of one app open for the whole run.
func (r *runner) listening(ctx context.Context, a *app) {
	s := &r.streams
	for failures := 0; ctx.Err() == nil; {
		open := false
		wait, err := a.listen(ctx, r.plan.Timeout, func(took time.Duration) {
			open = true
			failures = 0
			s.open.Add(1)
			s.opened.Add(1)
			s.acknowledged.add(took)
		}, func(string) {
			s.notices.Add(1)
			if r.plan.Reload {
				s.reloads.Add(1)
				r.wg.Go(func() { r.reload(ctx, a) })
			}
		})
		if open {
			s.open.Add(-1)
		}
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			s.ended.Add(1)
		default:
			s.because(err)
			if open {
				s.broken.Add(1)
			} else {
				failures++
				s.failed.Add(1)
			}
		}
		if !pause(ctx, max(wait, time.Second<<min(failures, 5)/2)) {
			return
		}
	}
}

var reloading = &callSpec{Name: "tools/list after a notice", Method: "tools/list", Pages: true, Expect: ok, args: []part{{fixed: []byte("{}")}}}

func (r *runner) reload(ctx context.Context, a *app) {
	due := time.Now()
	out := r.send(ctx, a, reloading, "", []byte("{}"))
	if t := r.stage.Load(); t != nil && ctx.Err() == nil {
		t.done(reloading, due, out)
	}
}

// play1 sends the calls of one stage at the moments when they are due, whatever became of those before them.
func (r *runner) play1(ctx context.Context, s stage) *tally {
	t := newTally(r.plan, s)
	t.byCall[reloading.Name] = &callTally{spec: reloading, outcomes: map[outcome]int64{}, why: map[outcome]string{}}
	t.due = int64(s.Rate*s.For.Seconds() + 0.5)
	fmt.Fprintf(r.log, "stage %s: %g calls a second for %s\n", s.Name, s.Rate, s.For)
	t.before = r.samples(ctx)
	r.stage.Store(t)
	random := rand.New(rand.NewPCG(uint64(t.due), 1)) //nolint:gosec // G404: the same mix in every run
	var calls sync.WaitGroup
	t.start = time.Now()
	for i := range t.due {
		due := t.start.Add(s.due(i))
		if !until(ctx, due) {
			break
		}
		t.late.add(time.Since(due))
		c := r.pick(random)
		a := r.callers[c][random.IntN(len(r.callers[c]))]
		call := r.run + "-" + strconv.FormatInt(r.calls.Add(1), 10)
		args := c.fill(a.no, call, random)
		if r.running.Add(1) > int64(r.plan.AtOnce) {
			r.running.Add(-1)
			t.done(c, due, answer{outcome: notSent, why: "at_once calls were under way"})
			continue
		}
		r.wg.Add(1)
		calls.Go(func() {
			defer r.wg.Done()
			defer r.running.Add(-1)
			t.done(c, due, r.send(ctx, a, c, call, args))
		})
	}
	until(ctx, t.start.Add(s.For))
	t.end = time.Now()
	t.after = r.samples(ctx)
	calls.Wait() // the stage after this one begins with an idle server
	return t
}

func (r *runner) pick(random *rand.Rand) *callSpec {
	x := random.Float64() * r.weights[len(r.weights)-1]
	return r.plan.Calls[sort.Search(len(r.weights)-1, func(i int) bool { return r.weights[i] > x })]
}

func (r *runner) send(ctx context.Context, a *app, c *callSpec, call string, args []byte) answer {
	if !c.Key {
		call = ""
	}
	ctx, cancel := context.WithTimeout(ctx, r.plan.Timeout)
	defer cancel()
	if c.Tool != "" {
		name, _ := json.Marshal(c.Tool) // a string can always be written
		params := append(append(append([]byte(`"name":`), name...), `,"arguments":`...), args...)
		return a.ask(ctx, "tools/call", c.Tool, call, params)
	}
	var out answer
	params := inner(args)
	for pages := 0; ; pages++ {
		one := a.ask(ctx, c.Method, "", call, params)
		one.bytes += out.bytes
		out = one
		if !c.Pages || out.outcome != ok || out.next == "" || pages >= 100 {
			return out
		}
		cursor, _ := json.Marshal(out.next)
		params = append([]byte(`"cursor":`), cursor...)
	}
}

// inner takes the braces from an object, because more members come behind.
func inner(object []byte) []byte { return object[1 : len(object)-1] }

// until waits for a moment and returns false when ctx ends first.
func until(ctx context.Context, at time.Time) bool {
	d := time.Until(at)
	if d <= 0 {
		return ctx.Err() == nil
	}
	if d < 5*time.Millisecond { // too short for anybody to notice the end of ctx
		time.Sleep(d)
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
