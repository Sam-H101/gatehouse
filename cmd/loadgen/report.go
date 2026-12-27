package main

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"math"
	"path"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
)

// report is the result of a run, as JSON and as text. Times are milliseconds.
type report struct {
	Started time.Time            `json:"started"`
	Apps    int                  `json:"apps"`
	Streams streamReport         `json:"streams"`
	Stages  []stageReport        `json:"stages"`
	Targets []verdict            `json:"targets"`
	Passed  bool                 `json:"passed"`
	Series  map[string][]figures `json:"series"`
}

type streamReport struct {
	Opened       int64          `json:"opened"`
	Ended        int64          `json:"ended"`  // by the server, with a result
	Broken       int64          `json:"broken"` // cut off
	Failed       int64          `json:"failed"` // not opened
	Notices      int64          `json:"notices"`
	Reloads      int64          `json:"reloads"`
	Acknowledged times          `json:"acknowledged"`
	Why          map[string]int `json:"why,omitempty"`
}

type stageReport struct {
	Name    string                 `json:"name"`
	Rate    float64                `json:"rate"`
	Seconds float64                `json:"seconds"`
	Warmup  bool                   `json:"warmup,omitempty"`
	Due     int64                  `json:"due"`
	Sent    int64                  `json:"sent"`
	Wrong   int64                  `json:"wrong"` // other outcomes than expected
	Bytes   int64                  `json:"bytes"`
	Late    times                  `json:"generator_late"`
	All     times                  `json:"all"`
	Calls   []callReport           `json:"calls"`
	Watched map[string]watchReport `json:"watched,omitempty"`
}

type callReport struct {
	Name     string             `json:"name"`
	Expect   outcome            `json:"expect"`
	Outcomes map[outcome]int64  `json:"outcomes"`
	Why      map[outcome]string `json:"why,omitempty"`
	times
}

type times struct {
	N    uint64  `json:"n"`
	Mean float64 `json:"mean_ms"`
	P50  float64 `json:"p50_ms"`
	P90  float64 `json:"p90_ms"`
	P95  float64 `json:"p95_ms"`
	P99  float64 `json:"p99_ms"`
	P999 float64 `json:"p999_ms"`
	Max  float64 `json:"max_ms"`
}

type watchReport struct {
	CPU        float64 `json:"cpu"`        // processors that were busy in the mean
	Share      float64 `json:"share"`      // of those that it may use
	PeakShare  float64 `json:"peak_share"` // in the busiest interval between two looks
	Processors float64 `json:"processors"`
	Memory     trend   `json:"memory_bytes"`
	Heap       trend   `json:"heap_bytes"`
	Goroutines trend   `json:"goroutines"`
	Files      trend   `json:"open_files"`
	Streams    trend   `json:"streams"`
	// Connections to the database that were in use, and how long queries waited for one.
	Connections trend   `json:"database_connections_used"`
	Waits       float64 `json:"database_waits"`
	WaitSeconds float64 `json:"database_wait_seconds"`
	Buffered    trend   `json:"audit_buffered"`
}

// trend compares the first tenth of a stage with the last one. Something that leaks shows itself here.
type trend struct {
	Begin float64 `json:"begin"`
	End   float64 `json:"end"`
	Max   float64 `json:"max"`
}

type verdict struct {
	What   string `json:"what"`
	Want   string `json:"want"`
	Got    string `json:"got"`
	Passed bool   `json:"passed"`
}

func timesOf(h *histogram) times {
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	return times{
		N: h.n.Load(), Mean: ms(h.mean()), P50: ms(h.quantile(.5)), P90: ms(h.quantile(.9)), P95: ms(h.quantile(.95)), P99: ms(h.quantile(.99)),
		P999: ms(h.quantile(.999)), Max: ms(h.max()),
	}
}

func trendOf(list []figures, get func(*figures) float64) trend {
	if len(list) == 0 {
		return trend{}
	}
	tenth := max(len(list)/10, 1)
	var t trend
	for i := range list {
		v := get(&list[i])
		if i < tenth {
			t.Begin += v / float64(tenth)
		}
		if i >= len(list)-tenth {
			t.End += v / float64(tenth)
		}
		t.Max = max(t.Max, v)
	}
	return t
}

func (r *runner) report(started time.Time, tallies []*tally) *report {
	s := &r.streams
	out := &report{
		Started: started.UTC(), Apps: len(r.apps), Passed: true, Series: map[string][]figures{},
		Streams: streamReport{
			Opened: s.opened.Load(), Ended: s.ended.Load(), Broken: s.broken.Load(), Failed: s.failed.Load(), Notices: s.notices.Load(),
			Reloads: s.reloads.Load(), Acknowledged: timesOf(&s.acknowledged), Why: s.why,
		},
	}
	for _, t := range tallies {
		out.Stages = append(out.Stages, r.stageReport(t))
	}
	for i := range r.plan.Targets {
		out.Targets = append(out.Targets, r.judge(&r.plan.Targets[i], tallies)...)
	}
	out.Passed = !slices.ContainsFunc(out.Targets, func(v verdict) bool { return !v.Passed })
	for _, w := range r.watchers {
		out.Series[w.name] = w.since(started, time.Now())
	}
	return out
}

func (r *runner) stageReport(t *tally) stageReport {
	out := stageReport{
		Name: t.stage.Name, Rate: t.stage.Rate, Seconds: t.end.Sub(t.start).Seconds(), Warmup: t.stage.Warmup, Due: t.due, Bytes: t.bytes.Load(),
		Late: timesOf(&t.late), All: timesOf(&t.all), Watched: map[string]watchReport{},
	}
	for _, name := range slices.Sorted(maps.Keys(t.byCall)) {
		x := t.byCall[name]
		c := callReport{Name: name, Expect: x.spec.Expect, Outcomes: x.outcomes, Why: x.why, times: timesOf(&x.times)}
		total := int64(0)
		for o, n := range x.outcomes {
			total += n
			if o != x.spec.Expect {
				out.Wrong += n
			}
		}
		if total > 0 {
			out.Calls = append(out.Calls, c)
		}
		if x.spec != reloading {
			out.Sent += total - x.outcomes[notSent]
		}
	}
	for _, w := range r.watchers {
		if x, measured := w.in(t); measured {
			out.Watched[w.name] = x
		}
	}
	return out
}

// in is what the process did during a stage. It takes two looks at least to know that.
func (w *watcher) in(t *tally) (watchReport, bool) {
	list := w.since(t.start.Add(-time.Second), t.end.Add(time.Second))
	if len(list) < 2 {
		return watchReport{}, false
	}
	return watched(list), true
}

func watched(list []figures) watchReport {
	first, last := &list[0], &list[len(list)-1]
	out := watchReport{
		Processors: last.Processors, Waits: last.Waits - first.Waits, WaitSeconds: last.WaitSeconds - first.WaitSeconds,
		Memory: trendOf(list, func(f *figures) float64 { return f.Memory }), Heap: trendOf(list, func(f *figures) float64 { return f.Heap }),
		Goroutines: trendOf(list, func(f *figures) float64 { return f.Goroutines }), Files: trendOf(list, func(f *figures) float64 { return f.Files }),
		Streams: trendOf(list, func(f *figures) float64 { return f.Streams }), Connections: trendOf(list, func(f *figures) float64 { return f.Connections }),
		Buffered: trendOf(list, func(f *figures) float64 { return f.Buffered }),
	}
	busy := func(a, b *figures) float64 {
		if s := b.At.Sub(a.At).Seconds(); s > 0 {
			return (b.CPU - a.CPU) / s
		}
		return 0
	}
	out.CPU = busy(first, last)
	if out.Processors > 0 {
		out.Share = out.CPU / out.Processors
		for i := 1; i < len(list); i++ {
			if list[i].At.Sub(list[i-1].At) > time.Second { // a shorter one says little
				out.PeakShare = max(out.PeakShare, busy(&list[i-1], &list[i])/out.Processors)
			}
		}
	}
	return out
}

// judge compares one target with every stage that it is about.
func (r *runner) judge(t *target, tallies []*tally) []verdict {
	var out []verdict
	add := func(what, want, got string, passed bool) { out = append(out, verdict{what, want, got, passed}) }
	ms := func(d time.Duration) string { return fmt.Sprintf("%.4g ms", float64(d.Microseconds())/1000) }
	percentiles := []struct {
		name string
		q    float64
		want time.Duration
	}{{"p50", .5, t.P50}, {"p95", .95, t.P95}, {"p99", .99, t.P99}, {"max", 1, t.Max}}
	seen := false
	for _, x := range tallies {
		if t.Stage != "" && t.Stage != x.stage.Name || t.Stage == "" && x.stage.Warmup {
			continue
		}
		seen = true
		where := "stage " + x.stage.Name + ", "
		if t.Watch != "" {
			for _, w := range r.watchers {
				if match, _ := path.Match(t.Watch, w.name); !match {
					continue
				}
				if t.CPU > 0 {
					got, measured := w.in(x)
					add(where+w.name+", processor", fmt.Sprintf("under %.0f %%", 100*t.CPU), fmt.Sprintf("%.1f %%", 100*got.Share), measured && got.Processors > 0 && got.Share < t.CPU)
				}
				if t.Histogram == "" {
					continue
				}
				var buckets []bucket
				if after := x.after[w.name]; after != nil {
					buckets = after.between(x.before[w.name], t.Histogram, t.Labels)
				}
				for _, p := range percentiles {
					if p.want > 0 {
						got := quantile(p.q, buckets)
						add(where+w.name+", "+t.Histogram+" "+p.name, "under "+ms(p.want), "at most "+fmt.Sprintf("%.4g ms", 1000*got), got <= p.want.Seconds())
					}
				}
			}
			continue
		}
		h, what := &x.all, "all calls"
		wrong, total := int64(0), int64(0)
		for name, c := range x.byCall {
			if t.Call != "" && t.Call != name {
				continue
			}
			for o, n := range c.outcomes {
				total += n
				if o != c.spec.Expect {
					wrong += n
				}
			}
		}
		if t.Call != "" {
			h, what = &x.byCall[t.Call].times, t.Call
		}
		for _, p := range percentiles {
			if p.want > 0 {
				got := h.quantile(p.q)
				add(where+what+", "+p.name, "under "+ms(p.want), ms(got), h.n.Load() > 0 && got < p.want)
			}
		}
		if t.Errors != nil {
			share := math.Inf(1)
			if total > 0 {
				share = float64(wrong) / float64(total)
			}
			add(where+what+", wrong outcomes", fmt.Sprintf("at most %.3g %%", 100**t.Errors), fmt.Sprintf("%.3g %% (%d of %d)", 100*share, wrong, total), share <= *t.Errors)
		}
	}
	if !seen || len(out) == 0 {
		add("stage "+t.Stage+t.Watch, "to be measured", "it was not", false)
	}
	return out
}

func (r *report) writeJSON(w io.Writer) error {
	return json.MarshalWrite(w, r, json.Deterministic(true))
}

func (r *report) writeText(w io.Writer) error {
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(t, "%d apps. Listen streams: %d opened (p50 %.1f ms, p99 %.1f ms), %d ended by the server, %d cut off, %d not opened, %d notices.\n",
		r.Apps, r.Streams.Opened, r.Streams.Acknowledged.P50, r.Streams.Acknowledged.P99, r.Streams.Ended, r.Streams.Broken, r.Streams.Failed, r.Streams.Notices)
	for _, why := range slices.Sorted(maps.Keys(r.Streams.Why)) {
		fmt.Fprintf(t, "  %d x %s\n", r.Streams.Why[why], why)
	}
	for _, s := range r.Stages {
		note := ""
		if s.Warmup {
			note = " (warm-up)"
		}
		fmt.Fprintf(t, "\nStage %s%s: %d of %d calls in %.0f s, %.1f a second, %d with a wrong outcome, %.1f MB.\n",
			s.Name, note, s.Sent, s.Due, s.Seconds, float64(s.Sent)/max(s.Seconds, 1e-9), s.Wrong, float64(s.Bytes)/1e6)
		if s.Late.P99 > 2 {
			fmt.Fprintf(t, "The generator itself was late (p50 %.1f ms, p99 %.1f ms). Its times count that too: give it more processors.\n", s.Late.P50, s.Late.P99)
		}
		fmt.Fprintln(t, "call\tn\tp50 ms\tp90\tp95\tp99\tp99.9\tmax\toutcomes")
		row := func(name string, x times, outcomes string) {
			fmt.Fprintf(t, "%s\t%d\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%s\n", name, x.N, x.P50, x.P90, x.P95, x.P99, x.P999, x.Max, outcomes)
		}
		row("all", s.All, "")
		for _, c := range s.Calls {
			var list []string
			for _, o := range slices.Sorted(maps.Keys(c.Outcomes)) {
				text := fmt.Sprintf("%s %d", o, c.Outcomes[o])
				if o != c.Expect {
					text = "WRONG " + text
				}
				list = append(list, text)
			}
			row(c.Name, c.times, strings.Join(list, ", "))
		}
		for _, c := range s.Calls {
			for _, o := range slices.Sorted(maps.Keys(c.Why)) {
				fmt.Fprintf(t, "  %s, %s: %s\n", c.Name, o, strings.ReplaceAll(c.Why[o], "\n", " "))
			}
		}
		if len(s.Watched) > 0 {
			fmt.Fprintln(t, "process\tCPU\tshare\tpeak\tmemory MB\tgoroutines\tfiles\tstreams\tdatabase connections\twaits for one\taudit buffer")
		}
		for _, name := range slices.Sorted(maps.Keys(s.Watched)) {
			x := s.Watched[name]
			span := func(v trend, unit float64) string {
				return fmt.Sprintf("%.0f > %.0f (max %.0f)", v.Begin/unit, v.End/unit, v.Max/unit)
			}
			fmt.Fprintf(t, "%s\t%.2f of %.0f\t%.0f %%\t%.0f %%\t%s\t%s\t%s\t%.0f\t%.0f (max %.0f)\t%.0f, %.1f s\tmax %.0f\n", name, x.CPU, x.Processors, 100*x.Share, 100*x.PeakShare,
				span(x.Memory, 1e6), span(x.Goroutines, 1), span(x.Files, 1), x.Streams.End, x.Connections.End, x.Connections.Max, x.Waits, x.WaitSeconds, x.Buffered.Max)
		}
	}
	if len(r.Targets) > 0 {
		fmt.Fprintln(t, "\ntarget\twant\tgot\t")
	}
	for _, v := range r.Targets {
		mark := "ok"
		if !v.Passed {
			mark = "MISSED"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", v.What, v.Want, v.Got, mark)
	}
	return t.Flush()
}
