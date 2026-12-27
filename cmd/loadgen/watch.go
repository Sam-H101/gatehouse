package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// watcher reads the metrics of one process of Gatehouse, from its admin listener.
type watcher struct {
	name, url string
	hc        *http.Client

	mu     sync.Mutex
	series []figures
}

// sample is all metrics of a process at one moment.
type sample struct {
	at     time.Time
	values []value
}

type value struct {
	name   string
	labels map[string]string
	v      float64
}

// figures are the metrics that show whether a process has room left and whether something in it grows.
type figures struct {
	At          time.Time `json:"at"`
	CPU         float64   `json:"cpu"`        // seconds of processor time since the start
	Processors  float64   `json:"processors"` // that the process may use
	Memory      float64   `json:"memory_bytes"`
	Heap        float64   `json:"heap_bytes"`
	Goroutines  float64   `json:"goroutines"`
	Files       float64   `json:"open_files"`
	Streams     float64   `json:"streams"`
	Connections float64   `json:"database_connections_used"`
	Waits       float64   `json:"database_waits"`
	WaitSeconds float64   `json:"database_wait_seconds"`
	Buffered    float64   `json:"audit_buffered"`
}

func newWatcher(arg string) (*watcher, error) {
	name, url, found := strings.Cut(arg, "=")
	if !found || name == "" || !strings.HasPrefix(url, "http") {
		return nil, fmt.Errorf("%q is not name=http://host:port", arg)
	}
	if !strings.HasSuffix(url, "/metrics") {
		url = strings.TrimSuffix(url, "/") + "/metrics"
	}
	return &watcher{name: name, url: url, hc: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}}, nil
}

func (w *watcher) read(ctx context.Context) (*sample, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.url, nil)
	if err != nil {
		return nil, err
	}
	res, err := w.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the answer is %s", res.Status)
	}
	s := &sample{at: time.Now()}
	s.values, err = parseMetrics(res.Body)
	return s, err
}

// look reads the metrics once and keeps the figures.
func (w *watcher) look(ctx context.Context) error {
	s, err := w.read(ctx)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.series = append(w.series, s.figures())
	return nil
}

func (w *watcher) since(from, to time.Time) []figures {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []figures
	for _, f := range w.series {
		if !f.At.Before(from) && !f.At.After(to) {
			out = append(out, f)
		}
	}
	return out
}

func (s *sample) figures() figures {
	return figures{
		At: s.at, CPU: s.sum("process_cpu_seconds_total", nil), Processors: s.sum("go_sched_gomaxprocs_threads", nil),
		Memory: s.sum("process_resident_memory_bytes", nil), Heap: s.sum("go_memstats_heap_inuse_bytes", nil), Goroutines: s.sum("go_goroutines", nil),
		Files: s.sum("process_open_fds", nil), Streams: s.sum("gatehouse_mcp_streams", nil),
		Connections: s.sum("gatehouse_database_connections", map[string]string{"state": "used"}), Waits: s.sum("gatehouse_database_waits_total", nil),
		WaitSeconds: s.sum("gatehouse_database_wait_seconds_total", nil), Buffered: s.sum("gatehouse_audit_buffer_events", nil),
	}
}

func (v *value) is(name string, labels map[string]string) bool {
	if v.name != name {
		return false
	}
	for k, want := range labels {
		if v.labels[k] != want {
			return false
		}
	}
	return true
}

func (s *sample) sum(name string, labels map[string]string) (total float64) {
	for i := range s.values {
		if s.values[i].is(name, labels) {
			total += s.values[i].v
		}
	}
	return total
}

// bucket is one step of a histogram: how many values were at most as large as its limit.
type bucket struct{ le, n float64 }

// between returns the buckets of what was counted from before to s.
func (s *sample) between(before *sample, name string, labels map[string]string) []bucket {
	counts := map[float64]float64{}
	for sign, x := range map[float64]*sample{1: s, -1: before} {
		if x == nil {
			continue
		}
		for i := range x.values {
			if v := &x.values[i]; v.is(name+"_bucket", labels) {
				if le, err := strconv.ParseFloat(v.labels["le"], 64); err == nil {
					counts[le] += sign * v.v
				}
			}
		}
	}
	var out []bucket
	for le, n := range counts {
		out = append(out, bucket{le, n})
	}
	slices.SortFunc(out, func(a, b bucket) int { return int(math.Copysign(1, a.le-b.le)) })
	return out
}

// quantile returns the limit of the bucket in which the quantile lies: the true value is not larger. Infinite above the last limit, and not a number
// without any value.
func quantile(q float64, buckets []bucket) float64 {
	if len(buckets) == 0 || buckets[len(buckets)-1].n <= 0 {
		return math.NaN()
	}
	rank := q * buckets[len(buckets)-1].n
	for _, b := range buckets {
		if b.n >= rank {
			return b.le
		}
	}
	return math.Inf(1)
}

// watch looks at everything again and again until ctx ends. A process that does not answer leaves a gap: it may just be stopped on purpose.
func (r *runner) watch(ctx context.Context) {
	for until(ctx, time.Now().Add(r.plan.Every)) {
		var all sync.WaitGroup
		for _, w := range r.watchers {
			all.Go(func() { _ = w.look(ctx) })
		}
		all.Wait()
	}
}

func (r *runner) samples(ctx context.Context) map[string]*sample {
	out := map[string]*sample{}
	for _, w := range r.watchers {
		if s, err := w.read(ctx); err == nil {
			out[w.name] = s
			w.mu.Lock()
			w.series = append(w.series, s.figures())
			w.mu.Unlock()
		}
	}
	return out
}

// parseMetrics reads the text format of Prometheus: name{label="value",...} number.
func parseMetrics(r io.Reader) ([]value, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	var out []value
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		v, err := parseMetric(line)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, sc.Err()
}

var errMetric = errors.New("a line of the metrics cannot be read")

func parseMetric(line string) (value, error) {
	i := strings.IndexAny(line, "{ ")
	if i <= 0 {
		return value{}, errMetric
	}
	v := value{name: line[:i]}
	rest := line[i:]
	if rest[0] == '{' {
		v.labels = map[string]string{}
		rest = rest[1:]
		for !strings.HasPrefix(rest, "}") {
			name, after, found := strings.Cut(rest, "=")
			if !found {
				return value{}, errMetric
			}
			quoted, err := strconv.QuotedPrefix(after)
			if err != nil {
				return value{}, errMetric
			}
			text, err := strconv.Unquote(quoted)
			if err != nil {
				return value{}, errMetric
			}
			v.labels[strings.TrimSpace(name)] = text
			rest = strings.TrimLeft(after[len(quoted):], ", ")
		}
		rest = rest[1:]
	}
	fields := strings.Fields(rest) // a time can follow the number
	if len(fields) == 0 {
		return value{}, errMetric
	}
	n, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return value{}, errMetric
	}
	v.v = n
	return v, nil
}
