package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// server plays the MCP endpoint.
type server struct {
	*httptest.Server
	t       *testing.T
	calls   atomic.Int64
	streams atomic.Int64
	answer  func(w http.ResponseWriter, r *http.Request, tool string, body []byte)
	stream  func(ctx context.Context, w http.ResponseWriter, turn int64)

	mu     sync.Mutex
	seen   []string // arguments of the calls
	tokens map[string]int
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/oauth/token" {
		_, _ = fmt.Fprintf(w, `{"access_token":"access-%d","expires_in":600}`, s.calls.Add(1))
		return
	}
	var m struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		s.t.Errorf("not JSON: %s", body)
	}
	if r.Header.Get("Mcp-Method") != m.Method || r.Header.Get("Mcp-Name") != m.Params.Name || r.Header.Get("Mcp-Protocol-Version") != revision {
		s.t.Errorf("headers do not fit the message: %v %s", r.Header, body)
	}
	s.mu.Lock()
	s.seen = append(s.seen, string(body))
	s.tokens[r.Header.Get("Authorization")]++
	s.mu.Unlock()
	if m.Method == "subscriptions/listen" {
		w.Header().Set("Content-Type", "text/event-stream")
		s.stream(r.Context(), w, s.streams.Add(1))
		return
	}
	s.calls.Add(1)
	s.answer(w, r, m.Params.Name, body)
}

func result(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, "event: message\ndata: "+message+"\n\n")
}

const fine = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"fine"}]}}`

func newServer(t *testing.T) *server {
	s := &server{t: t, tokens: map[string]int{}}
	s.answer = func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) { result(w, fine) }
	s.stream = func(ctx context.Context, w http.ResponseWriter, _ int64) {
		acknowledge(w)
		<-ctx.Done()
	}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

func acknowledge(w http.ResponseWriter) {
	_, _ = io.WriteString(w, "data: {\"method\":\"notifications/subscriptions/acknowledged\",\"params\":{}}\n\n")
	_ = http.NewResponseController(w).Flush()
}

// write puts the plan and the apps into files and returns the flags that name them.
func (s *server) write(plan string, apps ...string) []string {
	s.t.Helper()
	dir := s.t.TempDir()
	if len(apps) == 0 {
		apps = []string{`{"name":"one","token":"t1"}`, `{"name":"two","token":"t2"}`}
	}
	for name, text := range map[string]string{"plan.yaml": "url: " + s.URL + "/mcp\n" + plan, "apps.jsonl": strings.Join(apps, "\n") + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			s.t.Fatal(err)
		}
	}
	return []string{"-plan", filepath.Join(dir, "plan.yaml"), "-apps", filepath.Join(dir, "apps.jsonl"), "-json", filepath.Join(dir, "result.json")}
}

// play runs the whole program and returns its result.
func (s *server) play(plan string, apps ...string) (*report, bool, string) {
	s.t.Helper()
	args := s.write(plan, apps...)
	var out, log bytes.Buffer
	passed, err := run(s.t.Context(), args, &out, &log)
	if err != nil {
		s.t.Fatal(err, log.String())
	}
	b, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		s.t.Fatal(err)
	}
	r := &report{}
	if err := json.Unmarshal(b, r); err != nil {
		s.t.Fatal(err)
	}
	if r.Passed != passed {
		s.t.Errorf("the file says %v and the program %v", r.Passed, passed)
	}
	return r, passed, out.String()
}

func (r *report) call(t *testing.T, name string) callReport {
	t.Helper()
	for _, c := range r.Stages[len(r.Stages)-1].Calls {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no call %q in %+v", name, r.Stages)
	return callReport{}
}

// A server that hangs must show itself as waiting, and not as fewer calls.
func TestSlowServerDoesNotSlowTheGenerator(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	const calls = 40
	all := make(chan struct{})
	s.answer = func(w http.ResponseWriter, r *http.Request, _ string, _ []byte) {
		if s.calls.Load() == calls {
			close(all) // every call is here, although none has an answer yet
		}
		select {
		case <-all:
		case <-r.Context().Done():
		}
		result(w, fine)
	}
	r, _, _ := s.play(`
stages: [{rate: 200, for: 200ms}]
calls: [{tool: whoami, weight: 1}]
`)
	c := r.call(t, "whoami")
	if c.Outcomes[ok] != calls || r.Stages[0].Sent != calls || r.Stages[0].Wrong != 0 {
		t.Fatalf("%+v", r.Stages[0])
	}
	if c.Max < 150 { // the first one was due 195 ms before the last one
		t.Errorf("the first call waited for all others, and its time is %.1f ms", c.Max)
	}
}

func TestTooManyAtOnceAreNotSent(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.answer = func(_ http.ResponseWriter, r *http.Request, _ string, _ []byte) { <-r.Context().Done() }
	r, passed, out := s.play(`
stages: [{rate: 100, for: 100ms}]
at_once: 3
timeout: 300ms
calls: [{tool: whoami, weight: 1}]
targets: [{errors: 0.5}]
`)
	c := r.call(t, "whoami")
	if c.Outcomes[timeout] != 3 || c.Outcomes[notSent] != 7 || c.N != 3 || passed || !strings.Contains(out, "MISSED") {
		t.Errorf("%+v %s", c, out)
	}
}

func TestOutcomes(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		status      int
		contentType string
		body        string
		want        outcome
	}{
		"a result":              {200, "text/event-stream", "data: " + fine + "\n\n", ok},
		"a result as JSON":      {200, "application/json", fine, ok},
		"after its progress":    {200, "text/event-stream", "data: {\"method\":\"notifications/progress\"}\n\n: still here\n\ndata: " + fine + "\n\n", ok},
		"the tool failed":       {200, "application/json", `{"id":1,"result":{"isError":true,"content":[{"text":"no such file"}]}}`, failed},
		"a link":                {200, "application/json", `{"id":1,"result":{"isError":true,"content":[{"text":"Ask them to open https://gatehouse.example.com/confirm/1"}]}}`, decision},
		"a question":            {200, "application/json", `{"id":1,"result":{"content":[],"inputRequests":{"confirm":{"mode":"url"}}}}`, decision},
		"unknown tool":          {200, "application/json", `{"id":1,"error":{"code":-32602,"message":"unknown tool"}}`, refused},
		"scope of a fixed one":  {200, "application/json", `{"id":1,"error":{"code":-32600,"message":"insufficient scope: files:read"}}`, refused},
		"scope":                 {403, "application/json", `{"id":1,"error":{"code":-32600,"message":"insufficient scope: files:read"}}`, refused},
		"bad arguments":         {200, "application/json", `{"id":1,"error":{"code":-32602,"message":"params.name does not have the form"}}`, badRequest},
		"internal":              {200, "application/json", `{"id":1,"error":{"code":-32603,"message":"internal error"}}`, serverError},
		"limited":               {429, "application/json", `{"error":{"code":429,"message":"too many"}}`, limited},
		"unavailable":           {503, "text/plain", "", unavailable},
		"a proxy":               {502, "text/html", "<html>", serverError},
		"no token":              {401, "application/json", `{}`, unauthorized},
		"no message":            {200, "text/event-stream", ": nothing\n\n", malformed},
		"not JSON":              {200, "application/json", `{"id":`, malformed},
		"neither one nor other": {200, "application/json", `{"id":1}`, malformed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t)
			s.answer = func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) {
				w.Header().Set("Content-Type", x.contentType)
				w.WriteHeader(x.status)
				_, _ = io.WriteString(w, x.body)
			}
			a, err := newApp(1, credential{Token: "t"}, s.URL+"/mcp", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := a.ask(t.Context(), "tools/call", "whoami", "", []byte(`"name":"whoami"`)); got.outcome != x.want {
				t.Errorf("%+v, want %s", got, x.want)
			}
		})
	}
	s := newServer(t)
	s.answer = func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) { panic(http.ErrAbortHandler) }
	a, _ := newApp(1, credential{Token: "t"}, s.URL+"/mcp", "", nil)
	if got := a.ask(t.Context(), "tools/list", "", "", nil); got.outcome != broken {
		t.Errorf("%+v for a connection that ends", got)
	}
}

func TestExpectedRefusalsAreRight(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.answer = func(w http.ResponseWriter, _ *http.Request, tool string, _ []byte) {
		if tool == "secret" {
			result(w, `{"id":1,"error":{"code":-32602,"message":"unknown tool"}}`)
			return
		}
		result(w, fine)
	}
	plan := `
stages: [{rate: 100, for: 200ms}]
calls: [{tool: whoami, weight: 1}, {tool: secret, weight: 1, expect: %s}]
targets: [{errors: 0}]
`
	if r, passed, _ := s.play(fmt.Sprintf(plan, "refused")); !passed || r.Stages[0].Wrong != 0 {
		t.Errorf("%+v", r.Stages[0])
	}
	r, passed, _ := s.play(fmt.Sprintf(plan, "ok"))
	if passed || r.Stages[0].Wrong == 0 || r.Stages[0].Wrong != r.call(t, "secret").Outcomes[refused] {
		t.Errorf("%+v", r.Stages[0])
	}
}

func TestCallsOfSomeApps(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	plan := "stages: [{rate: 200, for: 100ms}]\ncalls: [{tool: whoami, weight: 1, apps: %q}]\n"
	s.play(fmt.Sprintf(plan, "person-*"), `{"name":"person-1","token":"t1"}`, `{"name":"robot-1","token":"t2"}`, `{"name":"person-2","token":"t3"}`)
	if s.tokens["Bearer t2"] != 0 || s.tokens["Bearer t1"] == 0 || s.tokens["Bearer t3"] == 0 || len(s.tokens) != 2 {
		t.Errorf("%v", s.tokens)
	}
	if _, err := run(t.Context(), s.write(fmt.Sprintf(plan, "nobody-*")), io.Discard, io.Discard); err == nil {
		t.Error("a call that no app can send is accepted")
	}
}

func TestArgumentsAndPages(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.answer = func(w http.ResponseWriter, r *http.Request, _ string, body []byte) {
		if r.Header.Get("Mcp-Method") == "tools/list" && !bytes.Contains(body, []byte(`"cursor":"b\"c"`)) {
			result(w, `{"id":1,"result":{"tools":[],"nextCursor":"b\"c"}}`)
			return
		}
		result(w, fine)
	}
	s.play(`
stages: [{rate: 200, for: 200ms}]
calls:
  - {tool: files_write, weight: 1, key: true, args: {path: "app-${app}/${call}.md", content: "a \"quote\" ${1-3}"}}
  - {method: tools/list, weight: 1, pages: true}
`)
	paths, pages := map[string]bool{}, 0
	for _, body := range s.seen {
		var m struct {
			Params struct {
				Cursor    string            `json:"cursor"`
				Arguments map[string]string `json:"arguments"`
				Meta      struct {
					Key string `json:"gatehouse/idempotencyKey"`
				} `json:"_meta"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err, body)
		}
		if m.Params.Cursor != "" {
			pages++
		}
		if p := m.Params.Arguments["path"]; p != "" {
			if paths[p] || !slices.Contains([]string{`a "quote" 1`, `a "quote" 2`, `a "quote" 3`}, m.Params.Arguments["content"]) {
				t.Errorf("%s", body)
			}
			paths[p] = true
			if _, call, _ := strings.Cut(p, "/"); m.Params.Meta.Key+".md" != call {
				t.Errorf("the key of the call is %q: %s", m.Params.Meta.Key, body)
			}
		}
	}
	if len(paths) == 0 || pages == 0 || len(paths)+2*pages != len(s.seen) {
		t.Errorf("%d writes and %d second pages in %d messages", len(paths), pages, len(s.seen))
	}
}

func TestStreams(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	s.stream = func(ctx context.Context, w http.ResponseWriter, turn int64) {
		switch turn {
		case 1: // a notice, and then the server stops
			acknowledge(w)
			_, _ = io.WriteString(w, "data: {\"method\":\"notifications/tools/list_changed\"}\n\ndata: {\"id\":1,\"result\":{}}\n\n")
		case 2: // the connection breaks
			acknowledge(w)
			panic(http.ErrAbortHandler)
		case 3:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"too many open listen streams"}}`)
		default:
			acknowledge(w)
			<-ctx.Done()
		}
	}
	r, _, _ := s.play(`
streams: 1
reload: true
stages: [{rate: 50, for: 5s}]
calls: [{tool: whoami, weight: 1}]
`, `{"token":"t1"}`)
	got := r.Streams
	if got.Ended != 1 || got.Broken != 1 || got.Failed != 1 || got.Opened != 3 || got.Notices != 1 || got.Reloads != 1 || got.Why["HTTP 429 429 too many open listen streams"] != 1 {
		t.Errorf("%+v", got)
	}
	if !slices.ContainsFunc(s.seen, func(m string) bool { return strings.Contains(m, `"tools/list"`) }) {
		t.Error("the app did not read its list again")
	}
}

func TestAppsThatSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t)
	refusals := atomic.Int64{}
	s.answer = func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) {
		if refusals.Add(1) == 3 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		result(w, fine)
	}
	a, err := newApp(1, credential{ClientID: "robot", ClientSecret: "s"}, s.URL+"/mcp", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []outcome
	for range 5 {
		got = append(got, a.ask(t.Context(), "tools/list", "", "", nil).outcome)
	}
	if !slices.Equal(got, []outcome{ok, ok, unauthorized, ok, ok}) || len(s.tokens) != 2 {
		t.Errorf("%v with %v", got, s.tokens)
	}
	a.renewAt = time.Now().Add(-time.Second) // four fifths of its life are over
	if a.ask(t.Context(), "tools/list", "", "", nil); len(s.tokens) != 3 {
		t.Errorf("an old token was used: %v", s.tokens)
	}
}

func TestTargets(t *testing.T) {
	t.Parallel()
	metrics, cpu := httptest.NewServer(http.HandlerFunc(nil)), atomic.Int64{}
	metrics.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := cpu.Add(1)
		_, _ = fmt.Fprintf(w, `# HELP x y
process_cpu_seconds_total %g
go_sched_gomaxprocs_threads 2
go_goroutines %d
added_seconds_bucket{changes="no",le="0.001"} %d
added_seconds_bucket{changes="no",le="0.02"} %d
added_seconds_bucket{changes="no",le="+Inf"} %d
`, float64(n)*1e6, n, 90*n, 99*n, 100*n)
	})
	t.Cleanup(metrics.Close)
	s := newServer(t)
	args := append(s.write(`
every: 50ms
stages: [{name: warm, rate: 100, for: 50ms, warmup: true}, {name: load, rate: 100, for: 200ms}]
calls: [{tool: whoami, weight: 1}]
targets:
  - {p50: 10s, p99: 10s, errors: 0}
  - {call: whoami, max: 1us}
  - {watch: "gateway-*", cpu: 0.6}
  - {watch: "gateway-*", histogram: added_seconds, labels: {changes: "no"}, p50: 1ms, p95: 20ms}
  - {watch: "gateway-*", histogram: added_seconds, p99: 10ms}
  - {watch: "gateway-*", histogram: missing_seconds, p99: 10s}
  - {watch: "executor-*", cpu: 0.6}
`), "-watch", "gateway-1="+metrics.URL)
	var out bytes.Buffer
	passed, err := run(t.Context(), args, &out, io.Discard)
	if err != nil || passed {
		t.Fatal(passed, err)
	}
	b, _ := os.ReadFile(args[5])
	r := &report{}
	if err := json.Unmarshal(b, r); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range r.Targets {
		got = append(got, fmt.Sprint(v.What, " ", v.Passed))
	}
	want := []string{
		"stage load, all calls, p50 true", "stage load, all calls, p99 true", "stage load, all calls, wrong outcomes true", "stage load, whoami, max false",
		"stage load, gateway-1, processor false", "stage load, gateway-1, added_seconds p50 true", "stage load, gateway-1, added_seconds p95 true",
		"stage load, gateway-1, added_seconds p99 false", "stage load, gateway-1, missing_seconds p99 false", "stage executor-* false",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(out.String(), "MISSED") || len(r.Series["gateway-1"]) < 3 {
		t.Errorf("%s %v", out.String(), r.Series)
	}
}

func TestUnusablePlansAndApps(t *testing.T) {
	t.Parallel()
	good := "url: https://gatehouse.example.com/mcp\nstages: [{rate: 1, for: 1s}]\ncalls: [{tool: whoami, weight: 1}]\n"
	if _, err := parsePlan([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"unknown setting": {"url:", "adress: x\nurl:"}, "no address": {"https://gatehouse.example.com/mcp", "gatehouse"},
		"no rate": {"rate: 1", "rate: 0"}, "not a number": {"rate: 1", "rate: .nan"}, "negative burst": {"rate: 1", "rate: 1, burst: -1"}, "no weight": {"weight: 1", "weight: 0"}, "no tool": {"tool: whoami, ", ""},
		"unknown placeholder":   {"weight: 1", `weight: 1, args: {a: "${user}"}`},
		"open placeholder":      {"weight: 1", `weight: 1, args: {a: "${app"}`},
		"range":                 {"weight: 1", `weight: 1, args: {a: "${9-1}"}`},
		"cannot be expected":    {"weight: 1", "weight: 1, expect: timeout"},
		"target of nothing":     {"stages:", "targets: [{p50: 1s, call: other}]\nstages:"},
		"target without demand": {"stages:", "targets: [{call: whoami}]\nstages:"},
		"target without watch":  {"stages:", "targets: [{cpu: 0.5}]\nstages:"},
		"pattern":               {"weight: 1", `weight: 1, apps: "[" `},
		"streams":               {"stages:", "streams: 2\nstages:"},
	} {
		if _, err := parsePlan([]byte(strings.Replace(good, change[0], change[1], 1))); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	dir := t.TempDir()
	for name, text := range map[string]string{
		"empty": "\n", "neither": `{"name":"x"}`, "both": `{"token":"ght_secret","client_id":"x","client_secret":"y"}`, "unknown": `{"tokn":"ght_secret"}`,
	} {
		file := filepath.Join(dir, "apps")
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readApps(file); err == nil || strings.Contains(err.Error(), "ght_secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, args := range [][]string{{}, {"-plan", "x"}, {"-plan", "missing", "-apps", "missing"}, {"-stage", "x"}} {
		if _, err := run(t.Context(), args, io.Discard, io.Discard); err == nil {
			t.Errorf("%v is accepted", args)
		}
	}
}

func TestDue(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		rate  float64
		burst int
		i     int64
		want  time.Duration
	}{{300, 1, 0, 0}, {300, 1, 1, 3333333}, {0.5, 1, 3, 6 * time.Second}, {25, 50, 49, 0}, {25, 50, 50, 2 * time.Second}, {25, 50, 149, 4 * time.Second}} {
		if got := (&stage{Rate: x.rate, Burst: x.burst}).due(x.i); got != x.want {
			t.Errorf("call %d at a rate of %g in groups of %d is due after %s, not %s", x.i, x.rate, x.burst, got, x.want)
		}
	}
}

func TestStageFlag(t *testing.T) {
	t.Parallel()
	p, err := parsePlan([]byte(`{url: "https://gatehouse.example.com/mcp", calls: [{tool: whoami, weight: 1}],
		stages: [{name: warm, rate: 1, for: 1s, warmup: true}, {name: load, rate: 1, for: 1s}], targets: [{stage: load, p50: 1s}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.replaceStages([]string{"300:10m", "0.5:1s"}); err != nil {
		t.Fatal(err)
	}
	if len(p.Stages) != 3 || !p.Stages[0].Warmup || p.Stages[1].Rate != 300 || p.Stages[1].For != 10*time.Minute || p.Targets[0].Stage != "" {
		t.Errorf("%+v", p)
	}
	for _, bad := range []string{"300", "x:1s", "300:1", "0:1s"} {
		if p.replaceStages([]string{bad}) == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

func TestHistogram(t *testing.T) {
	t.Parallel()
	for i := range len((&histogram{}).buckets) {
		if up := upper(i); bucketOf(up) != i || i > 0 && bucketOf(upper(i-1)+1) != i {
			t.Fatalf("bucket %d ends at %d, which is in %d", i, up, bucketOf(up))
		}
	}
	if bucketOf(1<<63) != len((&histogram{}).buckets)-1 {
		t.Error("a very long time has no bucket")
	}
	h := &histogram{}
	random := rand.New(rand.NewPCG(1, 2))
	var all []time.Duration
	for range 20_000 {
		d := time.Duration(random.ExpFloat64()*3000) * time.Microsecond
		all = append(all, d)
		h.add(d)
	}
	slices.Sort(all)
	for _, q := range []float64{.001, .5, .9, .99, .999, 1} {
		exact := all[max(int(q*float64(len(all))+.999999)-1, 0)]
		if got := h.quantile(q); got < exact || float64(got) > 1.008*float64(exact)+1000 {
			t.Errorf("quantile %g is %s, not %s", q, got, exact)
		}
	}
	if h.max() != all[len(all)-1] || (&histogram{}).quantile(.5) != 0 {
		t.Error("the largest, or an empty histogram")
	}
}

func TestMetrics(t *testing.T) {
	t.Parallel()
	list, err := parseMetrics(strings.NewReader("# TYPE a counter\na 3\nb{x=\"a\\\"},b\\n\", y=\"\",} 1.5e3 1700000000\nc{} +Inf\n"))
	if err != nil || len(list) != 3 || list[1].labels["x"] != "a\"},b\n" || list[1].v != 1500 {
		t.Fatalf("%+v %v", list, err)
	}
	for _, bad := range []string{"a", "a{x} 1", `a{x="} 1`, "a x", "{} 1", `a{x="y"}`} {
		if _, err := parseMetrics(strings.NewReader(bad)); !errors.Is(err, errMetric) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func FuzzParseMetrics(f *testing.F) {
	f.Add("a{x=\"y\"} 1\nb 2")
	f.Add("a{x=\"\\\"")
	f.Fuzz(func(t *testing.T, s string) {
		list, err := parseMetrics(strings.NewReader(s))
		if err == nil && len(list) > strings.Count(s, "\n")+strings.Count(s, "\r")+1 {
			t.Errorf("%d values", len(list))
		}
	})
}

// Whatever the server answers, the generator gets to an outcome.
func FuzzLastMessage(f *testing.F) {
	f.Add(200, true, "data: "+fine+"\n\n")
	f.Add(200, false, fine)
	f.Add(500, true, ": x\ndata:{}\n")
	f.Fuzz(func(t *testing.T, status int, stream bool, body string) {
		kind := "application/json"
		if stream {
			kind = "text/event-stream"
		}
		m, err := lastMessage(kind, strings.NewReader(body))
		if err == nil && m == nil {
			t.Error("neither a message nor an error")
		}
		if err != nil {
			m = nil
		}
		if judge(status, m) == "" || len([]rune(explain(status, m))) > 300 {
			t.Error("no outcome")
		}
	})
}
