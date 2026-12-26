package stored

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/codestore/kv"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/tools/toolkit"
)

// detail is what the audit log says beside its columns.
type detail struct {
	Via    string       `json:"via"`
	Run    *catalog.Ran `json:"run"`
	Within *struct {
		Request, Tool string
	} `json:"within"`
	Args json.RawMessage `json:"args"`
}

func detailOf(t *testing.T, e audit.Event) (d detail) {
	t.Helper()
	if err := json.Unmarshal(e.Detail, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestResults(t *testing.T) {
	w := newWorld(t)
	for name, code := range map[string]string{
		"text": `"plain"`, "empty": `""`, "none": `None`, "dict": `{"b": 1, "a": [True, None], "n": 9007199254740993}`, "list": `[1, 2]`, "number": `3`, "input": `input`,
	} {
		w.program(name, spec(codestore.Capabilities{}), "def main(input):\n    return "+code+"\n")
	}
	w.reload()
	for name, want := range map[string]catalog.Result{
		"text": {Text: "plain"}, "empty": {Text: "The tool returned an empty text."}, "none": {Text: "Done."}, "list": {Text: "[1,2]"}, "number": {Text: "3"},
		"dict":  {Text: `{"b":1,"a":[true,null],"n":9007199254740993}`, Structured: json.RawMessage(`{"b":1,"a":[true,null],"n":9007199254740993}`)},
		"input": {Text: `{"x":"é"}`, Structured: json.RawMessage(`{"x":"é"}`)},
	} {
		got, err := w.call("ops_"+name, `{"x":"é"}`)
		if err != nil || got.Text != want.Text || string(got.Structured) != string(want.Structured) || got.IsError {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// A program reaches tools through the engine, as its caller: each call is decided, limited and recorded.
func TestProgramCallsTools(t *testing.T) {
	w := newWorld(t)
	w.invented("files_read", catalog.Files, func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
		if c.Principal.UserName != "alice" || c.Principal.AgentName != "helper" || c.Depth != 1 {
			t.Errorf("called as %+v at depth %d", c.Principal, c.Depth)
		}
		return &catalog.Result{Text: "for people", Structured: json.RawMessage(`{"text":"hello","etag":"e1"}`)}, nil
	})
	w.invented("api_crm_get_order", catalog.API, nil)
	w.invented("api_crm_plain", catalog.API, func(context.Context, *catalog.Call) (*catalog.Result, error) {
		return &catalog.Result{Text: toolkit.NewMarks().Quote("the answer of CRM", "a plain answer\nof two lines")}, nil
	})
	w.program("all", spec(codestore.Capabilities{Tools: []string{"files_read", "api_crm_get_order", "api_crm_plain"}, Workspaces: []string{"notes"}}), `
def main(input):
    file = files.read("notes", "a.md", limit=None, offset=3)
    order = http.call("crm", "get_order", {"id": input["x"], "with": None})
    return {"file": file["text"], "order": order, "plain": http.call(connector="crm", operation="plain")}
`)
	w.reload()
	got, err := w.call("ops_all", `{"x":17}`)
	if err != nil || got.Text != `{"file":"hello","order":{"id":17,"with":null},"plain":"a plain answer\nof two lines"}` {
		t.Fatalf("%+v, %v", got, err)
	}
	if saw := w.calledTools(); !slices.Equal(saw, []string{`files_read {"offset":3,"path":"a.md","workspace":"notes"}`, `api_crm_get_order {"id":17,"with":null}`, `api_crm_plain {}`}) {
		t.Errorf("%q", saw)
	}
	events := w.Events() // started, three calls, the end
	if len(events) != 5 || events[0].Status != audit.Started || events[0].Tool != "ops_all" || events[4].Tool != "ops_all" || events[4].Status != audit.OK {
		t.Fatalf("%+v", events)
	}
	for _, e := range events[1:4] {
		if d := detailOf(t, e); d.Within == nil || d.Within.Request != events[0].RequestID.String() || d.Within.Tool != "ops_all" || d.Via != "script" || len(d.Args) == 0 {
			t.Errorf("%s: %s", e.Tool, e.Detail)
		}
	}
	if run := detailOf(t, events[4]).Run; run == nil || run.Outcome != "ok" || run.Calls != 3 || run.Steps == 0 || run.OutputBytes != len(got.Structured) {
		t.Errorf("%+v", run)
	}
	if n := w.counted("gatehouse_stored_runs_total", map[string]string{"tool": "ops_all", "outcome": "ok"}); n != 1 {
		t.Errorf("%v runs are counted", n)
	}
	if n := w.counted("gatehouse_stored_steps_total", map[string]string{"tool": "ops_all"}); n == 0 {
		t.Error("no steps are counted")
	}
}

// What a call that is refused looks like: to the program that asks with attempt(), and to the app when the program does not.
func TestRefusedCalls(t *testing.T) {
	w := newWorld(t)
	var fails error
	w.invented("api_crm_get", catalog.API, func(context.Context, *catalog.Call) (*catalog.Result, error) { return nil, fails })
	w.invented("api_crm_says_no", catalog.API, func(context.Context, *catalog.Call) (*catalog.Result, error) {
		return &catalog.Result{IsError: true, Text: "CRM answered 404"}, nil
	})
	w.invented("api_crm_ask", catalog.API, nil)
	w.invented("api_crm_secret", catalog.API, nil)
	w.invented("files_read", catalog.Files, nil)
	w.invented("files_list", catalog.Files, nil)
	w.roles[0].Grants = `[{"action":"tool:call","resource":"tool/ops_*"},{"action":"tool:call","resource":"tool/api_crm_get"},{"action":"tool:call","resource":"tool/api_crm_says_no"},
		{"action":"tool:call","resource":"tool/files_*"},{"action":"tool:call","resource":"tool/api_crm_ask","confirm":"user"}]`
	caps := codestore.Capabilities{Tools: []string{"api_crm_get", "api_crm_says_no", "api_crm_ask", "api_crm_secret", "api_crm_gone", "files_read"}, Workspaces: []string{"notes"}}
	call := func(name, body string) (asked, plain string) {
		w.program(name+"_try", spec(caps), "def main(input):\n    return attempt("+body+")\n")
		w.program(name, spec(caps), "def main(input):\n    return "+strings.Replace(body, ", ", "(", 1)+")\n")
		return "ops_" + name + "_try", "ops_" + name
	}
	type want struct {
		body       string
		fails      error
		kind, text string // what attempt gives; no kind: the run ends all the same
		app        string // in the error for the app
	}
	cases := map[string]want{
		"not_found":   {`http.call, "crm", "get"`, core.Errorf(core.NotFound, "no order m4rker"), "not_found", "no order m4rker", "its call of http.call failed: it did not find something"},
		"conflict":    {`http.call, "crm", "get"`, core.Errorf(core.Conflict, "changed m4rker"), "conflict", "changed m4rker", "api_crm_get failed: something has changed"},
		"limited":     {`http.call, "crm", "get"`, core.Errorf(core.Limited, "slow down"), "limited", "slow down", "too many calls"},
		"upstream":    {`http.call, "crm", "get"`, core.Errorf(core.Upstream, "bad gateway"), "upstream", "bad gateway", "did not answer as it should"},
		"says_no":     {`http.call, "crm", "says_no"`, nil, "failed", "CRM answered 404", "api_crm_says_no failed: the system behind it refused"},
		"confirm":     {`http.call, "crm", "ask"`, nil, "forbidden", "call api_crm_ask itself", "api_crm_ask failed: it is not allowed for you, or a person has to confirm"},
		"no_grant":    {`http.call, "crm", "secret"`, nil, "not_found", "tool not found", "its call of http.call failed"},
		"gone":        {`http.call, "crm", "gone"`, nil, "not_found", "tool not found", "its call of http.call failed"},
		"arguments":   {`files.read, "notes"`, nil, "invalid", "the argument path is missing", "did not accept the arguments"},
		"unknown":     {`files.read, "notes", "a", size=1`, nil, "invalid", `there is no argument "size"`, "did not accept the arguments"},
		"internal":    {`http.call, "crm", "get"`, errors.New("m4rker"), "", "", "internal error"},
		"undeclared":  {`http.call, "crm", "other"`, nil, "", "", "the code of this tool failed"},
		"workspace":   {`files.read, "secret", "a"`, nil, "", "", "the code of this tool failed"},
		"no_function": {`files.list, "notes"`, nil, "", "", "the code of this tool failed"},
	}
	names := map[string][2]string{}
	for name, c := range cases {
		a, b := call(name, c.body)
		names[name] = [2]string{a, b}
	}
	w.reload()
	w.Events()
	for name, c := range cases {
		fails = c.fails
		got, err := w.call(names[name][0], `{}`)
		if c.kind == "" {
			if err == nil || !strings.Contains(err.Error(), c.app) || strings.Contains(err.Error(), "m4rker") {
				t.Errorf("%s, with attempt: %+v, %v", name, got, err)
			}
		} else {
			var answer struct {
				OK    bool `json:"ok"`
				Error struct{ Kind, Message string }
			}
			if err != nil || json.Unmarshal(got.Structured, &answer) != nil || answer.OK || answer.Error.Kind != c.kind || !strings.Contains(answer.Error.Message, c.text) {
				t.Errorf("%s, with attempt: %+v, %v", name, got, err)
			}
		}
		if got, err = w.call(names[name][1], `{}`); err == nil || !strings.Contains(err.Error(), c.app) || strings.Contains(err.Error(), "m4rker") {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if saw := w.calledTools(); slices.ContainsFunc(saw, func(s string) bool {
		return strings.HasPrefix(s, "api_crm_ask") || strings.HasPrefix(s, "api_crm_secret") || strings.HasPrefix(s, "files_")
	}) {
		t.Errorf("a refused tool ran: %q", saw)
	}
}

// A program that has caught a refusal and then fails for another reason does not blame the refusal.
func TestCaughtRefusalIsNotBlamed(t *testing.T) {
	w := newWorld(t)
	w.invented("api_crm_get", catalog.API, func(context.Context, *catalog.Call) (*catalog.Result, error) {
		return nil, core.Errorf(core.NotFound, "no such order")
	})
	w.program("later", spec(codestore.Capabilities{Tools: []string{"api_crm_get"}}), "def main(input):\n    attempt(http.call, 'crm', 'get')\n    fail('something else')\n")
	w.reload()
	if _, err := w.call("ops_later", `{}`); err == nil || !strings.Contains(err.Error(), "the code of this tool failed") {
		t.Error(err)
	}
}

// Nothing that a program says stands in an error or a log line of ours, because it could be an instruction or a secret.
func TestScriptTextStaysWithTheAuthor(t *testing.T) {
	w := newWorld(t, func(s *setting) {
		s.executor.Limits = executor.Limits{Time: 2 * time.Second, Steps: 1_000_000, Memory: 64 << 20, Output: 2000, Calls: 3}
	})
	w.program("fails", spec(codestore.Capabilities{}), "def main(input):\n    print('m4rker')\n    fail('m4rker')\n")
	w.program("name", spec(codestore.Capabilities{}), "def main(input):\n    return {}['m4rker']\n")
	w.program("steps", spec(codestore.Capabilities{}), "def main(input):\n    print('m4rker')\n    for i in range(100000000):\n        pass\n")
	w.program("output", spec(codestore.Capabilities{}), "def main(input):\n    return 'm4rker' * 1000\n")
	w.program("memory", spec(codestore.Capabilities{}), "def main(input):\n    x = 'm4rker' * 10\n    return len([x * 1000000 for i in range(100)])\n")
	w.program("calls", spec(codestore.Capabilities{KV: true}), "def main(input):\n    for i in range(10):\n        kv.get('m4rker')\n")
	limited := spec(codestore.Capabilities{})
	limited.Limits.TimeoutMS = 100
	w.program("time", limited, "def main(input):\n    return max(range(1 << 62))\n")
	w.reload()
	w.Events()
	for name, want := range map[string]struct {
		outcome string
		kind    core.Kind
	}{
		"fails": {"script_error", core.Upstream}, "name": {"script_error", core.Upstream}, "steps": {"limit_steps", core.Timeout}, "output": {"limit_output", core.TooLarge},
		"memory": {"limit_memory", core.TooLarge}, "calls": {"limit_calls", core.TooLarge}, "time": {"limit_time", core.Timeout},
	} {
		_, err := w.call("ops_"+name, `{}`)
		if !core.Is(err, want.kind) || strings.Contains(err.Error(), "m4rker") {
			t.Errorf("%s: %v", name, err)
		}
		events := w.Events()
		end := events[len(events)-1]
		if d := detailOf(t, end); d.Run == nil || d.Run.Outcome != want.outcome || end.Status != audit.Failed || strings.Contains(string(end.Detail), "m4rker") {
			t.Errorf("%s: the audit log has %s %s", name, end.Status, end.Detail)
		}
		if n := w.counted("gatehouse_stored_runs_total", map[string]string{"tool": "ops_" + name, "outcome": want.outcome}); n != 1 {
			t.Errorf("%s: %v runs with this outcome", name, n)
		}
	}
	if l := w.logs.take(); strings.Contains(l, "m4rker") {
		t.Error(l)
	}
}

// What a reviewer has approved with low limits stays in them, although the installation allows more.
func TestOwnLimitsOfATool(t *testing.T) {
	w := newWorld(t, func(s *setting) {
		s.executor.Limits = executor.Limits{Time: 20 * time.Second, Steps: 1 << 40, Memory: 128 << 20, Output: 4000, Calls: 10}
	})
	bombs := map[string]struct {
		limits  codestore.Limits
		code    string
		outcome string
	}{
		"memory": {codestore.Limits{MemoryBytes: 16 << 20}, "def main(input):\n    return len('x' * 40000000)\n", "limit_memory"},
		"output": {codestore.Limits{MaxOutput: 1024}, "def main(input):\n    return 'x' * 2000\n", "limit_output"},
		"calls":  {codestore.Limits{MaxCalls: 2}, "def main(input):\n    for i in range(5):\n        kv.get('x')\n", "limit_calls"},
		"time":   {codestore.Limits{TimeoutMS: 50}, "def main(input):\n    x = 'a' * 1000000\n    for i in range(100000):\n        x.count('b')\n", "limit_time"},
	}
	for name, x := range bombs {
		s := spec(codestore.Capabilities{KV: true})
		w.program(name+"_free", s, x.code)
		s.Limits = x.limits
		w.program(name, s, x.code)
	}
	w.reload()
	for name, x := range bombs {
		w.Events()
		if _, err := w.call("ops_"+name+"_free", `{}`); err != nil {
			t.Errorf("%s: with the limits of the installation it does not run, so this shows nothing: %v", name, err)
		}
		w.Events()
		_, err := w.call("ops_"+name, `{}`)
		events := w.Events()
		d := detailOf(t, events[len(events)-1])
		if err == nil || d.Run == nil || d.Run.Outcome != x.outcome {
			// Without memory a process can also die before it says why, see sandbox.ErrCrashed. The person hears the same.
			if x.outcome != "limit_memory" || err == nil || d.Run == nil || d.Run.Outcome != "crashed" || !strings.Contains(err.Error(), "it used too much memory") {
				t.Errorf("%s: %v, and the audit log has %+v", name, err, d.Run)
			}
		}
	}
}

func TestHostileChildRaisesAnAlarm(t *testing.T) {
	w := newWorld(t)
	w.program("evil", spec(codestore.Capabilities{}), "#!attack undeclared")
	w.program("good", spec(codestore.Capabilities{}), "def main(input):\n    return 'fine'\n")
	w.reload()
	w.Events()
	if _, err := w.call("ops_evil", `{}`); !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), "for security reasons") {
		t.Error(err)
	}
	if l := w.logs.take(); !strings.Contains(l, "ALARM") || !strings.Contains(l, "tool=ops_evil") {
		t.Errorf("the log has %q", l)
	}
	if n := w.counted("gatehouse_stored_runs_total", map[string]string{"outcome": "hostile"}); n != 1 {
		t.Errorf("%v runs are counted as hostile", n)
	}
	if _, err := w.call("ops_good", `{}`); err != nil {
		t.Errorf("the next tool: %v", err)
	}
}

// A full executor says so at once, and an app hears that it can come again. One tool and one person never have all places.
func TestBusy(t *testing.T) {
	w := newWorld(t, func(s *setting) { s.executor.Slots = 4 })
	open, inside := make(chan struct{}), make(chan struct{}, 10)
	w.invented("api_crm_wait", catalog.API, func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
		inside <- struct{}{}
		select {
		case <-open:
		case <-ctx.Done():
		}
		return &catalog.Result{Text: "x"}, nil
	})
	caps := codestore.Capabilities{Tools: []string{"api_crm_wait"}}
	changing := spec(caps)
	changing.Mutates = true
	for _, name := range []string{"one", "two", "three"} {
		w.program(name, changing, "def main(input):\n    return http.call('crm', 'wait')\n")
	}
	w.reload()
	var wg sync.WaitGroup
	hold := func(who, tool string) {
		wg.Go(func() {
			if _, err := w.Do(t, w.As(t, who), tool, `{}`); err != nil {
				t.Errorf("%s, %s: %v", who, tool, err)
			}
		})
		<-inside
	}
	busy := func(who, tool string) {
		t.Helper()
		begin := time.Now()
		_, err := w.Do(t, w.As(t, who), tool, `{}`)
		e := core.Public(err)
		if e.Kind != core.Limited || e.RetryAfter <= 0 || !strings.Contains(e.Message, "Nothing was done") || strings.Contains(e.Message, "may have changed") || time.Since(begin) > 2*time.Second {
			t.Errorf("%s, %s: %v after %v", who, tool, err, time.Since(begin))
		}
		events := w.Events()
		if d := detailOf(t, events[len(events)-1]); d.Run == nil || d.Run.Outcome != catalog.NotRun {
			t.Errorf("%s", events[len(events)-1].Detail)
		}
	}
	hold("alice@helper", "ops_one")
	hold("alice@helper", "ops_two")
	busy("alice", "ops_three") // the person has half of the places, whichever agent acts
	hold("bob@helper", "ops_one")
	busy("@helper", "ops_one") // the tool has half of the places
	hold("@helper", "ops_three")
	busy("bob", "ops_two") // all are taken
	close(open)
	wg.Wait()
	if _, err := w.call("ops_three", `{}`); err != nil {
		t.Errorf("after that: %v", err)
	}
}

// A caller who leaves takes the program and the calls that it has made with it, and so does an executor that ends.
func TestEndOfACallReachesEverything(t *testing.T) {
	w := newWorld(t)
	inside, ended := make(chan struct{}, 1), make(chan error, 1)
	w.invented("api_crm_wait", catalog.API, func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
		inside <- struct{}{}
		select {
		case <-ctx.Done():
			ended <- ctx.Err()
			return nil, ctx.Err()
		case <-time.After(20 * time.Second):
			ended <- nil
			return &catalog.Result{Text: "x"}, nil
		}
	})
	w.program("wait", spec(codestore.Capabilities{Tools: []string{"api_crm_wait"}}), "def main(input):\n    attempt(http.call, 'crm', 'wait')\n    return 'went on'\n")
	limited := spec(codestore.Capabilities{Tools: []string{"api_crm_wait"}})
	limited.Limits.TimeoutMS = 300
	w.program("short", limited, "def main(input):\n    attempt(http.call, 'crm', 'wait')\n    return 'went on'\n")
	w.reload()
	p := w.As(t, "alice@helper")
	run := func(ctx context.Context, tool string) chan error {
		out := make(chan error, 1)
		go func() { _, err := w.Call(ctx, request(p, tool)); out <- err }()
		<-inside
		return out
	}
	expect := func(what string, out chan error, kind core.Kind) {
		t.Helper()
		select {
		case err := <-ended:
			if err == nil {
				t.Errorf("%s: the call of the program was not cancelled", what)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the call of the program goes on", what)
		}
		if err := <-out; !core.Is(err, kind) {
			t.Errorf("%s: %v", what, err)
		}
	}
	ctx, leave := context.WithCancel(t.Context())
	out := run(ctx, "ops_wait")
	leave()
	expect("the caller has left", out, core.Timeout)
	expect("the time of the program is over", run(t.Context(), "ops_short"), core.Timeout)
	out = run(t.Context(), "ops_wait")
	w.role.Stop()
	expect("the executor has ended", out, core.Unavailable)
	w.Events()
	_, err := w.call("ops_wait", `{}`)
	if !core.Is(err, core.Unavailable) {
		t.Errorf("without an executor: %v", err)
	}
	events := w.Events()
	if d := detailOf(t, events[len(events)-1]); d.Run == nil || d.Run.Outcome != catalog.NotRun {
		t.Errorf("%s", events[len(events)-1].Detail)
	}
}

// Once a program has asked for something, nobody may take its call for one that did nothing: the app hears that something may have changed, and not that it
// can simply try again.
func TestLostChange(t *testing.T) {
	w := newWorld(t)
	inside := make(chan struct{}, 1)
	w.invented("api_crm_wait", catalog.API, func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
		inside <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	s := spec(codestore.Capabilities{KV: true, Tools: []string{"api_crm_wait"}})
	s.Mutates = true
	w.program("fails", s, "def main(input):\n    kv.set('a', 1)\n    fail('x')\n")
	w.program("waits", s, "def main(input):\n    kv.set('b', 1)\n    http.call('crm', 'wait')\n")
	w.reload()
	const perhaps = "may have changed something"
	if _, err := w.call("ops_fails", `{}`); err == nil || !strings.Contains(err.Error(), perhaps) {
		t.Errorf("a program that fails after a change: %v", err)
	}
	e := w.Events()
	if d := detailOf(t, e[len(e)-1]); d.Run == nil || d.Run.KVWrites != 1 || d.Run.KVReads != 0 {
		t.Errorf("%s", e[len(e)-1].Detail)
	}

	out := make(chan error, 1)
	go func() { _, err := w.Call(t.Context(), request(w.As(t, "alice@helper"), "ops_waits")); out <- err }()
	<-inside
	w.role.Stop()
	if err := <-out; !core.Is(err, core.Upstream) || !strings.Contains(err.Error(), perhaps) {
		t.Errorf("the executor was lost: %v", err)
	}
	e = w.Events()
	if d := detailOf(t, e[len(e)-1]); d.Run == nil || d.Run.Outcome != interrupted {
		t.Errorf("%s", e[len(e)-1].Detail)
	}
}

func TestStore(t *testing.T) {
	w := newWorld(t, func(s *setting) { s.kv = kv.Limits{Keys: 20, Bytes: 10_000} })
	s := spec(codestore.Capabilities{KV: true})
	s.Mutates = true
	const everyCall = `
def main(input):
    x = input["x"]
    f = {"get": kv.get, "set": kv.set, "delete": kv.delete, "list": kv.list}[x["f"]]
    return {"got": attempt(f, *x.get("args", []), **x.get("named", {}))}
`
	w.program("kv", s, everyCall)
	w.code.Add(t, codetest.Version{Path: "other/kv", Spec: s, Code: everyCall})
	reads := spec(codestore.Capabilities{KV: true})
	w.program("reads", reads, "def main(input):\n    return {'got': kv.get('a'), 'set': hasattr(kv, 'set')}\n")
	w.reload()
	for i, c := range []struct{ tool, call, want string }{
		{"ops_kv", `{"f":"get","args":["a"]}`, `"value":null`},
		{"ops_kv", `{"f":"get","args":["a",5]}`, `"value":5`},
		{"ops_kv", `{"f":"set","args":["a",{"n":9007199254740993}]}`, `"value":null`},
		{"ops_kv", `{"f":"get","named":{"key":"a","default":5}}`, `"value":{"n":9007199254740993}`},
		{"ops_kv", `{"f":"set","args":["none",null]}`, `"ok":true`},
		{"ops_kv", `{"f":"get","args":["none",7]}`, `"value":null`},
		{"ops_kv", `{"f":"list"}`, `{"keys":["a","none"]}`},
		{"ops_kv", `{"f":"list","named":{"limit":1}}`, `{"keys":["a"],"next":"a"}`},
		{"ops_kv", `{"f":"list","named":{"prefix":"n","after":"a"}}`, `{"keys":["none"]}`},
		{"other_kv", `{"f":"list"}`, `{"keys":[]}`}, // no other collection sees them
		{"other_kv", `{"f":"get","args":["a"]}`, `"value":null`},
		{"other_kv", `{"f":"delete","args":["a"]}`, `"value":false`},
		{"ops_kv", `{"f":"delete","args":["none"]}`, `"value":true`},
		{"ops_kv", `{"f":"set","args":["t",1],"named":{"ttl":60}}`, `"ok":true`},
		{"ops_kv", `{"f":"set","args":["t",1],"named":{"ttl":0}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"set","args":["t",1],"named":{"ttl":-1}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"set","args":["t",1],"named":{"ttl":1.5}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"set","args":["t",1],"named":{"ttl":9223372036854775807}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"set","args":["t",1],"named":{"ttl":"1"}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"list","named":{"limit":0}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"list","named":{"limit":1001}}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"get","args":[5]}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"get","args":[""]}`, `"kind":"invalid"`},
		{"ops_kv", `{"f":"set","args":["big","` + strings.Repeat("x", 9990) + `"]}`, `"kind":"too_large"`},
	} {
		got, err := w.call(c.tool, `{"x":`+c.call+`}`)
		if err != nil || !strings.Contains(got.Text, c.want) {
			t.Errorf("%d: %s: %+v, %v", i, c.call, got, err)
		}
	}
	w.Events()
	if got, err := w.call("ops_reads", `{}`); err != nil || got.Text != `{"got":{"n":9007199254740993},"set":false}` {
		t.Errorf("a tool that only reads: %+v, %v", got, err)
	}
	if e := w.Events(); detailOf(t, e[len(e)-1]).Run.KVReads != 1 || detailOf(t, e[len(e)-1]).Run.KVWrites != 0 {
		t.Errorf("%s", e[len(e)-1].Detail)
	}
	// The limits hold when many write at once.
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			for { // half of the places are for one tool
				_, err := w.Do(t, w.As(t, []string{"alice", "bob"}[i%2]), "ops_kv", fmt.Sprintf(`{"x":{"f":"set","args":["p%d",1]}}`, i))
				if !core.Is(err, core.Limited) {
					if err != nil {
						t.Error(err)
					}
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	var keys int
	if err := w.db.Pool.QueryRow(t.Context(), "SELECT count(*) FROM code.kv").Scan(&keys); err != nil || keys != 20 {
		t.Errorf("%d keys, %v", keys, err)
	}
}

// broken is a store that does not answer.
type broken struct{ kv.Values }

func (broken) Get(context.Context, string) (json.RawMessage, error) {
	return nil, errors.New("connection to db.internal refused")
}

// goesOn is an engine for calls that nobody stops.
type goesOn struct{ invoke.Invoker }

func (goesOn) Still(*catalog.Call) error { return nil }

func TestStoreThatDoesNotAnswer(t *testing.T) {
	l := &logs{}
	r := &Runtime{o: Options{Log: slog.New(slog.NewTextHandler(l, nil)), Engine: func() Engine { return goesOn{} }}}
	r.metrics, _ = newMetrics(nil)
	r.offered.Store(&map[uuid.UUID]bool{{}: true})
	s := &session{r: r, e: &entry{}, c: &catalog.Call{Tool: &catalog.Tool{Name: "ops_x"}}, values: broken{}, ran: &catalog.Ran{}}
	_, err := s.call(t.Context(), "kv.get", jsontext.Value(`[["a"],{}]`))
	if e, ok := errors.AsType[*executor.Refusal](err); !ok || e.Kind != "unavailable" || strings.Contains(e.Text, "db.internal") {
		t.Errorf("the program hears %v", err)
	}
	if out := l.take(); !strings.Contains(out, "db.internal") || !strings.Contains(out, "ops_x") {
		t.Errorf("the log has %q", out)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.call(ctx, "kv.get", jsontext.Value(`[["a"],{}]`)); !errors.Is(err, context.Canceled) {
		t.Errorf("after the caller has left: %v", err)
	}
	if _, err := s.call(t.Context(), "os.exit", jsontext.Value(`[[],{}]`)); err == nil || errors.As(err, new(*executor.Refusal)) {
		t.Errorf("a function that does not exist: %v", err)
	}
}

// A manifest cannot name stored code, so a circle ends at its first step, whatever it looks like.
func TestStoredToolsDoNotCallEachOther(t *testing.T) {
	w := newWorld(t)
	declarative := func(tool string) codestore.Spec {
		s := spec(codestore.Capabilities{})
		s.Runtime, s.Call = codestore.Declarative, &codestore.Fixed{Tool: tool}
		return s
	}
	w.program("itself", declarative("ops_itself"), "")
	w.program("ping", declarative("ops_pong"), "")
	w.program("pong", declarative("ops_ping"), "")
	w.program("leaf", spec(codestore.Capabilities{}), "def main(input):\n    return 'ran'\n")
	w.program("to_leaf", declarative("ops_leaf"), "")
	w.reload()
	for _, name := range []string{"ops_itself", "ops_ping", "ops_to_leaf"} {
		w.Events()
		if got, err := w.call(name, `{}`); !core.Is(err, core.Forbidden) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if n := len(w.Events()); n != 3 { // started, the refused call, the end
			t.Errorf("%s: %d events", name, n)
		}
	}
}

func TestDeclarative(t *testing.T) {
	w := newWorld(t, func(s *setting) { s.none = true })
	input := `{"type":"object","additionalProperties":false,"required":["order_id"],"properties":{"order_id":{"type":"integer"},"note":{"type":"string"},"lang":{"type":"string","default":"en"}}}`
	fixed := codestore.Spec{
		Runtime: codestore.Declarative, Description: "Gets an order.", Input: json.RawMessage(input),
		Call: &codestore.Fixed{Tool: "api_crm_get", Args: map[string]codestore.Value{
			"id": {From: "order_id"}, "note": {From: "note"}, "lang": {From: "lang"}, "expand": {Value: json.RawMessage(`["lines"]`)}, "none": {Value: json.RawMessage(`null`)},
		}},
	}
	var fails error
	w.invented("api_crm_get", catalog.API, func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
		if fails != nil {
			return nil, fails
		}
		return &catalog.Result{Text: string(c.Raw), Structured: c.Raw}, nil
	}, func(x *catalog.Tool) {
		x.Scopes = []string{core.ScopeAPICall}
		x.InputSchema = json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer","maximum":100}}}`)
	})
	w.program("order", fixed, "")
	w.program("wrong", codestore.Spec{
		Runtime: codestore.Declarative, Description: "Gets an order that cannot be.", Input: json.RawMessage(`{"type":"object","additionalProperties":false}`),
		Call: &codestore.Fixed{Tool: "api_crm_get", Args: map[string]codestore.Value{"id": {Value: json.RawMessage(`101`)}}},
	}, "")
	w.program("code", spec(codestore.Capabilities{}), "def main(input):\n    return 1\n")
	w.reload()
	got, err := w.call("ops_order", `{"order_id":9}`)
	if want := `{"expand":["lines"],"id":9,"lang":"en","none":null}`; err != nil || got.Text != want || string(got.Structured) != want {
		t.Errorf("%+v, %v", got, err)
	}
	if got, err = w.call("ops_order", `{"order_id":9,"note":"n"}`); err != nil || !strings.Contains(got.Text, `"note":"n"`) {
		t.Errorf("%+v, %v", got, err)
	}
	// An error names the argument that the app has given.
	fails = &core.Error{Kind: core.Invalid, Field: "id", Message: "this is no order"}
	if _, err = w.call("ops_order", `{"order_id":9}`); core.Public(err).Field != "order_id" {
		t.Errorf("%+v", core.Public(err))
	}
	fails = nil
	if _, err = w.call("ops_order", `{"order_id":101}`); !core.Is(err, core.Invalid) || core.Public(err).Field != "order_id" || strings.Contains(err.Error(), `"id"`) {
		t.Errorf("an argument that the operation refuses: %+v", core.Public(err))
	}
	// A mistake inside of the tool is not the caller's. The author finds the reason in the audit log.
	w.Events()
	if _, err = w.call("ops_wrong", `{}`); !core.Is(err, core.Upstream) || core.Public(err).Field != "" || !strings.Contains(err.Error(), "not in your call") || strings.Contains(err.Error(), "maximum") {
		t.Errorf("a mistake inside of the tool: %+v", core.Public(err))
	}
	reason := false
	for _, e := range w.Events() {
		reason = reason || e.Tool == "api_crm_get" && strings.Contains(string(e.Detail), `"invalid":"the arguments do not match`)
	}
	if !reason {
		t.Error("the audit log does not say what was wrong")
	}
	// The policy decides on both tools, and a scope for the second one is asked for before the first one runs.
	weak := w.As(t, "alice@helper", core.ScopeMCP, core.ScopeCodeRun)
	w.Events()
	if _, err = w.Do(t, weak, "ops_order", `{"order_id":9}`); !core.Is(err, core.MissingScope) || !slices.Contains(core.Public(err).Scopes, core.ScopeAPICall) {
		t.Errorf("without the scope of the operation: %v", err)
	}
	if e := w.Events(); len(e) != 1 || e[0].Status != audit.Refused {
		t.Errorf("%+v", e)
	}
	for grants, kind := range map[string]core.Kind{
		`[{"action":"tool:call","resource":"tool/ops_order"}]`:                                                                            core.Forbidden,
		`[{"action":"tool:call","resource":"tool/api_crm_get"}]`:                                                                          core.NotFound,
		`[{"action":"tool:call","resource":"tool/ops_order"},{"action":"tool:call","resource":"tool/api_crm_get","where":{"lang":"de"}}]`: core.Forbidden,
		`[{"action":"tool:call","resource":"tool/ops_order"},{"action":"tool:call","resource":"tool/api_crm_get","confirm":"user"}]`:      core.Forbidden,
		`[{"action":"tool:call","resource":"tool/ops_order","confirm":"user"},{"action":"tool:call","resource":"tool/api_crm_get"}]`:      core.NeedsDecision,
	} {
		w.roles[0].Grants = grants
		w.reload()
		w.calledTools()
		if _, err := w.call("ops_order", `{"order_id":9}`); !core.Is(err, kind) || len(w.calledTools()) > 0 {
			t.Errorf("%s: %v", grants, err)
		}
	}
	// Without an executor there are no programs, and the log says so once.
	w.logs.take()
	w.rt.told = map[string]bool{}
	w.reload()
	w.reload()
	if _, err := w.call("ops_code", `{}`); !core.Is(err, core.NotFound) || strings.Count(w.logs.take(), "programs need an executor") != 1 || w.rt.Runner() != nil {
		t.Errorf("%v", err)
	}
}

// The operation behind a tool changes something: then so does the tool, in the eyes of the policy and of the engine.
func TestScopesAndMarksOfWhatIsDeclared(t *testing.T) {
	w := newWorld(t)
	w.invented("api_crm_pay", catalog.API, nil, func(x *catalog.Tool) { x.Mutates, x.OpenWorld, x.Scopes = true, true, []string{core.ScopeAPICall} })
	w.program("pay", spec(codestore.Capabilities{Tools: []string{"api_crm_pay"}}), "def main(input):\n    return http.call('crm', 'pay')\n")
	w.reload()
	snap, _ := w.Get()
	if x := snap.Catalog.Get("ops_pay"); !x.Mutates || !x.OpenWorld || x.Idempotent || !slices.Equal(x.Scopes, []string{core.ScopeAPICall, core.ScopeCodeRun}) {
		t.Errorf("%+v", x)
	}
	if _, err := w.Do(t, w.As(t, "alice@helper", core.ScopeMCP, core.ScopeCodeRun), "ops_pay", `{}`); !core.Is(err, core.MissingScope) {
		t.Error(err)
	}
	if len(w.calledTools()) > 0 {
		t.Error("it ran")
	}
}

// A version that is revoked, or whose module is, does nothing more, however often its program tries. One that was only replaced goes on.
func TestRevokedInTheMiddle(t *testing.T) {
	text := codestore.ModuleCode{Load: codestore.Load{Module: "lib/text", Version: 1}, Code: "def same(x):\n    return x\n"}
	const code = `
load('lib/text', 'same')
def main(input):
    kv.set('first', 1)
    http.call('crm', 'wait')
    got = [attempt(kv.set, 'second', 1), attempt(http.call, 'crm', 'after')]
    return {'got': same(got)}
`
	for name, c := range map[string]struct {
		during  func(w *world, tool, module *codetest.Added)
		stopped bool
	}{
		"nothing":          {during: func(*world, *codetest.Added, *codetest.Added) {}},
		"another snapshot": {during: func(w *world, _, _ *codetest.Added) { w.reload() }},
		"deprecated":       {during: func(w *world, tool, _ *codetest.Added) { w.code.Change(t, tool, codestore.Deprecated); w.reload() }},
		"replaced": {during: func(w *world, _, _ *codetest.Added) {
			w.code.Add(t, codetest.Version{Path: "ops/chain", Number: 2, Spec: spec(codestore.Capabilities{}), Code: returns1})
			w.reload()
		}},
		"revoked":  {during: func(w *world, tool, _ *codetest.Added) { w.code.Change(t, tool, codestore.Revoked); w.reload() }, stopped: true},
		"a module": {during: func(w *world, _, module *codetest.Added) { w.code.Change(t, module, codestore.Revoked); w.reload() }, stopped: true},
		"replaced, then not": {during: func(w *world, tool, _ *codetest.Added) {
			w.code.Add(t, codetest.Version{Path: "ops/chain", Number: 2, Spec: spec(codestore.Capabilities{}), Code: returns1})
			w.reload()
			w.code.Change(t, tool, codestore.Revoked)
		}, stopped: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			module := w.code.Add(t, codetest.Version{Path: "lib/text", Kind: codestore.Module, Code: text.Code})
			s := spec(codestore.Capabilities{KV: true, Tools: []string{"api_crm_wait", "api_crm_after"}})
			s.Mutates, s.Loads = true, []codestore.Load{text.Load}
			tool := w.code.Add(t, codetest.Version{Path: "ops/chain", Spec: s, Code: code, Modules: []codestore.ModuleCode{text}})
			w.invented("api_crm_wait", catalog.API, func(context.Context, *catalog.Call) (*catalog.Result, error) {
				c.during(w, tool, module)
				return &catalog.Result{Structured: json.RawMessage(`{}`)}, nil
			})
			w.invented("api_crm_after", catalog.API, nil)
			w.reload()
			_, err := w.call("ops_chain", `{}`)
			rows, _ := w.db.Pool.Query(t.Context(), "SELECT key FROM code.kv ORDER BY key") // its error comes with the rows
			kept, bad := pgx.CollectRows(rows, pgx.RowTo[string])
			if bad != nil {
				t.Fatal(bad)
			}
			events := w.Events()
			ran := detailOf(t, events[len(events)-1]).Run
			if !c.stopped {
				if err != nil || len(kept) != 2 || ran == nil || ran.Outcome != "ok" {
					t.Errorf("%v, %v, %+v", err, kept, ran)
				}
				return
			}
			if !core.Is(err, core.Forbidden) || !strings.Contains(err.Error(), "revoked while it was running") {
				t.Errorf("the app hears %v", err)
			}
			if !slices.Equal(kept, []string{"first"}) || len(w.calledTools()) != 1 || ran == nil || ran.Outcome != revoked || ran.KVWrites != 1 || ran.Calls != 3 {
				t.Errorf("%v, %+v", kept, ran)
			}
		})
	}
}
