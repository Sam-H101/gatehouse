package executor

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/gatehouse/internal/core"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
)

func TestAttempt(t *testing.T) {
	r := startRole(t)
	answers := map[string]error{
		"missing": core.Errorf(core.NotFound, "there is no such file").Because(errors.New("secret reason")),
		"refused": &Refusal{Kind: "forbidden", Text: "ask somebody"},
		"mistake": &Refusal{Text: "the tool does not declare this workspace"},
	}
	call := func(_ context.Context, _ string, args jsontext.Value) (jsontext.Value, error) {
		for name, err := range answers {
			if strings.Contains(string(args), name) {
				return nil, err
			}
		}
		if strings.Contains(string(args), "large") {
			return jsontext.Value(`"` + strings.Repeat("x", 9<<20) + `"`), nil
		}
		return args, nil
	}
	for name, c := range map[string]struct{ body, want, author string }{
		"value":               {body: `attempt(files.read, "a", path="b")`, want: `{"ok":true,"value":[["a"],{"path":"b"}]}`},
		"kind":                {body: `attempt(files.read, "missing")`, want: `{"ok":false,"error":{"kind":"not_found","message":"there is no such file"}}`},
		"refusal":             {body: `attempt(files.read, "refused")`, want: `{"ok":false,"error":{"kind":"forbidden","message":"ask somebody"}}`},
		"too large":           {body: `attempt(files.read, "large")["error"]["kind"]`, want: `"too_large"`},
		"in a function":       {body: `[attempt(f, "a")["ok"] for f in [files.read]]`, want: `[true]`},
		"mistake":             {body: `attempt(files.read, "mistake")`, author: "files.read: the tool does not declare this workspace"},
		"without attempt":     {body: `files.read("missing")`, author: "files.read: there is no such file"},
		"arguments":           {body: `attempt(files.read, len)`, author: "files.read:"},
		"function of its own": {body: `attempt(lambda: 1)`, author: "attempt: the first argument has to be a function such as files.read"},
		"built-in function":   {body: `attempt(len, "x")`, author: "attempt: the first argument"},
		"attempt itself":      {body: `attempt(attempt, files.read)`, author: "attempt: the first argument"},
		"nothing":             {body: `attempt()`, author: "attempt: the first argument"},
		"called too early":    {body: `attempt(files.read("a"))`, author: "attempt: the first argument"},
		"by name only":        {body: `attempt(function=files.read)`, author: "attempt: the first argument"},
	} {
		got, err := r.do(t.Context(), Run{Program: draft("def main(input):\n  return " + c.body + "\n"), Functions: []string{"files.read"}, Call: call})
		if c.author == "" {
			if err != nil || string(got.Output) != c.want {
				t.Errorf("%s: %v %+v", name, err, got)
			}
			continue
		}
		if err == nil || got.Outcome != executorv1.Outcome_OUTCOME_SCRIPT_ERROR || !strings.Contains(got.ForAuthor, c.author) || strings.Contains(got.ForAuthor, "secret") {
			t.Errorf("%s: %v %+v", name, err, got)
		}
	}
	// A mistake of ours is nothing that a program could go on after.
	broken := func(context.Context, string, jsontext.Value) (jsontext.Value, error) {
		return nil, core.Errorf(core.Internal, "internal error")
	}
	if got, err := r.do(t.Context(), Run{Program: draft("def main(input):\n  return attempt(files.read)\n"), Functions: []string{"files.read"}, Call: broken}); got != nil || !core.Is(err, core.Internal) {
		t.Errorf("internal: %v %+v", err, got)
	}
	// A limit ends the run, whatever the program wants.
	source := "def main(input):\n  for i in range(1000):\n    attempt(files.read, 'missing')\n  return 'went on'\n"
	if got, err := r.do(t.Context(), Run{Program: draft(source), Functions: []string{"files.read"}, Call: call, Limits: Limits{Calls: 3}}); err == nil || got.Outcome != executorv1.Outcome_OUTCOME_LIMIT_CALLS {
		t.Errorf("limit of calls: %v %+v", err, got)
	}
	got, err := r.Check(t.Context(), draft("def main(input):\n  return attempt(files.read, 'a')\n"))
	if err != nil || !got.GetOk() || len(got.GetFunctionsUsed()) != 1 {
		t.Errorf("check: %v %v", err, got)
	}
}

// When a run is over, the call that it waits for ends as well, and the caller hears of the limit.
func TestCallEndsWithTheRun(t *testing.T) {
	r := startRole(t)
	ended := make(chan time.Duration, 1)
	got, err := r.Do(t.Context(), Run{
		Program: draft("def main(input):\n  return files.read()\n"), Functions: []string{"files.read"}, Limits: Limits{Time: 200 * time.Millisecond},
		Call: func(ctx context.Context, _ string, _ jsontext.Value) (jsontext.Value, error) {
			begin := time.Now()
			select {
			case <-ctx.Done():
			case <-time.After(20 * time.Second):
			}
			ended <- time.Since(begin)
			return nil, ctx.Err()
		},
	})
	if err == nil || got == nil || got.Outcome != executorv1.Outcome_OUTCOME_LIMIT_TIME {
		t.Errorf("%+v, %v", got, err)
	}
	if d := <-ended; d > 10*time.Second {
		t.Errorf("the call went on for %v", d)
	}
}

// A call that the executor waits for is never taken for one that it does not.
func TestQuickCallsAreNotCutShort(t *testing.T) {
	r := startRole(t)
	source := "def main(input):\n  for i in range(100):\n    files.read(i)\n  return 'done'\n"
	for range 20 {
		got, err := r.Do(t.Context(), Run{Program: draft(source), Functions: []string{"files.read"}, Call: func(ctx context.Context, _ string, _ jsontext.Value) (jsontext.Value, error) {
			for range 20 {
				runtime.Gosched()
			}
			return nil, ctx.Err()
		}})
		if err != nil || got.Calls != 100 {
			t.Fatalf("%+v, %v", got, err)
		}
	}
}

// Nobody gets all places: the others find one while a share is used up.
func TestShares(t *testing.T) {
	r := startRole(t) // four places
	open, waits := make(chan struct{}), make(chan struct{}, 10)
	source := "def main(input):\n  return files.read()\n"
	run := func(shares ...string) error {
		_, err := r.Do(t.Context(), Run{Program: draft(source), Functions: []string{"files.read"}, Shares: shares, Call: func(ctx context.Context, _ string, _ jsontext.Value) (jsontext.Value, error) {
			waits <- struct{}{}
			select {
			case <-open:
			case <-ctx.Done():
			}
			return nil, nil
		}})
		return err
	}
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() {
			if err := run("tool a", fmt.Sprintf("caller %d", i)); err != nil {
				t.Error(err)
			}
		})
	}
	<-waits
	<-waits
	for _, shares := range [][]string{{"tool a"}, {"tool b", "tool a"}} {
		if err := run(shares...); !rpcrole.IsBusy(err) || !core.Is(err, core.Limited) {
			t.Errorf("a third run of %q: %v", shares, err)
		}
	}
	wg.Go(func() {
		if err := run("tool b"); err != nil { // the refused run of it has left nothing behind
			t.Error(err)
		}
	})
	<-waits
	close(open)
	wg.Wait()
	for range 20 { // a share is free again before the gateway hears of the end
		if err := errors.Join(run("tool a", "tool a"), run("tool a")); err != nil {
			t.Fatal(err)
		}
		<-waits
		<-waits
	}
	broken := errors.New("broken")
	for range 50 { // also when the gateway gives up the run
		_, err := r.Do(t.Context(), Run{
			Program: draft(source), Functions: []string{"files.read"}, Shares: []string{"tool a"},
			Call: func(context.Context, string, jsontext.Value) (jsontext.Value, error) { return nil, broken },
		})
		r.srv.shares.mu.Lock()
		n := len(r.srv.shares.taken)
		r.srv.shares.mu.Unlock()
		if !errors.Is(err, broken) || n != 0 {
			t.Fatalf("%v, and %d names are left", err, n)
		}
	}
	if n := len(r.srv.shares.taken); n != 0 {
		t.Errorf("%d names stay behind", n)
	}
	for _, shares := range [][]string{{"1", "2", "3", "4", "5"}, {strings.Repeat("x", MaxShare+1)}} {
		if err := run(shares...); !core.Is(err, core.Invalid) {
			t.Errorf("%.20q: %v", shares, err)
		}
	}
}

// With a signature, a check asks whether the version would run here, and compiles nothing.
func TestCheckSignature(t *testing.T) {
	r := startRole(t)
	good := published(t, seed(1), "k1", "this does not compile (", nil)
	if got, err := r.Check(t.Context(), good); err != nil || !got.GetOk() || len(got.GetProblems()) > 0 {
		t.Errorf("%v %v", got, err)
	}
	other := published(t, seed(3), "k3", one, nil)
	if _, err := r.Check(t.Context(), other); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "k3, which is not in executor.manifest_keys") {
		t.Errorf("a key that nobody has: %v", err)
	}
	good.SetSource(one)
	if _, err := r.Check(t.Context(), good); !core.Is(err, core.Conflict) {
		t.Errorf("another program: %v", err)
	}
}
