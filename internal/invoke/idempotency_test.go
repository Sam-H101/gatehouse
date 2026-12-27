package invoke

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke/db"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/testutil/testdb"
)

type keyBench struct {
	*Keys
	db  *testdb.DB
	now atomic.Int64
}

func newKeyBench(t *testing.T) *keyBench {
	t.Helper()
	box, err := secrets.NewKeyring(secrets.Key{ID: "test", Key: bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	k := &keyBench{db: testdb.New(t)}
	k.now.Store(noon.UnixMicro())
	k.Keys = NewKeys(k.db.Pool, box, time.Hour, func() time.Time { return time.UnixMicro(k.now.Load()) })
	return k
}

func (k *keyBench) wait(d time.Duration) { k.now.Add(d.Microseconds()) }

func claimOf(key, args string) *Claim {
	return &Claim{Principal: "alice/helper", Tool: "files_write", Key: key, Digest: sha256.Sum256([]byte(args)), Lease: time.Minute}
}

func TestKeys(t *testing.T) {
	k, ctx := newKeyBench(t), t.Context()
	first := claimOf("k", `{"a":1}`)
	if out, err := k.Begin(ctx, first); out != nil || err != nil {
		t.Fatal(out, err)
	}
	// While it runs.
	_, err := k.Begin(ctx, claimOf("k", `{"a":1}`))
	if !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "still running") || core.Public(err).RetryAfter <= 0 {
		t.Fatalf("running: %v", err)
	}
	if _, err := k.Begin(ctx, claimOf("k", `{"a":2}`)); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "other arguments") {
		t.Fatalf("other arguments: %v", err)
	}
	if err := k.Keep(ctx, first, []byte("outcome")); err != nil {
		t.Fatal(err)
	}
	if out, err := k.Begin(ctx, claimOf("k", `{"a":1}`)); err != nil || string(out) != "outcome" {
		t.Fatalf("replay: %q, %v", out, err)
	}
	if _, err := k.Begin(ctx, claimOf("k", `{"a":2}`)); !core.Is(err, core.Conflict) {
		t.Fatalf("other arguments, later: %v", err)
	}
	// The same key of another caller or for another tool is another key.
	for _, c := range []*Claim{{Principal: "alice/other", Tool: "files_write", Key: "k", Lease: time.Minute}, {Principal: "alice/helper", Tool: "files_move", Key: "k", Lease: time.Minute}} {
		if out, err := k.Begin(ctx, c); out != nil || err != nil {
			t.Errorf("%+v: %q, %v", c, out, err)
		}
	}
	// An outcome cannot be released or replaced.
	if err := k.Release(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := k.Keep(ctx, first, []byte("another")); err == nil {
		t.Error("an outcome was replaced")
	}
	if out, _ := k.Begin(ctx, claimOf("k", `{"a":1}`)); string(out) != "outcome" {
		t.Errorf("%q", out)
	}
	k.wait(time.Hour)
	if out, err := k.Begin(ctx, claimOf("k", `{"a":3}`)); out != nil || err != nil {
		t.Errorf("after its time: %q, %v", out, err)
	}
}

func TestReleasedKey(t *testing.T) {
	k, ctx := newKeyBench(t), t.Context()
	c := claimOf("k", "x")
	if _, err := k.Begin(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := k.Release(ctx, c); err != nil {
		t.Fatal(err)
	}
	if out, err := k.Begin(ctx, claimOf("k", "y")); out != nil || err != nil {
		t.Errorf("%q, %v", out, err)
	}
}

// The replica that ran the first call died.
func TestInterruptedCall(t *testing.T) {
	k, ctx := newKeyBench(t), t.Context()
	lost := claimOf("k", "x")
	if _, err := k.Begin(ctx, lost); err != nil {
		t.Fatal(err)
	}
	k.wait(time.Minute + time.Second)
	if _, err := k.Begin(ctx, claimOf("k", "x")); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "was interrupted") {
		t.Fatalf("a call that may have changed something: %v", err)
	}
	other := claimOf("k", "y")
	other.Repeatable = true
	if _, err := k.Begin(ctx, other); !core.Is(err, core.Conflict) || !strings.Contains(err.Error(), "other arguments") {
		t.Fatalf("other arguments: %v", err)
	}
	k.wait(time.Second)
	again := claimOf("k", "x")
	again.Repeatable = true
	if out, err := k.Begin(ctx, again); out != nil || err != nil {
		t.Fatalf("a tool that may run twice: %q, %v", out, err)
	}
	// The first call was not dead but slow. It has lost its claim and cannot touch the new one.
	if err := k.Release(ctx, lost); err != nil {
		t.Fatal(err)
	}
	if err := k.Keep(ctx, lost, []byte("late")); err == nil {
		t.Error("a lost claim was kept")
	}
	if err := k.Keep(ctx, again, []byte("second")); err != nil {
		t.Error(err)
	}
}

func TestOneClaimWins(t *testing.T) {
	k := newKeyBench(t)
	var won, waiting atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			switch out, err := k.Begin(t.Context(), claimOf("k", "x")); {
			case err == nil && out == nil:
				won.Add(1)
			case core.Is(err, core.Conflict):
				waiting.Add(1)
			default:
				t.Errorf("%q, %v", out, err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || waiting.Load() != 19 {
		t.Errorf("%d ran, %d were told to wait", won.Load(), waiting.Load())
	}
}

func TestOutcomesAreSealed(t *testing.T) {
	k, ctx := newKeyBench(t), t.Context()
	a, b := claimOf("a", "x"), claimOf("b", "x")
	for _, c := range []*Claim{a, b} {
		if _, err := k.Begin(ctx, c); err != nil {
			t.Fatal(err)
		}
		if err := k.Keep(ctx, c, []byte("outcome of "+c.Key)); err != nil {
			t.Fatal(err)
		}
	}
	var sealed []byte
	if err := k.db.Pool.QueryRow(ctx, `SELECT sealed_result FROM tools.idempotency WHERE key = 'a'`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("outcome")) {
		t.Error("the database holds the outcome in the clear")
	}
	if _, err := k.db.Pool.Exec(ctx, `UPDATE tools.idempotency SET sealed_result = $1 WHERE key = 'b'`, sealed); err != nil {
		t.Fatal(err)
	}
	if out, err := k.Begin(ctx, claimOf("b", "x")); err == nil {
		t.Errorf("an outcome that was moved to another key was accepted: %q", out)
	}
}

func TestWrongKeys(t *testing.T) {
	k := newKeyBench(t)
	for _, key := range []string{strings.Repeat("k", maxKey+1), "a\x00b", "\xff", ""} {
		if _, err := k.Begin(t.Context(), claimOf(key, "x")); !core.Is(err, core.Invalid) || core.Public(err).Field != "idempotency_key" {
			t.Errorf("%q: %v", key, err)
		}
	}
	if _, err := k.Begin(t.Context(), claimOf(strings.Repeat("k", maxKey), "x")); err != nil {
		t.Error(err)
	}
}

func TestKeysWithoutDatabase(t *testing.T) {
	k := newKeyBench(t)
	k.db.Pool.Close()
	if _, err := k.Begin(t.Context(), claimOf("k", "x")); !core.Is(err, core.Unavailable) {
		t.Error(err)
	}
}

// line is a connection to the database that a test can stop between the two ends: what the server answers does not arrive.
type line struct {
	pool    *pgxpool.Pool
	mu      sync.Mutex
	stopped chan struct{} // closed when the answers flow again; nil: they do
	cut     bool          // the answer that is held back never arrives, and the connection ends
	arrived chan struct{} // an answer is held back: the statement was carried out
}

func newLine(t *testing.T, address string) *line {
	t.Helper()
	config, err := pgxpool.ParseConfig(address)
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort(config.ConnConfig.Host, strconv.Itoa(int(config.ConnConfig.Port)))
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &line{arrived: make(chan struct{}, 8)}
	var ends sync.WaitGroup
	ends.Go(func() {
		for {
			near, err := listener.Accept()
			if err != nil {
				return
			}
			far, err := (&net.Dialer{}).DialContext(context.WithoutCancel(t.Context()), "tcp", target)
			if err != nil {
				_ = near.Close()
				continue
			}
			ends.Go(func() { _, _ = io.Copy(far, near); _ = far.Close() })
			ends.Go(func() { l.answers(near, far); _ = near.Close(); _ = far.Close() })
		}
	})
	at := listener.Addr().(*net.TCPAddr)
	config.ConnConfig.Host, config.ConnConfig.Port, config.ConnConfig.Fallbacks = "127.0.0.1", uint16(at.Port), nil //nolint:gosec // a port
	config.MaxConns = 1
	if l.pool, err = pgxpool.NewWithConfig(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		l.flow()
		l.pool.Close()
		_ = listener.Close()
		ends.Wait()
	})
	return l
}

func (l *line) answers(near io.Writer, far io.Reader) {
	b := make([]byte, 64<<10)
	for {
		n, err := far.Read(b)
		l.mu.Lock()
		stopped, cut := l.stopped, l.cut
		l.mu.Unlock()
		if stopped != nil && n > 0 {
			l.arrived <- struct{}{}
			if cut {
				l.flow()
				return
			}
			<-stopped
		}
		if _, werr := near.Write(b[:n]); err != nil || werr != nil {
			return
		}
	}
}

func (l *line) stop(cut bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopped, l.cut = make(chan struct{}), cut
}

func (l *line) flow() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped != nil {
		close(l.stopped)
		l.stopped = nil
	}
}

// A client that goes away while its key is claimed has run nothing, so the key must still be good for the next attempt. The same
// holds when the database carried the claim out and the connection broke before it could say so.
func TestKeyOfACallThatNeverRan(t *testing.T) {
	for _, c := range []struct {
		name string
		cut  bool
	}{
		{"the client leaves during the claim", false},
		{"the connection to the database breaks", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKeyBench(t)
			l := newLine(t, k.db.App)
			k.q = db.New(l.pool)
			b := newBench(t, allTools, &catalog.Tool{Name: "probe", Project: project, Mutates: true})
			b.engine.o.Idempotency = k
			r := b.request("probe", `{}`)
			r.IdempotencyKey = "prepared" // so that the statement is one round trip from now on
			if _, err := b.do(t.Context(), r); err != nil {
				t.Fatal(err)
			}

			r.IdempotencyKey = "k"
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			l.stop(c.cut)
			ended := make(chan error, 1)
			go func() {
				_, err := b.engine.Call(ctx, r)
				ended <- err
			}()
			<-l.arrived
			if !c.cut {
				leave()
				time.Sleep(50 * time.Millisecond) // whatever listens to the client has heard of it before the answer comes
				l.flow()
			}
			if err := <-ended; err == nil {
				t.Fatal("the first call was carried out")
			}
			if n := strings.Count(strings.Join(b.all(), " "), "run"); n != 1 {
				t.Fatalf("ran %d times", n)
			}
			if _, err := b.do(t.Context(), r); err != nil {
				t.Errorf("the same key again: %v", err)
			}
		})
	}
}

func TestCleanKeys(t *testing.T) {
	k, ctx := newKeyBench(t), t.Context()
	if _, err := k.db.Pool.Exec(ctx, `INSERT INTO tools.idempotency (principal, tool, key, arguments_sha, created_at, expires_at)
		SELECT 'p', 't', n::text, sha256('x'), $1::timestamptz, $1::timestamptz + interval '1 minute' FROM generate_series(1, 2500) n`, noon); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Begin(ctx, claimOf("young", "x")); err != nil {
		t.Fatal(err)
	}
	k.wait(2 * time.Minute)
	if n, err := k.Clean(ctx); n != 2500 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	var left int
	if err := k.db.Pool.QueryRow(ctx, `SELECT count(*) FROM tools.idempotency`).Scan(&left); err != nil || left != 1 {
		t.Errorf("%d left, %v", left, err)
	}
}

// The engine and the real store together.
func TestCallOnce(t *testing.T) {
	k := newKeyBench(t)
	runs := 0
	tool := &catalog.Tool{Name: "probe", Project: project, Mutates: true}
	outcome := func() (*catalog.Result, error) { return &catalog.Result{Text: "done"}, nil }
	tool.Run = func(context.Context, *catalog.Call) (*catalog.Result, error) {
		runs++
		return outcome()
	}
	reader := &catalog.Tool{Name: "reader", Project: project, Run: tool.Run}
	b := newBench(t, allTools, tool, reader)
	b.engine.o.Idempotency = k
	call := func(tool, key, args string) (*catalog.Result, *core.Error) {
		t.Helper()
		r := b.request(tool, args)
		r.IdempotencyKey = key
		return b.do(t.Context(), r)
	}
	expect := func(what string, want int) {
		t.Helper()
		if runs != want {
			t.Fatalf("%s: %d runs, want %d", what, runs, want)
		}
	}

	for range 2 {
		if res, err := call("probe", "a", `{"x":1, "y":2}`); err != nil || res.Text != "done" {
			t.Fatal(res, err)
		}
	}
	if _, err := call("probe", "a", `{"y":2,"x":1}`); err != nil {
		t.Fatalf("the same arguments in another order: %v", err)
	}
	expect("the same call three times", 1)
	if _, err := call("probe", "a", `{"x":1}`); err == nil || err.Kind != core.Conflict {
		t.Fatalf("other arguments: %v", err)
	}
	expect("other arguments", 1)
	_, _ = call("probe", "", `{}`)
	_, _ = call("probe", "", `{}`)
	expect("no key", 3)
	_, _ = call("reader", "a", `{}`)
	_, _ = call("reader", "a", `{}`)
	expect("a tool that only reads", 5)

	// A replay is still a call: whoever lost the grant gets nothing.
	bobs := *b.caller
	bobs.UserID = bob
	r := b.request("probe", `{"x":1,"y":2}`)
	r.IdempotencyKey, r.Principal = "a", &bobs
	if _, err := b.do(t.Context(), r); err == nil || err.Kind != core.NotFound {
		t.Fatalf("somebody without a grant: %v", err)
	}

	// A failure is an outcome, too: nobody knows how far the tool came.
	outcome = func() (*catalog.Result, error) { return nil, errDown }
	_, err := call("probe", "b", `{}`)
	if err == nil || err.Kind != core.Internal {
		t.Fatal(err)
	}
	_, err = call("probe", "b", `{}`)
	if err == nil || err.Kind != core.Internal || !strings.Contains(err.Message, "a new key runs it again") {
		t.Fatalf("the replayed failure: %v", err)
	}
	expect("a failure", 6)

	// What is replayed must not make the client ask again and again: with this key nothing will ever run.
	outcome = func() (*catalog.Result, error) {
		return nil, &core.Error{Kind: core.Limited, Message: "slow down", RetryAfter: time.Second}
	}
	if _, err = call("probe", "e", `{}`); err == nil || err.Kind != core.Limited {
		t.Fatal(err)
	}
	if _, err = call("probe", "e", `{}`); err == nil || err.Kind != core.Upstream || err.RetryAfter != 0 || !strings.Contains(err.Message, "a new key runs it again") {
		t.Fatalf("the replayed limit: %v", err)
	}
	runs--

	// A tool that may run twice gets another chance after a failure that passes, and only then.
	tool.Idempotent = true
	for _, e := range []error{errDown, down(), core.Errorf(core.Limited, "slow down"), core.Errorf(core.Upstream, "bad gateway")} {
		outcome = func() (*catalog.Result, error) { return nil, e }
		_, _ = call("probe", "c", `{}`)
	}
	expect("failures that pass", 10)
	outcome = func() (*catalog.Result, error) { return nil, core.Errorf(core.Conflict, "changed in between") }
	_, _ = call("probe", "c", `{}`)
	_, _ = call("probe", "c", `{}`)
	expect("a failure that stays", 11)

	// A tool that asks a person comes back with the same key.
	tool.Idempotent = false
	outcome = func() (*catalog.Result, error) {
		return nil, &core.Error{Kind: core.NeedsDecision, Message: "confirm", Decision: &core.Pending{ID: "1"}}
	}
	_, _ = call("probe", "d", `{}`)
	_, _ = call("probe", "d", `{}`)
	expect("a question", 13)
}

// The key is free again when the call was refused after it had been claimed.
// A replica that has no memory for the result says what became of the call. With a key, the same call brings the result later.
func TestNoRoomForTheResult(t *testing.T) {
	runs := 0
	run := func(context.Context, *catalog.Call) (*catalog.Result, error) {
		runs++
		return &catalog.Result{Text: "done"}, nil
	}
	b := newBench(t, allTools, &catalog.Tool{Name: "look", Project: project, Run: run}, &catalog.Tool{Name: "change", Project: project, Mutates: true, Run: run})
	b.engine.o.Idempotency = newKeyBench(t)
	call := func(tool, key string, room bool) (*catalog.Result, *core.Error) {
		t.Helper()
		r := b.request(tool, `{}`)
		r.IdempotencyKey = key
		r.Room = func(n int) bool {
			if n != len("done") {
				t.Errorf("%s asks for room for %d bytes", tool, n)
			}
			return room
		}
		return b.do(t.Context(), r)
	}
	for _, c := range []struct {
		tool, key, says string
		kind            core.Kind
		runs            int
	}{
		{"look", "", "ask for less", core.Limited, 1},
		{"change", "", "the call was carried out, but its result was dropped", core.TooLarge, 2},
		{"change", "k", "with the same idempotency key", core.TooLarge, 3},
		{"change", "k", "with the same idempotency key", core.TooLarge, 3},
	} {
		res, err := call(c.tool, c.key, false)
		if err == nil || res != nil || err.Kind != c.kind || !strings.Contains(err.Message, c.says) || runs != c.runs {
			t.Fatalf("%s with the key %q: %v, %v after %d runs", c.tool, c.key, res, err, runs)
		}
		if err.Kind == core.Limited && (err.RetryAfter <= 0 || !err.InTool) {
			t.Errorf("the app does not hear when to come back: %+v", err)
		}
		if e, _ := b.last(); e.Reason != "no_room" || e.Status != audit.Failed || e.BytesOut != 0 {
			t.Errorf("%s was audited as %s, %q, with %d bytes", c.tool, e.Status, e.Reason, e.BytesOut)
		}
	}
	if res, err := call("change", "k", true); err != nil || res.Text != "done" || runs != 3 {
		t.Errorf("the result of the first call: %v, %v after %d runs", res, err, runs)
	}
}

func TestRefusedCallsKeepNoKey(t *testing.T) {
	k := newKeyBench(t)
	b := newBench(t, `[{"action":"tool:call","resource":"tool/*","confirm":"user"}]`, &catalog.Tool{Name: "probe", Project: project, Mutates: true})
	b.engine.o.Idempotency = k
	r := b.request("probe", `{}`)
	r.IdempotencyKey = "k"
	if _, err := b.do(t.Context(), r); err == nil || err.Kind != core.NeedsDecision {
		t.Fatal(err)
	}
	b.decisions.approved, b.audit.syncErr = true, errDown
	if _, err := b.do(t.Context(), r); err == nil || err.Kind != core.Unavailable {
		t.Fatal(err)
	}
	b.audit.syncErr = nil
	if _, err := b.do(t.Context(), r); err != nil {
		t.Fatalf("after the confirmation: %v", err)
	}
	if !b.has("run") {
		t.Error("it did not run")
	}
}

// What is stored went through the output filter first.
func TestStoredOutcomeIsFiltered(t *testing.T) {
	b := newBench(t, allTools, &catalog.Tool{Name: "probe", Project: project, Mutates: true, Run: func(context.Context, *catalog.Call) (*catalog.Result, error) {
		return &catalog.Result{Text: ghToken, Structured: json.RawMessage(`{"a":"` + ghToken + `"}`)}, nil
	}}, &catalog.Tool{Name: "breaks", Project: project, Mutates: true, Run: func(context.Context, *catalog.Call) (*catalog.Result, error) {
		return nil, errors.New("cannot use " + ghToken)
	}})
	for _, tool := range []string{"probe", "breaks"} {
		b.keys.stored = nil
		r := b.request(tool, `{}`)
		r.IdempotencyKey = "k"
		_, _ = b.do(t.Context(), r)
		if b.keys.stored == nil || bytes.Contains(b.keys.stored, []byte(ghToken)) {
			t.Errorf("%s: stored %s", tool, b.keys.stored)
		}
	}
}
