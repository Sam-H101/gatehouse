package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
)

const deleteArgs = `{"path":"a.txt","n":9007199254740992}`

func ask(args string) *message {
	return msgCaps(v2026, "tools/call", `"name":"files_delete","arguments":`+args, urlCaps)
}

func again(args, state, action string) *message {
	return msgCaps(v2026, "tools/call", `"name":"files_delete","arguments":`+args+`,"requestState":"`+state+
		`","inputResponses":{"confirm":{"action":"`+action+`"}}`, urlCaps)
}

// question sends the first call and returns the state and the record.
func (g *gate) question(token string) (state string, record uuid.UUID) {
	g.t.Helper()
	r := g.send(ask(deleteArgs).as(token))
	q := r.Result.InputRequests["confirm"]
	link, ok := strings.CutPrefix(q.Params.URL, "https://gatehouse.example.com/confirm/")
	if !ok || r.Result.ResultType != "input_required" || q.Method != "elicitation/create" || q.Params.Mode != "url" || r.Result.RequestState == "" {
		g.t.Fatalf("no question: %d %s", r.status, r.raw)
	}
	return r.Result.RequestState, uuid.MustParse(link)
}

func TestConfirm(t *testing.T) {
	g := start(t, nil)
	state, record := g.question("tok-alice")
	if s2, r2 := g.question("tok-alice"); r2 != record || s2 == state {
		t.Error("asking again must show the same page and make a new state")
	}

	// The client says "accept" at once. That is not the person's decision.
	begin := time.Now()
	r := g.send(again(deleteArgs, state, "accept"))
	if d := time.Since(begin); d < 250*time.Millisecond {
		t.Errorf("the retry did not wait: %v", d)
	}
	if r.Result.ResultType != "input_required" || r.Result.RequestState != state || r.Result.InputRequests != nil || g.ran("files_delete") != 0 {
		t.Errorf("still pending: %s", r.raw)
	}

	// The person confirms while the client waits.
	go func() { time.Sleep(50 * time.Millisecond); g.decide(record, approvals.Approved) }()
	if r = g.send(again(deleteArgs, state, "accept")); r.text() != "files_delete ran for alice" || r.Result.ResultType != "complete" {
		t.Fatalf("after the confirmation: %s", r.raw)
	}
	if r = g.send(again(deleteArgs, state, "accept")); !r.Result.IsError || r.text() != usedDecision || g.ran("files_delete") != 1 {
		t.Errorf("the state used again: %s", r.raw)
	}
}

func TestConfirmStateBelongsToOneCall(t *testing.T) {
	g := start(t, nil)
	g.grants["bob"] = append(g.grants["bob"], "files_delete")
	g.grants["alice"] = append(g.grants["alice"], "files_delete")
	state, record := g.question("tok-alice")
	g.decide(record, approvals.Approved)
	raw, _ := base64.RawURLEncoding.DecodeString(state)
	broken := func(i int) string {
		b := bytes.Clone(raw)
		b[i] ^= 1
		return base64.RawURLEncoding.EncodeToString(b)
	}
	other := again(deleteArgs, state, "accept").bodyFrom("files_delete", "files_write").with("Mcp-Name", "files_write")
	for name, m := range map[string]*message{
		"another person":             again(deleteArgs, state, "accept").as("tok-bob"),
		"another agent":              again(deleteArgs, state, "accept").as("tok-alice2"),
		"another tool":               other,
		"other arguments":            again(`{"path":"b.txt","n":9007199254740992}`, state, "accept"),
		"a number that is nearly it": again(`{"path":"a.txt","n":9007199254740993}`, state, "accept"),
		"no arguments":               again(`{}`, state, "accept"),
		"a changed version":          again(deleteArgs, broken(0), "accept"),
		"a changed key id":           again(deleteArgs, broken(2), "accept"),
		"a changed nonce":            again(deleteArgs, broken(6), "accept"),
		"a changed record":           again(deleteArgs, broken(20), "accept"),
		"a changed tag":              again(deleteArgs, broken(len(raw)-1), "accept"),
		"nonsense":                   again(deleteArgs, "nonsense!", "accept"),
		"very long":                  again(deleteArgs, strings.Repeat("A", 5000), "accept"),
	} {
		if r := g.send(m); r.status != 400 || r.code() != -32602 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if g.ran("files_delete")+g.ran("files_write") != 0 {
		t.Fatal("a tool ran")
	}
	// The order of names and white space say nothing about the call, and the decision is still there.
	g.mu.Lock()
	g.rows[record].args = `{ "n": 9007199254740992, "path": "a.txt" }`
	g.mu.Unlock()
	if r := g.send(again(`{ "n": 9007199254740992, "path": "a.txt" }`, state, "accept")); r.Result.IsError || g.ran("files_delete") != 1 {
		t.Errorf("the right call: %s", r.raw)
	}
}

// Only "decline" and "cancel" say no. Anything else is a mistake of the client, and the person can still answer.
func TestConfirmAnswerOfAnotherKind(t *testing.T) {
	g := start(t, nil)
	state, record := g.question("tok-alice")
	const form = `{"action":"accept"}`
	for _, answer := range []string{
		`{"action":"maybe"}`, `{"action":"Accept"}`, `{"action":""}`, `{"action":"decline "}`, `{"roots":[]}`,
		`{"role":"assistant","content":{"type":"text","text":"yes"},"model":"m"}`,
	} {
		r := g.send(again(deleteArgs, state, "accept").bodyFrom(form, answer))
		if r.status != 400 || r.code() != -32602 {
			t.Errorf("%s: %d %s", answer, r.status, r.raw)
		}
	}
	if len(g.events) != 0 || len(g.pending()) != 1 || g.ran("files_delete") != 0 {
		t.Fatalf("%d pending, events %+v", len(g.pending()), g.events)
	}
	g.decide(record, approvals.Approved)
	if r := g.send(again(deleteArgs, state, "accept")); r.text() != "files_delete ran for alice" {
		t.Errorf("after the confirmation: %s", r.raw)
	}
}

func TestConfirmNo(t *testing.T) {
	g := start(t, nil)
	for _, action := range []string{"decline", "cancel"} {
		state, record := g.question("tok-alice")
		if r := g.send(again(deleteArgs, state, action)); !r.Result.IsError || !strings.Contains(r.text(), "did not confirm") {
			t.Errorf("%s: %s", action, r.raw)
		}
		g.decide(record, approvals.Approved)
		if r := g.send(again(deleteArgs, state, "accept")); !r.Result.IsError || !strings.Contains(r.text(), "withdrawn") {
			t.Errorf("accept after %s: %s", action, r.raw)
		}
	}
	if len(g.events) != 2 || g.events[0].Action != "approval.withdraw" || g.events[0].User != id(1) {
		t.Errorf("%+v", g.events)
	}
	for st, text := range map[approvals.Status]string{approvals.Denied: "a person denied this call. They wrote: not on a Friday", approvals.Expired: "too old"} {
		state, record := g.question("tok-alice")
		g.decide(record, st)
		if r := g.send(again(deleteArgs, state, "accept")); !r.Result.IsError || !strings.Contains(r.text(), text) {
			t.Errorf("%s: %s", st, r.raw)
		}
	}
	state, record := g.question("tok-alice")
	g.mu.Lock()
	delete(g.rows, record)
	g.mu.Unlock()
	if r := g.send(again(deleteArgs, state, "accept")); !r.Result.IsError || !strings.Contains(r.text(), "too old") {
		t.Errorf("a record that is gone: %s", r.raw)
	}
	if g.ran("files_delete") != 0 {
		t.Error("the tool ran")
	}
}

// TestConfirmOnce: many retries at once with one decision. The tool runs once, and nobody asks the person again.
func TestConfirmOnce(t *testing.T) {
	g := start(t, func(d *Deps) { d.Config.ConfirmWait = 3 * time.Second })
	g.handle("files_delete", func(context.Context, invoke.Request) (*catalog.Result, error) {
		time.Sleep(50 * time.Millisecond)
		return &catalog.Result{Text: "deleted"}, nil
	})
	state, record := g.question("tok-alice")
	var wg sync.WaitGroup
	var most int64
	var mu sync.Mutex
	for range 200 {
		wg.Go(func() {
			r := g.send(again(deleteArgs, state, "accept"))
			if r.text() != "deleted" && !r.Result.IsError {
				t.Errorf("%d %s", r.status, r.raw)
			}
			mu.Lock()
			most = max(most, g.waiting.Load())
			mu.Unlock()
		})
	}
	eventually(t, "the waiting retries", func() bool { return g.waiting.Load() == waitsPerCaller })
	g.decide(record, approvals.Approved)
	wg.Wait()
	if n := g.ran("files_delete"); n != 1 {
		t.Errorf("the tool ran %d times", n)
	}
	if most > waitsPerCaller {
		t.Errorf("%d retries waited at the same time", most)
	}
	if p := g.pending(); len(p) != 0 {
		t.Errorf("the person is asked again: %d records", len(p))
	}
}

// TestConfirmTakenElsewhere: another replica used the decision between our look and the call.
func TestConfirmTakenElsewhere(t *testing.T) {
	w := newWorld()
	g := startWith(t, w, "HTTP/1.1", func(d *Deps) { d.Invoker = thief{w} })
	state, record := g.question("tok-alice")
	g.decide(record, approvals.Approved)
	if r := g.send(again(deleteArgs, state, "accept")); !r.Result.IsError || r.text() != usedDecision {
		t.Error(r.raw)
	}
	if p := g.pending(); len(p) != 0 || g.ran("files_delete") != 0 {
		t.Errorf("%d records are open", len(p))
	}
}

// TestConfirmCovered: while the question waits, the person allows the tool for a while on the page of another call.
func TestConfirmCovered(t *testing.T) {
	g := start(t, nil)
	allow := func(standing uuid.UUID) {
		g.mu.Lock()
		g.standing = standing
		g.mu.Unlock()
	}
	state, record := g.question("tok-alice")
	go func() { time.Sleep(50 * time.Millisecond); allow(id(77)); g.decide(record, approvals.Covered) }()
	if r := g.send(again(deleteArgs, state, "accept")); r.text() != "files_delete ran for alice" {
		t.Fatalf("the call that waited: %s", r.raw)
	}

	// The record says nothing about now. When the person has taken it back, the app is asked anew, with another record.
	allow(uuid.UUID{})
	r := g.send(again(deleteArgs, state, "accept"))
	if p := g.pending(); r.Result.ResultType != "input_required" || r.Result.InputRequests["confirm"].Params.URL == "" || len(p) != 1 || p[0] == record || g.ran("files_delete") != 1 {
		t.Errorf("after it was taken back: %s", r.raw)
	}
}

type thief struct{ w *world }

func (s thief) Call(ctx context.Context, r invoke.Request) (*catalog.Result, error) {
	_, _, _ = s.w.Take(ctx, r.Principal, approvals.Request{Tool: r.Tool, Args: r.Args})
	return s.w.Call(ctx, r)
}

// TestConfirmAfterDisconnect: the client is gone when the person decides. The decision stays for the next request.
func TestConfirmAfterDisconnect(t *testing.T) {
	g := start(t, func(d *Deps) { d.Config.ConfirmWait = 5 * time.Second })
	state, record := g.question("tok-alice")
	ctx, cancel := context.WithCancel(t.Context())
	go func() { _, _ = g.try(ctx, again(deleteArgs, state, "accept")) }()
	eventually(t, "the retry", func() bool { return g.waiting.Load() == 1 })
	cancel()
	eventually(t, "its end", func() bool { return g.waiting.Load() == 0 })
	g.decide(record, approvals.Approved)
	if r := g.send(again(deleteArgs, state, "accept")); r.Result.IsError || g.ran("files_delete") != 1 {
		t.Errorf("the decision is lost: %s", r.raw)
	}
}

// decided answers a wait with the decision although the client is gone, as when both happen at the same moment.
type decided struct{ *world }

func (d decided) Wait(ctx context.Context, _ *core.Principal, _ uuid.UUID, _ time.Duration) (approvals.Status, error) {
	d.waiting.Add(1)
	defer d.waiting.Add(-1)
	<-ctx.Done()
	return approvals.Approved, nil
}

// TestConfirmWhileDisconnecting: a call whose client is gone must not use up the decision.
func TestConfirmWhileDisconnecting(t *testing.T) {
	g := start(t, func(d *Deps) { d.Approvals = decided{d.Approvals.(*world)} })
	state, record := g.question("tok-alice")
	g.decide(record, approvals.Approved)
	calls := g.asked.Load()
	ctx, cancel := context.WithCancel(t.Context())
	go func() { _, _ = g.try(ctx, again(deleteArgs, state, "accept")) }()
	eventually(t, "the retry", func() bool { return g.waiting.Load() == 1 })
	cancel()
	eventually(t, "the end of the request", func() bool { return g.running.Load() == 0 })
	if n := g.asked.Load() - calls; n != 0 || g.ran("files_delete") != 0 {
		t.Errorf("the invoker was called %d times for nobody", n)
	}
}

// TestConfirmByLink: clients that cannot open links for the person. The same call works once it is confirmed.
func TestConfirmByLink(t *testing.T) {
	g := start(t, nil)
	calls := map[string]func() *message{
		"2026-07-28, no elicitation": func() *message { return call(v2026, "files_delete", deleteArgs) },
		"2026-07-28, forms only": func() *message {
			return msgCaps(v2026, "tools/call", `"name":"files_delete","arguments":`+deleteArgs, `{"elicitation":{}}`)
		},
		"2025-11-25": func() *message { return call(v2511, "files_delete", deleteArgs) },
		"2025-06-18": func() *message { return call(v2506, "files_delete", deleteArgs) },
		"2025-11-25 with the capability of the next revision": func() *message {
			return call(v2511, "files_delete", deleteArgs+`,"_meta":{"io.modelcontextprotocol/clientCapabilities":`+urlCaps+`}`)
		},
		"2025-11-25 with a state": func() *message { return call(v2511, "files_delete", deleteArgs+`,"requestState":"x"`) },
	}
	for name, make := range calls {
		before := g.ran("files_delete")
		r := g.send(make())
		open := g.pending()
		if len(open) != 1 || r.status != 200 || !r.Result.IsError || r.Result.InputRequests != nil || r.Result.RequestState != "" ||
			!strings.Contains(r.text(), "https://gatehouse.example.com/confirm/"+open[0].String()) {
			t.Fatalf("%s: %d %s", name, r.status, r.raw)
		}
		g.decide(open[0], approvals.Approved)
		if r = g.send(make()); r.Result.IsError || g.ran("files_delete") != before+1 {
			t.Errorf("%s: the confirmed call: %s", name, r.raw)
		}
	}
}

// TestApprovalBySomebodyElse can take hours, so the client is not kept waiting even if it can open links.
func TestApprovalBySomebodyElse(t *testing.T) {
	g := start(t, nil)
	g.handle("files_read", func(context.Context, invoke.Request) (*catalog.Result, error) {
		e := core.Errorf(core.NeedsDecision, "needs approval")
		e.Decision = &core.Pending{ID: uuid.New().String(), Mode: core.ConfirmApproval, URL: "https://gatehouse.example.com/confirm/1"}
		return nil, e
	})
	r := g.send(msgCaps(v2026, "tools/call", `"name":"files_read","arguments":{}`, urlCaps))
	if !r.Result.IsError || !strings.Contains(r.text(), "has to approve") || !strings.Contains(r.text(), "/confirm/1") || r.Result.InputRequests != nil {
		t.Error(r.raw)
	}
	for _, d := range []*core.Pending{nil, {ID: "not an id", Mode: core.ConfirmUser}} {
		g.handle("files_read", func(context.Context, invoke.Request) (*catalog.Result, error) {
			return nil, &core.Error{Kind: core.NeedsDecision, Decision: d}
		})
		if r := g.send(call(v2026, "files_read", "{}")); r.code() != -32603 {
			t.Error(r.raw)
		}
	}
}

func TestConfirmWithoutWaiting(t *testing.T) {
	g := start(t, func(d *Deps) { d.Config.ConfirmWait = 0 })
	state, record := g.question("tok-alice")
	if r := g.send(again(deleteArgs, state, "accept")); !r.Result.IsError || !strings.Contains(r.text(), "still waits") {
		t.Errorf("the client would come back at once: %s", r.raw)
	}
	g.decide(record, approvals.Approved)
	if r := g.send(ask(deleteArgs)); r.Result.IsError || g.ran("files_delete") != 1 {
		t.Error(r.raw)
	}
}

func TestStateExpiryAndRotation(t *testing.T) {
	w := newWorld()
	now := time.Now()
	d := w.deps(io.Discard)
	d.Now = func() time.Time { return now }
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	alice, record, args := w.callers["tok-alice"], uuid.New(), json.RawMessage(deleteArgs)
	seal := func() string {
		t.Helper()
		st, err := s.sealState(alice, "x", args, record)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	opens := func(st string) bool {
		got, err := s.openState(alice, "x", args, st)
		return err == nil && got == record
	}
	state := seal()
	now = now.Add(StateLife - time.Second)
	if !opens(state) {
		t.Error("too old before its time")
	}
	now = now.Add(2 * time.Second)
	if opens(state) {
		t.Error("an old state opens")
	}
	state = seal()
	w.secrets = []keys.Secret{{ID: "k2", Key: bytes.Repeat([]byte{2}, 32)}, w.secrets[0]}
	if !opens(state) {
		t.Error("a state of the previous key does not open")
	}
	newer := seal()
	w.secrets = w.secrets[:1]
	if opens(state) || !opens(newer) {
		t.Error("after the old key is gone only the new state opens")
	}
	w.secrets = []keys.Secret{{ID: "k2", Key: bytes.Repeat([]byte{3}, 32)}}
	if opens(newer) {
		t.Error("another key with the same id opens the state")
	}
	w.secrets = []keys.Secret{{ID: "k3", Key: []byte("short")}}
	if _, err := s.sealState(alice, "x", args, record); err == nil {
		t.Error("a short key is used")
	}
	w.secrets = nil
	if _, err := s.sealState(alice, "x", args, record); err == nil {
		t.Error("no key, and still a state")
	}
}

// TestNoKeyStillAsks: without a key for the state the person can still be asked by link.
func TestNoKeyStillAsks(t *testing.T) {
	g := start(t, nil)
	g.secrets = nil
	if r := g.send(ask(deleteArgs)); !r.Result.IsError || !strings.Contains(r.text(), "/confirm/") {
		t.Error(r.raw)
	}
}

func FuzzOpenState(f *testing.F) {
	w := newWorld()
	s, err := New(w.deps(io.Discard))
	if err != nil {
		f.Fatal(err)
	}
	alice := w.callers["tok-alice"]
	good, err := s.sealState(alice, "x", nil, id(9))
	if err != nil {
		f.Fatal(err)
	}
	f.Add("", uint16(0), byte(1))
	f.Add("AQA", uint16(20), byte(0x20))
	f.Add("Af8", uint16(60), byte(0xff))
	f.Add("=", uint16(0), byte(0))
	f.Add("\n", uint16(71), byte('d'))
	f.Fuzz(func(t *testing.T, st string, at uint16, flip byte) {
		if _, err := s.openState(alice, "x", nil, st); err == nil {
			t.Fatalf("%q opens", st)
		}
		if got, err := s.openState(alice, "x", nil, good); err != nil || got != id(9) {
			t.Fatalf("the original does not open: %v", err)
		}
		changed := []byte(good)
		changed[int(at)%len(changed)] ^= flip
		for _, bad := range []string{string(changed), good + st, st + good} {
			if _, err := s.openState(alice, "x", nil, bad); err == nil && bad != good {
				t.Fatalf("%q opens, made from %q", bad, good)
			}
		}
	})
}

func FuzzArgumentDigest(f *testing.F) {
	f.Add([]byte(`{"a":1.0,"b":[1e3,"\u00e9"]}`))
	f.Add([]byte(`{"n":9007199254740993}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d1, err := argumentDigest(b)
		if err != nil {
			return
		}
		var out bytes.Buffer
		if json.Indent(&out, b, " ", "\t") != nil {
			return
		}
		if d2, err := argumentDigest(out.Bytes()); err != nil || d1 != d2 {
			t.Fatalf("white space changes the digest of %q (%v)", b, err)
		}
	})
}
