package invoke

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"uuid"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ratelimit"
)

func statuses(events []audit.Event) (out []audit.Status) {
	for _, e := range events {
		out = append(out, e.Status)
	}
	return out
}

// The steps of the package comment, in their order. Everything that can refuse comes before the audit log, and the audit log
// before the handler.
func TestOrder(t *testing.T) {
	var b *bench
	tool := &catalog.Tool{
		Name: "files_delete", Family: catalog.Files, Mutates: true, OutputSchema: json.RawMessage(anyObject),
		Target: func(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
			b.add("target")
			return project, args, nil
		},
		Run: func(context.Context, *catalog.Call) (*catalog.Result, error) {
			b.add("run")
			return &catalog.Result{Structured: json.RawMessage(`{}`)}, nil
		},
	}
	b = newBench(t, `[{"action":"tool:call","resource":"tool/*","confirm":"user"}]`, tool)
	b.decisions.approved = true
	r := b.request("files_delete", `{"workspace":"drafts"}`)
	r.IdempotencyKey = "k"
	if _, err := b.do(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"snapshot", "visible", "validate", "target", "authorize", "admit", "begin", "take", "audit started", "run", "output schema", "keep", "audit ok",
	}
	if got := b.all(); !slices.Equal(got, want) {
		t.Fatalf("steps\n%v\nwant\n%v", got, want)
	}
	if b.limiter.held != 0 {
		t.Error("the limits were not given back")
	}
}

// Every way a call can end: what the caller gets, whether the handler ran, and exactly which events the audit log has.
func TestOutcomes(t *testing.T) {
	refused, ok, failed := []audit.Status{audit.Refused}, []audit.Status{audit.OK}, []audit.Status{audit.Failed}
	startedOK := []audit.Status{audit.Started, audit.OK}
	startedFailed := []audit.Status{audit.Started, audit.Failed}
	startedRefused := []audit.Status{audit.Started, audit.Refused}
	returns := func(r *catalog.Result, err error) func(b *bench, tool *catalog.Tool) {
		return func(b *bench, tool *catalog.Tool) {
			tool.Run = func(context.Context, *catalog.Call) (*catalog.Result, error) {
				b.add("run")
				return r, err
			}
		}
	}
	mutates := func(_ *bench, tool *catalog.Tool) { tool.Mutates = true }
	const confirmed = `[{"action":"tool:call","resource":"tool/*","confirm":"user"}]`
	const approved = `[{"action":"tool:call","resource":"tool/*","confirm":"approval"}]`

	for _, c := range []struct {
		name   string
		grants string // default: all tools
		tool   string // default: probe
		args   string // default: {}
		key    string
		set    []func(*bench, *catalog.Tool)
		kind   core.Kind // empty: no error
		reason reason
		ran    bool
		events []audit.Status
	}{
		{name: "reads", ran: true, events: ok, reason: "allowed"},
		{name: "changes", set: []func(*bench, *catalog.Tool){mutates}, ran: true, events: startedOK, reason: "allowed"},
		{name: "stored code", set: []func(*bench, *catalog.Tool){func(_ *bench, tool *catalog.Tool) { tool.Family = catalog.Stored }}, ran: true, events: startedOK, reason: "allowed"},
		{name: "nobody", set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.caller = nil }}, kind: core.Unauthenticated, reason: noPrincipal, events: refused},
		{name: "no policy", set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.snapshots.err = down() }}, kind: core.Unavailable, reason: noSnapshot, events: refused},
		{name: "unknown tool", tool: "nothing", kind: core.NotFound, reason: unknownTool, events: refused},
		{name: "no grant", grants: `[]`, kind: core.NotFound, reason: "no_user_grant", events: refused},
		{name: "denied", grants: `[{"action":"tool:call","resource":"tool/*"},{"effect":"deny","action":"tool:call","resource":"tool/probe"}]`, kind: core.NotFound, reason: "denied_to_user", events: refused},
		{name: "wrong arguments", args: `{"n":"x"}`, kind: core.Invalid, reason: invalidArgs, events: refused},
		{name: "broken arguments", args: `{`, kind: core.Invalid, reason: invalidArgs, events: refused},
		{name: "arguments too large", args: `{"s":"` + strings.Repeat("x", 1<<20) + `"}`, kind: core.TooLarge, reason: tooLargeArgs, events: refused},
		{name: "no validator", set: []func(*bench, *catalog.Tool){func(_ *bench, tool *catalog.Tool) { tool.Input = nil }}, kind: core.Internal, reason: noValidator, events: refused},
		{name: "condition", grants: `[{"action":"tool:call","resource":"tool/*","where":{"n":"1"}}]`, args: `{"n":2}`, kind: core.Forbidden, reason: "user_condition", events: refused},
		{name: "scope", set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.caller.Scopes = nil }}, kind: core.MissingScope, reason: "scope_missing", events: refused},
		{name: "limited", set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.limiter.err = core.Errorf(core.Limited, "too many calls") }}, kind: core.Limited, reason: limited, events: refused},
		{name: "limiter down", set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.limiter.err = down() }}, kind: core.Unavailable, reason: "error_unavailable", events: refused},
		{name: "replica full", set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.engine.running.Store(4) }}, kind: core.Unavailable, reason: replicaFull, events: refused},
		{name: "key refused", key: "k", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.keys.beginErr = core.Errorf(core.Conflict, "other arguments") }}, kind: core.Conflict, reason: keyRefused, events: refused},
		{name: "keys down", key: "k", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.keys.beginErr = down() }}, kind: core.Unavailable, reason: "error_unavailable", events: refused},
		{name: "replayed", key: "k", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.keys.stored = []byte(`{"text":"before"}`) }}, reason: replayed, events: ok},
		{name: "replayed failure", key: "k", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) {
			b.keys.stored = []byte(`{"error":{"kind":"conflict","message":"x"}}`)
		}}, kind: core.Conflict, reason: replayed, events: failed},
		{name: "replay unreadable", key: "k", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.keys.stored = []byte(`{`) }}, kind: core.Internal, reason: replayed, events: failed},
		{name: "confirmation", grants: confirmed, kind: core.NeedsDecision, reason: needsConfirm, events: refused},
		{name: "approval", grants: approved, kind: core.NeedsDecision, reason: needsApproval, events: refused},
		{name: "confirmed", grants: confirmed, set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.decisions.approved = true }}, ran: true, reason: "allowed", events: ok},
		{name: "denied by a person", grants: confirmed, set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) {
			b.decisions.openErr = core.Errorf(core.Forbidden, "a person denied this call").Because(approvals.ErrDenied)
		}}, kind: core.Forbidden, reason: deniedByPerson, events: refused},
		{name: "take fails", grants: confirmed, set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.decisions.takeErr = down() }}, kind: core.Unavailable, reason: noDecision, events: refused},
		{name: "open fails", grants: confirmed, set: []func(*bench, *catalog.Tool){func(b *bench, _ *catalog.Tool) { b.decisions.openErr = errDown }}, kind: core.Internal, reason: noDecision, events: refused},
		{name: "audit down before a change", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.audit.syncErr = errDown }}, kind: core.Unavailable, reason: auditUnavailable, events: refused},
		{name: "tool says no", set: []func(*bench, *catalog.Tool){mutates, returns(nil, core.Errorf(core.Conflict, "changed in between"))}, kind: core.Conflict, reason: "error_conflict", ran: true, events: startedFailed},
		{name: "tool breaks", set: []func(*bench, *catalog.Tool){returns(nil, errDown)}, kind: core.Internal, reason: "error_internal", ran: true, events: failed},
		{name: "tool has no sign-in elsewhere", set: []func(*bench, *catalog.Tool){returns(nil, core.Errorf(core.Unauthenticated, "the Git host refused the credential"))}, kind: core.Upstream, reason: "error_upstream", ran: true, events: failed},
		{name: "tool error", set: []func(*bench, *catalog.Tool){returns(&catalog.Result{Text: "no such line", IsError: true}, nil)}, reason: toolError, ran: true, events: failed},
		{name: "nothing returned", set: []func(*bench, *catalog.Tool){returns(nil, nil)}, kind: core.Internal, reason: emptyResult, ran: true, events: failed},
		{name: "panic", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, tool *catalog.Tool) {
			tool.Run = func(context.Context, *catalog.Call) (*catalog.Result, error) { b.add("run"); panic("boom") }
		}}, kind: core.Internal, reason: panicked, ran: true, events: startedFailed},
		{name: "panic in Target", set: []func(*bench, *catalog.Tool){func(_ *bench, tool *catalog.Tool) {
			tool.Target = func(context.Context, map[string]any) (uuid.UUID, map[string]any, error) { panic("boom") }
		}}, kind: core.Internal, reason: panicked, events: refused},
		{name: "result not JSON", set: []func(*bench, *catalog.Tool){mutates, returns(&catalog.Result{Structured: json.RawMessage(`{`)}, nil)}, kind: core.Upstream, reason: notJSON, ran: true, events: startedFailed},
		{name: "result too large", set: []func(*bench, *catalog.Tool){returns(&catalog.Result{Structured: json.RawMessage(`"` + strings.Repeat("x", 5000) + `"`)}, nil)}, kind: core.TooLarge, reason: tooLargeResult, ran: true, events: failed},
		{name: "keep fails", key: "k", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.keys.keepErr = errDown }}, ran: true, reason: "allowed", events: startedOK},
		{name: "cancelled in time", set: []func(*bench, *catalog.Tool){mutates, func(b *bench, _ *catalog.Tool) { b.decisions.approved = true }}, grants: confirmed, args: `{"cancel":true}`, kind: core.Timeout, reason: cancelled, events: startedRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			tool := &catalog.Tool{
				Name: "probe", Family: catalog.API, Project: project, Scopes: []string{core.ScopeMCP},
				InputSchema: json.RawMessage(`{"type":"object","properties":{"n":{"type":"integer"}}}`),
			}
			var b *bench
			if c.grants == "" {
				c.grants = allTools
			}
			b = newBench(t, c.grants, tool)
			for _, f := range c.set {
				f(b, tool)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if strings.Contains(c.args, "cancel") {
				b.engine.o.Audit = cancelling{b.audit, cancel}
			}
			r := b.request("probe", "{}")
			if c.tool != "" {
				r.Tool = c.tool
			}
			if c.args != "" {
				r.Args = json.RawMessage(c.args)
			}
			r.IdempotencyKey = c.key
			_, err := b.do(ctx, r)
			switch {
			case err == nil && c.kind != "", err != nil && err.Kind != c.kind:
				t.Fatalf("got %v, want kind %q", err, c.kind)
			case err != nil && strings.Contains(err.Message, "db.internal"):
				t.Errorf("the cause reached the caller: %s", err.Message)
			}
			if b.has("run") != c.ran {
				t.Errorf("ran: %v, want %v; %v", !c.ran, c.ran, b.all())
			}
			events := b.audit.all()
			if !slices.Equal(statuses(events), c.events) {
				t.Fatalf("audit events %v, want %v", statuses(events), c.events)
			}
			e, d := b.last()
			if e.Reason != string(c.reason) {
				t.Errorf("reason %q, want %q", e.Reason, c.reason)
			}
			if err != nil && d.Error != err.Kind {
				t.Errorf("the event says error %q", d.Error)
			}
			if b.limiter.held != 0 || c.name != "replica full" && b.engine.running.Load() != 0 {
				t.Error("something is still held")
			}
			frames := 0
			b.engine.frames.Range(func(any, any) bool { frames++; return true })
			if frames != 0 {
				t.Error("a frame was left behind")
			}
			if b.has("begin") && !c.ran && b.has("release key") == (b.keys.beginErr != nil || b.keys.stored != nil) {
				t.Errorf("a key without a call must be released, and only then: %v", b.all())
			}
		})
	}
}

// cancelling is an audit log during whose write the client goes away.
type cancelling struct {
	*fakeAudit
	cancel context.CancelFunc
}

func (c cancelling) LogSync(ctx context.Context, e audit.Event) error {
	defer c.cancel()
	return c.fakeAudit.LogSync(ctx, e)
}

// A result that the audit log does not know must not leave the house. Clients repeat a call by themselves that ended with
// Unavailable, so that is the answer only if nothing was changed.
func TestNoResultWithoutTheAuditLog(t *testing.T) {
	for _, mutates := range []bool{false, true} {
		b := newBench(t, allTools, &catalog.Tool{Name: "probe", Family: catalog.API, Project: project, Mutates: mutates})
		b.audit.logErr = errDown
		res, err := b.call("probe", `{}`)
		want := core.Unavailable
		if mutates {
			want = core.Timeout
		}
		if err == nil || err.Kind != want {
			t.Fatalf("mutates %v: result %v, error %v", mutates, res, err)
		}
		if got := strings.Contains(err.Message, "was carried out"); got != mutates || mutates && err.RetryAfter != 0 {
			t.Errorf("mutates %v: %s, after %v", mutates, err.Message, err.RetryAfter)
		}
	}
}

// "Unavailable" and "limited" make clients repeat a call by themselves. After a change they would do it twice.
func TestNothingChangesTwice(t *testing.T) {
	soon := func(k core.Kind) error {
		return &core.Error{Kind: k, Message: "try again", RetryAfter: time.Second}
	}
	for _, c := range []struct {
		name    string
		mutates bool
		err     error
		want    core.Kind
	}{
		{"a read", false, soon(core.Unavailable), core.Unavailable},
		{"a change", true, soon(core.Unavailable), core.Upstream},
		{"a change that the tool put off", true, soon(core.Limited), core.Limited},
	} {
		b := newBench(t, allTools, &catalog.Tool{
			Name: "probe", Family: catalog.API, Project: project, Mutates: c.mutates,
			Run: func(context.Context, *catalog.Call) (*catalog.Result, error) { return nil, c.err },
		})
		_, err := b.call("probe", `{}`)
		if err == nil || err.Kind != c.want {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !err.InTool {
			t.Errorf("%s: it looks like a refusal of Gatehouse", c.name)
		}
		again := c.want != core.Upstream
		if (err.RetryAfter > 0) != again || strings.Contains(err.Message, "may have changed something") == again {
			t.Errorf("%s: %s, after %v", c.name, err.Message, err.RetryAfter)
		}
	}
}

// While the audit log refuses new events it still takes ends, but only of what it knows. So an end must say that it is one, and nothing
// else may.
func TestEndsOfWhatWasStarted(t *testing.T) {
	for _, c := range []struct {
		name    string
		mutates bool
		syncErr error
		want    bool
	}{
		{"a read has no start", false, nil, false},
		{"a change", true, nil, true},
		{"a start that may still be stored", true, core.Errorf(core.Unavailable, "wait").Because(fmt.Errorf("%w: %w", audit.ErrUnconfirmed, audit.ErrUnavailable)), true},
		{"a start that was refused", true, core.Errorf(core.Unavailable, "wait").Because(audit.ErrUnavailable), false},
	} {
		b := newBench(t, allTools, &catalog.Tool{Name: "probe", Family: catalog.API, Project: project, Mutates: c.mutates})
		b.audit.syncErr = c.syncErr
		if _, err := b.call("probe", `{}`); (err == nil) != (c.syncErr == nil) {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, e := range b.audit.all() {
			if want := c.want && e.Status != audit.Started; e.Concludes != want {
				t.Errorf("%s: the event %q concludes something: %v", c.name, e.Status, e.Concludes)
			}
		}
	}
}

// The end is written when the client has gone, too.
func TestAuditAfterTheClientLeft(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	b := newBench(t, allTools, &catalog.Tool{Name: "probe", Family: catalog.API, Project: project, Mutates: true, Run: func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	_, err := b.do(ctx, b.request("probe", `{}`))
	if err == nil || err.Kind != core.Timeout || !strings.Contains(err.Message, "may have changed something") {
		t.Fatal(err)
	}
	if e, _ := b.last(); e.Status != audit.Failed || e.Reason != string(cancelled) {
		t.Fatalf("%+v", e)
	}
}

func same(t *testing.T, errs map[string]*core.Error) {
	t.Helper()
	var first *core.Error
	for name, e := range errs {
		if e == nil {
			t.Fatalf("%s: no error", name)
		}
		if first == nil {
			first = e
		}
		if !reflect.DeepEqual(e, first) {
			t.Errorf("answers differ: %+v and (%s) %+v", first, name, e)
		}
	}
}

// Nobody learns from an answer that a tool exists which they may not use, not even from the check of the arguments.
func TestHiddenToolsDoNotExist(t *testing.T) {
	input := json.RawMessage(`{"type":"object","required":["n"]}`)
	b := newBench(t, `[{"action":"tool:call","resource":"tool/mine"}]`,
		&catalog.Tool{Name: "mine", Project: project}, &catalog.Tool{Name: "other_grant", Project: project, InputSchema: input},
		&catalog.Tool{Name: "other_project", Project: foreign, InputSchema: input}, &catalog.Tool{Name: "global", InputSchema: input},
		&catalog.Tool{Name: "scoped", Project: project, InputSchema: input, Scopes: []string{core.ScopeCodeRun}},
		&catalog.Tool{Name: "by_object", InputSchema: input, Target: func(context.Context, map[string]any) (uuid.UUID, map[string]any, error) {
			t.Error("Target was asked for a hidden tool")
			return project, nil, nil
		}})
	errs := map[string]*core.Error{}
	for _, tool := range []string{"nothing", "other_grant", "other_project", "global", "scoped", "by_object", "../../etc", ""} {
		_, errs[tool] = b.call(tool, `{}`)
	}
	same(t, errs)
	if b.has("validate") {
		t.Error("the arguments of a hidden tool were checked")
	}
	// The log knows better.
	for _, e := range b.audit.all() {
		if e.Tool == "other_grant" && e.Reason != "no_user_grant" || e.Tool == "nothing" && e.Reason != string(unknownTool) {
			t.Errorf("%s: %s", e.Tool, e.Reason)
		}
	}
	if _, err := b.call("mine", `{}`); err != nil {
		t.Error(err)
	}
}

// For a tool that is about an object there is one answer for: no such object, an object of others, and a path that the grant
// leaves out.
func TestForeignObjectsDoNotExist(t *testing.T) {
	b := newBench(t, `[{"action":"tool:call","resource":"tool/files_read","where":{"path":"open/**"}}]`, &catalog.Tool{
		Name: "files_read", Family: catalog.Files, Lost: "call files_workspaces",
		Target: func(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
			switch args["workspace"] {
			case "mine":
				return project, map[string]any{"workspace": "mine", "path": strings.TrimPrefix(args["path"].(string), "./")}, nil
			case "foreign":
				return foreign, nil, nil
			case "down":
				return uuid.UUID{}, nil, down()
			case "bad":
				return uuid.UUID{}, nil, core.Errorf(core.Invalid, "a path cannot contain \"..\"")
			}
			return uuid.UUID{}, nil, core.Errorf(core.NotFound, "workspace %v not found", args["workspace"])
		},
	})
	errs := map[string]*core.Error{}
	_, errs["no such workspace"] = b.call("files_read", `{"workspace":"none","path":"open/a"}`)
	_, errs["of others"] = b.call("files_read", `{"workspace":"foreign","path":"open/a"}`)
	_, errs["not granted"] = b.call("files_read", `{"workspace":"mine","path":"closed/a"}`)
	same(t, errs)
	if e := errs["not granted"]; e.Advice != "call files_workspaces" {
		t.Errorf("the advice is %q", e.Advice)
	}
	if b.has("run") || b.has("admit") {
		t.Fatal("it went on")
	}
	for args, kind := range map[string]core.Kind{
		`{"workspace":"down","path":"a"}`: core.Unavailable, `{"workspace":"bad","path":"a"}`: core.Invalid,
	} {
		if _, err := b.call("files_read", args); err == nil || err.Kind != kind {
			t.Errorf("%s: %v", args, err)
		}
	}
	// The policy decides on the spelling that will run.
	if _, err := b.call("files_read", `{"workspace":"mine","path":"./open/a"}`); err != nil {
		t.Error(err)
	}
	if e, d := b.last(); e.Project != project || string(d.Args) != `{"path":"open/a","workspace":"mine"}` {
		t.Errorf("project %v, args %s", e.Project, d.Args)
	}
}

// A tool that lists what the caller can see needs a grant in some project. The event belongs to no project, because the call does not.
func TestToolForAnyProject(t *testing.T) {
	b := newBench(t, allTools, &catalog.Tool{Name: "files_workspaces", Family: catalog.Files, Anywhere: true}, &catalog.Tool{Name: "whoami", Family: catalog.System})
	if _, err := b.call("files_workspaces", `{}`); err != nil {
		t.Error(err)
	}
	if e, _ := b.last(); e.Project != core.NoProject || e.Decision != audit.Allow {
		t.Errorf("%+v", e)
	}
	// Without the mark only a grant that applies everywhere counts, and alice has hers in one project.
	if _, err := b.call("whoami", `{}`); err == nil || err.Kind != core.NotFound {
		t.Errorf("a right in one project was enough for the whole installation: %v", err)
	}
	b = newBench(t, `[{"action":"tool:call","resource":"tool/files_read"}]`, &catalog.Tool{Name: "files_workspaces", Family: catalog.Files, Anywhere: true})
	if _, err := b.call("files_workspaces", `{}`); err == nil || err.Kind != core.NotFound || err.Message != "tool not found" {
		t.Errorf("without any grant: %v", err)
	}
}

// Content beside the arguments is part of the call: a person confirms this content, and an idempotency key belongs to it.
func TestUploadBelongsToTheCall(t *testing.T) {
	var got *catalog.Call
	put := &catalog.Tool{Name: "files_write", Project: project, Mutates: true, TakesUpload: true, Audit: catalog.AuditRedacted, Run: func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
		got = c
		return &catalog.Result{Text: "stored"}, nil
	}}
	b := newBench(t, `[{"action":"tool:call","resource":"tool/*","confirm":"user"}]`, put, &catalog.Tool{Name: "files_move", Project: project, Mutates: true})
	b.decisions.approved = true
	send := func(tool, content string) *core.Error {
		r := b.request(tool, `{"path":"a"}`)
		r.IdempotencyKey, r.Upload = "key", []byte(content)
		b.keys.stored = nil
		_, err := b.do(t.Context(), r)
		return err
	}
	// echo -n hello | sha256sum
	const want = `{"$upload":{"bytes":5,"sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},"path":"a"}`
	if err := send("files_write", "hello"); err != nil {
		t.Fatal(err)
	}
	if string(got.Upload) != "hello" || string(got.Raw) != `{"path":"a"}` || len(got.Args) != 1 {
		t.Errorf("the handler got %q, %s, %v", got.Upload, got.Raw, got.Args)
	}
	if asked := string(b.decisions.asked[0].Args); asked != want {
		t.Errorf("a person decides on %s", asked)
	}
	events := b.audit.all()
	if d := detailOf(t, events[0]); string(d.Args) != want || events[0].BytesIn != len(`{"path":"a"}`)+5 {
		t.Errorf("the audit log has %s, %d bytes", d.Args, events[0].BytesIn)
	}
	if err := send("files_write", "hellO"); err != nil {
		t.Fatal(err)
	}
	if err := send("files_write", ""); err != nil || got.Upload == nil {
		t.Fatalf("an empty file: %v, %v", got.Upload, err)
	}
	c := b.keys.claims
	if c[0].Digest == c[1].Digest || c[1].Digest == c[2].Digest || string(b.decisions.asked[0].Args) == string(b.decisions.asked[1].Args) {
		t.Error("other content counts as the same call")
	}
	got = nil
	if err := send("files_move", "hello"); err == nil || err.Kind != core.Invalid || b.has("run") {
		t.Errorf("a tool that takes no content: %v", err)
	}
}

func TestMissingScopeNamesAll(t *testing.T) {
	tool := &catalog.Tool{Name: "probe", Project: project, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead}}
	b := newBench(t, allTools, tool)
	_, err := b.call("probe", `{}`)
	if err == nil || err.Kind != core.MissingScope || !slices.Equal(err.Scopes, tool.Scopes) || !strings.HasSuffix(err.Message, ": files:read") {
		t.Fatalf("%+v", err)
	}
	err.Scopes[0] = "changed"
	if tool.Scopes[0] != core.ScopeMCP {
		t.Error("the caller got the list of the catalogue itself")
	}
}

func TestDecision(t *testing.T) {
	tool := &catalog.Tool{Name: "probe", Project: project, Version: "of the log", Binding: "v1", InputSchema: json.RawMessage(`{"type":"object","properties":{"n":{"default":5}}}`)}
	b := newBench(t, `[{"action":"tool:call","resource":"tool/*","confirm":"approval"}]`, tool)
	_, err := b.call("probe", `{"b":1.0, "a":9007199254740993}`)
	if err == nil || err.Decision == nil {
		t.Fatal(err)
	}
	if want := (core.Pending{ID: record.String(), Mode: core.ConfirmApproval, URL: "https://gatehouse.example.com/confirm/" + record.String()}); *err.Decision != want {
		t.Errorf("%+v", err.Decision)
	}
	r := b.decisions.asked[0]
	if r.Mode != core.ConfirmApproval || r.Project != project || r.Tool != "probe" || r.Version != "v1" || string(r.Args) != `{"a":9007199254740993,"b":1,"n":5}` {
		t.Errorf("asked for %+v with %s", r, r.Args)
	}
	if _, d := b.last(); d.Approval != record.String() {
		t.Error("the event does not name the decision")
	}
	b.decisions.approved = true
	if _, err := b.call("probe", `{}`); err != nil {
		t.Fatal(err)
	}
	if _, d := b.last(); d.Approval != record.String() {
		t.Error("the event does not name the decision that was used")
	}
}

// A decision counts for the tool as it was and for the very thing that the call was about, and only while whoever approved it could do so again.
func TestDecisionIsBoundToTheTool(t *testing.T) {
	const grants = `[{"action":"tool:call","resource":"tool/*","confirm":"approval"},{"action":"admin:approvals","resource":"approvals"}]`
	workspace := "1"
	tool := &catalog.Tool{
		Name: "probe", Project: project, Version: "of the log", Binding: "v1",
		Target: func(_ context.Context, args map[string]any) (uuid.UUID, map[string]any, error) {
			return project, map[string]any{"workspace": strings.TrimSpace(args["workspace"].(string))}, nil
		},
		Object: func(args map[string]any) string { return args["workspace"].(string) + " is " + workspace },
	}
	b := newBench(t, grants, tool)
	ask := func() approvals.Request {
		t.Helper()
		if _, err := b.call("probe", `{"workspace":" drafts "}`); err == nil || err.Decision == nil {
			t.Fatal(err)
		}
		return b.decisions.asked[len(b.decisions.asked)-1]
	}
	first := ask()
	if first.Version != "v1/drafts is 1" {
		t.Errorf("bound to %q", first.Version)
	}
	workspace = "2"
	if again := ask(); again.Version == first.Version {
		t.Error("another workspace with the same slug is taken for the old one")
	}
	if !first.StillMay(alice) || first.StillMay(bob) || first.StillMay(uuid.UUID{}) || first.StillMay(uuid.NewV7()) {
		t.Error("the right of whoever approved the call is not what the policy says")
	}
}

func TestLimits(t *testing.T) {
	b := newBench(t, `[{"action":"tool:call","resource":"tool/*","limits":{"per_minute":5,"per_day":9,"concurrent":1}}]`, &catalog.Tool{Name: "probe", Project: project})
	if _, err := b.call("probe", `{}`); err != nil {
		t.Fatal(err)
	}
	l, general := b.limiter, "calls/"+b.caller.Key()
	if len(l.rates) != 2 || l.rates[0] != (ratelimit.Rate{Key: general, PerMinute: 600}) || l.rates[1].PerMinute != 5 || l.rates[1].Key == general {
		t.Errorf("rates %+v", l.rates)
	}
	if len(l.slots) != 2 || l.slots[0] != (ratelimit.Slot{Key: general, Max: 20}) || l.slots[1].Max != 1 {
		t.Errorf("slots %+v", l.slots)
	}
	if len(l.quotas) != 1 || l.quotas[0].Max != 9 {
		t.Errorf("quotas %+v", l.quotas)
	}
}

func TestReplicaLimit(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	b := newBench(t, allTools, &catalog.Tool{Name: "slow", Project: project, Run: func(context.Context, *catalog.Call) (*catalog.Result, error) {
		entered <- struct{}{}
		<-release
		return &catalog.Result{}, nil
	}})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _, _ = b.engine.Call(t.Context(), b.request("slow", `{}`)) })
		<-entered
	}
	_, err := b.call("slow", `{}`)
	if err == nil || err.Kind != core.Unavailable || err.RetryAfter <= 0 {
		t.Errorf("the fifth call: %v", err)
	}
	if got := b.count("gatehouse_tool_calls_running", "family="); got != 4 {
		t.Errorf("%v calls run, says the metric", got)
	}
	close(release)
	wg.Wait()
	if n := b.engine.running.Load(); n != 0 {
		t.Errorf("%d places were not given back", n)
	}
}

func TestDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run := func(f catalog.Handler, mutates bool) (*catalog.Result, *core.Error, *bench) {
			b := newBench(t, allTools, &catalog.Tool{Name: "probe", Project: project, Timeout: 3 * time.Second, Mutates: mutates, Run: f})
			res, err := b.call("probe", `{}`)
			return res, err, b
		}
		began := time.Now()
		_, err, b := run(func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
			<-ctx.Done()
			return nil, fmt.Errorf("read: %w", ctx.Err())
		}, true)
		if err == nil || err.Kind != core.Timeout || err.Message != "the tool did not finish in 3s; it may have changed something, look before you repeat it" {
			t.Errorf("late: %v", err)
		}
		if took := time.Since(began); took != 3*time.Second {
			t.Errorf("it took %v", took)
		}
		if e, _ := b.last(); e.Reason != string(timedOut) {
			t.Error(e.Reason)
		}
		// What a tool finished is not thrown away because the clock ran out meanwhile.
		res, err, _ := run(func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
			<-ctx.Done()
			return &catalog.Result{Text: "done"}, nil
		}, true)
		if err != nil || res.Text != "done" {
			t.Errorf("a result that arrived: %v, %v", res, err)
		}
		// A definite answer of the tool is worth more than "too late".
		_, err, _ = run(func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
			<-ctx.Done()
			return nil, core.Errorf(core.Conflict, "changed in between")
		}, false)
		if err == nil || err.Kind != core.Conflict {
			t.Errorf("a definite error: %v", err)
		}
	})
}

func TestDefaultDeadline(t *testing.T) {
	b := newBench(t, allTools, &catalog.Tool{Name: "probe", Project: project, Run: func(ctx context.Context, _ *catalog.Call) (*catalog.Result, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > time.Minute || time.Until(d) < 50*time.Second {
			t.Errorf("deadline %v, %v", d, ok)
		}
		return &catalog.Result{}, nil
	}})
	if _, err := b.call("probe", `{}`); err != nil {
		t.Fatal(err)
	}
}

const ghToken = "ghp_0123456789abcdefghijABCDEFGHIJ012345"

// Nothing that a caller sent or a tool returned may stand in the log, and no credential in an answer.
func TestSecretsStayInside(t *testing.T) {
	b := newBench(t, allTools,
		&catalog.Tool{Name: "result", Project: project, Run: func(context.Context, *catalog.Call) (*catalog.Result, error) {
			return &catalog.Result{Text: "token " + ghToken, Structured: json.RawMessage(`{"t":"` + ghToken + `"}`), Blobs: []catalog.Blob{{Data: []byte(ghToken)}}}, nil
		}},
		&catalog.Tool{Name: "refusal", Project: project, Run: func(context.Context, *catalog.Call) (*catalog.Result, error) {
			return nil, core.Errorf(core.Upstream, "the host said: bad token %s", ghToken).Because(errors.New("GET https://git.example.com: " + ghToken))
		}},
		&catalog.Tool{Name: "explosion", Project: project, Run: func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
			panic(fmt.Sprintf("cannot handle %v", c.Args))
		}},
		&catalog.Tool{Name: "progress", Project: project, Run: func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
			c.Progress(1, 2, "using "+ghToken)
			return &catalog.Result{}, nil
		}})
	said := ""
	for _, tool := range []string{"result", "refusal", "explosion", "progress"} {
		r := b.request(tool, `{"note":"private words","password":"hunter2","t":"`+ghToken+`"}`)
		r.Progress = func(_, _ float64, text string) { said += text }
		res, err := b.do(t.Context(), r)
		out, _ := json.Marshal([]any{res, err})
		if strings.Contains(string(out), ghToken) || strings.Contains(string(out), "Z2hwXz") {
			t.Errorf("%s: %s", tool, out)
		}
	}
	if said != "using [masked: github token]" {
		t.Errorf("progress said %q", said)
	}
	for _, secret := range []string{ghToken, "private words", "hunter2"} {
		if strings.Contains(b.log.String(), secret) {
			t.Errorf("the log has %q: %s", secret, b.log)
		}
	}
	for _, e := range b.audit.all() {
		if strings.Contains(string(e.Detail), ghToken) || strings.Contains(string(e.Detail), "hunter2") {
			t.Errorf("the audit log has a secret: %s", e.Detail)
		}
	}
	if !strings.Contains(b.log.String(), `"panic":"string"`) || b.count("gatehouse_tool_panics_total") != 1 {
		t.Errorf("the panic was not reported: %s", b.log)
	}
	if n := b.count("gatehouse_tool_masked_total", "kind=github token"); n != 3 {
		t.Errorf("%v masked", n)
	}
}

func TestAuditEvent(t *testing.T) {
	tool := &catalog.Tool{Name: "probe", Family: catalog.Stored, Declares: &catalog.Capabilities{}, Project: project, Version: "sha-1"}
	b := newBench(t, allTools, tool)
	b.snapshots.snap.Catalog.Get("probe").Run = func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
		b.now = b.now.Add(3 * time.Second)
		c.Args["n"] = "changed by the handler"
		return &catalog.Result{Text: "12345", Truncated: true}, nil
	}
	r := b.request("probe", `{"n":1}`)
	r.ID, r.TraceID = uuid.NewV7(), [16]byte{1, 2, 3}
	if _, err := b.do(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	events := b.audit.all()
	first, last := events[0], events[1]
	for _, e := range events {
		if e.RequestID != r.ID || e.TraceID != r.TraceID || e.User != alice || e.Agent != helper || e.Project != project || e.Action != "tool:call" ||
			e.Tool != "probe" || e.Resource != "tool/probe" || e.Decision != audit.Allow || e.PolicyVersion != 7 || e.BytesIn != 7 {
			t.Errorf("%+v", e)
		}
	}
	if first.Status != audit.Started || first.OccurredAt != noon || last.Duration != 3*time.Second || last.BytesOut != 5 {
		t.Errorf("%+v\n%+v", first, last)
	}
	d1, d2 := detailOf(t, first), detailOf(t, last)
	if string(d1.Args) != `{"n":1}` || d1.Via != "mcp" || d1.ToolVersion != "sha-1" || d1.Grant != "grant-1" || d1.Client != "client-1" || d1.Credential != core.AccessToken {
		t.Errorf("%+v", d1)
	}
	if d2.Args != nil || !d2.Truncated {
		t.Errorf("the second event: %+v", d2)
	}

	// Names that a caller made up are cut, and denials say so.
	_, _ = b.call(strings.Repeat("x", 4000)+"\xff", `{}`)
	if e, d := b.last(); len(e.Tool) > 140 || e.Decision != audit.Deny || d.ArgsSHA == "" || d.Args != nil {
		t.Errorf("%+v %+v", e, d)
	}
	if n := b.count("gatehouse_tool_calls_total", "family=other", "result=refused", "tool=other"); n != 1 {
		t.Errorf("%v unknown tools were counted", n)
	}
	if b.count("gatehouse_tool_calls_total", "family=stored", "result=ok", "tool=probe") != 1 || b.count("gatehouse_tool_call_seconds", "family=stored", "tool=probe") != 1 {
		t.Error("the call was not counted")
	}
}

// The log keeps what the schema says about wrong arguments, and never their values.
func TestAuditOfWrongArguments(t *testing.T) {
	b := newBench(t, allTools, &catalog.Tool{
		Name: "strict", Family: catalog.API, Project: project, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}}}`),
	})
	if _, err := b.call("strict", `{"n":"a-private-value"}`); !core.Is(err, core.Invalid) {
		t.Fatal(err)
	}
	if e, d := b.last(); !strings.Contains(d.Invalid, `"n"`) || !strings.Contains(d.Invalid, "integer") || strings.Contains(string(e.Detail), "a-private-value") {
		t.Errorf("%s", e.Detail)
	}
}

// A handler that reports from a goroutine which outlives it must not write into an answer that is finished.
func TestNoProgressAfterTheEnd(t *testing.T) {
	var late func(float64, float64, string)
	b := newBench(t, allTools, &catalog.Tool{Name: "probe", Project: project, Run: func(_ context.Context, c *catalog.Call) (*catalog.Result, error) {
		c.Progress(1, 2, "half")
		late = c.Progress
		return &catalog.Result{}, nil
	}})
	var got []string
	r := b.request("probe", `{}`)
	r.Progress = func(_, _ float64, text string) { got = append(got, text) }
	if _, err := b.do(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	late(2, 2, "late")
	if !slices.Equal(got, []string{"half"}) {
		t.Errorf("%q", got)
	}
	if _, err := b.call("probe", `{}`); err != nil { // nobody listens
		t.Error(err)
	}
}

func TestNewChecksItsParts(t *testing.T) {
	good := newBench(t, allTools).engine.o
	good.Metrics = nil
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*Options){
		"snapshots": func(o *Options) { o.Snapshots = nil }, "limiter": func(o *Options) { o.Limiter = nil },
		"decisions": func(o *Options) { o.Decisions = nil }, "keys": func(o *Options) { o.Idempotency = nil },
		"audit": func(o *Options) { o.Audit = nil }, "timeout": func(o *Options) { o.MCP.CallTimeout = 0 },
		"output": func(o *Options) { o.MCP.MaxOutput = 0 }, "body": func(o *Options) { o.MCP.MaxBody = 0 },
		"rate": func(o *Options) { o.Limits.CallsPerMinute = 0 }, "slots": func(o *Options) { o.Limits.Concurrent = 0 },
		"total": func(o *Options) { o.Limits.ConcurrentTotal = 0 }, "address": func(o *Options) { o.PublicURL = "" },
	} {
		o := good
		spoil(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: an engine without it", name)
		}
	}
}

// The time that Gatehouse adds is without the time of the tool, and with what came before the call: the token had to be checked.
func TestTimeAdded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slow := func(context.Context, *catalog.Call) (*catalog.Result, error) {
			time.Sleep(3 * time.Second)
			return &catalog.Result{}, nil
		}
		b := newBench(
			t, allTools, &catalog.Tool{Name: "look", Project: project, Run: slow}, &catalog.Tool{Name: "change", Project: project, Mutates: true, Run: slow},
			&catalog.Tool{Name: "hidden", Project: uuid.MustParse("00000000-0000-7000-8000-0000000000f9")},
		)
		const metric = "gatehouse_tool_call_added_seconds"
		arrived := func(tool string, before time.Duration) {
			r := b.request(tool, `{}`)
			r.Received = time.Now().Add(-before)
			_, _ = b.do(t.Context(), r)
		}
		arrived("look", 4*time.Millisecond)
		arrived("look", 7*time.Millisecond)
		arrived("change", 12*time.Millisecond)
		arrived("hidden", time.Millisecond) // it did not run
		if _, err := b.call("look", `{}`); err != nil {
			t.Error(err)
		}
		if got := b.count(metric, "waited=false"); got != 2 {
			t.Errorf("%v calls that waited for nothing", got)
		}
		if got := b.count(metric, "waited=true"); got != 1 {
			t.Errorf("%v calls that waited for the audit log", got)
		}
		families, err := b.metrics.Gather()
		if err != nil {
			t.Fatal(err)
		}
		got := 0.0
		for _, f := range families {
			for _, m := range f.GetMetric() {
				if f.GetName() == metric {
					got += m.GetHistogram().GetSampleSum()
				}
			}
		}
		if got < .0229 || got > .0231 {
			t.Errorf("the three calls took %v s more than their tools", got)
		}
	})
}
