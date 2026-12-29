package invoke

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
	"example.com/gatehouse/internal/telemetry"
)

const (
	prepareTime = 10 * time.Second // for everything before the handler runs
	finishTime  = 5 * time.Second  // for each write after it, also when the client is gone
	leaseMargin = 30 * time.Second // added to the deadline of a call, for its idempotency key
	maxDepth    = 2                // a stored tool, a tool that it uses, and one to spare
)

// Snapshots gives the current policy and catalogue, and says whether a credential still counts. snapshot.Holder fits.
type Snapshots interface {
	Get() (*snapshot.Snapshot, error)
	Valid(p *core.Principal) bool
}

// Decisions are the calls that wait for a person. approvals.Store fits.
type Decisions interface {
	Take(ctx context.Context, p *core.Principal, r approvals.Request) (id uuid.UUID, ok bool, err error)
	UseStanding(ctx context.Context, p *core.Principal, r approvals.Request, days int) (id uuid.UUID, ok bool, err error)
	Open(ctx context.Context, p *core.Principal, r approvals.Request) (id uuid.UUID, err error)
}

// Options are the parts that an Engine works with. All but the last group are required.
type Options struct {
	Snapshots   Snapshots
	Limiter     ratelimit.Limiter
	Decisions   Decisions
	Idempotency Idempotency
	Audit       audit.Recorder

	Limits    config.Limits
	MCP       config.MCP // CallTimeout, MaxOutput and MaxBody
	PublicURL string     // the page of a decision is PublicURL/confirm/<id>

	Log     *slog.Logger          // nil: no log
	Metrics prometheus.Registerer // nil: nobody sees the figures
	Tracer  trace.Tracer          // nil: no spans
	Now     func() time.Time      // nil: time.Now
}

// Engine is the Invoker. It starts no goroutines: a call runs in the goroutine of whoever asked for it.
type Engine struct {
	o       Options
	metrics *metrics
	running atomic.Int64 // calls from outside that were admitted
	frames  sync.Map     // *catalog.Call to *frame, for calls whose handler runs now
}

var _ Invoker = (*Engine)(nil)

// New checks the options.
func New(o Options) (*Engine, error) {
	switch {
	case o.Snapshots == nil || o.Limiter == nil || o.Decisions == nil || o.Idempotency == nil || o.Audit == nil:
		return nil, errors.New("invoke: a part is missing")
	case o.MCP.CallTimeout <= 0 || o.MCP.MaxOutput <= 0 || o.MCP.MaxBody <= 0:
		return nil, errors.New("invoke: call_timeout, max_output and max_body must be set")
	case o.Limits.CallsPerMinute <= 0 || o.Limits.Concurrent <= 0 || o.Limits.ConcurrentTotal <= 0:
		return nil, errors.New("invoke: calls_per_minute, concurrent and concurrent_total must be set")
	case !strings.HasPrefix(o.PublicURL, "http"):
		return nil, errors.New("invoke: the public address must be set")
	}
	o.PublicURL = strings.TrimRight(o.PublicURL, "/")
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Tracer == nil {
		o.Tracer = noop.NewTracerProvider().Tracer("")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	m, err := newMetrics(o.Metrics)
	if err != nil {
		return nil, err
	}
	return &Engine{o: o, metrics: m}, nil
}

// reason says in one word what became of a call, for the audit log and the metrics. For a refusal by the policy it is an
// authz.Reason.
type reason string

const (
	noPrincipal      reason = "no_principal"
	noSnapshot       reason = "policy_unavailable"
	callerEnded      reason = "caller_ended"   // Within names a call that does not run
	callerStopped    reason = "caller_stopped" // the right to the call that this one is made from was taken away since it began
	tooDeep          reason = "too_deep"
	notDeclared             = reason(authz.NotDeclared)
	unknownTool      reason = "unknown_tool"
	noValidator      reason = "no_validator"
	tooLargeArgs     reason = "arguments_too_large"
	invalidArgs      reason = "invalid_arguments"
	noObject         reason = "object_not_found"
	replicaFull      reason = "replica_full"
	limited          reason = "limited"
	keyRefused       reason = "idempotency_key"
	needsConfirm     reason = "needs_confirmation"
	needsApproval    reason = "needs_approval"
	deniedByPerson   reason = "denied_by_person"
	noDecision       reason = "decision_unavailable"
	auditUnavailable reason = "audit_unavailable"
	cancelled        reason = "cancelled"
	timedOut         reason = "timeout"
	panicked         reason = "panic"
	emptyResult      reason = "no_result"
	toolError        reason = "tool_error" // the tool ran and says that it failed
	tooLargeResult   reason = "result_too_large"
	notJSON          reason = "result_not_json"
	schemaMismatch   reason = "result_schema"
	noRoom           reason = "no_room"  // too many large results are on their way to their callers
	replayed         reason = "replayed" // the outcome of an earlier call with the same idempotency key
	internal         reason = "internal"
)

// call is the state of one Call on its way through the steps.
type call struct {
	e     *Engine
	r     Request
	p     *core.Principal
	start time.Time

	parent  *frame
	through *through // set for a call that came with tool_invoke
	snap    *snapshot.Snapshot
	tool    *catalog.Tool // set once the caller may know that it exists
	audited *catalog.Tool // the same, but set as soon as it was found
	args    map[string]any
	raw     json.RawMessage // canonical encoding of args
	whole   map[string]any  // args, and what identifies the upload if there is one
	bound   json.RawMessage // canonical encoding of whole: what decisions, idempotency keys and the audit log are about
	project uuid.UUID
	asked   authz.Query // what the policy was asked about this call
	policy  authz.Decision
	slots   []string
	claim   *Claim
	taken   uuid.UUID // the decision that was used
	stands  uuid.UUID // the standing permission that was used instead of one

	reason    reason
	invalid   string        // what the schema of the tool says about the arguments
	logged    bool          // the cause of the failure is in the log
	noted     bool          // argsDetail and argsSHA are set
	begun     bool          // the audit log took the started event, so it must also get an end
	announced bool          // the started event is stored
	ran       bool          // the handler was entered
	frame     *frame        // set when it was
	own       time.Duration // what the handler took
	replay    bool          // the outcome is that of an earlier call
	out       output

	argsDetail json.RawMessage
	argsSHA    string
}

// Call runs the steps of the package comment in order. Whatever happens, the audit log gets the outcome before the caller does.
func (e *Engine) Call(ctx context.Context, r Request) (*catalog.Result, error) {
	c := &call{e: e, r: r, p: r.Principal, start: e.o.Now()}
	if c.r.ID == (uuid.UUID{}) {
		c.r.ID = uuid.NewV7()
	}
	ctx = telemetry.WithRequestID(ctx, c.r.ID)
	ctx, span := e.o.Tracer.Start(ctx, "tool call", trace.WithSpanKind(trace.SpanKindInternal))
	defer span.End()
	if c.r.TraceID == ([16]byte{}) {
		c.r.TraceID = telemetry.TraceID(ctx)
	}

	res, err := c.guarded(ctx)
	if err == nil {
		err = c.room(res)
	}
	public := c.public(ctx, err)
	if err := c.finish(ctx, span, public); err != nil {
		return nil, err
	}
	if public != nil {
		return nil, public
	}
	return res, nil
}

// guarded turns a panic of anything but the handler, which has its own guard, into an error.
func (c *call) guarded(ctx context.Context) (res *catalog.Result, err error) {
	defer func() {
		if v := recover(); v != nil {
			res, err = nil, c.panicked(ctx, v)
		}
	}()
	return c.steps(ctx)
}

func (c *call) panicked(ctx context.Context, v any) error {
	c.reason = panicked
	c.e.metrics.panics.Inc()
	what := fmt.Sprintf("%T", v)
	if e, ok := v.(runtime.Error); ok { // ours to read; other values can hold arguments
		what = e.Error()
	}
	c.e.o.Log.ErrorContext(ctx, "a tool call panicked", "tool", c.r.toolName(), "panic", what, "stack", string(debug.Stack()))
	return &core.Error{Kind: core.Internal, Message: "internal error"}
}

// steps is the path of a call. Everything up to announce can refuse it, and nothing before run has changed anything.
func (c *call) steps(ctx context.Context) (*catalog.Result, error) {
	pre, cancel := context.WithTimeout(ctx, prepareTime)
	defer cancel()
	if err := c.resolve(ctx); err != nil {
		return nil, err
	}
	if c.tool.Name == catalog.InvokeTool {
		if err := c.unwrap(pre); err != nil {
			return nil, err
		}
	}
	if err := c.validate(pre); err != nil {
		return nil, c.through.advise(err, c.tool)
	}
	if err := c.authorize(); err != nil {
		return nil, err
	}
	release, err := c.admit(pre)
	if err != nil {
		return nil, err
	}
	defer release()
	if res, done, err := c.remember(pre); done || err != nil {
		return res, err
	}
	defer c.forget(ctx) // unless it ran
	if err := c.confirm(pre); err != nil {
		return nil, err
	}
	if err := c.announce(pre); err != nil {
		return nil, err
	}
	res, err := c.run(ctx)
	if err == nil {
		res, err = c.filter(res)
	}
	return res, c.keep(ctx, res, err)
}

// resolve finds the tool. For a caller without any grant for it, it does not exist, and nothing that takes time happens
// before that is clear.
func (c *call) resolve(ctx context.Context) error {
	if c.p == nil {
		c.reason = noPrincipal
		return core.Errorf(core.Unauthenticated, "authentication is required")
	}
	if err := c.enter(ctx); err != nil {
		return err
	}
	snap, err := c.e.o.Snapshots.Get()
	if err != nil {
		c.reason = noSnapshot
		return err
	}
	c.snap = snap
	if c.parent != nil {
		if err := c.e.still(snap, c.parent); err != nil {
			c.reason = callerStopped
			return err
		}
	}
	return c.find()
}

// find looks up the tool that the request names.
func (c *call) find() error {
	if err := c.declaredTool(); err != nil {
		return err
	}
	t := c.snap.Catalog.Get(c.r.Tool)
	if t == nil {
		c.reason = unknownTool
		return core.Missing("tool")
	}
	c.audited, c.project = t, t.Project
	if !c.visible(t) {
		c.reason = reason(cmp.Or(c.policy.Reason, authz.NoUserGrant))
		return core.Missing("tool")
	}
	c.tool = t
	return nil
}

// visible reports whether some call of the tool could be allowed. For a tool whose project depends on the arguments, a grant
// in any project counts.
func (c *call) visible(t *catalog.Tool) bool {
	d := c.snap.Policy.Decide(c.p, &authz.Query{Action: core.ToolCall, Resource: resource(t), Project: t.Project, Now: c.start})
	if d.Visible {
		return true
	}
	c.policy = d
	if t.Target == nil && !t.Anywhere {
		return false
	}
	// As if the token had the scopes, because "your token lacks a scope" is a better answer than "not found".
	p := *c.p
	p.Scopes = slices.Sorted(slices.Values(slices.Concat(p.Scopes, t.Scopes)))
	_, ok := slices.BinarySearch(c.snap.Policy.VisibleTools(&p, c.start), t.Name)
	return ok
}

func resource(t *catalog.Tool) string { return "tool/" + t.Name }

// validate decodes the arguments, fills in defaults and lets the tool put them into their one accepted spelling.
func (c *call) validate(ctx context.Context) error {
	if int64(len(c.r.Args)) > c.e.o.MCP.MaxBody {
		c.reason = tooLargeArgs
		return core.Errorf(core.TooLarge, "the arguments are larger than %d bytes", c.e.o.MCP.MaxBody)
	}
	if c.r.Upload != nil && !c.tool.TakesUpload {
		c.reason = invalidArgs
		return core.Errorf(core.Invalid, "the tool %s takes no content beside its arguments", c.tool.Name)
	}
	if c.tool.Input == nil {
		c.reason = noValidator
		return fmt.Errorf("the tool %s has no input schema", c.tool.Name)
	}
	args, err := c.tool.Input.Decode(c.r.Args)
	if err != nil {
		c.invalid = strings.ToValidUTF8(cutText(core.Public(err).Message, 1000), "\ufffd")
		return c.refuse(invalidArgs, err)
	}
	if c.tool.Target != nil {
		project, normal, err := c.tool.Target(ctx, args)
		if err != nil {
			return c.untargeted(err)
		}
		c.project = project
		if normal != nil {
			args = normal
		}
	}
	raw, err := Canonical(args)
	if err != nil {
		c.reason = internal
		return fmt.Errorf("encode the arguments: %w", err)
	}
	c.args, c.raw, c.whole, c.bound = args, raw, args, raw
	if c.r.Upload != nil {
		return c.bindUpload()
	}
	return nil
}

// uploadArg stands for the upload among the arguments. No property of a tool that takes one has this name.
const uploadArg = "$upload"

func (c *call) bindUpload() (err error) {
	sum := sha256.Sum256(c.r.Upload)
	c.whole = maps.Clone(c.args)
	c.whole[uploadArg] = map[string]any{"bytes": int64(len(c.r.Upload)), "sha256": hex.EncodeToString(sum[:])}
	if c.bound, err = Canonical(c.whole); err != nil {
		c.reason = internal
		return fmt.Errorf("encode the arguments: %w", err)
	}
	return nil
}

// untargeted answers for an object that could not be found. Whether it exists is not said: the text is that of an object
// that the caller may not use.
func (c *call) untargeted(err error) error {
	var e *core.Error
	if errors.As(err, &e) {
		switch e.Kind {
		case core.Invalid, core.TooLarge:
			c.reason = invalidArgs
			return err
		case core.Unavailable, core.Timeout, core.Internal:
			return err
		}
		c.reason = noObject
		return absent()
	}
	return err
}

// refuse notes why, unless a part of Gatehouse is down or the client is gone: then the error says it.
func (c *call) refuse(why reason, err error) error {
	if !core.Is(err, core.Unavailable) && !errors.Is(err, context.Canceled) {
		c.reason = why
	}
	return err
}

func absent() *core.Error {
	return core.Errorf(core.NotFound, "not found, or not allowed with these arguments")
}

// authorize asks the policy, with the arguments that will run.
func (c *call) authorize() error {
	if err := c.declaredObjects(); err != nil {
		return err
	}
	c.asked = authz.Query{
		Action: core.ToolCall, Resource: resource(c.tool), Project: c.project, Args: c.args, Scopes: c.tool.Scopes, Now: c.start,
		Anywhere: c.tool.Anywhere,
	}
	c.policy = c.snap.Policy.Decide(c.p, &c.asked)
	d := &c.policy
	if d.Allowed {
		c.through.tighten(d)
		return nil
	}
	c.reason = reason(d.Reason)
	switch {
	case len(d.MissingScopes) > 0:
		return &core.Error{
			Kind: core.MissingScope, Scopes: slices.Clone(c.tool.Scopes),
			Message: "the token does not have the scopes for this tool: " + strings.Join(d.MissingScopes, " "),
		}
	case c.tool.Target != nil:
		return absent()
	case !d.Visible:
		return core.Missing("tool")
	}
	return core.Errorf(core.Forbidden, "not allowed with these arguments, from this network or at this time")
}

// admit takes a place on this replica and asks for all limits at once. A call made by a tool counts neither against the
// replica nor against the general limits, because the call from outside does.
func (c *call) admit(ctx context.Context) (release func(), err error) {
	var rates []ratelimit.Rate
	var slots []ratelimit.Slot
	var quotas []ratelimit.Quota
	general := "calls/" + c.p.Key()
	leave := func() {}
	if c.parent == nil {
		if c.e.running.Add(1) > int64(c.e.o.Limits.ConcurrentTotal) {
			c.e.running.Add(-1)
			c.reason = replicaFull
			e := core.Errorf(core.Unavailable, "the server is busy, try again")
			e.RetryAfter = time.Second
			return nil, e
		}
		leave = func() { c.e.running.Add(-1) }
		rates = append(rates, ratelimit.Rate{Key: general, PerMinute: c.e.o.Limits.CallsPerMinute})
		slots = append(slots, ratelimit.Slot{Key: general, Max: c.e.o.Limits.Concurrent})
	}
	for _, l := range c.policy.Limits {
		if l.PerMinute > 0 {
			rates = append(rates, ratelimit.Rate{Key: l.Key, PerMinute: l.PerMinute})
		}
		if l.PerDay > 0 {
			quotas = append(quotas, ratelimit.Quota{Key: l.Key, Max: int64(l.PerDay)})
		}
		// A grant for one call at a time must not stop a tool from calling another one that the same grant allows.
		if l.Concurrent > 0 && !c.parent.holds(l.Key) {
			slots = append(slots, ratelimit.Slot{Key: l.Key, Max: l.Concurrent})
		}
	}
	if len(rates)+len(slots)+len(quotas) == 0 {
		return leave, nil
	}
	admitted := false
	defer func() { // also when the limiter panics
		if !admitted {
			leave()
		}
	}()
	free, err := c.e.o.Limiter.Admit(ctx, rates, slots, quotas)
	if err != nil {
		return nil, c.refuse(limited, err)
	}
	admitted = true
	for _, s := range slots {
		c.slots = append(c.slots, s.Key)
	}
	return func() { free(); leave() }, nil
}

// remember claims the idempotency key of a changing call, or finds the outcome of the call that had it first.
func (c *call) remember(ctx context.Context) (res *catalog.Result, done bool, err error) {
	if c.r.IdempotencyKey == "" || !c.tool.Mutates {
		return nil, false, nil
	}
	claim := &Claim{
		Principal: c.p.Key(), Tool: c.tool.Name, Key: c.r.IdempotencyKey, Digest: sha256.Sum256(c.bound), Lease: c.timeout() + leaseMargin,
		Repeatable: c.tool.Idempotent,
	}
	outcome, err := c.e.o.Idempotency.Begin(ctx, claim)
	if err != nil {
		return nil, false, c.refuse(keyRefused, err)
	}
	if outcome == nil {
		c.claim = claim
		return nil, false, nil
	}
	c.reason, c.replay = replayed, true
	res, failure, err := decodeOutcome(outcome)
	if err != nil {
		return nil, true, fmt.Errorf("decode the outcome of an earlier call: %w", err)
	}
	if failure != nil {
		if failure.Kind == core.Limited || failure.Kind == core.Unavailable {
			failure.Kind = core.Upstream // clients repeat those two by themselves, which never helps with the same key
		}
		return nil, true, failure
	}
	c.out = output{result: res, size: size(res)}
	return res, true, nil
}

// forget gives the idempotency key back when nothing ran.
func (c *call) forget(ctx context.Context) {
	if c.claim == nil || c.ran {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTime)
	defer cancel()
	if err := c.e.o.Idempotency.Release(ctx, c.claim); err != nil {
		c.e.o.Log.WarnContext(ctx, "an idempotency key could not be released", "tool", c.tool.Name, "error", err)
	}
}

// confirm uses up the decision of a person, if the grant demands one, or asks for it. A decision about this very call comes before a standing permission:
// it was made for that, and would otherwise be left for another time.
func (c *call) confirm(ctx context.Context) error {
	mode := c.policy.Confirm
	if mode == core.ConfirmNone {
		return nil
	}
	c.reason = needsConfirm
	if mode != core.ConfirmUser {
		c.reason = needsApproval
	}
	if c.fromProgram() {
		return core.Errorf(core.Forbidden, "a person has to decide about each call of %s, and a stored tool cannot wait for that: call %[1]s itself", c.tool.Name)
	}
	r := approvals.Request{Mode: mode, Project: c.project, Tool: c.tool.Name, Version: c.tool.Bound(c.args), Args: c.bound, StillMay: c.approves}
	id, ok, err := c.e.o.Decisions.Take(ctx, c.p, r)
	if err != nil {
		c.reason = noDecision
		return err
	}
	if ok {
		c.taken, c.reason = id, ""
		return nil
	}
	if mode == core.ConfirmUser && c.policy.RememberDays > 0 {
		if id, ok, err = c.e.o.Decisions.UseStanding(ctx, c.p, r, c.policy.RememberDays); err != nil {
			c.reason = noDecision
			return err
		}
		if ok {
			c.stands, c.reason = id, ""
			return nil
		}
	}
	if id, err = c.e.o.Decisions.Open(ctx, c.p, r); err != nil {
		if c.reason = noDecision; errors.Is(err, approvals.ErrDenied) {
			c.reason = deniedByPerson
		}
		return err
	}
	text := "a person has to confirm this call first"
	if mode != core.ConfirmUser {
		text = "somebody else has to approve this call first"
	}
	return &core.Error{
		Kind: core.NeedsDecision, Message: text + ", then make the same call again",
		Decision: &core.Pending{ID: id.String(), Mode: mode, URL: c.e.o.PublicURL + "/confirm/" + id.String()},
	}
}

// approves reports whether somebody may approve calls of this project now. Under which conditions their right counts was asked when they decided.
func (c *call) approves(who uuid.UUID) bool {
	q := authz.Query{Action: core.AdminApprovals, Resource: "approvals", Project: c.project, Now: c.start}
	return c.snap.Policy.Decide(&core.Principal{UserID: who, Credential: core.Session}, &q).Visible
}

func (c *call) timeout() time.Duration { return cmp.Or(c.tool.Timeout, c.e.o.MCP.CallTimeout) }

// run enters the handler. The deadline works through the context: a handler that ignores it keeps its slot until it returns.
func (c *call) run(ctx context.Context) (*catalog.Result, error) {
	if err := ctx.Err(); err != nil {
		c.reason = cancelled
		return nil, err
	}
	limit := c.timeout()
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	inner := &catalog.Call{
		Tool: c.tool, Principal: c.p, Args: c.args, Raw: c.raw, Upload: c.r.Upload, Project: c.project, ID: c.r.ID, Depth: c.depth(),
	}
	progress, stop := c.progress()
	defer stop()
	inner.Progress = progress
	f := &frame{parent: c.parent, call: inner, asked: c.asked, slots: c.slots}
	c.e.frames.Store(inner, f)
	defer c.e.frames.Delete(inner)
	running := c.e.metrics.running.WithLabelValues(string(c.tool.Family))
	running.Inc()
	defer running.Dec()

	c.ran, c.frame = true, f
	if c.tool.Mutates {
		for p := c.parent; p != nil; p = p.parent {
			p.changed.Store(true)
		}
	}
	res, err := c.handle(context.WithValue(rctx, frameKey{}, f), inner)
	switch {
	case err == nil && res == nil:
		c.reason = emptyResult
		return nil, fmt.Errorf("the tool %s returned nothing", c.tool.Name)
	case err == nil:
		return res, nil // also after the deadline: what was done was done, and a client must not repeat it
	case c.reason == panicked || definite(err):
		return nil, err
	case ctx.Err() != nil:
		c.reason = cancelled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			c.reason = timedOut
		}
		return nil, core.Errorf(core.Timeout, "the call was cancelled%s", c.perhaps()).Because(err)
	case errors.Is(rctx.Err(), context.DeadlineExceeded):
		c.reason = timedOut
		return nil, core.Errorf(core.Timeout, "the tool did not finish in %v%s", limit, c.perhaps()).Because(err)
	}
	return nil, err
}

func (c *call) handle(ctx context.Context, inner *catalog.Call) (res *catalog.Result, err error) {
	defer func() {
		if v := recover(); v != nil {
			res, err = nil, c.panicked(ctx, v)
		}
	}()
	start := time.Now()
	defer func() { c.own = time.Since(start) }()
	return c.tool.Run(ctx, inner)
}

// changed reports whether something that changes things was started: this tool, or one that it called.
func (c *call) changed() bool {
	return c.ran && (c.tool.Mutates && !c.notRun() || c.frame.changed.Load())
}

// notRun reports that the handler of a stored tool was entered, but its program was not.
func (c *call) notRun() bool {
	return c.ran && c.frame.call.Ran != nil && c.frame.call.Ran.Outcome == catalog.NotRun && !c.frame.changed.Load()
}

// programChanged reports whether a program that has failed had called something before that changes things.
func (c *call) programChanged() bool {
	ran := c.frame.call.Ran
	return ran != nil && (ran.KVWrites > 0 || c.frame.changed.Load())
}

// perhaps warns that a changing call can have worked although it has no result.
func (c *call) perhaps() string {
	if c.changed() {
		return "; it may have changed something, look before you repeat it"
	}
	return ""
}

// definite reports whether an error is an answer of the tool, and not a sign that something broke or was cut off.
func definite(err error) bool {
	var e *core.Error
	return errors.As(err, &e) && (e.Kind == core.Limited || !passes(e.Kind))
}

// passes reports whether the same call can go well later.
func passes(k core.Kind) bool {
	switch k {
	case core.Limited, core.Timeout, core.Unavailable, core.Upstream, core.Internal:
		return true
	}
	return false
}

func (c *call) filter(r *catalog.Result) (*catalog.Result, error) {
	o, err, why := filter(c.tool, r, int(min(c.e.o.MCP.MaxOutput, 1<<30)))
	c.out = o
	for kind, n := range o.found {
		c.e.metrics.masked.WithLabelValues(kind).Add(float64(n))
	}
	if err != nil {
		c.reason, c.out.result = why, nil
		e := *err
		if c.changed() {
			e.Message += "; the call itself was carried out"
		}
		return nil, &e
	}
	if r.IsError {
		c.reason = toolError
	}
	return o.result, nil
}

// room drops a result that the replica cannot hold until the caller has read it. It comes after keep, so with an idempotency key the result is not lost.
func (c *call) room(r *catalog.Result) error {
	if c.r.Room == nil || c.r.Room(size(r)) {
		return nil
	}
	c.reason, c.out = noRoom, output{found: c.out.found}
	const crowded = "too many large results are on their way at once"
	switch {
	case c.claim != nil && c.ran, c.replay:
		return core.Errorf(core.TooLarge, "the call was carried out, but its result has to wait, because %s. Repeat the call with the same idempotency key in a moment "+
			"to get it", crowded)
	case c.changed():
		return core.Errorf(core.TooLarge, "the call was carried out, but its result was dropped, because %s", crowded)
	}
	return &core.Error{Kind: core.Limited, Message: crowded + ", ask for less", RetryAfter: time.Second}
}

// keep stores what became of a call under its idempotency key and returns err. From the moment the handler was entered the
// outcome counts, also a failure: nobody knows how far the tool came. There are three exceptions. A tool that may run twice
// can try again after a failure that passes. A call that ended with a question to a person is meant to come back. And a stored
// program that did not run can be called again.
func (c *call) keep(ctx context.Context, r *catalog.Result, err error) error {
	if c.claim == nil || !c.ran {
		return err
	}
	e := c.public(ctx, err)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTime)
	defer cancel()
	var failed error
	if e != nil && (e.Kind == core.NeedsDecision || c.notRun() || c.tool.Idempotent && passes(e.Kind)) {
		failed = c.e.o.Idempotency.Release(ctx, c.claim)
	} else {
		if e != nil && passes(e.Kind) {
			// The replay must not say "try again": with the same key nothing would ever run.
			kept := *e
			kept.Message += "; this is what became of the first call with this idempotency key, a new key runs it again"
			e = &kept
		}
		var outcome []byte
		if outcome, failed = encodeOutcome(r, e); failed == nil {
			failed = c.e.o.Idempotency.Keep(ctx, c.claim, outcome)
		}
	}
	if failed != nil {
		// The caller still gets the result. A repeated call will hear that this one was interrupted.
		c.e.o.Log.ErrorContext(ctx, "the outcome of a call could not be kept for its idempotency key", "tool", c.tool.Name, "error", failed)
	}
	return err
}

// public is the only place where an error becomes an answer: a *core.Error with a clean text and without its cause, which
// goes to the log.
func (c *call) public(ctx context.Context, err error) *core.Error {
	if err == nil {
		return nil
	}
	var e *core.Error
	switch {
	case errors.As(err, &e):
	case errors.Is(err, context.Canceled):
		c.reason = cmp.Or(c.reason, cancelled)
		return core.Errorf(core.Timeout, "the call was cancelled")
	case errors.Is(err, context.DeadlineExceeded):
		c.reason = timedOut
		return core.Errorf(core.Timeout, "the call took too long")
	default:
		e = &core.Error{Kind: core.Internal, Message: "internal error", Cause: err}
	}
	out := *e
	out.Message, out.Field, out.Advice, out.Cause = message(e.Message, maxMessage), message(e.Field, 200), message(e.Advice, 300), nil
	out.InTool = c.ran
	if out.Kind == core.NotFound && out.Advice == "" && c.tool != nil {
		out.Advice = c.tool.Lost // the same for what is not there and for what is not allowed
	}
	switch {
	case !c.ran:
	case out.Kind == core.Unauthenticated:
		// It is about another system. A client would throw its token for this one away.
		out.Kind = core.Upstream
	case out.Kind == core.Unavailable && c.changed(), out.Kind == core.Limited && c.frame.changed.Load():
		// Clients repeat these two by themselves, and then it would happen twice. That a tool is limited means that it did
		// nothing, but not that the tools did nothing which it called before.
		out.Kind, out.RetryAfter = core.Upstream, 0
		out.Message += c.perhaps()
	case c.programChanged() && !strings.Contains(out.Message, c.perhaps()):
		out.Message += c.perhaps() // a model would call it again to see whether it works this time
	}
	c.reason = cmp.Or(c.reason, reason("error_"+string(out.Kind)))
	if cause := core.ForLog(err); cause != nil && !c.logged {
		c.logged = true
		level := slog.LevelWarn
		if out.Kind == core.Internal {
			level = slog.LevelError
		}
		c.e.o.Log.Log(ctx, level, "a tool call failed", "tool", c.r.toolName(), "kind", out.Kind, "reason", c.reason, "error", message(cause.Error(), 1000))
	}
	return &out
}

func (r *Request) toolName() string {
	if catalog.ValidName(r.Tool) {
		return r.Tool
	}
	return "(invalid name)"
}

// progress passes on what a handler reports, one at a time and never after the call has ended: the stream to the client is
// closed by then.
func (c *call) progress() (report func(done, total float64, text string), stop func()) {
	var mu sync.Mutex
	over := c.r.Progress == nil
	report = func(done, total float64, text string) {
		mu.Lock()
		defer mu.Unlock()
		if !over {
			c.r.Progress(done, total, message(text, maxMessage))
		}
	}
	return report, func() {
		mu.Lock()
		defer mu.Unlock()
		over = true
	}
}
