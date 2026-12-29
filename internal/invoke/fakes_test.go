package invoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/snapshot"
)

var (
	alice      = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	bob        = uuid.MustParse("00000000-0000-7000-8000-000000000002")
	helper     = uuid.MustParse("00000000-0000-7000-8000-00000000000a")
	project    = uuid.MustParse("00000000-0000-7000-8000-0000000000f1")
	foreign    = uuid.MustParse("00000000-0000-7000-8000-0000000000f2")
	record     = uuid.MustParse("00000000-0000-7000-8000-0000000000aa")
	permission = uuid.MustParse("00000000-0000-7000-8000-0000000000ab")
	noon       = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
)

// steps is what the parts of an engine write down, in the order in which they were asked.
type steps struct {
	mu   sync.Mutex
	list []string
}

func (s *steps) add(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, fmt.Sprintf(format, args...))
}

func (s *steps) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.list)
}

func (s *steps) has(step string) bool { return slices.Contains(s.all(), step) }

type fakeSnapshots struct {
	*steps
	snap  *snapshot.Snapshot
	err   error
	ended bool // the credential of everybody
}

func (f *fakeSnapshots) Valid(*core.Principal) bool { return !f.ended }

func (f *fakeSnapshots) Get() (*snapshot.Snapshot, error) {
	f.add("snapshot")
	return f.snap, f.err
}

type watchedPolicy struct {
	*steps
	authz.Authorizer
}

func (w *watchedPolicy) Decide(p *core.Principal, q *authz.Query) authz.Decision {
	if q.Args == nil {
		w.add("visible")
	} else {
		w.add("authorize")
	}
	return w.Authorizer.Decide(p, q)
}

type fakeLimiter struct {
	*steps
	mu     sync.Mutex
	err    error
	rates  []ratelimit.Rate
	slots  []ratelimit.Slot
	quotas []ratelimit.Quota
	held   int
}

func (f *fakeLimiter) Admit(_ context.Context, r []ratelimit.Rate, s []ratelimit.Slot, q []ratelimit.Quota) (func(), error) {
	f.add("admit")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rates, f.slots, f.quotas = append(f.rates, r...), append(f.slots, s...), append(f.quotas, q...)
	if f.err != nil {
		return nil, f.err
	}
	f.held++
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.held--
	}, nil
}

type fakeDecisions struct {
	*steps
	approved bool
	takeErr  error
	openErr  error
	asked    []approvals.Request

	standing    bool
	standingErr error
	days        []int // of each question for a standing permission
}

func (f *fakeDecisions) Take(_ context.Context, _ *core.Principal, r approvals.Request) (uuid.UUID, bool, error) {
	f.add("take")
	f.asked = append(f.asked, r)
	return record, f.approved, f.takeErr
}

func (f *fakeDecisions) UseStanding(_ context.Context, _ *core.Principal, r approvals.Request, days int) (uuid.UUID, bool, error) {
	f.add("standing")
	f.asked, f.days = append(f.asked, r), append(f.days, days)
	return permission, f.standing, f.standingErr
}

func (f *fakeDecisions) Open(context.Context, *core.Principal, approvals.Request) (uuid.UUID, error) {
	f.add("open")
	return record, f.openErr
}

type fakeKeys struct {
	*steps
	stored   []byte
	beginErr error
	keepErr  error
	claims   []Claim
}

func (f *fakeKeys) Begin(_ context.Context, c *Claim) ([]byte, error) {
	f.add("begin")
	f.claims = append(f.claims, *c)
	return f.stored, f.beginErr
}

func (f *fakeKeys) Keep(_ context.Context, _ *Claim, outcome []byte) error {
	f.add("keep")
	if f.keepErr == nil {
		f.stored = outcome
	}
	return f.keepErr
}

func (f *fakeKeys) Release(context.Context, *Claim) error {
	f.add("release key")
	return nil
}

type fakeAudit struct {
	*steps
	mu      sync.Mutex
	events  []audit.Event
	syncErr error
	logErr  error
}

func (f *fakeAudit) Log(ctx context.Context, e audit.Event) error {
	f.add("audit %s", e.Status)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return f.store(e, f.logErr)
}

func (f *fakeAudit) LogSync(ctx context.Context, e audit.Event) error {
	f.add("audit %s", e.Status)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return f.store(e, f.syncErr)
}

func (f *fakeAudit) store(e audit.Event, err error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		f.events = append(f.events, e)
	}
	return err
}

func (f *fakeAudit) all() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

type watchedValidator struct {
	*steps
	name string
	catalog.Validator
}

func (w *watchedValidator) Decode(raw json.RawMessage) (map[string]any, error) {
	w.add("%s", w.name)
	return w.Validator.Decode(raw)
}

// bench is an engine with fakes around it, the real policy and the real schema validation.
type bench struct {
	*steps
	t         *testing.T
	engine    *Engine
	snapshots *fakeSnapshots
	limiter   *fakeLimiter
	decisions *fakeDecisions
	keys      *fakeKeys
	audit     *fakeAudit
	metrics   *prometheus.Registry
	log       *bytes.Buffer
	now       time.Time
	caller    *core.Principal
}

const anyObject = `{"type":"object"}`

// newBench gives alice the grants, in project, and lets her agent do everything.
func newBench(t *testing.T, grants string, tools ...*catalog.Tool) *bench {
	t.Helper()
	return newBenchOf(t, grants, allTools, tools...)
}

// newBenchOf also says what her agent may do.
func newBenchOf(t *testing.T, grants, agent string, tools ...*catalog.Tool) *bench {
	t.Helper()
	s := &steps{}
	b := &bench{
		steps: s, t: t, limiter: &fakeLimiter{steps: s}, decisions: &fakeDecisions{steps: s}, keys: &fakeKeys{steps: s},
		audit: &fakeAudit{steps: s}, metrics: prometheus.NewRegistry(), log: &bytes.Buffer{}, now: noon,
		caller: &core.Principal{
			UserID: alice, AgentID: helper, Credential: core.AccessToken, GrantID: "grant-1", ClientID: "client-1",
			Scopes: []string{core.ScopeMCP},
		},
	}
	src := &authz.Source{
		Version: 7,
		Users:   []authz.Subject{{ID: alice, Name: "alice"}, {ID: bob, Name: "bob"}},
		Agents:  []authz.Subject{{ID: helper, Name: "helper"}},
		Roles:   []authz.Role{{ID: uuid.NewV7(), Name: "person", Grants: []byte(grants)}, {ID: uuid.NewV7(), Name: "agent", Grants: []byte(agent)}},
	}
	src.Bindings = []authz.Binding{
		{ID: uuid.NewV7(), Role: src.Roles[0].ID, Kind: authz.UserSubject, Subject: alice, Project: project},
		{ID: uuid.NewV7(), Role: src.Roles[1].ID, Kind: authz.AgentSubject, Subject: helper},
	}
	for _, tool := range tools {
		if tool.Run == nil {
			tool.Run = b.ok
		}
		if tool.InputSchema == nil {
			tool.InputSchema = json.RawMessage(anyObject)
		}
		if tool.Input == nil {
			tool.Input = &watchedValidator{s, "validate", compile(t, string(tool.InputSchema))}
		}
		if tool.OutputSchema != nil {
			tool.Output = &watchedValidator{s, "output schema", compile(t, string(tool.OutputSchema))}
		}
		src.Tools = append(src.Tools, authz.Tool{
			Name: tool.Name, Project: tool.Project, Scopes: tool.Scopes, Global: tool.Project == core.NoProject && tool.Target == nil && !tool.Anywhere,
		})
	}
	policy, err := authz.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	if broken := policy.Broken(); len(broken) > 0 {
		t.Fatalf("broken role: %v", broken)
	}
	cat, problems := catalog.New(7, tools)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	b.snapshots = &fakeSnapshots{steps: s, snap: &snapshot.Snapshot{Version: 7, Policy: &watchedPolicy{s, policy}, Catalog: cat}}
	b.engine, err = New(Options{
		Snapshots: b.snapshots, Limiter: b.limiter, Decisions: b.decisions, Idempotency: b.keys, Audit: b.audit,
		Limits:    config.Limits{CallsPerMinute: 600, Concurrent: 20, ConcurrentTotal: 4},
		MCP:       config.MCP{CallTimeout: time.Minute, MaxOutput: 4096, MaxBody: 1 << 20},
		PublicURL: "https://gatehouse.example.com/", Metrics: b.metrics, Now: func() time.Time { return b.now },
		Log: slog.New(slog.NewJSONHandler(&lockedWriter{w: b.log}, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func compile(t testing.TB, raw string) *schema.Schema {
	t.Helper()
	s, err := schema.Compile(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (b *bench) ok(context.Context, *catalog.Call) (*catalog.Result, error) {
	b.add("run")
	return &catalog.Result{Text: "fine"}, nil
}

// request is a call by alice's agent.
func (b *bench) request(tool, args string) Request {
	return Request{Principal: b.caller, Tool: tool, Args: json.RawMessage(args), Via: "mcp"}
}

func (b *bench) call(tool, args string) (*catalog.Result, *core.Error) {
	b.t.Helper()
	return b.do(b.t.Context(), b.request(tool, args))
}

// do fails the test when an error is not one for the client, or still has its cause.
func (b *bench) do(ctx context.Context, r Request) (*catalog.Result, *core.Error) {
	b.t.Helper()
	res, err := b.engine.Call(ctx, r)
	if err == nil {
		if res == nil {
			b.t.Fatal("neither a result nor an error")
		}
		return res, nil
	}
	e, ok := err.(*core.Error) //nolint:errorlint // exactly this type is promised
	if !ok || e.Cause != nil || res != nil {
		b.t.Fatalf("result %v, error %T with cause: %v", res, err, err)
	}
	return nil, e
}

// last returns the newest audit event and its detail.
func (b *bench) last() (audit.Event, detail) {
	b.t.Helper()
	events := b.audit.all()
	if len(events) == 0 {
		b.t.Fatal("nothing was audited")
	}
	return events[len(events)-1], detailOf(b.t, events[len(events)-1])
}

func detailOf(t *testing.T, e audit.Event) (d detail) {
	t.Helper()
	if err := json.Unmarshal(e.Detail, &d); err != nil {
		t.Fatalf("detail %s: %v", e.Detail, err)
	}
	return d
}

func (b *bench) count(metric string, labels ...string) float64 {
	b.t.Helper()
	families, err := b.metrics.Gather()
	if err != nil {
		b.t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != metric {
			continue
		}
		for _, m := range f.GetMetric() {
			var have []string
			for _, l := range m.GetLabel() {
				have = append(have, l.GetName()+"="+l.GetValue())
			}
			if strings.Join(have, ",") == strings.Join(labels, ",") {
				return m.GetCounter().GetValue() + m.GetGauge().GetValue() + float64(m.GetHistogram().GetSampleCount())
			}
		}
	}
	return 0
}

var errDown = errors.New("connection to db.internal refused")

func down() error { return core.Errorf(core.Unavailable, "try again shortly").Because(errDown) }

const allTools = `[{"action":"tool:call","resource":"tool/*"}]`
