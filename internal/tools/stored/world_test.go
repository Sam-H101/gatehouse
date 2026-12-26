package stored

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/codestore/kv"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/invoke"
	"example.com/gatehouse/internal/keys"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/testutil/calls"
	"example.com/gatehouse/internal/testutil/codetest"
	"example.com/gatehouse/internal/testutil/testdb"
	"example.com/gatehouse/internal/testutil/testexecutor"
	"example.com/gatehouse/internal/testutil/testworker"
)

var worker string

func TestMain(m *testing.M) { testworker.Main(m, &worker, true) }

const everything = `[{"action":"tool:call","resource":"tool/*"}]`

// world is a gateway with stored tools: the real engine, policy, database and executor, and invented tools for files and connectors.
type world struct {
	*calls.Engine
	t     testing.TB
	db    *testdb.DB
	code  *codetest.Store
	rt    *Runtime
	role  *testexecutor.Role
	reg   *prometheus.Registry
	logs  *logs
	tools []*catalog.Tool // those that are not stored
	roles []calls.Role

	mu  sync.Mutex
	saw []string // the calls of invented tools
}

type logs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }

// take returns what was logged since the last question.
func (l *logs) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer l.b.Reset()
	return l.b.String()
}

type setting struct {
	executor executor.Options
	kv       kv.Limits
	none     bool // no executor
}

func newWorld(t testing.TB, change ...func(*setting)) *world {
	t.Helper()
	s := &setting{executor: executor.Options{Worker: worker}, kv: kv.Limits{Keys: 1000, Bytes: 4 << 20}}
	for _, c := range change {
		c(s)
	}
	w := &world{Engine: calls.New(t), t: t, db: testdb.New(t), reg: prometheus.NewRegistry(), logs: &logs{}}
	w.code = codetest.New(t, w.db)
	w.roles = []calls.Role{{Who: "alice", Grants: everything}, {Who: "bob", Grants: everything}, {Who: "@helper", Grants: everything}}
	o := Options{
		Pool: w.db.Pool, Keys: w.code, Engine: func() Engine { return w.Engine }, Values: kv.New(w.db.Pool, s.kv), KVLimits: s.kv,
		Log: slog.New(slog.NewTextHandler(w.logs, nil)), Reg: w.reg,
	}
	if !s.none {
		s.executor.Keys = codestore.Keys(w.code.Verifiers(keys.ManifestSigning))
		w.role = testexecutor.Start(t, s.executor)
		o.Executor = w.role.Client
	}
	var err error
	if w.rt, err = New(o); err != nil {
		t.Fatal(err)
	}
	return w
}

// invented adds a tool that remembers how it was called and answers with what run returns.
func (w *world) invented(name string, family catalog.Family, run func(ctx context.Context, c *catalog.Call) (*catalog.Result, error), change ...func(*catalog.Tool)) {
	w.t.Helper()
	x := &catalog.Tool{
		Name: name, Title: name, Description: name, Family: family, Project: w.code.Project, Scopes: []string{core.ScopeMCP}, InputSchema: json.RawMessage(`{"type":"object"}`),
		Run: func(ctx context.Context, c *catalog.Call) (*catalog.Result, error) {
			w.mu.Lock()
			w.saw = append(w.saw, name+" "+string(c.Raw))
			w.mu.Unlock()
			if run == nil {
				return &catalog.Result{Text: string(c.Raw), Structured: c.Raw}, nil
			}
			return run(ctx, c)
		},
	}
	for _, c := range change {
		c(x)
	}
	s, err := schema.Compile(x.InputSchema)
	if err != nil {
		w.t.Fatal(err)
	}
	x.Input = s
	w.tools = append(w.tools, x)
}

// calledTools returns the calls of invented tools since the last question.
func (w *world) calledTools() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.saw
	w.saw = nil
	return out
}

// provide asks the provider as the snapshot does.
func (w *world) provide() []*catalog.Tool {
	w.t.Helper()
	var out []*catalog.Tool
	err := pgx.BeginTxFunc(w.t.Context(), w.db.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		out, err = w.rt.Tools(w.t.Context(), tx, w.rt.o.Log)
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

// reload makes a new snapshot.
func (w *world) reload() {
	w.t.Helper()
	w.Set(w.t, append(w.provide(), w.tools...), w.roles...)
}

// spec is one for a program, with the capabilities.
func spec(c codestore.Capabilities) codestore.Spec {
	return codestore.Spec{Description: "A tool of a test.", Input: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"x":{}}}`), Capabilities: c}
}

// program publishes one. The tool is called ops_<name>.
func (w *world) program(name string, s codestore.Spec, code string) *codetest.Added {
	w.t.Helper()
	return w.code.Add(w.t, codetest.Version{Path: "ops/" + name, Spec: s, Code: code})
}

// as alice's agent, which is how most tools are called.
func (w *world) call(tool, args string) (*catalog.Result, error) {
	w.t.Helper()
	return w.Do(w.t, w.As(w.t, "alice@helper"), tool, args)
}

func (w *world) counted(metric string, labels map[string]string) (sum float64) {
	w.t.Helper()
	families, err := w.reg.Gather()
	if err != nil {
		w.t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != metric {
			continue
		}
		for _, m := range f.GetMetric() {
			fits := 0
			for _, l := range m.GetLabel() {
				if labels[l.GetName()] == l.GetValue() {
					fits++
				}
			}
			if fits == len(labels) {
				sum += m.GetCounter().GetValue() + m.GetGauge().GetValue()
			}
		}
	}
	return sum
}

func runOf(p *executorv1.Program) executor.Run { return executor.Run{Program: p} }

func request(p *core.Principal, tool string) invoke.Request {
	return invoke.Request{Principal: p, Tool: tool, Args: json.RawMessage(`{}`), Via: "mcp"}
}
