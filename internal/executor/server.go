// Package executor is the role that runs stored code, checks it, and reads OpenAPI documents. It has no database, no secret and no network of its own, and
// touches nothing of a program or a document itself: package sandbox gives each to a process that is thrown away.
//
//   - server.go: the gRPC service. It enforces its own limits, whatever the gateway asks for, and runs only what is signed with a key that its
//     configuration has, or what the gateway calls a test of a draft.
//   - client.go: how the gateway calls it.
//   - manifest: the signed description of a program.
package executor

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor/manifest"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/sandbox"
	"example.com/gatehouse/internal/tlsid"
	"example.com/gatehouse/internal/tools/connector/params"
)

const (
	// MaxSource is the size of a program together with its modules. Compiling 256 KiB can take two seconds.
	MaxSource = 256 << 10
	// MaxInput is the size of the input of a run in bytes.
	MaxInput = sandbox.MaxValue
	// MaxDocument is the size of the largest OpenAPI document.
	MaxDocument = 4 << 20

	// MaxShares and MaxShare are the number and the length of the names in RunStart.shares.
	MaxShares = 4
	MaxShare  = 100

	maxModules   = 100
	maxFunctions = 200
	maxLog       = 64 << 10 // of what a program prints

	documentTime = 90 * time.Second // the reader has one minute, and a process has to start
	around       = 15 * time.Second // what a run takes beside its own time: to find a process, to send the result
)

// Options configure New.
type Options struct {
	Worker string // path of gatehouse-worker
	Slots  int    // runs at once
	Limits Limits // of one run; the gateway can only ask for less
	Keys   manifest.Keys
	Log    *slog.Logger
	Reg    prometheus.Registerer
}

// Limits of one run.
type Limits struct {
	Time   time.Duration
	Steps  uint64
	Memory int64
	Output int
	Calls  int
}

// Server is the service. Its method Keep has to run.
type Server struct {
	executorv1.UnimplementedExecutorServiceServer

	o       Options
	pool    *sandbox.Pool
	metrics *metrics
	shares  shares
}

// New makes the service. It starts nothing.
func New(o Options) *Server {
	s := &Server{o: o, shares: shares{most: max(1, (o.Slots+1)/2), taken: map[string]int{}}, pool: sandbox.NewPool(sandbox.Options{Worker: o.Worker, Slots: o.Slots, Memory: o.Limits.Memory, Time: o.Limits.Time, Log: o.Log})}
	s.metrics = newMetrics(o.Reg, s.pool)
	return s
}

// Keep has processes ready until ctx ends.
func (s *Server) Keep(ctx context.Context) error { return s.pool.Run(ctx) }

// Ready says whether stored code can run here.
func (s *Server) Ready(ctx context.Context) error { return s.pool.Ready(ctx) }

// Service is what the internal listener needs.
func (s *Server) Service() rpcrole.Service {
	return rpcrole.Service{
		Desc: &executorv1.ExecutorService_ServiceDesc, Impl: s, Callers: []string{tlsid.Gateway}, Longest: s.o.Limits.Time + around,
		Slow: map[string]time.Duration{"ImportOpenAPI": documentTime},
	}
}

// Run implements ExecutorServiceServer.
func (s *Server) Run(stream executorv1.ExecutorService_RunServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil {
		return core.Errorf(core.Invalid, "a run begins with its start message")
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	job, err := s.job(start)
	if err != nil {
		return err
	}
	if err := s.verify(start); err != nil {
		s.metrics.ran(executorv1.Outcome_OUTCOME_BAD_SIGNATURE, 0)
		s.o.Log.ErrorContext(ctx, "a program was not run, because its signature is not good", "run", id(start.GetRunId()), "reason", err.Error())
		return stream.Send(done(executorv1.Outcome_OUTCOME_BAD_SIGNATURE, sandbox.Result{}, err.Error()))
	}

	free, err := s.shares.take(start.GetShares()...)
	if err != nil {
		return s.refusal(ctx, err)
	}
	c := &conversation{stream: stream, answers: make(chan answer)}
	go c.receive(ctx) // ends with ctx: when this method returns, gRPC ends Recv
	job.Call = c.ask
	r, err := func() (sandbox.Result, error) {
		defer free() // before the gateway hears of the end, because it may already have the next run
		return s.pool.Do(ctx, *job)
	}()
	outcome, text, err := s.outcome(ctx, start.GetRunId(), err)
	if err != nil {
		return err
	}
	s.metrics.ran(outcome, r.Took)
	return stream.Send(done(outcome, r, text))
}

var (
	// function is what a program can call: a module and a name in it.
	function = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}$`)
	// module is a name for load().
	module = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$`)
	// own are modules that every program has.
	own = regexp.MustCompile(`^(json|math)\.`)
	// plain is what the id of a run looks like.
	plain = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// id makes a text fit for a log. The id is ours, but this role believes nobody.
func id(run string) string {
	if !plain.MatchString(run) {
		return "?"
	}
	return run
}

// job checks what the gateway asks for.
func (s *Server) job(start *executorv1.RunStart) (*sandbox.Job, error) {
	source, err := source(start.GetProgram())
	if err != nil {
		return nil, err
	}
	functions := start.GetCapabilities()
	if len(functions) > maxFunctions {
		return nil, core.Errorf(core.Invalid, "a program can use %d functions from outside, not more", maxFunctions)
	}
	for _, f := range functions {
		if !function.MatchString(f) || own.MatchString(f) {
			return nil, core.Errorf(core.Invalid, "%.100q cannot be a function for programs", f)
		}
	}
	if shares := start.GetShares(); len(shares) > MaxShares || slices.ContainsFunc(shares, func(name string) bool { return len(name) > MaxShare }) {
		return nil, core.Errorf(core.Invalid, "a run can have %d shares with names of %d bytes, not more", MaxShares, MaxShare)
	}
	if n := len(start.GetInputJson()); n > MaxInput {
		return nil, core.Errorf(core.TooLarge, "the input has %d bytes, and %d are the most", n, MaxInput)
	}
	limits, err := s.o.Limits.lower(start.GetLimits())
	if err != nil {
		return nil, err
	}
	return &sandbox.Job{Source: *source, Functions: functions, Input: start.GetInputJson(), Limits: limits}, nil
}

func source(p *executorv1.Program) (*sandbox.Source, error) {
	size := len(p.GetSource())
	for name, text := range p.GetModules() {
		if !module.MatchString(name) || name == sandbox.MainFile {
			return nil, core.Errorf(core.Invalid, "%.100q cannot be the name of a module", name)
		}
		size += len(text)
	}
	switch {
	case p.GetSource() == "":
		return nil, core.Errorf(core.Invalid, "there is no program")
	case len(p.GetModules()) > maxModules:
		return nil, core.Errorf(core.Invalid, "a program can have %d modules, not more", maxModules)
	case size > MaxSource:
		return nil, core.Errorf(core.TooLarge, "the program and its modules have %d bytes together, and %d are the most", size, MaxSource)
	}
	return &sandbox.Source{Main: p.GetSource(), Modules: p.GetModules()}, nil
}

// lower takes what the gateway wants only where it is less.
func (l Limits) lower(want *executorv1.Limits) (sandbox.Limits, error) {
	if want.GetTimeoutMs() < 0 || want.GetMemoryBytes() < 0 || want.GetMaxOutput() < 0 || want.GetMaxCalls() < 0 {
		return sandbox.Limits{}, core.Errorf(core.Invalid, "a limit cannot be negative")
	}
	return sandbox.Limits{
		Time:   time.Duration(least(l.Time.Milliseconds(), want.GetTimeoutMs())) * time.Millisecond,
		Steps:  least(l.Steps, want.GetSteps()),
		Memory: least(l.Memory, want.GetMemoryBytes()),
		Output: least(l.Output, int(want.GetMaxOutput())),
		Calls:  least(l.Calls, int(want.GetMaxCalls())),
		Log:    maxLog,
	}, nil
}

func least[T int | int64 | uint64](ours, want T) T {
	if want == 0 {
		return ours
	}
	return min(ours, want)
}

// verify checks that somebody has published this very program with these functions. A test of a draft has no signature: the gateway answers its calls with
// recorded or invented results, and nothing here can check that it does.
func (s *Server) verify(start *executorv1.RunStart) error {
	p := start.GetProgram()
	if p.GetUnsignedTestRun() {
		return nil
	}
	m, err := s.o.Keys.Verify(p.GetManifest(), p.GetSignature(), p.GetKeyId(), p.GetSource(), p.GetModules())
	if err != nil {
		return err
	}
	for _, f := range start.GetCapabilities() {
		if !slices.Contains(m.Functions, f) {
			return fmt.Errorf("the signed manifest does not name the function %s", f)
		}
	}
	return nil
}

// conversation is about the calls of one run.
type conversation struct {
	stream  executorv1.ExecutorService_RunServer
	answers chan answer
	calls   uint32
}

type answer struct {
	result *executorv1.CallResult
	err    error
}

func (c *conversation) receive(ctx context.Context) {
	for {
		m, err := c.stream.Recv()
		select {
		case c.answers <- answer{m.GetResult(), err}:
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

// ask puts a question of the program to the gateway and waits. The program has one question at a time.
func (c *conversation) ask(ctx context.Context, function string, args jsontext.Value) (sandbox.Answer, error) {
	c.calls++
	q := executorv1.Call_builder{Id: &c.calls, Function: &function, ArgsJson: args}.Build()
	if err := c.stream.Send(executorv1.RunResponse_builder{Call: q}.Build()); err != nil {
		return sandbox.Answer{}, err
	}
	select {
	case a := <-c.answers:
		switch {
		case a.err != nil:
			return sandbox.Answer{}, fmt.Errorf("the gateway ended the conversation: %w", a.err)
		case a.result.GetId() != c.calls || !a.result.HasOutcome():
			return sandbox.Answer{}, core.Errorf(core.Invalid, "this is no answer to call %d", c.calls)
		case a.result.HasError():
			return sandbox.Answer{Refusal: cmp.Or(a.result.GetError(), "it was refused"), Kind: a.result.GetErrorKind()}, nil
		}
		v := jsontext.Value(a.result.GetValueJson())
		if len(v) > 0 && !v.IsValid(jsontext.AllowDuplicateNames(true)) {
			return sandbox.Answer{}, core.Errorf(core.Invalid, "the answer to call %d is not JSON", c.calls)
		}
		return sandbox.Answer{Value: v}, nil
	case <-ctx.Done():
		return sandbox.Answer{}, ctx.Err()
	}
}

func done(o executorv1.Outcome, r sandbox.Result, text string) *executorv1.RunResponse {
	ms, calls := r.Took.Milliseconds(), int32(min(r.Calls, math.MaxInt32)) //nolint:gosec // it is in range
	return executorv1.RunResponse_builder{Done: executorv1.Done_builder{
		Outcome: &o, OutputJson: r.Output, Log: &r.Log, Error: &text, Usage: executorv1.Usage_builder{DurationMs: &ms, Steps: &r.Steps, Calls: &calls}.Build(),
	}.Build()}.Build()
}

// outcome turns the end of a run into what the gateway hears. text comes from the program. An error means that nothing ran, or that nobody waits any more.
func (s *Server) outcome(ctx context.Context, run string, err error) (o executorv1.Outcome, text string, _ error) {
	if e, ok := errors.AsType[*sandbox.ProgramError](err); ok {
		return executorv1.Outcome_OUTCOME_SCRIPT_ERROR, e.Text, nil
	}
	for _, x := range []struct {
		err error
		o   executorv1.Outcome
	}{
		{nil, executorv1.Outcome_OUTCOME_OK},
		{sandbox.ErrTime, executorv1.Outcome_OUTCOME_LIMIT_TIME},
		{sandbox.ErrMemory, executorv1.Outcome_OUTCOME_LIMIT_MEMORY},
		{sandbox.ErrSteps, executorv1.Outcome_OUTCOME_LIMIT_STEPS},
		{sandbox.ErrOutput, executorv1.Outcome_OUTCOME_LIMIT_OUTPUT},
		{sandbox.ErrCalls, executorv1.Outcome_OUTCOME_LIMIT_CALLS},
		{sandbox.ErrCrashed, executorv1.Outcome_OUTCOME_CRASHED},
	} {
		if errors.Is(err, x.err) {
			return x.o, "", nil
		}
	}
	if errors.Is(err, sandbox.ErrHostile) {
		s.alarm(ctx, "run", run, err)
		return executorv1.Outcome_OUTCOME_HOSTILE, "", nil
	}
	return o, "", s.refusal(ctx, err)
}

// alarm is about the one thing that is never a mistake.
func (s *Server) alarm(ctx context.Context, work, run string, err error) {
	s.o.Log.ErrorContext(ctx, "ALARM: a program broke out of its interpreter and was stopped by the sandbox. Find out whose it is", "work", work, "run", id(run), "how", err.Error())
}

// refusal is for work that was not done.
func (s *Server) refusal(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, sandbox.ErrBusy):
		s.metrics.busy.Inc()
		return rpcrole.Busy("all places for stored code are taken")
	case errors.Is(err, sandbox.ErrStart):
		return core.Errorf(core.Unavailable, "stored code cannot be run here at the moment").Because(err)
	case errors.Is(err, sandbox.ErrMessage):
		return core.Errorf(core.Invalid, "the input is not JSON, or it is too large")
	}
	return err
}

// Check implements ExecutorServiceServer.
func (s *Server) Check(ctx context.Context, r *executorv1.CheckRequest) (*executorv1.CheckResponse, error) {
	p := r.GetProgram()
	source, err := source(p)
	if err != nil {
		return nil, err
	}
	if len(p.GetSignature()) > 0 {
		if _, err := s.o.Keys.Verify(p.GetManifest(), p.GetSignature(), p.GetKeyId(), p.GetSource(), p.GetModules()); err != nil {
			return nil, core.Errorf(core.Conflict, "%s", err.Error())
		}
		return executorv1.CheckResponse_builder{Ok: new(true), Limits: s.o.Limits.message()}.Build(), nil
	}
	free, err := s.shares.take("checks") // however many people save their work, tools go on
	if err != nil {
		return nil, s.refusal(ctx, err)
	}
	defer free()
	found, err := s.pool.Check(ctx, *source)
	if errors.Is(err, sandbox.ErrHostile) {
		s.alarm(ctx, "check", "", err)
		return nil, core.Errorf(core.Invalid, "the program was stopped, because it attacked the checker")
	}
	if err != nil {
		return nil, s.refusal(ctx, err)
	}
	var problems []*executorv1.Problem
	for _, p := range found.Problems {
		problems = append(problems, executorv1.Problem_builder{File: &p.File, Line: &p.Line, Column: &p.Column, Message: &p.Text}.Build())
	}
	names, places := make([]string, len(found.Functions)), make([]*executorv1.Place, len(found.Functions))
	for i, f := range found.Functions {
		names[i], places[i] = f.Name, executorv1.Place_builder{File: &f.File, Line: &f.Line, Column: &f.Column}.Build()
	}
	return executorv1.CheckResponse_builder{
		Ok: new(len(problems) == 0), Problems: problems, FunctionsUsed: names, Places: places, Partial: &found.Partial, Limits: s.o.Limits.message(),
	}.Build(), nil
}

func (l *Limits) message() *executorv1.Limits {
	return executorv1.Limits_builder{
		TimeoutMs: new(l.Time.Milliseconds()), Steps: &l.Steps, MemoryBytes: &l.Memory, MaxOutput: new(int32(min(l.Output, math.MaxInt32))), MaxCalls: new(int32(min(l.Calls, math.MaxInt32))), //nolint:gosec // G115: bounded
	}.Build()
}

// ImportOpenAPI implements ExecutorServiceServer.
func (s *Server) ImportOpenAPI(ctx context.Context, r *executorv1.ImportOpenAPIRequest) (*executorv1.ImportOpenAPIResponse, error) {
	if n := len(r.GetDocument()); n > MaxDocument {
		return nil, core.Errorf(core.TooLarge, "the document has %d bytes, and %d are the most", n, MaxDocument)
	}
	d, err := s.pool.ReadOpenAPI(ctx, r.GetDocument())
	if e, ok := errors.AsType[*sandbox.DocumentError](err); ok {
		return nil, core.Errorf(core.Invalid, "%s", e.Text)
	}
	switch {
	case err == nil:
	case errors.Is(err, sandbox.ErrHostile):
		s.alarm(ctx, "document", "", err)
		return nil, core.Errorf(core.Invalid, "reading the document was stopped, because it attacked the reader")
	case errors.Is(err, sandbox.ErrMemory), errors.Is(err, sandbox.ErrCrashed), errors.Is(err, sandbox.ErrTime):
		return nil, core.Errorf(core.TooLarge, "the document takes too much memory or time to read. Try one with fewer operations or simpler schemas")
	default:
		return nil, s.refusal(ctx, err)
	}
	out := executorv1.ImportOpenAPIResponse_builder{Title: &d.Title, Servers: d.Servers}
	for _, o := range d.Operations {
		if why := unfit(&o); why != "" {
			d.Skipped = append(d.Skipped, sandbox.Skipped{Method: o.Method, Path: o.Path, Reason: why})
			continue
		}
		out.Operations = append(out.Operations, executorv1.Operation_builder{
			Id: &o.ID, Method: &o.Method, Path: &o.Path, Summary: &o.Summary, Description: &o.Description, InputSchema: o.Input, OutputSchema: o.Output, Params: o.Params,
			Mutates: &o.Mutates, Destructive: &o.Destructive,
		}.Build())
	}
	for _, x := range d.Skipped {
		out.Skipped = append(out.Skipped, executorv1.SkippedOperation_builder{Method: &x.Method, Path: &x.Path, Reason: &x.Reason}.Build())
	}
	return out.Build(), nil
}

// unfit says why the connector would not take an operation. The process that has read the document can be wrong about it, or in other hands.
func unfit(o *sandbox.Operation) string {
	p, err := params.Parse(json.RawMessage(o.Params))
	if err == nil {
		err = p.Check(o.Method, o.Path, json.RawMessage(o.Input))
	}
	e, ok := errors.AsType[*core.Error](err)
	switch {
	case err == nil:
		return ""
	case ok && e.Field == "path":
		return "its path " + e.Message
	case ok && e.Field == "params":
		return "its arguments do not fit: " + e.Message
	}
	return "its arguments do not fit"
}
