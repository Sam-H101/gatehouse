package executor

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"

	"example.com/gatehouse/internal/core"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
	"example.com/gatehouse/internal/sandbox"
)

// The longest that the gateway waits, when the context of a call allows more. The executor has its own, shorter limits.
const (
	longestRun      = 11 * time.Minute // executor.timeout is ten at most
	longestCheck    = time.Minute
	longestEnd      = time.Second // for an executor to end a process. It takes milliseconds, and the caller waits
	longestDocument = 2 * time.Minute
)

// Client is how the gateway uses the executor. Its errors are *core.Error, with texts of ours for the caller. When a replica has no free place, it asks the
// next one.
type Client struct {
	rpc executorv1.ExecutorServiceClient
}

// NewClient uses a connection from rpcrole.Dial.
func NewClient(conn grpc.ClientConnInterface) *Client {
	return &Client{rpc: executorv1.NewExecutorServiceClient(conn)}
}

// Run is one run of a program.
type Run struct {
	ID        string // for the logs of both sides
	Program   *executorv1.Program
	Input     jsontext.Value
	Limits    Limits   // zero: those of the executor
	Functions []string // that it may call
	Shares    []string // who has a part in the run, see RunStart.shares: at most MaxShares names of at most MaxShare bytes
	// Call answers a call of the program: args are [[positional arguments], {named arguments}]. A *Refusal is told to the program, and so is a *core.Error
	// that is not Internal. Any other error ends the run, and Do returns it. The context ends with the run.
	Call func(ctx context.Context, function string, args jsontext.Value) (jsontext.Value, error)
}

// Refusal is what a program hears instead of a value. With a kind, such as "not_found", it can go on by using attempt(). Without one the call was a mistake
// that only the author can repair, so the run ends with this text for the author. A *core.Error is a refusal of its own kind.
type Refusal struct{ Kind, Text string }

func (e *Refusal) Error() string { return e.Text }

// Result is what a run left, also one that failed.
type Result struct {
	Outcome executorv1.Outcome
	Output  jsontext.Value
	// ForAuthor and Log are texts of the program. They can show what it knows, or give instructions to a model, so they are for the people who may
	// read the program, and never for the caller of the tool.
	ForAuthor, Log string
	Took           time.Duration
	Steps          uint64
	Calls          int
}

// Do runs a program. The error is for the caller of the tool and has nothing of the program in it. The result is nil only when nothing ran.
func (c *Client) Do(ctx context.Context, r Run) (*Result, error) {
	if err := readable(r.Program); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, longestRun)
	defer cancel()
	ms, output, calls := r.Limits.Time.Milliseconds(), int32(min(r.Limits.Output, sandbox.MaxValue)), int32(min(r.Limits.Calls, 1<<30)) //nolint:gosec // they are in range
	start := executorv1.RunRequest_builder{Start: executorv1.RunStart_builder{
		RunId: &r.ID, Program: r.Program, InputJson: r.Input, Capabilities: r.Functions, Shares: r.Shares,
		Limits: executorv1.Limits_builder{TimeoutMs: &ms, Steps: &r.Limits.Steps, MemoryBytes: &r.Limits.Memory, MaxOutput: &output, MaxCalls: &calls}.Build(),
	}.Build()}.Build()
	var out *Result
	err := rpcrole.Elsewhere(ctx, func(ctx context.Context) (began bool, err error) {
		out, began, err = c.converse(ctx, start, &r)
		return began, err
	})
	if err != nil {
		return nil, err
	}
	return out, out.err()
}

func (c *Client) converse(ctx context.Context, start *executorv1.RunRequest, r *Run) (_ *Result, began bool, _ error) {
	ctx, cancel := context.WithCancel(ctx) // ends the stream in every case
	stream, err := c.rpc.Run(ctx)
	if err != nil {
		cancel()
		return nil, false, err
	}
	in := listen(ctx, stream)
	defer in.wait()
	defer cancel()
	if err := stream.Send(start); err != nil && !errors.Is(err, io.EOF) { // for EOF, Recv knows why
		return nil, false, err
	}
	over := false // the executor has said something although it was waiting for an answer: the run has ended
	for calls := uint32(1); ; calls++ {
		m, err := in.next(ctx)
		if errors.Is(err, io.EOF) {
			err = core.Errorf(core.Unavailable, "the executor ended a run without a result")
		}
		if err != nil {
			return nil, began, err
		}
		began = true
		if d := m.GetDone(); d != nil {
			return &Result{
				Outcome: d.GetOutcome(), Output: d.GetOutputJson(), ForAuthor: d.GetError(), Log: d.GetLog(),
				Took: time.Duration(d.GetUsage().GetDurationMs()) * time.Millisecond, Steps: d.GetUsage().GetSteps(), Calls: int(d.GetUsage().GetCalls()),
			}, true, nil
		}
		q := m.GetCall()
		if over || q.GetId() != calls || r.Call == nil || !slices.Contains(r.Functions, q.GetFunction()) {
			return nil, true, core.Errorf(core.Internal, "internal error").Because(errors.New("the executor made a call out of order, or one that the program may not make"))
		}
		var v jsontext.Value
		if v, over, err = in.during(ctx, func(ctx context.Context) (jsontext.Value, error) {
			return r.Call(ctx, q.GetFunction(), q.GetArgsJson())
		}); over {
			continue // nobody waits for the answer, and what the executor has said is the end
		}
		a, err := answerTo(calls, v, err)
		if err != nil {
			_ = stream.CloseSend() // ends the run there
			in.last(ctx)
			return nil, true, err
		}
		if err := stream.Send(executorv1.RunRequest_builder{Result: a}.Build()); err != nil && !errors.Is(err, io.EOF) {
			return nil, true, err
		}
	}
}

// answerTo is what the program hears about its call. An error that is not for the program comes back.
func answerTo(id uint32, v jsontext.Value, err error) (*executorv1.CallResult, error) {
	a := executorv1.CallResult_builder{Id: &id}
	if err == nil && len(v) > sandbox.MaxValue {
		err = &Refusal{Kind: string(core.TooLarge), Text: "the answer is too large for a program"}
	}
	if err == nil {
		a.ValueJson = append([]byte{}, v...) // never nil, which would be no answer
	} else if e, ok := errors.AsType[*Refusal](err); ok {
		a.Error, a.ErrorKind = &e.Text, &e.Kind
	} else if e, ok := errors.AsType[*core.Error](err); ok && e.Kind != core.Internal {
		a.Error, a.ErrorKind = &e.Message, new(string(e.Kind))
	} else {
		return nil, err
	}
	return a.Build(), nil
}

// inbox receives what the executor says, also while a call of the program is being answered here. Without it a run that has reached its limit, and an
// executor that is gone, would be noticed only after the call: it would go on for nobody.
type inbox struct {
	messages chan heard // has room for one
	ended    chan struct{}
	call     atomic.Pointer[context.CancelFunc] // ends the call that is being answered
}

type heard struct {
	m   *executorv1.RunResponse
	err error
}

// listen starts the one goroutine of a run. It ends with ctx.
func listen(ctx context.Context, stream executorv1.ExecutorService_RunClient) *inbox {
	in := &inbox{messages: make(chan heard, 1), ended: make(chan struct{})}
	go func() {
		defer close(in.ended)
		for {
			m, err := stream.Recv()
			select {
			case in.messages <- heard{m, err}:
			case <-ctx.Done():
				return
			}
			// Still there: it was not taken as the next message, so a call is being answered, and the executor does not wait for it any more.
			if end := in.call.Load(); end != nil && len(in.messages) > 0 {
				(*end)()
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

func (in *inbox) wait() { <-in.ended }

func (in *inbox) next(ctx context.Context) (*executorv1.RunResponse, error) {
	select {
	case h := <-in.messages:
		return h.m, h.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// last waits until the executor has ended a run that was given up here. Whoever hears of the end may come back at once, and would be told that all places
// are taken, because this very run still has one.
func (in *inbox) last(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, longestEnd)
	defer cancel()
	for {
		if _, err := in.next(ctx); err != nil {
			return
		}
	}
}

// during answers a call for as long as the executor waits for it. over means that it does not any more.
func (in *inbox) during(ctx context.Context, call func(context.Context) (jsontext.Value, error)) (v jsontext.Value, over bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in.call.Store(&cancel)
	defer in.call.Store(nil)
	if len(in.messages) > 0 { // it came before Store
		return nil, true, nil
	}
	v, err = call(ctx)
	return v, len(in.messages) > 0, err
}

// err says to the caller of the tool, which is mostly a model, what to do next.
func (r *Result) err() error {
	switch r.Outcome {
	case executorv1.Outcome_OUTCOME_OK:
		return nil
	case executorv1.Outcome_OUTCOME_SCRIPT_ERROR:
		return core.Errorf(core.Upstream, "the code of this tool failed. Check the arguments against its description. If they are right, only the author of the tool can repair it")
	case executorv1.Outcome_OUTCOME_LIMIT_TIME, executorv1.Outcome_OUTCOME_LIMIT_STEPS:
		return core.Errorf(core.Timeout, "the tool was stopped, because it calculated for too long. Ask it for less at once")
	case executorv1.Outcome_OUTCOME_LIMIT_MEMORY, executorv1.Outcome_OUTCOME_CRASHED:
		return core.Errorf(core.TooLarge, "the tool was stopped, because it used too much memory. Ask it for less at once")
	case executorv1.Outcome_OUTCOME_LIMIT_OUTPUT:
		return core.Errorf(core.TooLarge, "the result of the tool is too large. Ask it for less at once")
	case executorv1.Outcome_OUTCOME_LIMIT_CALLS:
		return core.Errorf(core.TooLarge, "the tool was stopped, because it called too many other tools. Ask it for less at once")
	case executorv1.Outcome_OUTCOME_BAD_SIGNATURE:
		return core.Errorf(core.Forbidden, "this version of the tool does not run, because its signature is not good. An administrator has to look at it").Because(errors.New(r.ForAuthor))
	case executorv1.Outcome_OUTCOME_HOSTILE:
		return core.Errorf(core.Forbidden, "the tool was stopped for security reasons. Do not call it again: an administrator has to look at it")
	}
	return core.Errorf(core.Internal, "internal error").Because(errors.New("the executor gave an outcome that this version does not know"))
}

// Check compiles a program. It runs nothing. The texts of the problems quote the program. With a signature it only asks whether the executor would run the
// program, and the error is Conflict when not.
func (c *Client) Check(ctx context.Context, p *executorv1.Program) (*executorv1.CheckResponse, error) {
	if err := readable(p); err != nil {
		return nil, err
	}
	return unary(ctx, longestCheck, executorv1.CheckRequest_builder{Program: p}.Build(), c.rpc.Check)
}

// readable refuses what the connection could not carry.
func readable(p *executorv1.Program) error {
	ok := utf8.ValidString(p.GetSource())
	for name, text := range p.GetModules() {
		ok = ok && utf8.ValidString(name) && utf8.ValidString(text)
	}
	if !ok {
		return core.Errorf(core.Invalid, "the program is not a text in UTF-8")
	}
	return nil
}

// ReadOpenAPI reads a document of at most MaxDocument bytes. What is wrong with it is an Invalid error with a text for the person who brought it. All texts
// and schemas in the answer come from the document.
func (c *Client) ReadOpenAPI(ctx context.Context, document []byte) (*executorv1.ImportOpenAPIResponse, error) {
	if len(document) > MaxDocument {
		return nil, core.Errorf(core.TooLarge, "the document has %d bytes, and %d are the most", len(document), MaxDocument)
	}
	return unary(ctx, longestDocument, executorv1.ImportOpenAPIRequest_builder{Document: document}.Build(), c.rpc.ImportOpenAPI)
}

func unary[Q, A any](ctx context.Context, longest time.Duration, q Q, call func(context.Context, Q, ...grpc.CallOption) (A, error)) (out A, err error) {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	err = rpcrole.Elsewhere(ctx, func(ctx context.Context) (began bool, err error) {
		out, err = call(ctx, q)
		return false, err
	})
	return out, err
}
