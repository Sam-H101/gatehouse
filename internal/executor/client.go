package executor

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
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
	// Call answers a call of the program: args are [[positional arguments], {named arguments}]. A *core.Error is told to the program, which can go on.
	// Any other error ends the run, and Do returns it.
	Call func(ctx context.Context, function string, args jsontext.Value) (jsontext.Value, error)
}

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
		RunId: &r.ID, Program: r.Program, InputJson: r.Input, Capabilities: r.Functions,
		Limits: executorv1.Limits_builder{TimeoutMs: &ms, Steps: &r.Limits.Steps, MemoryBytes: &r.Limits.Memory, MaxOutput: &output, MaxCalls: &calls}.Build(),
	}.Build()}.Build()
	var out *Result
	err := rpcrole.Elsewhere(ctx, func(ctx context.Context) (began bool, err error) {
		ctx, cancel := context.WithCancel(ctx) // ends the stream in every case
		defer cancel()
		out, began, err = c.converse(ctx, start, &r)
		return began, err
	})
	if err != nil {
		return nil, err
	}
	return out, out.err()
}

func (c *Client) converse(ctx context.Context, start *executorv1.RunRequest, r *Run) (_ *Result, began bool, _ error) {
	stream, err := c.rpc.Run(ctx)
	if err != nil {
		return nil, false, err
	}
	if err := stream.Send(start); err != nil && !errors.Is(err, io.EOF) { // for EOF, Recv knows why
		return nil, false, err
	}
	for calls := uint32(1); ; calls++ {
		m, err := stream.Recv()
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
		if q.GetId() != calls || r.Call == nil || !slices.Contains(r.Functions, q.GetFunction()) {
			return nil, true, core.Errorf(core.Internal, "internal error").Because(errors.New("the executor made a call out of order, or one that the program may not make"))
		}
		a := executorv1.CallResult_builder{Id: &calls}
		if v, err := r.Call(ctx, q.GetFunction(), q.GetArgsJson()); err == nil {
			a.ValueJson = append([]byte{}, v...) // never nil, which would be no answer
		} else if e, ok := errors.AsType[*core.Error](err); ok {
			a.Error = &e.Message
		} else {
			return nil, true, err
		}
		if err := stream.Send(executorv1.RunRequest_builder{Result: a.Build()}.Build()); err != nil && !errors.Is(err, io.EOF) {
			return nil, true, err
		}
	}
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

// Check compiles a program. It runs nothing. The texts of the problems quote the program.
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
