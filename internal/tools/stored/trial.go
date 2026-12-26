package stored

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/codestore/kv"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	"example.com/gatehouse/internal/invoke"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/sandbox"
	"example.com/gatehouse/internal/schema"
)

const (
	// tests is the share that all test runs have together, so that they never take more than half of the places from the tools that people use.
	tests = "tests"
	// maxShown is the most of the results of calls that a test run repeats, in bytes together.
	maxShown = 1 << 20
	// aModule is run in place of a program, when only a module is checked.
	aModule = "def main(input):\n    pass\n"

	askingLimits = 2 * time.Second // the most that a page waits for the limits of an executor
	limitsHold   = time.Minute     // for so long nobody asks for them again
	limitsFailed = 10 * time.Second
)

// runner implements codestore.Runner. It has the executor and nothing else: no engine, no caller, no store of a collection. So a draft cannot reach
// anything real, whatever names it uses.
type runner struct {
	client *executor.Client
	limits kv.Limits
	log    *slog.Logger

	mu     sync.Mutex // held while an executor is asked, so that one asks for all who wait
	theirs codestore.Limits
	until  time.Time // theirs is not asked for again before
}

// Limits implements codestore.Runner.
func (r *runner) Limits(ctx context.Context) (codestore.Limits, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Now().After(r.until) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), askingLimits) // the answer is for others as well
		defer cancel()
		found, err := r.client.Check(ctx, executorv1.Program_builder{Source: new(aModule)}.Build())
		if r.until = time.Now().Add(limitsFailed); err == nil {
			r.theirs, r.until = theirs(found.GetLimits()), time.Now().Add(limitsHold)
		}
	}
	if r.theirs == (codestore.Limits{}) {
		return r.theirs, core.Errorf(core.Unavailable, "no executor says what its limits are")
	}
	return r.theirs, nil
}

func theirs(l *executorv1.Limits) codestore.Limits {
	return codestore.Limits{TimeoutMS: int(l.GetTimeoutMs()), MemoryBytes: l.GetMemoryBytes(), MaxOutput: int(l.GetMaxOutput()), MaxCalls: int(l.GetMaxCalls())}
}

var _ codestore.Runner = (*runner)(nil)

func programOf(p *codestore.Program) *executorv1.Program {
	return executorv1.Program_builder{Source: &p.Code, Modules: p.Mods}.Build()
}

// Check implements codestore.Runner.
func (r *runner) Check(ctx context.Context, p codestore.Program) (*codestore.Checked, error) {
	out := &codestore.Checked{}
	own := sandbox.MainFile
	program := programOf(&p)
	switch {
	case p.Kind == codestore.Module:
		own = codestore.Path(p.Collection, p.Item)
		modules := maps.Clone(p.Mods)
		if modules == nil {
			modules = map[string]string{}
		}
		modules[own] = p.Code
		program = executorv1.Program_builder{Source: new(aModule), Modules: modules}.Build()
	case p.Kind != codestore.Tool || p.Runtime != codestore.Starlark:
		return out, nil // there is no code
	}
	if strings.TrimSpace(p.Code) == "" {
		out.Problems, out.Partial = append(out.Problems, codestore.Problem{Line: 1, Message: "There is no code."}), true
		return out, nil
	}
	found, err := r.client.Check(ctx, program)
	if err != nil {
		return nil, err
	}
	in := func(file string) string {
		if file == own {
			return ""
		}
		return file
	}
	for _, x := range found.GetProblems() {
		message := x.GetMessage()
		if name, ok := strings.CutPrefix(message, "undefined: "); ok && codestore.IsModule(name) {
			message = name + " can only be used with one of its functions, as in " + name + ".function(...)"
		}
		out.Problems = append(out.Problems, codestore.Problem{File: in(x.GetFile()), Line: int(x.GetLine()), Column: int(x.GetColumn()), Message: message})
	}
	out.Used, out.Partial, out.Limits = found.GetFunctionsUsed(), found.GetPartial(), theirs(found.GetLimits())
	mutates := p.Mutates || p.Kind == codestore.Module
	for i, name := range out.Used {
		if slices.Contains(p.Functions, name) {
			continue
		}
		f := codestore.FunctionOf(name)
		message, field := "", "capabilities"
		switch module, _, _ := strings.Cut(name, "."); {
		case f == nil && !codestore.IsModule(module): // most likely a variable with another spelling
			message, field = "undefined: "+module, ""
		case f == nil:
			message, field = fmt.Sprintf("There is no function %.100s.", name), ""
		case f.Changes && !mutates:
			message, field = name+" changes something, so the tool has to say that it does.", "mutates"
		case f.Tool != "":
			message = name + " needs the tool " + f.Tool + " among those that are declared."
		case strings.HasPrefix(name, "kv."):
			message = name + " needs the store of the collection (kv), which is not declared."
		default:
			message = name + " needs the operation of a connector among the tools that are declared."
		}
		problem := codestore.Problem{Field: field, Message: message}
		if places := found.GetPlaces(); i < len(places) {
			problem.File, problem.Line, problem.Column = in(places[i].GetFile()), int(places[i].GetLine()), int(places[i].GetColumn())
		}
		out.Problems = append(out.Problems, problem)
	}
	return out, nil
}

// Accepts implements codestore.Runner. Only a program goes to an executor. The gateway makes the call of a declarative tool itself, and a module runs as a
// part of the tools that load it.
func (r *runner) Accepts(ctx context.Context, p codestore.Program, raw, signature []byte, key string) error {
	if p.Kind != codestore.Tool || p.Runtime != codestore.Starlark {
		return nil
	}
	if len(signature) == 0 {
		return errors.New("a version without a signature cannot be accepted")
	}
	program := programOf(&p)
	program.SetManifest(raw)
	program.SetSignature(signature)
	program.SetKeyId(key)
	_, err := r.client.Check(ctx, program)
	if core.Is(err, core.Conflict) {
		return core.Errorf(core.Conflict, "the executor would not run this version: %s. An administrator has to put the public key into executor.manifest_keys of every executor. "+
			"The page System, Signing keys has the line for it", core.Public(err).Message)
	}
	return err
}

// Try implements codestore.Runner.
func (r *runner) Try(ctx context.Context, p codestore.Program, t codestore.Trial) (*codestore.Tried, error) {
	if p.Kind != codestore.Tool {
		return nil, core.Errorf(core.Invalid, "only a tool can be tried out")
	}
	values, err := kv.NewMemory(r.limits, t.Store) //nolint:contextcheck // it is a map, and nothing in it waits
	if err != nil {
		e := *core.Public(err)
		e.Field = "store"
		return nil, &e
	}
	x := &trial{m: p.Manifest, fits: p.Fits, values: values, answers: t.Answers, used: make([]bool, len(t.Answers)), out: &codestore.Tried{Calls: []codestore.TriedCall{}, At: time.Now().UTC()}}
	if err := x.check(); err != nil {
		return nil, err
	}
	input, err := x.input(t.Input)
	if err != nil {
		return x.failed("%s", err), nil
	}
	if p.Runtime == codestore.Declarative {
		return x.fixed(input)
	}
	program := programOf(&p)
	program.SetUnsignedTestRun(true)
	run := uuid.New().String()
	res, err := r.client.Do(ctx, executor.Run{
		ID: run, Program: program, Input: input, Limits: limitsOf(p.Manifest), Functions: functionsOf(p.Manifest), Shares: []string{tests}, Call: x.call,
	})
	if res == nil {
		return nil, err
	}
	out := x.out
	out.Output, out.Log, out.Error = json.RawMessage(res.Output), res.Log, res.ForAuthor
	out.TookMS, out.Steps, out.OutputBytes = res.Took.Milliseconds(), res.Steps, len(res.Output)
	switch res.Outcome {
	case executorv1.Outcome_OUTCOME_OK:
		out.Outcome = codestore.Finished
		x.output()
	case executorv1.Outcome_OUTCOME_SCRIPT_ERROR:
		out.Outcome = codestore.Failed
	case executorv1.Outcome_OUTCOME_HOSTILE:
		r.log.ErrorContext(ctx, "ALARM: a draft broke out of its interpreter and was stopped by the sandbox. Find out who has written it",
			"collection", p.Collection, "item", p.Item, "version", p.Version, "run", run)
		fallthrough
	default:
		out.Outcome = codestore.Stopped
		if why := stopped[res.Outcome]; why != "" {
			out.Error = strings.TrimSpace(why + "\n" + out.Error)
		}
	}
	return out, nil
}

// stopped says to an author which limit it was.
var stopped = map[executorv1.Outcome]string{
	executorv1.Outcome_OUTCOME_LIMIT_TIME:   "The program was stopped: it ran for too long.",
	executorv1.Outcome_OUTCOME_LIMIT_STEPS:  "The program was stopped: it took too many steps.",
	executorv1.Outcome_OUTCOME_LIMIT_MEMORY: "The program was stopped: it used too much memory.",
	executorv1.Outcome_OUTCOME_CRASHED:      "The program was stopped: its process ended, most likely because it used too much memory.",
	executorv1.Outcome_OUTCOME_LIMIT_OUTPUT: "The program was stopped: its result is too large.",
	executorv1.Outcome_OUTCOME_LIMIT_CALLS:  "The program was stopped: it called too many functions.",
	executorv1.Outcome_OUTCOME_HOSTILE:      "The program was stopped for security reasons, and the administrators can see that.",
}

// trial answers the calls of a test run with what its author has written down.
type trial struct {
	m       *codestore.Manifest
	fits    func(tool string, args json.RawMessage) error // can be nil
	values  kv.Values
	answers []codestore.Answer
	used    []bool
	shown   int
	out     *codestore.Tried
}

// check refuses answers that no call could ever give.
func (x *trial) check() error {
	for i, a := range x.answers {
		if a.Error == nil {
			continue
		}
		if !slices.Contains(catchable, a.Error.Kind) || len(a.Result) > 0 {
			e := core.Errorf(core.Invalid, "answer %d has to be a result, or an error of one of these kinds: %s", i+1, strings.Join(catchable, ", "))
			e.Field = "answers"
			return e
		}
	}
	return nil
}

func (x *trial) failed(format string, args ...any) *codestore.Tried {
	x.out.Outcome, x.out.Error = codestore.Failed, fmt.Sprintf(format, args...)
	return x.out
}

// input does what the engine does with the arguments of a call: it compares them with the schema and fills in the defaults.
func (x *trial) input(raw json.RawMessage) (jsontext.Value, error) {
	s, err := schema.CompileInput(x.m.Input)
	if err != nil {
		return nil, fmt.Errorf("the input schema cannot be used: %s", core.Public(err).Message)
	}
	args, err := s.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("the input does not fit the input schema: %s", core.Public(err).Message)
	}
	out, err := invoke.Canonical(args)
	return jsontext.Value(out), err
}

// output compares what the program returned with the output schema. The author still sees it when it does not fit.
func (x *trial) output() {
	if len(x.m.Output) == 0 {
		return
	}
	s, err := schema.Compile(x.m.Output)
	if err != nil {
		x.failed("the output schema cannot be used: %s", core.Public(err).Message)
		return
	}
	if len(x.out.Output) == 0 || x.out.Output[0] != '{' {
		x.failed("the tool has an output schema, so it has to return a dict")
	} else if _, err := s.Decode(x.out.Output); err != nil {
		x.failed("the output does not fit the output schema: %s", core.Public(err).Message)
	}
}

// fixed tries out a declarative tool: the arguments that it would send, and the answer to them.
func (x *trial) fixed(input jsontext.Value) (*codestore.Tried, error) {
	var given map[string]jsontext.Value
	if err := jsonv2.Unmarshal(input, &given); err != nil {
		return nil, fmt.Errorf("the input of a test run cannot be read (%T)", err)
	}
	if x.m.Call == nil {
		return x.failed("the tool has no call"), nil
	}
	tool := x.m.Call.Tool
	args := mapped(x.m.Call, given)
	v, err := x.recorded(tool, tool, args, args)
	if err != nil {
		return x.failed("%s: %s", x.m.Call.Tool, err), nil
	}
	x.out.Outcome, x.out.Output, x.out.OutputBytes = codestore.Finished, json.RawMessage(v), len(v)
	x.output()
	return x.out, nil
}

// call answers a function. Everything that a published program would be refused as a mistake is refused here in the same words.
func (x *trial) call(ctx context.Context, function string, raw jsontext.Value) (jsontext.Value, error) {
	f := codestore.FunctionOf(function)
	if f == nil {
		return nil, fmt.Errorf("the executor asks for %.100q, which is no function", function)
	}
	args, err := bind(f, raw)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(function, "kv.") {
		v, err := store(ctx, x.values, function, args)
		x.show(function, args, true, v, err)
		return v, err
	}
	tool, toolArgs, err := aim(x.m, f, args)
	if err != nil {
		x.show(function, args, false, nil, err)
		return nil, err
	}
	return x.recorded(function, tool, args, toolArgs)
}

// recorded finds the answer to a call. Arguments that the tool would refuse are refused here as well, with the reason, so that nobody hears of them for
// the first time when the version is published.
func (x *trial) recorded(function, tool string, args, toolArgs arguments) (jsontext.Value, error) {
	if x.fits != nil {
		raw, err := jsonv2.Marshal(toolArgs)
		if err != nil {
			return nil, fmt.Errorf("encode the arguments of %s (%T)", tool, err)
		}
		if err := x.fits(tool, json.RawMessage(raw)); err != nil {
			err = refusal(core.Invalid, "%s", core.Public(err).Message)
			x.show(function, args, false, nil, err)
			return nil, err
		}
	}
	found := -1
	for i := range x.answers {
		if a := &x.answers[i]; a.Function == function && fits(a.Args, args) {
			if found = i; !x.used[i] {
				break
			}
		}
	}
	if found < 0 {
		x.show(function, args, false, nil, nil)
		return nil, mistake("no answer is given for this call. Add one for %s to the test", function)
	}
	x.used[found] = true
	a := &x.answers[found]
	if a.Error != nil {
		err := &executor.Refusal{Kind: a.Error.Kind, Text: a.Error.Message}
		x.show(function, args, true, nil, err)
		return nil, err
	}
	x.show(function, args, true, jsontext.Value(a.Result), nil)
	return jsontext.Value(a.Result), nil
}

// show writes a call down for the author.
func (x *trial) show(function string, args arguments, answered bool, result jsontext.Value, err error) {
	c := codestore.TriedCall{Function: function, Args: make(map[string]json.RawMessage, len(args)), Answered: answered}
	size := len(result)
	for name, v := range args {
		c.Args[name] = json.RawMessage(v)
		size += len(v)
	}
	if e, ok := errors.AsType[*executor.Refusal](err); ok {
		c.Error = &codestore.Failure{Kind: e.Kind, Message: e.Text}
	}
	if x.shown += size; x.shown <= maxShown {
		c.Result = json.RawMessage(result)
	} else {
		c.Args = map[string]json.RawMessage{}
	}
	x.out.Calls = append(x.out.Calls, c)
}

// fits compares the arguments of an answer with those of a call, as far as the answer has any. None fits an argument that was left out.
func fits(want map[string]json.RawMessage, args arguments) bool {
	for name, w := range want {
		if !equal(jsontext.Value(w), args[name]) {
			return false
		}
	}
	return true
}

func equal(a, b jsontext.Value) bool {
	return slices.Equal(canonical(a), canonical(b))
}

// canonical does not depend on white space, the order of names or the way in which a character is written. A number that is too long to be exact as
// a float64 stays as it is.
func canonical(v jsontext.Value) jsontext.Value {
	if len(v) == 0 {
		return jsontext.Value("null")
	}
	c := v.Clone()
	if c.Canonicalize(jsontext.CanonicalizeRawInts(false)) != nil {
		return v
	}
	return c
}
