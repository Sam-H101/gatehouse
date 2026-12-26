package worker

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	starjson "go.starlark.net/lib/json"
	starmath "go.starlark.net/lib/math"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"

	"example.com/gatehouse/internal/sandbox/wire"
)

// mainFile is what errors call the program itself. Modules have the names under which they are loaded.
const mainFile = "tool.star"

// language is the dialect: loops that end, no recursion, and control flow at the top of a file.
var language = &syntax.FileOptions{Set: true, While: false, TopLevelControl: true, Recursion: false}

// builtIn are the modules that every program has. They touch nothing outside.
var builtIn = starlark.StringDict{"json": starjson.Module, "math": starmath.Module}

// attemptName is a function that every program has: attempt(files.read, "notes", path="a.md").
const attemptName = "attempt"

// run executes one program.
type run struct {
	*child
	o       *wire.Order
	answers <-chan *wire.Answer
	thread  *starlark.Thread
	calls   uint64
	logged  int
	outside map[*starlark.Builtin]bool // the functions that ask the executor

	mu   sync.Mutex
	stop string // why it was cancelled, the first reason
}

func (r *run) do() {
	r.thread = &starlark.Thread{Name: "main", Print: r.print}
	r.thread.SetMaxExecutionSteps(r.o.Steps)
	r.thread.OnMaxSteps = func(*starlark.Thread) { r.cancel(wire.EndSteps, "too many steps") }
	// This deadline gives a backtrace. The executor's own comes a moment later and is the real one: work inside of one operator cannot be cancelled.
	time.AfterFunc(time.Duration(r.o.WallMS)*time.Millisecond, func() { r.cancel(wire.EndTime, "it ran too long") })

	m := &wire.Message{}
	value, err := r.main()
	if err == nil {
		if m.Value, err = encode(value, min(r.o.MaxOutput, wire.MaxValue)); errors.Is(err, errTooLarge) {
			m.End = wire.EndOutput
		}
	}
	if err != nil {
		m.Value = nil
		r.mu.Lock()
		if r.stop != "" {
			m.End = r.stop
		} else if m.End == wire.EndOK {
			m.End = wire.EndScript
		}
		r.mu.Unlock()
		m.Text = err.Error()
		if e, ok := errors.AsType[*starlark.EvalError](err); ok {
			m.Text = e.Backtrace()
		}
		m.Text = text(m.Text, wire.MaxErrorText)
	}
	m.Steps = r.thread.ExecutionSteps()
	r.done(m)
}

func (r *run) cancel(why, says string) {
	r.mu.Lock()
	if r.stop == "" {
		r.stop = why
	}
	r.mu.Unlock()
	r.thread.Cancel(says)
}

func (r *run) main() (v starlark.Value, err error) {
	defer func() {
		if p := recover(); p != nil { // list(range(1 << 62)) for example: Go refuses to make a list of that length
			v, err = nil, fmt.Errorf("the interpreter gave up: %.200v", p)
		}
	}()
	env := make(starlark.StringDict, len(builtIn)+1)
	for name, module := range builtIn {
		env[name] = module
	}
	env[attemptName] = starlark.NewBuiltin(attemptName, r.attempt)
	r.outside = make(map[*starlark.Builtin]bool, len(r.o.Functions))
	for _, f := range r.o.Functions {
		module, name, _ := strings.Cut(f, ".")
		m, ok := env[module].(*starlarkstruct.Module)
		if !ok {
			m = &starlarkstruct.Module{Name: module, Members: starlark.StringDict{}}
			env[module] = m
		}
		b := starlark.NewBuiltin(f, r.call)
		m.Members[name], r.outside[b] = b, true
	}
	r.thread.Load = r.load(env)
	globals, err := starlark.ExecFileOptions(language, r.thread, mainFile, r.o.Source, env)
	if err != nil {
		return nil, err
	}
	main, ok := globals["main"].(starlark.Callable)
	if !ok {
		return nil, errors.New("the program does not define main(input)")
	}
	input, err := decode(r.o.Input, false)
	if err != nil {
		return nil, err
	}
	return starlark.Call(r.thread, main, starlark.Tuple{input}, nil)
}

// load finds modules only among those that came with the order. They run on the same thread, so all limits cover them.
func (r *run) load(env starlark.StringDict) func(*starlark.Thread, string) (starlark.StringDict, error) {
	type module struct {
		globals starlark.StringDict
		err     error
	}
	loaded := map[string]*module{} // nil: it is being loaded
	return func(t *starlark.Thread, name string) (starlark.StringDict, error) {
		if m, seen := loaded[name]; seen {
			if m == nil {
				return nil, fmt.Errorf("%q loads itself", name)
			}
			return m.globals, m.err
		}
		source, ok := r.o.Modules[name]
		if !ok {
			return nil, fmt.Errorf("there is no module %q", name)
		}
		loaded[name] = nil
		globals, err := starlark.ExecFileOptions(language, t, name, source, env)
		loaded[name] = &module{globals, err}
		return globals, err
	}
}

// print keeps the beginning of what the program says.
func (r *run) print(_ *starlark.Thread, s string) {
	if r.logged >= r.o.MaxLog {
		return
	}
	s = text(s, r.o.MaxLog-r.logged) + "\n"
	r.logged += len(s)
	r.send(&wire.Message{Kind: wire.Log, Text: s})
}

// call is behind every function from outside. A refusal ends the program.
func (r *run) call(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, named []starlark.Tuple) (starlark.Value, error) {
	a, err := r.ask(b, args, named)
	if err != nil {
		return nil, err
	}
	return decode(a.Value, true)
}

// attempt makes a call for a program that wants to go on when it is refused: attempt(files.read, "notes", "a.md"). It returns {"ok": True, "value": ...}
// or {"ok": False, "error": {"kind": ..., "message": ...}}. A mistake of the program is not among the errors, and neither is a refusal without a kind:
// then nothing that the program could do would help.
func (r *run) attempt(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, named []starlark.Tuple) (starlark.Value, error) {
	var f *starlark.Builtin
	if len(args) > 0 {
		f, _ = args[0].(*starlark.Builtin)
	}
	if !r.outside[f] {
		return nil, errors.New("attempt: the first argument has to be a function such as files.read, without brackets, and those of the call follow it")
	}
	a, err := r.ask(f, args[1:], named)
	if e, refused := errors.AsType[*refusal](err); refused && e.kind != "" {
		return dict("ok", starlark.False, "error", dict("kind", starlark.String(e.kind), "message", starlark.String(e.text))), nil
	}
	if err != nil {
		return nil, err
	}
	v, err := decode(a.Value, true)
	if err != nil {
		return nil, err
	}
	return dict("ok", starlark.True, "value", v), nil
}

// dict makes one of two names and their values.
func dict(name string, value starlark.Value, other string, second starlark.Value) *starlark.Dict {
	d := starlark.NewDict(2)
	_ = d.SetKey(starlark.String(name), value)   //nolint:errcheck // a new dict takes every string
	_ = d.SetKey(starlark.String(other), second) //nolint:errcheck // the same
	return d
}

// refusal is what a call gets instead of a value.
type refusal struct{ function, text, kind string }

func (e *refusal) Error() string { return e.function + ": " + e.text }

// ask asks for something outside and waits. The executor and the gateway decide.
func (r *run) ask(b *starlark.Builtin, args starlark.Tuple, named []starlark.Tuple) (*wire.Answer, error) {
	byName := starlark.NewDict(len(named))
	for _, p := range named {
		if err := byName.SetKey(p[0], p[1]); err != nil {
			return nil, err
		}
	}
	question, err := encode(starlark.Tuple{args, byName}, wire.MaxValue)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", b.Name(), err)
	}
	r.calls++
	r.send(&wire.Message{Kind: wire.Call, ID: r.calls, Name: b.Name(), Value: question})
	a := <-r.answers
	if a.Refusal != "" {
		return nil, &refusal{b.Name(), a.Refusal, a.Kind}
	}
	return a, nil
}
