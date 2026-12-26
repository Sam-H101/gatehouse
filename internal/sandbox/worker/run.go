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

// run executes one program.
type run struct {
	*child
	o       *wire.Order
	answers <-chan *wire.Answer
	thread  *starlark.Thread
	calls   uint64
	logged  int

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
	env := make(starlark.StringDict, len(builtIn))
	for name, module := range builtIn {
		env[name] = module
	}
	for _, f := range r.o.Functions {
		module, name, _ := strings.Cut(f, ".")
		m, ok := env[module].(*starlarkstruct.Module)
		if !ok {
			m = &starlarkstruct.Module{Name: module, Members: starlark.StringDict{}}
			env[module] = m
		}
		m.Members[name] = starlark.NewBuiltin(f, r.call)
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

// call asks for something outside and waits. The executor and the gateway decide.
func (r *run) call(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, named []starlark.Tuple) (starlark.Value, error) {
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
		return nil, fmt.Errorf("%s: %s", b.Name(), a.Refusal)
	}
	return decode(a.Value, true)
}
