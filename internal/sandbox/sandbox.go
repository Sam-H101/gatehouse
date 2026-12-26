// Package sandbox starts processes that run stored code or read documents of other people, and talks to them. Each does one piece of work and is
// thrown away, so nothing of one can be seen by the next, and whatever a program breaks, it breaks in its own process: a single operator can take 16 GB
// or never end, and hostile source text can crash whoever only compiles it.
//
// What happens in such a process is in the package worker, and the program that is started is cmd/gatehouse-worker. This side believes nothing that comes
// from there: it counts everything itself, asks for nothing that was not declared, and ends the process at the first word that does not fit.
package sandbox

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"time"

	"example.com/gatehouse/internal/sandbox/wire"
)

// Why a piece of work has no result. The texts are ours and hold nothing of the program.
var (
	// ErrBusy: there is no free place. Nothing was begun.
	ErrBusy = errors.New("all places are taken")
	// ErrStart: no process can be started here, or it cannot lock itself in. Nothing was begun.
	ErrStart = errors.New("the worker program does not start")

	ErrTime   = errors.New("it ran too long")
	ErrSteps  = errors.New("it took too many steps")
	ErrMemory = errors.New("it used too much memory")
	ErrOutput = errors.New("its result is too large")
	ErrCalls  = errors.New("it made too many calls")
	// ErrCrashed: the process died. It is mostly another way of running out of memory: the collector of Go does not always notice first.
	ErrCrashed = errors.New("the process died")
	// ErrHostile: the process broke the protocol or made a system call that is forbidden. A program cannot do that. Somebody has taken over the
	// interpreter, so a person has to look at it.
	ErrHostile = errors.New("the process did what only an attacker does")
	// ErrMessage: the work cannot be sent to the process, because it is too large or is not JSON.
	ErrMessage = errors.New("it is too large or not valid, and was not begun")
)

// ProgramError is a mistake of the program. Its text comes from the program and is for the author only: it can show what the program knows, or give
// instructions to a model.
type ProgramError struct{ Text string }

func (e *ProgramError) Error() string { return "the program failed" }

// DocumentError says why a document cannot be read, for the person who brought it.
type DocumentError struct{ Text string }

func (e *DocumentError) Error() string { return e.Text }

// Limits of one run. All of them have to be set.
type Limits struct {
	Time   time.Duration
	Steps  uint64
	Memory int64 // at most Options.Memory
	Output int   // bytes of the result, at most MaxValue
	Log    int   // bytes of what it prints; the rest is dropped
	Calls  int
}

// MaxValue is the largest input, result, or answer to a call, in bytes.
const MaxValue = wire.MaxValue

// MaxErrorText is the longest text of a ProgramError, in bytes.
const MaxErrorText = wire.MaxErrorText

// Source is a program with the modules that it loads.
type Source struct {
	Main    string
	Modules map[string]string // load() name: source
}

// Job is one run of a program.
type Job struct {
	Source
	Functions []string       // that it may call, such as "files.read"
	Input     jsontext.Value // for main(input)
	Limits    Limits
	// Call answers a call. It runs in this process, where it is known who calls. An error of it ends the run, and Do returns it. What only
	// this call cannot do is a refusal, which the program sees.
	Call func(ctx context.Context, function string, args jsontext.Value) (Answer, error)
}

// Answer is what a function gives: a value, or the reason why not. A program can go on after a refusal that has a kind, with attempt(). One without a
// kind ends the run, as a mistake of the program.
type Answer struct {
	Value   jsontext.Value
	Refusal string
	Kind    string
}

// Result is what a run left. Log, Steps and Calls are there for one that failed, too.
type Result struct {
	Output jsontext.Value
	Log    string
	Steps  uint64
	Calls  int
	Took   time.Duration // without the wait for a process
}

// Findings are what a check found.
type Findings struct {
	Problems  []Problem // none: it compiles
	Functions []Use     // from outside that the source names, sorted by name
	Partial   bool      // a file could not be read, so Functions lacks what it uses
}

// Use is where a source text names a function from outside for the first time.
type Use struct {
	Name         string
	File         string // as in Problem
	Line, Column int32
}

// Problem is a mistake in a source text.
type Problem struct {
	File         string // MainFile, or the name of the module
	Line, Column int32
	Text         string // quotes the source
}

// MainFile is what errors call the program itself.
const MainFile = "tool.star"

// Document is what an OpenAPI document offers.
type Document struct {
	Title      string
	Servers    []string
	Operations []Operation
	Skipped    []Skipped
}

// Operation is described in executor.proto, message Operation.
type Operation struct {
	ID, Method, Path, Summary, Description string
	Input, Output, Params                  jsontext.Value
	Mutates, Destructive                   bool
}

// Skipped is an operation that cannot be a tool.
type Skipped struct{ Method, Path, Reason string }

// check refuses a job that nobody can do.
func (j *Job) check(o *Options) error {
	l := &j.Limits
	switch {
	case l.Time <= 0 || l.Steps == 0 || l.Memory <= 0 || l.Memory > o.Memory || l.Output <= 0 || l.Output > MaxValue || l.Log < 0 || l.Calls < 0:
		return fmt.Errorf("sandbox: these limits make no sense: %+v", *l)
	case len(j.Input) > MaxValue:
		return ErrMessage
	case len(j.Functions) > 0 && j.Call == nil:
		return errors.New("sandbox: nobody answers the calls")
	}
	return nil
}
