package codestore

import (
	"context"
	"encoding/json"
	"time"
)

// Runner checks programs and tries them out. internal/tools/stored implements it with the executor, and the service behind the pages uses it. An
// installation without an executor has none: then programs cannot be submitted, and the pages say why.
type Runner interface {
	// Check compiles a program with its modules and finds what is wrong. Nothing of it runs. The error is about the check itself, not about the program.
	Check(ctx context.Context, p Program) (*Checked, error)
	// Try runs a program, or makes the call of a declarative tool, with invented answers and a store in memory. It gets nobody's identity and has no way
	// to a tool, so a draft reaches no real system. The error is about the run itself, such as an executor without a free place; what the program does
	// wrong stands in the Tried.
	Try(ctx context.Context, p Program, t Trial) (*Tried, error)
	// Accepts asks an executor whether it would run a program with this signature, before the version is published. It is a Conflict with a text for people
	// when the key does not stand in executor.manifest_keys: then the new tool would only fail.
	Accepts(ctx context.Context, p Program, raw, signature []byte, key string) error
	// Limits are those of the executors, for the pages: no program gets more. They are at most about a minute old. The error says that no executor answers.
	Limits(ctx context.Context) (Limits, error)
}

// Program is what is run: of a draft, too, with the manifest that Build made of it.
type Program struct {
	*Manifest
	Code string
	Mods map[string]string // the text of each of Manifest.Modules
	// Fits compares the arguments of a call with the schema of a tool, so that Try refuses what the tool would refuse. Its error is an Invalid that says
	// which argument it is. nil: nothing is compared.
	Fits func(tool string, args json.RawMessage) error
}

// Checked is what Runner.Check found out.
type Checked struct {
	Problems []Problem
	Used     []string // the functions that the program names, for the warning about those that it declares and does not use
	Partial  bool     // a text could not be read, so Used lacks some
	Limits   Limits   // of the executor: a program gets no more
}

// Trial is what a test run gets instead of the world.
type Trial struct {
	Input   json.RawMessage            `json:"input"`
	Answers []Answer                   `json:"answers"`
	Store   map[string]json.RawMessage `json:"store"` // what kv has at the beginning
}

// Answer is what a call gets. It was invented, or it is what the same call has returned in the console, where the author has made it with their own
// rights. Of the answers that fit a call, it gets the first that was not used yet, and when all were used, the last one again. A call that no answer
// fits ends the run with an error that says which call it was.
type Answer struct {
	Function string `json:"function"` // "files.read"; for a declarative tool the name of the tool that it calls
	// Args have to be equal to those of the call, as far as they are given here. Empty fits every call of the function.
	Args   map[string]json.RawMessage `json:"args,omitempty"`
	Result json.RawMessage            `json:"result,omitzero"` // what the function returns
	Error  *Failure                   `json:"error,omitzero"`  // or how it fails
}

// Failure is an error as a program sees it.
type Failure struct {
	Kind    string `json:"kind"` // one of core.Kind that a call can have, see docs/architecture.md
	Message string `json:"message"`
}

// Outcome is how a run ended.
type Outcome string

const (
	Finished Outcome = "finished" // it returned something
	Failed   Outcome = "failed"   // the program has a mistake, called fail(), or a call had no answer
	Stopped  Outcome = "stopped"  // it reached a limit
)

// Tried is what a test run left.
type Tried struct {
	Outcome Outcome         `json:"outcome"`
	Output  json.RawMessage `json:"output,omitzero"`
	Error   string          `json:"error,omitzero"` // for the author, with the lines of the code. A caller of the published tool never sees this text
	Log     string          `json:"log,omitzero"`   // what the program printed
	Calls   []TriedCall     `json:"calls"`
	// What it used of its limits.
	TookMS      int64     `json:"took_ms"`
	Steps       uint64    `json:"steps"`
	OutputBytes int       `json:"output_bytes"`
	At          time.Time `json:"at"`
}

// TriedCall is a call that the program made, in this order.
type TriedCall struct {
	Function string                     `json:"function"`
	Args     map[string]json.RawMessage `json:"args"`
	Answered bool                       `json:"answered"` // false: no answer fits, so this is the one to add. With an error it was refused before anybody looked for one
	Result   json.RawMessage            `json:"result,omitzero"`
	Error    *Failure                   `json:"error,omitzero"`
}
