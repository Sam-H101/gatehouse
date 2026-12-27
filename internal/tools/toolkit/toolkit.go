// Package toolkit holds what the tools for files and for repositories have in common: which paths a caller may see, how a long list is cut into
// pages, how much of a file fits into one result, and the marks around text that comes from outside.
//
// The engine (package invoke) decides whether a call may run. What a call returns beyond the path that it names is decided here: a search below a
// folder must not show a line of a file in it that a role of the caller denies.
package toolkit

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/schema"
	"example.com/gatehouse/internal/secrets"
	"example.com/gatehouse/internal/snapshot"
)

// Kit is what the tools of a family work with.
type Kit struct {
	// Snapshots gives the policy of now.
	Snapshots func() (*snapshot.Snapshot, error)
	Box       secrets.Box // for the places in lists
	MaxOutput int64       // mcp.max_output: a longer result is cut by the engine, at a place that the caller cannot continue from
	Now       func() time.Time
}

// Check says what is missing.
func (k *Kit) Check() error {
	if k.Snapshots == nil || k.Box == nil || k.MaxOutput <= 0 {
		return errors.New("toolkit: the policy, the box or the size of a result is missing")
	}
	if k.Now == nil {
		k.Now = time.Now
	}
	return nil
}

// Answer is what a tool returns: a value with a JSON form for clients that read structured results, and a text that says the same for all others.
type Answer interface {
	// Text is for the model. What comes from outside stands between the marks that m makes.
	Text(m *Marks) string
}

// Attaching is an Answer with files.
type Attaching interface{ Blobs() []catalog.Blob }

// Partial is an Answer that can leave something out.
type Partial interface{ Partial() bool }

// Tool is a tool that is complete but for the things that it works with, which change with every snapshot. S has those.
type Tool[S any] struct {
	tool catalog.Tool
	run  func(ctx context.Context, s S, call *catalog.Call) (*catalog.Result, error)
}

// Define completes t, as system.Typed does for tools that need no things. The schemas are literals, so a mistake in one stops the start.
func Define[S, In any, Out Answer](t catalog.Tool, input, output string, run func(ctx context.Context, s S, call *catalog.Call, in In) (Out, error)) Tool[S] {
	name := t.Name
	compile := func(which, text string) (jsonSchema, catalog.Validator) {
		s, err := schema.Compile([]byte(text))
		if err != nil {
			panic(fmt.Sprintf("tool %s: %s schema: %v", name, which, err))
		}
		return []byte(text), s
	}
	t.InputSchema, t.Input = compile("input", input)
	t.OutputSchema, t.Output = compile("output", output)
	return Tool[S]{t, func(ctx context.Context, s S, call *catalog.Call) (*catalog.Result, error) {
		var in In
		if err := jsonv2.Unmarshal(call.Raw, &in, jsonv2.RejectUnknownMembers(true)); err != nil {
			// The schema has passed them, so this is a mistake in the tool. The error can quote an argument.
			return nil, fmt.Errorf("the input schema of %s does not fit its handler (%T)", name, err)
		}
		out, err := run(ctx, s, call, in)
		if err != nil {
			return nil, err
		}
		b, err := jsonv2.Marshal(out)
		if err != nil {
			return nil, fmt.Errorf("the result of %s has no JSON form (%T)", name, err)
		}
		r := &catalog.Result{Text: out.Text(NewMarks()), Structured: b}
		if a, ok := any(out).(Attaching); ok {
			r.Blobs = a.Blobs()
		}
		if p, ok := any(out).(Partial); ok {
			r.Truncated = p.Partial()
		}
		return r, nil
	}}
}

type jsonSchema = []byte

// Bind makes the tool for the things of one snapshot.
func (t *Tool[S]) Bind(s S, target func(s S, args map[string]any) (Aim, error)) *catalog.Tool {
	out, run := t.tool, t.run
	if target != nil {
		out.Target, out.Object = targetOf(s, target), objectOf(s, target)
	}
	out.Run = func(ctx context.Context, call *catalog.Call) (*catalog.Result, error) { return run(ctx, s, call) }
	return &out
}
