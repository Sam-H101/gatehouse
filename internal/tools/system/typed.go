// Package system holds the built-in tools that are about Gatehouse itself, and the helper with which built-in tools are made.
package system

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/schema"
)

// Texter is an output with a text of its own for the model. Without it the text is the JSON of the output.
type Texter interface{ Text() string }

// Typed completes a tool whose handler takes and returns structs. t has everything but the schemas and the handler; input and
// output are JSON Schemas of objects. With an empty output schema clients get no promise about the form of the result.
//
// The input schema and In must name the same arguments: one that In does not know is an error of the call, so a schema that
// allows more than the code reads is noticed. Every object in the input schema should have "additionalProperties": false.
func Typed[In, Out any](t catalog.Tool, input, output string, run func(ctx context.Context, call *catalog.Call, in In) (Out, error)) (*catalog.Tool, error) {
	if !catalog.ValidName(t.Name) {
		return nil, fmt.Errorf("tool name %q is not valid", t.Name)
	}
	if t.Title == "" || t.Description == "" || t.Family == "" || run == nil {
		return nil, fmt.Errorf("tool %s: title, description, family and handler are required", t.Name)
	}
	in, err := schema.Compile(json.RawMessage(input))
	if err != nil {
		return nil, fmt.Errorf("tool %s: input schema: %w", t.Name, err)
	}
	t.InputSchema, t.Input = json.RawMessage(input), in
	if output != "" {
		out, err := schema.Compile(json.RawMessage(output))
		if err != nil {
			return nil, fmt.Errorf("tool %s: output schema: %w", t.Name, err)
		}
		t.OutputSchema, t.Output = json.RawMessage(output), out
	}
	name := t.Name
	t.Run = func(ctx context.Context, call *catalog.Call) (*catalog.Result, error) {
		var in In
		if err := jsonv2.Unmarshal(call.Raw, &in, jsonv2.RejectUnknownMembers(true)); err != nil {
			// The schema has passed them, so this is a mistake in the tool. The error can quote an argument.
			return nil, fmt.Errorf("the input schema of %s does not fit its handler (%T)", name, err)
		}
		out, err := run(ctx, call, in)
		if err != nil {
			return nil, err
		}
		b, err := jsonv2.Marshal(out)
		if err != nil {
			return nil, fmt.Errorf("the result of %s has no JSON form (%T)", name, err)
		}
		r := &catalog.Result{Text: string(b), Structured: b}
		if x, ok := any(out).(Texter); ok {
			r.Text = x.Text()
		}
		return r, nil
	}
	return &t, nil
}

// Must is for tools whose schemas are literals in the program: a mistake in one shows at the first start.
func Must(t *catalog.Tool, err error) *catalog.Tool {
	if err != nil {
		panic(err)
	}
	return t
}
