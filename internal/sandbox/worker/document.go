package worker

import (
	"errors"

	"example.com/gatehouse/internal/sandbox/wire"
	"example.com/gatehouse/internal/sandbox/worker/openapi"
)

// document reads an OpenAPI document and tells the executor what is in it, piece by piece.
func document(c *child, doc []byte) {
	found, err := openapi.Read(doc)
	if err != nil {
		m := &wire.Message{End: wire.EndDocument, Text: "the document cannot be read"}
		if e, ok := errors.AsType[openapi.Error](err); ok {
			m.Text = e.Error()
		}
		c.done(m)
		return
	}
	c.send(&wire.Message{Kind: wire.Title, Text: found.Title})
	for _, s := range found.Servers {
		c.send(&wire.Message{Kind: wire.Server, Text: s})
	}
	for _, o := range found.Operations {
		c.send(&wire.Message{
			Kind: wire.Operation, Name: o.ID, Method: o.Method, Path: o.Path, Summary: o.Summary, Text: o.Description, Value: o.Input, Output: o.Output,
			Params: o.Params, Mutates: o.Mutates, Destructive: o.Destructive,
		})
	}
	for _, s := range found.Skipped {
		c.send(&wire.Message{Kind: wire.Skipped, Method: s.Method, Path: s.Path, Text: s.Reason})
	}
	c.done(&wire.Message{})
}
