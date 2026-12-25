// Package invoke is the one path from "somebody wants to run a tool" to "it ran": resolve, validate, authorize, admit,
// confirm, audit, run, filter, audit. The MCP server, the REST API and stored tools all go through it, so there is no
// second place where a check could be forgotten.
package invoke

import (
	"context"
	"encoding/json"
	"uuid"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// Request is a call that nobody has checked yet.
type Request struct {
	Principal *core.Principal
	Tool      string
	Args      json.RawMessage // empty means {}
	ID        uuid.UUID       // zero: a new one is made
	TraceID   [16]byte
	Via       string // "mcp", "rest" or "script", for the audit log
	// IdempotencyKey makes a changing call run once, however often it is sent.
	IdempotencyKey string
	Progress       func(done, total float64, message string)
	// Within is set when a stored tool calls: its own call. Its declared capabilities limit this one, and it holds a slot
	// already, so this call takes none.
	Within *catalog.Call
}

// Invoker runs tools. Every error is a *core.Error.
//   - NotFound:      no such tool, or the caller has no grant for it. The text is the same.
//   - MissingScope:  the policy allows it and only the token is too weak; Scopes names all that are needed.
//   - NeedsDecision: a record waits for a person; the same call runs after they approved it.
type Invoker interface {
	Call(ctx context.Context, r Request) (*catalog.Result, error)
}
