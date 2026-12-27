// Package invoke is the one path from "somebody wants to run a tool" to "it ran": resolve, validate, authorize, admit,
// confirm, audit, run, filter, audit. The MCP server, the REST API and stored tools all go through it, so there is no
// second place where a check could be forgotten. A call of tool_invoke becomes one of the tool that it names before all this,
// see through.go.
package invoke

import (
	"context"
	"encoding/json"
	"time"
	"uuid"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// Request is a call that nobody has checked yet.
type Request struct {
	Principal *core.Principal
	Tool      string
	Args      json.RawMessage // empty means {}
	// Upload is content for a tool that takes one beside its arguments, which are limited to the size of an MCP message. It belongs to the call
	// like an argument: decisions of people, idempotency keys and the audit log are bound to its size and hash. Whoever fills it bounds how
	// many are in memory at once. nil: none.
	Upload  []byte
	ID      uuid.UUID // zero: a new one is made
	TraceID [16]byte
	Via     string // "mcp", "rest", "web", "console" or "script", for the audit log
	// Received is when the request with this call came in, before anybody looked at its token. It is for the metric of the time that Gatehouse adds; zero: do not
	// measure it.
	Received time.Time
	// IdempotencyKey makes a changing call run once, however often it is sent.
	IdempotencyKey string
	Progress       func(done, total float64, message string)
	// Room sets memory aside for a result of so many bytes until the caller has read it, and says whether there was any. Without it the result is dropped,
	// and the caller hears why. nil: whoever calls holds no more results than it has calls.
	Room func(bytes int) bool
	// Within is set when a tool calls another one, for example from stored code: the *catalog.Call that its handler received,
	// and only while that handler runs. What its stored tool declared limits this call too, and so does every call above it.
	// It counts against no general limit, because the call from outside already does; limits of the grant still apply.
	Within *catalog.Call
}

// Invoker runs tools. Every error is a *core.Error.
//   - NotFound:      no such tool, or the caller has no grant for it. The text is the same.
//   - MissingScope:  the policy allows it and only the token is too weak; Scopes names all that are needed.
//   - NeedsDecision: a record waits for a person; the same call runs after they approved it.
type Invoker interface {
	Call(ctx context.Context, r Request) (*catalog.Result, error)
}
